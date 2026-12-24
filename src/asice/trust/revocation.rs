use super::*;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use x509_cert::{
    crl::CertificateList,
    ext::{Extensions, pkix::KeyUsage},
};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspResponse, OcspResponseStatus, Request, ResponderId,
    Version, builder::OcspRequestBuilder, ext::Nonce,
};

fn critical(ext: &Option<Extensions>) -> bool {
    ext.iter().flatten().any(|e| e.critical)
}

pub(super) fn matches_id(id: &CertId, issuer: &Certificate, cert: &Certificate) -> Result<bool> {
    if id.serial_number != cert.tbs_certificate.serial_number {
        return Ok(false);
    }
    let mut expected = match id.hash_algorithm.oid.to_string().as_str() {
        "1.3.14.3.2.26" => CertId::from_cert::<Sha1>(issuer, cert),
        "2.16.840.1.101.3.4.2.1" => CertId::from_cert::<Sha256>(issuer, cert),
        "2.16.840.1.101.3.4.2.2" => CertId::from_cert::<sha2::Sha384>(issuer, cert),
        "2.16.840.1.101.3.4.2.3" => CertId::from_cert::<sha2::Sha512>(issuer, cert),
        _ => return Err(Error::Unsupported),
    }
    .map_err(|_| Error::Trust("invalid CertID"))?;
    if id.hash_algorithm.parameters.is_none() {
        expected.hash_algorithm.parameters = None;
    }
    Ok(id == &expected)
}

pub(super) fn basic(bytes: &[u8]) -> Result<BasicOcspResponse> {
    let response = OcspResponse::from_der(bytes)?;
    let body = response
        .response_bytes
        .ok_or(Error::Trust("empty OCSP response"))?;
    if response.response_status != OcspResponseStatus::Successful
        || body.response_type != ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1")
    {
        return Err(Error::Trust("OCSP service failure"));
    }
    let result = BasicOcspResponse::from_der(body.response.as_bytes())?;
    if result.to_der()? != body.response.as_bytes() {
        return Err(Error::Trust("noncanonical OCSP"));
    }
    Ok(result)
}

impl Context<'_> {
    fn authenticate_ocsp(
        &mut self,
        b: &BasicOcspResponse,
        issuer: &Certificate,
        produced: u64,
    ) -> Result<()> {
        let t = &b.tbs_response_data;
        let der = t.to_der()?;
        let authorized = std::iter::once(issuer)
            .chain(b.certs.iter().flatten())
            .chain(self.material.certificates.iter())
            .chain(self.store.local.iter())
            .find(|cert| {
                let c = &cert.tbs_certificate;
                let matches = match &t.responder_id {
                    ResponderId::ByName(name) => name == &c.subject,
                    ResponderId::ByKey(key) => {
                        key.as_bytes()
                            == &Sha1::digest(
                                c.subject_public_key_info.subject_public_key.raw_bytes(),
                            )[..]
                    }
                };
                matches
                    && (*cert == issuer || path::issuer_of(cert, issuer))
                    && path::verify(cert, &b.signature_algorithm, &der, &b.signature).is_ok()
            })
            .cloned()
            .ok_or(Error::Trust("unauthorized OCSP responder or bad signature"))?;
        let validity = issuer.tbs_certificate.validity;
        if produced < validity.not_before.to_unix_duration().as_secs()
            || produced > validity.not_after.to_unix_duration().as_secs()
        {
            return Err(Error::Trust("issuer not valid at OCSP production"));
        }
        if &authorized == issuer {
            if !issuer
                .tbs_certificate
                .get::<KeyUsage>()?
                .is_some_and(|(_, k)| k.digital_signature())
            {
                return Err(Error::Trust("issuer cannot sign OCSP"));
            }
            return Ok(());
        }
        let chain = path::path(
            &authorized,
            &self.material.certificates,
            &self.store.roots,
            Role::Responder,
            produced,
            &self.store.policy,
        )?;
        if chain.get(1) != Some(issuer) {
            return Err(Error::Trust("indirect OCSP delegation"));
        }
        let no_check = authorized
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .any(|ext| {
                ext.extn_id == ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5")
                    && ext.extn_value.as_bytes() == [5, 0]
            });
        if !no_check {
            self.check_crl(&authorized, issuer, produced)?;
        }
        if !self.material.certificates.contains(&authorized) {
            self.material.certificates.push(authorized);
        }
        Ok(())
    }

    fn check_crl(&mut self, cert: &Certificate, issuer: &Certificate, at: u64) -> Result<()> {
        if !issuer
            .tbs_certificate
            .get::<KeyUsage>()?
            .is_some_and(|(_, ku)| ku.crl_sign())
        {
            return Err(Error::Trust("CRL signing not authorized"));
        }
        let mut found = false;
        for raw in &self.crls {
            let list = CertificateList::from_der(raw)?;
            let t = &list.tbs_cert_list;
            if t.issuer != issuer.tbs_certificate.subject {
                continue;
            }
            if t.signature != list.signature_algorithm
                || critical(&t.crl_extensions)
                || t.crl_extensions.iter().flatten().any(|ext| {
                    matches!(ext.extn_id.to_string().as_str(), "2.5.29.27" | "2.5.29.28")
                })
            {
                return Err(Error::Trust("unsupported CRL scope"));
            }
            path::verify(
                issuer,
                &list.signature_algorithm,
                &t.to_der()?,
                &list.signature,
            )?;
            let start = t.this_update.to_unix_duration().as_secs();
            let end = t
                .next_update
                .ok_or(Error::Trust("CRL has no expiry"))?
                .to_unix_duration()
                .as_secs();
            if start > self.now + SKEW || start > at + 86400 || end <= start || end < at {
                return Err(Error::Trust("CRL outside evidence window"));
            }
            path::ca(issuer, start, 0)?;
            for entry in t.revoked_certificates.iter().flatten() {
                if critical(&entry.crl_entry_extensions) {
                    return Err(Error::Unsupported);
                }
                if entry.serial_number == cert.tbs_certificate.serial_number {
                    return revocation_at(entry.revocation_date.to_unix_duration().as_secs(), at);
                }
            }
            found = true;
        }
        if !found {
            let raw = self.fetch(cert, Service::Crl, &[])?;
            let crl = CertificateList::from_der(&raw)?;
            if crl.tbs_cert_list.issuer != issuer.tbs_certificate.subject || crl.to_der()? != raw {
                return Err(Error::Trust("wrong CRL issuer or encoding"));
            }
            self.crls.push(raw);
            return self.check_crl(cert, issuer, at);
        }
        Ok(())
    }

    pub(super) fn status(
        &mut self,
        cert: &Certificate,
        issuer: &Certificate,
        at: u64,
        leaf: bool,
    ) -> Result<()> {
        let mut found = false;
        for i in 0..self.material.ocsp_responses.len() {
            let b = basic(&self.material.ocsp_responses[i])?;
            let t = &b.tbs_response_data;
            for s in &t.responses {
                if !matches_id(&s.cert_id, issuer, cert)? {
                    continue;
                }
                if critical(&t.response_extensions) || critical(&s.single_extensions) {
                    return Err(Error::Unsupported);
                }
                let produced = t.produced_at.0.to_unix_duration().as_secs();
                let this = s.this_update.0.to_unix_duration().as_secs();
                let next = s
                    .next_update
                    .map(|v| v.0.to_unix_duration().as_secs())
                    .unwrap_or(this + 86400);
                if produced > self.now + SKEW
                    || produced + SKEW < at
                    || produced > at + 86400
                    || this > produced + SKEW
                    || this + 86400 < produced
                    || next <= this
                    || next < at
                    || next < produced
                {
                    return Err(Error::Trust("OCSP outside evidence window"));
                }
                self.authenticate_ocsp(&b, issuer, produced)?;
                match s.cert_status {
                    CertStatus::Good(_) => (),
                    CertStatus::Revoked(ref info) => {
                        return revocation_at(
                            info.revocation_time.0.to_unix_duration().as_secs(),
                            at,
                        );
                    }
                    CertStatus::Unknown(_) => {
                        return Err(Error::Trust("unknown certificate status"));
                    }
                }
                found = true;
            }
        }
        if found {
            return Ok(());
        }
        if !leaf {
            return self.check_crl(cert, issuer, at);
        }
        if !self.collect {
            return Err(Error::Trust(
                "missing signed OCSP evidence for signer or TSA",
            ));
        }
        let request =
            Request::from_cert::<Sha1>(issuer, cert).map_err(|_| Error::Trust("OCSP request"))?;
        let nonce = Nonce::new(rand::random::<[u8; 16]>())?;
        let query = OcspRequestBuilder::new(Version::V1)
            .with_request(request)
            .with_extension(nonce.clone())
            .map_err(|_| Error::Trust("OCSP nonce"))?
            .build()
            .to_der()?;
        let raw = self.fetch(cert, Service::Ocsp, &query)?;
        let b = basic(&raw)?;
        if b.nonce().as_ref() != Some(&nonce) {
            return Err(Error::Trust("OCSP nonce mismatch"));
        }
        self.material.ocsp_responses.push(raw);
        self.collect = false;
        let result = self.status(cert, issuer, at, true);
        self.collect = true;
        result
    }
}

// A later revocation alone proves neither validity nor revocation at the earlier instant.
fn revocation_at(revoked: u64, at: u64) -> Result<()> {
    if revoked <= at {
        Err(Error::Revoked)
    } else {
        Err(Error::Trust(
            "later revocation requires historical evidence",
        ))
    }
}
