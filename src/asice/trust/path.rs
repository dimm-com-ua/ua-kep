use super::*;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use rustls_pki_types::{
    CertificateDer, InvalidSignature, SignatureVerificationAlgorithm, UnixTime,
    alg_id::{self, AlgorithmIdentifier},
};
use x509_cert::{
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    spki::AlgorithmIdentifierOwned,
};

#[derive(Debug)]
struct P256;
impl SignatureVerificationAlgorithm for P256 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
    fn verify_signature(
        &self,
        key: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| InvalidSignature)?;
        key.verify(
            msg,
            &Signature::from_der(sig).map_err(|_| InvalidSignature)?,
        )
        .map_err(|_| InvalidSignature)
    }
}

pub(super) fn verify(
    cert: &Certificate,
    alg: &AlgorithmIdentifierOwned,
    body: &[u8],
    sig: &der::asn1::BitString,
) -> Result<()> {
    if alg.oid != ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2") || alg.parameters.is_some() {
        return Err(Error::Unsupported);
    }
    let der = CertificateDer::from(cert.to_der()?);
    webpki::EndEntityCert::try_from(&der)?.verify_signature(
        &P256,
        body,
        sig.as_bytes().ok_or(Error::InvalidSignature)?,
    )?;
    Ok(())
}

pub(super) fn issuer_of(c: &Certificate, issuer: &Certificate) -> bool {
    let t = &c.tbs_certificate;
    t.issuer == issuer.tbs_certificate.subject
        && t.signature == c.signature_algorithm
        && t.to_der()
            .is_ok_and(|der| verify(issuer, &c.signature_algorithm, &der, &c.signature).is_ok())
}

pub(super) fn ca(c: &Certificate, at: u64, below: usize) -> Result<()> {
    let t = &c.tbs_certificate;
    if t.validity.not_before.to_unix_duration().as_secs() > at
        || t.validity.not_after.to_unix_duration().as_secs() < at
        || !t.get::<BasicConstraints>()?.is_some_and(|(critical, b)| {
            critical
                && b.ca
                && b.path_len_constraint
                    .is_none_or(|n| below <= usize::from(n))
        })
        || !t.get::<KeyUsage>()?.is_some_and(|(_, k)| k.key_cert_sign())
    {
        return Err(Error::Trust("CA validity, path length or key usage"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Signer,
    Tsa,
    Responder,
}

pub(super) fn path(
    leaf: &Certificate,
    candidates: &[Certificate],
    roots: &[Certificate],
    role: Role,
    at: u64,
) -> Result<Vec<Certificate>> {
    let t = &leaf.tbs_certificate;
    let ku = t
        .get::<KeyUsage>()?
        .ok_or(Error::Trust("missing key usage"))?
        .1;
    if !(ku.digital_signature() || matches!(role, Role::Signer) && ku.non_repudiation())
        || ku.key_cert_sign()
    {
        return Err(Error::Trust("incorrect signing key usage"));
    }
    let usage = match role {
        Role::Signer => webpki::KeyUsage::required_if_present(&[43, 6, 1, 5, 5, 7, 3, 36]),
        Role::Tsa => {
            if !t.get::<ExtendedKeyUsage>()?.is_some_and(|(critical, v)| {
                critical && v.0.as_slice() == [ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8")]
            }) {
                return Err(Error::Trust(
                    "TSA must have exclusive critical timeStamping EKU",
                ));
            }
            webpki::KeyUsage::required_if_present(&[43, 6, 1, 5, 5, 7, 3, 8])
        }
        Role::Responder => {
            // A delegated responder needs explicit OCSP signing permission.
            // For issuing CAs, WebPKI must enforce an EKU only when present.
            if !t.get::<ExtendedKeyUsage>()?.is_some_and(|(_, v)| {
                v.0.contains(&ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9"))
            }) {
                return Err(Error::Trust("missing OCSP signing EKU"));
            }
            webpki::KeyUsage::required_if_present(&[43, 6, 1, 5, 5, 7, 3, 9])
        }
    };
    let leaf_der = CertificateDer::from(leaf.to_der()?);
    let ee = webpki::EndEntityCert::try_from(&leaf_der)?;
    let encode = |c: &Certificate| c.to_der().map(CertificateDer::from);
    let root_der = roots.iter().map(encode).collect::<der::Result<Vec<_>>>()?;
    let anchors = root_der
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let intermediates = candidates
        .iter()
        .filter(|c| *c != leaf && !roots.contains(c))
        .map(encode)
        .collect::<der::Result<Vec<_>>>()?;
    let selected = ee.verify_for_usage(
        &[&P256],
        &anchors,
        &intermediates,
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(at)),
        usage,
        None,
        None,
    )?;
    let mut chain = vec![leaf.clone()];
    for intermediate in selected.intermediate_certificates() {
        chain.push(Certificate::from_der(intermediate.der().as_ref())?);
    }
    let index = anchors
        .iter()
        .position(|a| std::ptr::eq(a, selected.anchor()))
        .ok_or(Error::Trust("unrecognized anchor"))?;
    chain.push(roots[index].clone());
    for (depth, pair) in chain.windows(2).enumerate() {
        ca(&pair[1], at, depth)?;
        if !issuer_of(&pair[0], &pair[1]) {
            return Err(Error::Trust("invalid issuer link"));
        }
    }
    Ok(chain)
}
