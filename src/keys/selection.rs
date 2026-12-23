//! Signing identity selection for one authenticated container.
use super::*;
use crate::DigestAlgorithm;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

impl KeyStore {
    /// Select exactly one eligible key/certificate pair from one open_all result.
    /// If certificates are supplied they replace embedded candidates (explicit pin).
    /// The filter can constrain the issuer or certificate, but does not establish trust.
    /// None uses the private key OID and matching authenticated localKeyId.
    pub fn select_signer(
        keys: &[Self],
        certificates: &[Certificate],
        dstu_digest: Option<DigestAlgorithm>,
        mut accept: impl FnMut(&Certificate) -> bool,
    ) -> Result<PureRust> {
        if keys.is_empty() || keys.len() > 8 {
            return Err(Error::KeySelection);
        }
        let certs = if certificates.is_empty() {
            keys[0].certificates()
        } else {
            certificates
        };
        if certs.is_empty() {
            return Err(Error::MissingCertificate);
        }
        if certs.len() > 32 {
            return Err(Error::KeySelection);
        }
        if dstu_digest
            .is_some_and(|h| !matches!(h, DigestAlgorithm::Gost34311 | DigestAlgorithm::Kupyna256))
        {
            return Err(Error::Unsupported);
        }
        let now = std::time::SystemTime::now();
        let mut selected = None;
        let mut failure = Error::NoSigningCertificate;
        for (index, cert) in certs.iter().enumerate() {
            if certs[..index].contains(cert) || !accept(cert) {
                continue;
            }
            let t = &cert.tbs_certificate;
            let dstu = t.subject_public_key_info.algorithm.oid == crate::dstu::LE;
            let permitted = !t.get::<BasicConstraints>()?.is_some_and(|(_, b)| b.ca)
                && t.get::<KeyUsage>()?.map_or(!dstu, |(_, k)| {
                    !k.key_cert_sign() && (k.digital_signature() || k.non_repudiation())
                });
            if !permitted {
                if certs.len() == 1 {
                    failure = Error::SigningUsage;
                }
                continue;
            }
            for key in keys {
                if dstu != (key.algorithm == KeyAlgorithm::Dstu4145) {
                    continue;
                }
                let candidate = if dstu {
                    let info = PrivateKeyInfo::from_der(&key.key)?;
                    let Some(public) = t.subject_public_key_info.subject_public_key.as_bytes()
                    else {
                        continue;
                    };
                    let hash =
                        dstu_digest.unwrap_or_else(|| key.dstu_digest(info.algorithm.oid, public));
                    key.dstu_signer(cert, hash)
                } else {
                    PureRust::signer(cert.clone(), &key.key)
                };
                let Ok(signer) = candidate else {
                    continue;
                };
                if now < t.validity.not_before.to_system_time() {
                    failure = Error::NotYetValid;
                    continue;
                }
                if now > t.validity.not_after.to_system_time() {
                    failure = Error::ExpiredCertificate;
                    continue;
                }
                if selected.is_some() {
                    return Err(Error::KeySelection);
                }
                selected = Some(signer);
            }
        }
        selected.ok_or(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Provider, PureRust};
    use der::asn1::{BitString, OctetString};
    use tc_bigint::{ArrayEncoding, PaddedBigUint};
    use tc_ec_core::{BinaryFieldElement, FieldElement, Point};
    use tc_f2m_curve::named_curves::*;
    use x509_cert::ext::{AsExtension, pkix::KeyUsages};

    #[test]
    fn kalyna_signer_uses_kupyna() {
        let keys = KeyStore::open_all(
            include_bytes!("../../tests/data/iit-kalyna.pfx"),
            Some("example"),
        )
        .unwrap();
        let certs = [
            fixture(&keys[0], KeyUsages::DigitalSignature),
            fixture(&keys[1], KeyUsages::KeyAgreement),
        ];
        let signer = KeyStore::select_signer(&keys, &certs, None, |_| true).unwrap();
        let cms = signer.sign_detached(b"sample").unwrap();
        assert_eq!(
            PureRust::verify_embedded(&cms, Some(b"sample"))
                .unwrap()
                .digest,
            DigestAlgorithm::Kupyna256
        );
        assert!(PureRust::verify_embedded(&cms, Some(b"altered")).is_err());
    }

    // Public test vectors only. Produce synthetic certificate shells using
    // the independent upstream point code. No trust is asserted for them.
    fn fixture(k: &KeyStore, usage: KeyUsages) -> Certificate {
        let mut cert = Certificate::from_der(include_bytes!("../../tests/data/test.cer")).unwrap();
        let t = &mut cert.tbs_certificate;
        let info = PrivateKeyInfo::from_der(&k.key).unwrap();
        let params = Any::from_der(&info.algorithm.parameters.unwrap().to_der().unwrap()).unwrap();
        let (curve, size) = crate::dstu::domain(&params).unwrap();
        let generator = match size {
            32 => DSTU4145_257.ct_generator(&curve),
            54 => DSTU4145_431.ct_generator(&curve),
            _ => unreachable!(),
        };
        let Ok(d) = PaddedBigUint::from_le(&info.private_key[..size]);
        let q = generator.multiply(&d).negate().normalize();
        let x = q.x().unwrap();
        let mut raw = vec![0; x.encoded_length()];
        x.encode_to(&mut raw);
        raw.reverse();
        raw[0] = (raw[0] & !1) | q.y().unwrap().multiply(&x.invert().unwrap()).trace();
        let spki = &mut t.subject_public_key_info;
        spki.algorithm.oid = crate::dstu::LE;
        spki.algorithm.parameters = Some(params);
        spki.subject_public_key =
            BitString::from_bytes(&OctetString::new(raw).unwrap().to_der().unwrap()).unwrap();
        t.extensions = Some(vec![
            KeyUsage(usage.into())
                .to_extension(&t.subject, &[])
                .unwrap(),
        ]);
        cert
    }

    #[test]
    #[ignore = "public two-key PFX from tests/interop.sh"]
    fn iit_pfx_signing() {
        let bytes = std::fs::read(".samples/iit-123456.pfx").unwrap();
        let mut keys = KeyStore::open_all(&bytes, Some("123456")).unwrap();
        let signing = fixture(&keys[0], KeyUsages::DigitalSignature);
        #[cfg(feature = "asice")]
        {
            let request = KeyStore::cmp_request(&keys).unwrap();
            let body: OctetString = cms::content_info::ContentInfo::from_der(&request)
                .unwrap()
                .content
                .decode_as()
                .unwrap();
            let raw = signing
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap();
            assert_eq!(
                &body.as_bytes()[12..44],
                DigestAlgorithm::Gost34311.hash(raw)
            );
            assert_ne!(&body.as_bytes()[12..44], &body.as_bytes()[44..76]);
        }
        let agreement = fixture(&keys[1], KeyUsages::KeyAgreement);
        let other = fixture(&keys[1], KeyUsages::NonRepudiation);
        let certs = [agreement.clone(), signing.clone(), signing.clone()];
        keys.reverse();
        for hash in [DigestAlgorithm::Gost34311, DigestAlgorithm::Kupyna256] {
            let signer = KeyStore::select_signer(&keys, &certs, Some(hash), |_| true).unwrap();
            assert_eq!(signer.certificate(), &signing);
            let cms = signer.sign_detached(b"test").unwrap();
            assert_eq!(
                PureRust::verify_embedded(&cms, Some(b"test"))
                    .unwrap()
                    .digest,
                hash
            );
            assert!(PureRust::verify_embedded(&cms, Some(b"tampered")).is_err());
        }
        assert!(matches!(
            KeyStore::select_signer(&keys, &[agreement], None, |_| true),
            Err(Error::SigningUsage)
        ));
        assert!(matches!(
            KeyStore::select_signer(&keys, &[signing, other], None, |_| true),
            Err(Error::KeySelection)
        ));
        assert!(KeyStore::select_signer(&keys, &certs, None, |_| false).is_err());
    }
}
