//! IIT certificate discovery. Network policy and consent belong to the caller.
use super::*;
use cms::content_info::ContentInfo;
use der::asn1::OctetString;

impl KeyStore {
    /// Build bounded IIT CMP requests for a one- or two-key container.
    /// DSTU pairs share one request. Each distinct international key uses
    /// its own request. Callers must combine candidates before selection.
    pub fn cmp_requests(keys: &[Self]) -> Result<Vec<Vec<u8>>> {
        if keys.len() == 2 && keys.iter().any(|k| k.algorithm != KeyAlgorithm::Dstu4145) {
            let mut requests = Vec::new();
            for key in keys {
                let request = Self::cmp_request(std::slice::from_ref(key))?;
                if !requests.contains(&request) {
                    requests.push(request);
                }
            }
            return Ok(requests);
        }
        Ok(vec![Self::cmp_request(keys)?])
    }

    /// Encode one IIT CMP lookup for a DSTU pair or a single supported key. This discloses stable
    /// public-key identifiers to the recipient. Never broadcast it implicitly.
    pub fn cmp_request(keys: &[Self]) -> Result<Vec<u8>> {
        if !(1..=2).contains(&keys.len()) {
            return Err(Error::KeySelection);
        }
        let mut body = [0u8; 120];
        body[0] = 13;
        body[108] = 1;
        body[112] = 1;
        if keys[0].algorithm != KeyAlgorithm::Dstu4145 {
            if keys.len() != 1 {
                return Err(Error::KeySelection);
            }
            body[8] = 1;
            body[12..32].copy_from_slice(&keys[0].international_cmp_id()?);
        } else {
            body[8] = 2;
            for (key, slot) in keys.iter().zip(body[12..76].chunks_exact_mut(32)) {
                if key.algorithm != KeyAlgorithm::Dstu4145 {
                    return Err(Error::Unsupported);
                }
                let info = PrivateKeyInfo::from_der(&key.key)?;
                if !matches!(
                    info.algorithm.oid,
                    crate::dstu::LE | crate::dstu::WITH_KUPYNA
                ) {
                    return Err(Error::Unsupported);
                }
                let params =
                    Any::from_der(&info.algorithm.parameters.ok_or(Error::Key)?.to_der()?)?;
                let point = crate::dstu::compressed(&params, info.private_key)?;
                let encoded = OctetString::new(point)?.to_der()?;
                slot.copy_from_slice(&key.dstu_digest(info.algorithm.oid, &encoded).hash(&encoded));
            }
            if keys.len() == 1 {
                body.copy_within(12..44, 44);
            }
        }
        Ok(ContentInfo {
            content_type: DATA,
            content: Any::encode_from(&OctetString::new(body.to_vec())?)?,
        }
        .to_der()?)
    }

    // IIT uses the 20-byte subject key identifier over the BIT STRING
    // contents. It is a directory index only. Never use it for key binding.
    fn international_cmp_id(&self) -> Result<[u8; 20]> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        use rsa::pkcs1::EncodeRsaPublicKey;
        use sha1::{Digest, Sha1};
        macro_rules! ec_id {
            ($key:ty) => {{
                let key = <$key>::from_pkcs8_der(&self.key).map_err(|_| Error::Key)?;
                Sha1::digest(key.public_key().to_sec1_point(false).as_bytes())
            }};
        }
        let id = match self.algorithm {
            KeyAlgorithm::P256 => ec_id!(p256::SecretKey),
            KeyAlgorithm::P384 => ec_id!(p384::SecretKey),
            KeyAlgorithm::P521 => ec_id!(p521::SecretKey),
            KeyAlgorithm::Rsa => {
                let public = crate::pure::rsa_cms::private(&self.key)?.to_public_key();
                Sha1::digest(public.to_pkcs1_der().map_err(|_| Error::Key)?.as_bytes())
            }
            KeyAlgorithm::Dstu4145 => return Err(Error::Unsupported),
        };
        Ok(id.into())
    }

    /// Decode untrusted IIT CMP candidates. Bind with select_signer and
    /// validate trust separately before relying on a claimed identity.
    pub fn cmp_certificates(response: &[u8]) -> Result<Vec<Certificate>> {
        if response.len() > 512 * 1024 {
            return Err(Error::Unsupported);
        }
        let info = ContentInfo::from_der(response)?;
        if info.content_type != DATA {
            return Err(Error::Unsupported);
        }
        let payload: OctetString = info.content.decode_as()?;
        let bundle = payload
            .as_bytes()
            .strip_prefix(&[13, 0, 0, 0, 1, 0, 0, 0])
            .ok_or(Error::MissingCertificate)?;
        if ContentInfo::from_der(bundle)?.content_type != crate::SIGNED_DATA {
            return Err(Error::Unsupported);
        }
        let certs = crate::asice::trust::certificates(bundle)?;
        if certs.is_empty() || certs.len() > 32 {
            return Err(Error::KeySelection);
        }
        Ok(certs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cms::{
        cert::CertificateChoices,
        content_info::CmsVersion,
        signed_data::{CertificateSet, EncapsulatedContentInfo, SignedData, SignerInfos},
    };
    use der::asn1::SetOfVec;

    fn envelope(payload: Vec<u8>) -> Vec<u8> {
        ContentInfo {
            content_type: DATA,
            content: Any::encode_from(&OctetString::new(payload).unwrap()).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn cmp_matches_iit_international_requests() {
        use hex_literal::hex;
        // Public identifiers from IIT GetCertificatesByKeyInfo using only
        // the repository's synthetic OpenSSL containers.
        for (pfx, id) in [
            (
                &include_bytes!("../../tests/data/test-modern.p12")[..],
                hex!("1f852f13cb48fc8f06f22f62ff9c7acb704d39db"),
            ),
            (
                &include_bytes!("../../tests/data/v3/p384.p12")[..],
                hex!("9541a793ad03956e6cb325f89996d31a56a30b97"),
            ),
            (
                &include_bytes!("../../tests/data/v3/p521.p12")[..],
                hex!("0fc835d4b19defcc51cad165d998d66dc0326d03"),
            ),
            (
                &include_bytes!("../../tests/data/v3/rsa.p12")[..],
                hex!("2c30d15f705a3c1b90d6829c9e160c989a5372c1"),
            ),
        ] {
            let mut key = KeyStore::open(pfx, Some("example")).unwrap();
            let mut certificate = key.signer(None).unwrap().certificate().clone();
            // The fixture certificates are CAs and must never be selected.
            assert!(matches!(
                KeyStore::select_signer(std::slice::from_ref(&key), &[], None, |_| true),
                Err(Error::SigningUsage)
            ));
            // Synthetic end-entity shell for key matching only, no trust assertion.
            certificate.tbs_certificate.extensions = None;
            key.certificates.clear();
            let certs =
                KeyStore::cmp_certificates(&envelope(success(certificate.clone()))).unwrap();
            let signer =
                KeyStore::select_signer(std::slice::from_ref(&key), &certs, None, |_| true)
                    .unwrap();
            assert_eq!(signer.certificate(), &certificate);
            let other = if key.algorithm() == KeyAlgorithm::Rsa {
                include_bytes!("../../tests/data/test-modern.p12").as_slice()
            } else {
                include_bytes!("../../tests/data/v3/rsa.p12").as_slice()
            };
            let wrong_key = KeyStore::open(other, Some("example")).unwrap();
            assert!(KeyStore::select_signer(&[wrong_key], &certs, None, |_| true).is_err());
            let mut expected =
                hex!("30818706092a864886f70d010701a07a04780d0000000000000001000000").to_vec();
            expected.extend(id);
            expected.resize(126, 0);
            expected.extend(hex!("010000000100000000000000"));
            assert_eq!(KeyStore::cmp_requests(&[key]).unwrap(), vec![expected]);
        }
    }

    #[test]
    fn cmp_separates_international_keys_and_deduplicates() {
        let ec = || {
            KeyStore::open(
                include_bytes!("../../tests/data/test-modern.p12"),
                Some("example"),
            )
            .unwrap()
        };
        let rsa = KeyStore::open(
            include_bytes!("../../tests/data/v3/rsa.p12"),
            Some("example"),
        )
        .unwrap();
        assert_eq!(KeyStore::cmp_requests(&[ec(), ec()]).unwrap().len(), 1);
        let pair = [ec(), rsa];
        assert!(KeyStore::cmp_request(&pair).is_err());
        assert_eq!(KeyStore::cmp_requests(&pair).unwrap().len(), 2);
        assert!(KeyStore::cmp_requests(&[ec(), ec(), ec()]).is_err());
    }

    fn success(cert: Certificate) -> Vec<u8> {
        let signed = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::new(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: DATA,
                econtent: None,
            },
            certificates: Some(CertificateSet(
                SetOfVec::from_iter([CertificateChoices::Certificate(cert)]).unwrap(),
            )),
            crls: None,
            signer_infos: SignerInfos(SetOfVec::new()),
        };
        let mut payload = vec![13, 0, 0, 0, 1, 0, 0, 0];
        payload.extend(
            ContentInfo {
                content_type: crate::SIGNED_DATA,
                content: Any::encode_from(&signed).unwrap(),
            }
            .to_der()
            .unwrap(),
        );
        payload
    }

    #[test]
    fn cmp_response_checks_status_and_recovers_certificate() {
        let cert = Certificate::from_der(include_bytes!("../../tests/data/test.cer")).unwrap();
        let mut payload = success(cert.clone());
        assert_eq!(
            KeyStore::cmp_certificates(&envelope(payload.clone())).unwrap(),
            vec![cert]
        );
        payload[4] = 0;
        assert!(KeyStore::cmp_certificates(&envelope(payload)).is_err());
        assert!(KeyStore::cmp_certificates(&envelope(vec![13])).is_err());
        assert!(KeyStore::cmp_certificates(&vec![0; 512 * 1024 + 1]).is_err());
        assert!(KeyStore::cmp_request(&[]).is_err());
    }
}
