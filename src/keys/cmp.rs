//! IIT certificate discovery. Network policy and consent belong to the caller.
use super::*;
use cms::content_info::ContentInfo;
use der::asn1::OctetString;

impl KeyStore {
    /// Encode an IIT CMP lookup for one or two DSTU keys. This discloses stable
    /// public-key identifiers to the recipient. Never broadcast it implicitly.
    pub fn cmp_request(keys: &[Self]) -> Result<Vec<u8>> {
        if !(1..=2).contains(&keys.len()) {
            return Err(Error::KeySelection);
        }
        let mut body = [0u8; 120];
        body[0] = 13;
        body[8] = 2;
        body[108] = 1;
        body[112] = 1;
        for (key, slot) in keys.iter().zip(body[12..76].chunks_exact_mut(32)) {
            if key.algorithm != KeyAlgorithm::Dstu4145 {
                return Err(Error::Unsupported);
            }
            let info = PrivateKeyInfo::from_der(&key.key)?;
            if info.algorithm.oid != crate::dstu::LE {
                return Err(Error::Unsupported);
            }
            let params = Any::from_der(&info.algorithm.parameters.ok_or(Error::Key)?.to_der()?)?;
            let point = crate::dstu::compressed(&params, info.private_key)?;
            let encoded = OctetString::new(point)?.to_der()?;
            slot.copy_from_slice(&crate::DigestAlgorithm::Gost34311.hash(&encoded));
        }
        if keys.len() == 1 {
            body.copy_within(12..44, 44);
        }
        Ok(ContentInfo {
            content_type: DATA,
            content: Any::encode_from(&OctetString::new(body.to_vec())?)?,
        }
        .to_der()?)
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
    fn cmp_response_checks_status_and_recovers_certificate() {
        let cert = Certificate::from_der(include_bytes!("../../tests/data/test.cer")).unwrap();
        let signed = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::new(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: DATA,
                econtent: None,
            },
            certificates: Some(CertificateSet(
                SetOfVec::from_iter([CertificateChoices::Certificate(cert.clone())]).unwrap(),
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
