#![cfg(feature = "pure-rust")]
use ua_kep::{DigestAlgorithm, Provider, PureRust};

#[test]
#[ignore = "external public CMS fixtures, see docs/interoperability.md"]
fn ukrainian_cms() {
    for (name, hash, size) in [
        ("test-gost-czo", DigestAlgorithm::Gost34311, 6),
        ("test-kupyna-czo", DigestAlgorithm::Kupyna256, 6),
        ("test-t-gost", DigestAlgorithm::Gost34311, 6),
        ("test-xf-gost", DigestAlgorithm::Gost34311, 6),
        ("prozorro", DigestAlgorithm::Kupyna256, 492168),
        ("gost-production", DigestAlgorithm::Gost34311, 30155),
    ] {
        let raw = std::fs::read(format!(".samples/{name}.p7s")).unwrap();
        let verified = PureRust::verify_embedded(&raw, None).unwrap();
        assert_eq!(verified.digest, hash);
        assert_eq!(verified.content.len(), size);
        let provider = PureRust::verifier(verified.certificate).unwrap();
        assert_eq!(provider.verify_attached(&raw).unwrap(), verified.content);
        assert!(provider.verify_detached(&verified.content, &raw).is_err());
        assert!(PureRust::verify_embedded(&raw, Some(b"other")).is_err());
        use base64::Engine;
        let mut body = if raw[0] == 0x30 {
            raw
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(
                    raw.iter()
                        .copied()
                        .filter(|x| !x.is_ascii_whitespace())
                        .collect::<Vec<_>>(),
                )
                .unwrap()
        };
        let pos = body
            .windows(verified.content.len())
            .position(|w| w == verified.content)
            .unwrap();
        body[pos] ^= 1;
        assert!(provider.verify_attached(&body).is_err());
        body[pos] ^= 1;
        use cms::{content_info::ContentInfo, signed_data::SignedData};
        use ua_kep::Decode;
        let signed: SignedData = ContentInfo::from_der(&body)
            .unwrap()
            .content
            .decode_as()
            .unwrap();
        let sig = signed.signer_infos.0.get(0).unwrap().signature.as_bytes();
        let pos = body.windows(sig.len()).position(|w| w == sig).unwrap();
        body[pos] ^= 1;
        assert!(provider.verify_attached(&body).is_err());
    }
}

#[cfg(feature = "dstu-sign")]
#[test]
fn detached_round_trip() {
    use tc_ec_core::{BinaryFieldElement, FieldElement, Point};
    use tc_f2m_curve::named_curves::*;
    macro_rules! check {
        ($domain:ident,$index:expr,$size:expr) => {{
            let curve = $domain.ct_curve();
            let point = $domain.ct_generator(&curve).negate().normalize();
            let x = point.x().unwrap();
            let y = point.y().unwrap();
            let mut q = vec![0; $size];
            x.encode_to(&mut q);
            q.reverse();
            q[0] = (q[0] & !1) | y.multiply(&x.invert().unwrap()).trace();
            round_trip($index, q, $size);
        }};
    }
    check!(DSTU4145_307, 7, 39);
    check!(DSTU4145_367, 8, 46);
    check!(DSTU4145_431, 9, 54);
    round_trip(
        6,
        hex_literal::hex!("b70fd2d8dce8a93423c6101bca91c47a007e6c300b26cd556c9b0e7d20ef292a00")
            .to_vec(),
        32,
    );
}

#[cfg(feature = "dstu-sign")]
fn round_trip(index: u8, q: Vec<u8>, size: usize) {
    use der::Encode;
    use der::asn1::{Any, BitString, OctetString};
    use hex_literal::hex;
    use ua_kep::{Certificate, Decode};
    // Synthetic certificate shell. Q = -G for test scalar 1.
    let mut cert = Certificate::from_der(include_bytes!("data/test.cer")).unwrap();
    cert.tbs_certificate.extensions = None;
    let spki = &mut cert.tbs_certificate.subject_public_key_info;
    spki.algorithm.oid = "1.2.804.2.1.1.1.1.3.1.1".parse().unwrap();
    let mut params = hex!("300f060d2a862402010101010301010206");
    *params.last_mut().unwrap() = index;
    spki.algorithm.parameters = Some(Any::from_der(&params).unwrap());
    spki.subject_public_key =
        BitString::from_bytes(&OctetString::new(q).unwrap().to_der().unwrap()).unwrap();
    let mut scalar = vec![0u8; size];
    scalar[0] = 1;
    for hash in [DigestAlgorithm::Gost34311, DigestAlgorithm::Kupyna256] {
        #[cfg(feature = "keys")]
        let provider = {
            let der = cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .to_der()
                .unwrap();
            let alg = x509_cert::spki::AlgorithmIdentifierRef::from_der(&der).unwrap();
            let pkcs8 = pkcs8::PrivateKeyInfo::new(alg, &scalar).to_der().unwrap();
            let store = ua_kep::keys::KeyStore::open(&pkcs8, None).unwrap();
            store.dstu_signer(&cert, hash).unwrap()
        };
        #[cfg(not(feature = "keys"))]
        let provider = PureRust::dstu_signer(cert.clone(), &scalar, hash).unwrap();
        let sig = provider.sign_detached(b"document").unwrap();
        let result = PureRust::verify_embedded(&sig, Some(b"document")).unwrap();
        assert_eq!(result.digest, hash);
        assert!(provider.verify_detached(b"changed", &sig).is_err());
    }
    scalar[0] = 2;
    let other = PureRust::dstu_signer(cert, &scalar, DigestAlgorithm::Kupyna256).unwrap();
    assert!(other.sign_detached(b"document").is_err());
}
