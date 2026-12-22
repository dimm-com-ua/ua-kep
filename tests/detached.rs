#![cfg(feature = "pure-rust")]
use der::Decode;
use p256::{SecretKey, pkcs8::EncodePrivateKey};
use ua_kep::{Certificate, Error, Provider, PureRust, inspect};

const DATA: &[u8] = include_bytes!("data/message.bin");
const KEY: &[u8] = include_bytes!("data/test-only.pk8");
const OPENSSL: &[u8] = include_bytes!("data/openssl.p7s");

fn cert() -> Certificate {
    Certificate::from_der(include_bytes!("data/test.cer")).unwrap()
}

#[test]
fn round_trip_through_provider() {
    let signer = PureRust::signer(cert(), KEY).unwrap();
    let verifier = PureRust::verifier(cert()).unwrap();
    let provider: &dyn Provider = &signer;
    for input in [DATA, b"".as_slice()] {
        let sig = provider.sign_detached(input).unwrap();
        assert!(inspect(&sig).unwrap().encap_content_info.econtent.is_none());
        verifier.verify_detached(input, &sig).unwrap();
        assert!(verifier.verify_detached(b"changed", &sig).is_err());
    }
    assert!(matches!(verifier.sign_detached(DATA), Err(Error::NoKey)));
}

#[test]
fn openssl_cades_and_tampering() {
    let verifier = PureRust::verifier(cert()).unwrap();
    verifier.verify_detached(DATA, OPENSSL).unwrap();
    let mut changed = OPENSSL.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(verifier.verify_detached(DATA, &changed).is_err());
    assert!(verifier.verify_detached(b"ua-kep", OPENSSL).is_err());
    assert!(inspect(&OPENSSL[..100]).is_err());
    assert!(inspect(&[OPENSSL, &[0]].concat()).is_err());
}

#[test]
fn rejects_other_key_and_reissued_certificate() {
    let other = SecretKey::from_slice(&[7; 32])
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
    assert!(matches!(
        PureRust::signer(cert(), other.as_bytes()),
        Err(Error::Key)
    ));
    let mut changed = cert();
    changed.tbs_certificate.subject = "CN=Another".parse().unwrap();
    assert!(
        PureRust::verifier(changed)
            .unwrap()
            .verify_detached(DATA, OPENSSL)
            .is_err()
    );
}
