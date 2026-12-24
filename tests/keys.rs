#![cfg(feature = "keys")]
use ua_kep::{
    Certificate, Decode, Provider,
    keys::{KeyAlgorithm, KeyFormat, KeyStore},
};

#[test]
fn synthetic_signing_keys() {
    let cert = Certificate::from_der(include_bytes!("data/test.cer")).unwrap();
    for (input, format) in [
        (&include_bytes!("data/test-only.pk8")[..], KeyFormat::Pkcs8),
        (
            include_bytes!("data/test-encrypted.pem"),
            KeyFormat::EncryptedPkcs8,
        ),
        (include_bytes!("data/test-modern.p12"), KeyFormat::Pkcs12),
        (include_bytes!("data/test-legacy.pfx"), KeyFormat::Pkcs12),
    ] {
        let pass = (format != KeyFormat::Pkcs8).then_some("example");
        let store = KeyStore::open(input, pass).unwrap();
        assert_eq!(store.format, format);
        assert_eq!(store.algorithm(), KeyAlgorithm::P256);
        let signer = store
            .signer((format != KeyFormat::Pkcs12).then_some(&cert))
            .unwrap();
        let sig = signer.sign_detached(b"test").unwrap();
        signer.verify_detached(b"test", &sig).unwrap();
        assert!(signer.verify_detached(b"other", &sig).is_err());
        assert!(KeyStore::open(input, Some("wrong")).is_err());
        if pass.is_some() {
            assert!(KeyStore::open(input, None).is_err());
        }
        if format == KeyFormat::Pkcs12 {
            assert_eq!(store.certificates(), std::slice::from_ref(&cert));
            let mut damaged = input.to_vec();
            damaged[42] ^= 1;
            assert!(KeyStore::open(&damaged, pass).is_err());
        }
    }
}

#[test]
#[ignore = "public third-party fixture downloaded by tests/interop.sh"]
fn iit_pfx() {
    let pfx = std::fs::read(".samples/iit-123456.pfx").unwrap();
    let keys = KeyStore::open_all(&pfx, Some("123456")).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!((keys[0].bits(), keys[1].bits()), (257, 431));
    assert!(keys.iter().all(|k| k.algorithm() == KeyAlgorithm::Dstu4145));
    assert!(KeyStore::open_all(&pfx, Some("incorrect")).is_err());
}

#[test]
fn reject_bad_inputs_and_unprotected_pfx() {
    use der::Encode;
    let mut pfx = pkcs12::pfx::Pfx::from_der(include_bytes!("data/test-modern.p12")).unwrap();
    pfx.mac_data.as_mut().unwrap().iterations = i32::MAX;
    assert!(KeyStore::open(&pfx.to_der().unwrap(), Some("example")).is_err());
    pfx.mac_data = None;
    assert!(KeyStore::open(&pfx.to_der().unwrap(), Some("example")).is_err());
    for bytes in [
        &b""[..],
        b"bad",
        b"-----BEGIN PRIVATE KEY-----",
        b"0\x82\x01",
    ] {
        assert!(KeyStore::open(bytes, None).is_err());
    }
}

#[cfg(feature = "asice")]
#[test]
fn select_issuer_or_reject_mismatch() {
    use ua_kep::asice::trust::CaDirectory;
    let keys = KeyStore::open_all(include_bytes!("data/test-modern.p12"), Some("example")).unwrap();
    let dir = CaDirectory::from_json(
        br#"[{"issuerCNs":["ua-kep synthetic test only","alias"],"address":"issuer.example"}]"#,
    )
    .unwrap();
    // The original test certificate is a CA. Use an explicit synthetic leaf.
    assert!(matches!(
        KeyStore::select_signer(&keys, &[], None, |_| true),
        Err(ua_kep::Error::SigningUsage)
    ));
    let mut leaf = keys[0].certificates()[0].clone();
    leaf.tbs_certificate.extensions = None;
    let auto = KeyStore::select_signer(&keys, std::slice::from_ref(&leaf), None, |_| true).unwrap();
    assert_eq!(
        dir.for_certificate(auto.certificate()).unwrap().address,
        "issuer.example"
    );
    assert!(
        KeyStore::select_signer(&keys, &[leaf], None, |c| CaDirectory::issuer_cn(c)
            == Some("other"))
        .is_err()
    );
    let mut cert = auto.certificate().clone();
    cert.tbs_certificate.validity.not_after =
        der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(1))
            .unwrap()
            .into();
    assert!(matches!(
        KeyStore::select_signer(&keys, &[cert], None, |_| true),
        Err(ua_kep::Error::ExpiredCertificate)
    ));
}
