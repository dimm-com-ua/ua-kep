#![cfg(feature = "pure-rust")]
use ua_kep::report::{Format, Status, VerificationReport};
#[test]
fn detached_integrity_is_not_trust() {
    let sig = include_bytes!("data/openssl.p7s");
    let doc = include_bytes!("data/message.bin");
    let r = VerificationReport::cms(sig, Some(doc));
    assert_eq!(r.format, Format::DetachedCms);
    assert_eq!(r.integrity, Status::Valid);
    assert_eq!(r.status, Status::Indeterminate);
    assert_eq!(r.trust, Status::Indeterminate);
    assert_eq!(r.documents[0].size, doc.len());
    assert_eq!(r.signers[0].fingerprint_sha256.len(), 64);
    assert_eq!(
        VerificationReport::cms(sig, Some(b"changed")).status,
        Status::Invalid
    );
    assert_ne!(VerificationReport::cms(b"bad", None).status, Status::Valid);
    #[cfg(feature = "asice")]
    assert_eq!(serde_json::to_value(r).unwrap()["integrity"], "valid");
}
#[cfg(feature = "asice")]
#[test]
fn asice_reports_document_not_manifest() {
    use ua_kep::{Certificate, Decode, PureRust, asice::Package, report::AsicPolicy};
    let cert = Certificate::from_der(include_bytes!("data/test.cer")).unwrap();
    let signer = PureRust::signer(cert, include_bytes!("data/test-only.pk8")).unwrap();
    let bytes = Package::sign("a.txt", "text/plain", b"hello".to_vec(), &signer)
        .unwrap()
        .to_bytes()
        .unwrap();
    let r = VerificationReport::asice(&bytes, AsicPolicy::Integrity);
    assert_eq!(r.integrity, Status::Valid);
    assert_eq!(r.documents[0].size, 5);
    assert_eq!(r.documents[0].name.as_deref(), Some("a.txt"));
    assert_eq!(r.status, Status::Indeterminate);
}
