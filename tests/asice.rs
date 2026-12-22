#![cfg(feature = "asice")]
use ua_kep::{
    Certificate, Decode, PureRust,
    asice::{Evidence, Package, manifest},
};
use x509_tsp::TimeStampReq;

fn sample() -> Package {
    let cert = Certificate::from_der(include_bytes!("data/test.cer")).unwrap();
    let signer = PureRust::signer(cert, include_bytes!("data/test-only.pk8")).unwrap();
    Package::sign(
        "example.json",
        "application/json",
        br#"{"ok":true}"#.to_vec(),
        &signer,
    )
    .unwrap()
}

#[test]
fn round_trip() {
    let p = sample();
    let zip = p.to_bytes().unwrap();
    let q = Package::read(&zip).unwrap();
    assert_eq!(q.document(), p.document());
    assert_eq!(q.manifest(), p.manifest());
    assert_eq!(q.signature(), p.signature());
    assert_eq!(q.name(), "example.json");
    assert_eq!(q.mime_type(), "application/json");
    assert!(q.evidence().timestamp_token.is_none());
    assert!(
        TimeStampReq::from_der(&q.timestamp_request().unwrap())
            .unwrap()
            .cert_req
    );
    assert!(q.with_evidence(Evidence::default()).is_err());
}

#[test]
fn rejects_tampering_and_unexpected_names() {
    let p = sample();
    let assemble = |name: &str, data: &[u8], xml: &[u8], sig: &[u8]| {
        Package::assemble(name, data.to_vec(), xml.to_vec(), sig.to_vec())
    };
    assert!(assemble(p.name(), b"{}", p.manifest(), p.signature()).is_err());
    assert!(assemble("other.json", p.document(), p.manifest(), p.signature()).is_err());
    let mut xml = p.manifest().to_vec();
    xml.push(b' ');
    assert!(assemble(p.name(), p.document(), &xml, p.signature()).is_err());
    let mut sig = p.signature().to_vec();
    *sig.last_mut().unwrap() ^= 1;
    assert!(assemble(p.name(), p.document(), p.manifest(), &sig).is_err());
    for name in [
        "../x", "mimetype", "META-INF", "x%2Fy", "x&y", "x\\y", "a/b",
    ] {
        assert!(manifest(name, "application/json", b"{}").is_err());
    }
    let mut archive = p.to_bytes().unwrap();
    archive.truncate(archive.len() - 20);
    assert!(Package::read(&archive).is_err());
}
