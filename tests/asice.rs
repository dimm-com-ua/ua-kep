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

#[test]
fn extended_archives() {
    use ua_kep::{
        asice::Document,
        report::{Format, Issue, Status, VerificationReport},
    };
    let signer = PureRust::signer(
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap(),
        include_bytes!("data/test-only.pk8"),
    )
    .unwrap();
    let doc = |name: &str, data: &str| Document {
        name: name.into(),
        mime: "text/plain".into(),
        data: data.as_bytes().to_vec(),
    };
    let p = Package::sign_many(vec![doc("b.txt", "two"), doc("a.txt", "one")], &signer).unwrap();
    let bytes = p.to_bytes().unwrap();
    assert_eq!(Format::detect(&bytes), Format::AsicE);
    assert!(Package::read(&bytes).is_err());
    let q = Package::read_any(&bytes).unwrap();
    assert_eq!(q.documents()[1].data, b"one");
    let r = VerificationReport::auto(&bytes, None);
    assert_eq!(r.integrity, Status::Valid);
    assert_eq!(r.documents.len(), 2);
    assert_eq!(r.documents[0].name.as_deref(), Some("b.txt"));
    assert_eq!(
        VerificationReport::auto(&bytes, Some(b"two")).issues,
        [Issue::AmbiguousOriginal]
    );
    let files = || {
        vec![
            ("a.txt".to_string(), b"one".to_vec()),
            ("b.txt".to_string(), b"two".to_vec()),
        ]
    };
    let rebuild = |v| Package::assemble_many(v, q.manifest().to_vec(), q.signature().to_vec());
    assert_eq!(rebuild(files()).unwrap().name(), "b.txt");
    let mut bad = files();
    bad[0].1.push(1);
    assert!(rebuild(bad).is_err());
    let mut extra = files();
    extra.push(("extra".into(), vec![]));
    assert!(rebuild(extra).is_err());
    assert!(rebuild(files()[..1].to_vec()).is_err());
    assert!(Package::sign_many(vec![doc("a", ""), doc("A", "")], &signer).is_err());
    assert!(Package::sign_many(vec![doc("a", ""); 33], &signer).is_err());
    let simple = Package::sign_simple("a.txt", b"hello".to_vec(), &signer).unwrap();
    let bytes = simple.to_bytes().unwrap();
    assert_eq!(Format::detect(&bytes), Format::AsicS);
    assert!(Package::read(&bytes).is_err());
    let q = Package::read_any(&bytes).unwrap();
    assert!(q.is_simple());
    assert_eq!(q.document(), b"hello");
    assert!(Package::assemble_simple("a.txt", b"bad".to_vec(), q.signature().to_vec()).is_err());
    let r = VerificationReport::auto(&bytes, Some(b"hello"));
    assert_eq!(r.integrity, Status::Valid);
    assert_eq!(r.format, Format::AsicS);
    assert_eq!(
        VerificationReport::auto(&bytes, Some(b"wrong")).issues,
        [Issue::DocumentMismatch]
    );
}

#[test]
fn simple_without_mimetype_with_openssl_cms() {
    use std::io::{Cursor, Write};
    use ua_kep::report::{Format, Status, VerificationReport};
    for extra in [false, true] {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("message.bin", opts).unwrap();
        w.write_all(include_bytes!("data/message.bin")).unwrap();
        w.start_file("META-INF/signature.p7s", opts).unwrap();
        w.write_all(include_bytes!("data/openssl.p7s")).unwrap();
        if extra {
            w.start_file("unsigned.txt", opts).unwrap();
        }
        let archive = w.finish().unwrap().into_inner();
        let report = VerificationReport::auto(&archive, None);
        if extra {
            assert_ne!(report.integrity, Status::Valid)
        } else {
            assert_eq!(report.format, Format::AsicS);
            assert_eq!(report.integrity, Status::Valid);
        }
    }
}
