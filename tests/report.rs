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

#[test]
fn detect_cms_without_relying_on_original() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ua_kep::{Certificate, Decode, Provider, PureRust, report::Issue};
    let signer = PureRust::signer(
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap(),
        include_bytes!("data/test-only.pk8"),
    )
    .unwrap();
    for doc in [b"".as_slice(), b"payload"] {
        for attached in [true, false] {
            let der = if attached {
                signer.sign_attached(doc)
            } else {
                signer.sign_detached(doc)
            }
            .unwrap();
            let pem = der::pem::encode_string("CMS", der::pem::LineEnding::LF, &der).unwrap();
            for raw in [&der[..], STANDARD.encode(&der).as_bytes(), pem.as_bytes()] {
                let format = if attached {
                    Format::AttachedCms
                } else {
                    Format::DetachedCms
                };
                assert_eq!(Format::detect(raw), format);
                let r = VerificationReport::auto(raw, Some(doc));
                assert_eq!(r.format, format);
                assert_eq!(r.integrity, Status::Valid);
                assert_eq!(r.status, Status::Indeterminate);
                let missing = VerificationReport::auto(raw, None);
                if attached {
                    assert_eq!(missing.integrity, Status::Valid)
                } else {
                    assert_eq!(missing.issues, [Issue::MissingOriginal]);
                }
                assert_eq!(
                    VerificationReport::auto(raw, Some(b"changed")).status,
                    Status::Invalid
                );
            }
        }
    }
    for raw in [
        b"".as_slice(),
        b"PK\x03\x04bad",
        b"junk",
        include_bytes!("data/test.cer"),
        include_bytes!("data/multi/multi-sharing.zip"),
    ] {
        let r = VerificationReport::auto(raw, None);
        assert_eq!(r.format, Format::Unknown);
        assert_ne!(r.integrity, Status::Valid);
    }
}

#[test]
fn public_contract_v1() {
    use ua_kep::{Format, Issue, Policy, REPORT_SCHEMA_VERSION, Status, VerificationReport};
    let input = include_bytes!("data/openssl.p7s");
    let r = VerificationReport::auto(input, None);
    assert_eq!(REPORT_SCHEMA_VERSION, 1);
    assert_eq!(r.schema_version, 1);
    assert_eq!(r.format, Format::DetachedCms);
    assert_eq!(r.policy, Policy::Integrity);
    assert_eq!(r.issues, [Issue::MissingOriginal]);
    assert!(!r.is_trusted());
    #[cfg(feature = "asice")]
    assert_eq!(
        serde_json::to_value(&r).unwrap(),
        serde_json::json!({
            "schema_version":1,"policy":"integrity","format":"detached_cms",
            "status":"indeterminate","integrity":"indeterminate","trust":"indeterminate",
            "qualification":"indeterminate","qualification_reason":"not_evaluated",
            "signers":[],"signature_results":[],"documents":[],"issues":["missing_original"],
            "timestamp_unix":null,"archive_times":[],"chain_sha256":[],"tsa_chain_sha256":[]
        })
    );
    let checked = VerificationReport::auto(input, Some(include_bytes!("data/message.bin")));
    assert_eq!(checked.integrity, Status::Valid);
    assert!(!checked.is_trusted());
    let logged = format!(
        "{checked:?} {:?} {:?}",
        checked.signers[0], checked.documents[0]
    );
    assert!(!logged.contains(&checked.signers[0].subject));
    assert!(!logged.contains(&checked.signers[0].fingerprint_sha256));
    assert!(!logged.contains(&checked.documents[0].sha256));
    #[cfg(feature = "asice")]
    {
        let json = serde_json::to_value(&checked).unwrap();
        assert_eq!(json["signers"][0]["digest"], "Sha256");
        assert_eq!(json["documents"][0]["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["issues"][0], "missing_trust_store");
        let _policy: ua_kep::VerificationPolicy = ua_kep::report::AsicPolicy::Integrity;
    }
}
