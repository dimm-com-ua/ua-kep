#![cfg(feature = "keys")]
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use ua_kep::{
    Certificate, Decode,
    DigestAlgorithm::{Gost34311, Kupyna256},
    diia::{DocumentPart, Original, SharingReceiver, verify_signing},
    keys::KeyStore,
};
fn cert(name: &str) -> Certificate {
    Certificate::from_der(&std::fs::read(format!("tests/data/{name}.cer")).unwrap()).unwrap()
}
fn callback(names: &[&str]) -> String {
    let sig = STANDARD.encode(include_bytes!("data/v6/detached.p7s"));
    let items = names
        .iter()
        .map(|name| json!({"name":name,"signature":sig}))
        .collect::<Vec<_>>();
    STANDARD.encode(json!({"signedItems":items}).to_string())
}
#[test]
fn signing_body_and_stored_hash() {
    let original = br#"{"type":"synthetic","value":42}"#;
    let signer = cert("v6/signer");
    let name = "Заява.json";
    let body = callback(&[name]);
    let expected = Gost34311.hash(original);
    let by_file = verify_signing(&body, &[(name, Original::File(original))], &signer).unwrap();
    let by_hash = verify_signing(
        &body,
        &[(name, Original::Hash(Gost34311, &expected))],
        &signer,
    )
    .unwrap();
    assert_eq!(by_file[0].signature, by_hash[0].signature);
    assert!(
        verify_signing(
            &body,
            &[(name, Original::Hash(Kupyna256, &expected))],
            &signer
        )
        .is_err()
    );
    assert!(
        verify_signing(
            &body,
            &[(name, Original::Hash(Gost34311, &[0; 32]))],
            &signer
        )
        .is_err()
    );
    assert!(verify_signing(&body, &[(name, Original::File(b"changed"))], &signer).is_err());
    let both = [
        (name, Original::File(original)),
        ("copy", Original::File(original)),
    ];
    assert!(verify_signing(&body, &both, &signer).is_err());
    assert!(verify_signing(&callback(&[name, name]), &both, &signer).is_err());
    assert!(verify_signing(&callback(&[name, "copy"]), &both, &cert("diia/seal")).is_err());
    assert_eq!(
        verify_signing(&callback(&["copy", name]), &both, &signer)
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn sharing() {
    let key = KeyStore::open(include_bytes!("data/v6/recipient.pk8"), None).unwrap();
    let receiver = SharingReceiver {
        key: &key,
        recipient: &cert("v6/recipient"),
        originators: &[],
        seal: &cert("diia/seal"),
    };
    let meta = STANDARD.encode(include_bytes!("data/diia/metadata.p7m"));
    let pdf = STANDARD.encode(include_bytes!("data/diia/card.p7m"));
    let part = DocumentPart {
        document_type: "taxpayer-card",
        file_name: "card.pdf",
        encoded: &pdf,
    };
    let parts = std::slice::from_ref(&part);
    let packet = receiver.open("req-1", &meta, parts).unwrap();
    assert_eq!(
        packet.documents[0].pdf(),
        b"%PDF-1.7\n% Synthetic fixture\n%%EOF\n"
    );
    assert!(receiver.open("another", &meta, parts).is_err());
    assert!(receiver.open("req-1", &meta, &[]).is_err());
    assert!(
        receiver
            .open(
                "req-1",
                &meta,
                &[DocumentPart {
                    file_name: "other.pdf",
                    ..part
                }]
            )
            .is_err()
    );
    assert!(
        receiver
            .open(
                "req-1",
                &meta,
                &[DocumentPart {
                    document_type: "other",
                    ..part
                }]
            )
            .is_err()
    );
    assert!(
        receiver
            .open(
                "req-1",
                &meta,
                &[DocumentPart {
                    encoded: &meta,
                    ..part
                }]
            )
            .is_err()
    );
    let mut broken = include_bytes!("data/diia/card.p7m").to_vec();
    *broken.last_mut().unwrap() ^= 1;
    assert!(
        receiver
            .open(
                "req-1",
                &meta,
                &[DocumentPart {
                    encoded: &STANDARD.encode(broken),
                    ..part
                }]
            )
            .is_err()
    );
}
