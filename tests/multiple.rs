#![cfg(feature = "keys")]
use ua_kep::{
    Provider, PureRust,
    keys::KeyStore,
    report::{Status, VerificationReport},
};
const DOC: &[u8] = include_bytes!("data/message.bin");
fn key(name: &str) -> PureRust {
    KeyStore::open(
        &std::fs::read(format!("tests/data/v3/{name}.p12")).unwrap(),
        Some("example"),
    )
    .unwrap()
    .signer(None)
    .unwrap()
}
#[test]
fn sequential() {
    let a = key("p384");
    let b = key("rsa");
    let c = key("p521");
    for attached in [false, true] {
        let original = (!attached).then_some(DOC);
        let first = if attached {
            a.sign_attached(DOC)
        } else {
            a.sign_detached(DOC)
        }
        .unwrap();
        let id = PureRust::check_signatures(&first, original)
            .unwrap()
            .signatures[0]
            .id;
        let both = b.co_sign(&first, original).unwrap();
        assert!(PureRust::verify_embedded(&both, original).is_err());
        assert!(b.co_sign(&both, original).is_err());
        assert!(c.countersign(&both, original, [0; 32]).is_err());
        let last = c.countersign(&both, original, id).unwrap();
        let checked = PureRust::check_signatures(&last, original).unwrap();
        checked.require_valid().unwrap();
        assert_eq!(checked.content, DOC);
        let report = VerificationReport::auto(&last, original);
        assert_eq!(report.integrity, Status::Valid);
        assert_eq!(report.signers.len(), 3);
        assert_eq!(report.documents.len(), 1);
        assert_eq!(
            report
                .signature_results
                .iter()
                .filter(|s| s.parent_sha256.is_some())
                .count(),
            1
        );
        assert_eq!(
            checked
                .signatures
                .iter()
                .filter(|s| s.parent == Some(id))
                .count(),
            1
        );
        let mut altered = last.clone();
        let parent = ua_kep::inspect(&first).ok().map(|s| {
            s.signer_infos
                .0
                .get(0)
                .unwrap()
                .signature
                .as_bytes()
                .to_vec()
        });
        if let Some(parent) = parent {
            let i = altered
                .windows(parent.len())
                .position(|v| v == parent)
                .unwrap();
            altered[i] ^= 1;
            let r = VerificationReport::cms(&altered, original);
            assert_eq!(r.integrity, Status::Invalid);
            assert_eq!(
                r.signature_results
                    .iter()
                    .filter(|s| s.integrity == Status::Invalid)
                    .count(),
                2
            );
            assert!(a.co_sign(&altered, original).is_err());
        }
    }
}
#[test]
fn counter_only() {
    let s = key("p384").sign_detached(DOC).unwrap();
    let id = PureRust::check_signatures(&s, Some(DOC))
        .unwrap()
        .signatures[0]
        .id;
    let s = key("rsa").countersign(&s, Some(DOC), id).unwrap();
    assert!(PureRust::verify_embedded(&s, Some(DOC)).is_err());
    assert_eq!(VerificationReport::cms(&s, Some(DOC)).signers.len(), 2);
    assert!(key("p521").co_sign(&s, Some(b"wrong")).is_err());
}
