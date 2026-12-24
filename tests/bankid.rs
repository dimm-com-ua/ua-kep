#![cfg(feature = "keys")]
use base64::{Engine, engine::general_purpose::STANDARD};
use ua_kep::{Certificate, Decode, Error, PureRust, keys::KeyStore};
fn cert(name: &str) -> Certificate {
    Certificate::from_der(&std::fs::read(format!("tests/data/v6/{name}.cer")).unwrap()).unwrap()
}
fn store() -> KeyStore {
    KeyStore::open(include_bytes!("data/v6/recipient.pk8"), None).unwrap()
}
const STATIC: &[u8] = include_bytes!("data/v6/static.p7m");
const DYNAMIC: &[u8] = include_bytes!("data/v6/dynamic.p7m");
#[test]
fn signed_customer_crypto() {
    let key = store();
    let r = cert("recipient");
    let signer = cert("signer");
    let cms = include_bytes!("data/v6/attached.p7s");
    let json = br#"{"type":"synthetic","value":42}"#;
    assert_eq!(
        PureRust::verifier(signer.clone())
            .unwrap()
            .verify_attached(cms)
            .unwrap(),
        json
    );
    for (raw, senders) in [(STATIC, vec![cert("originator")]), (DYNAMIC, vec![])] {
        let packet = key
            .open_bankid(&STANDARD.encode(raw), &r, &senders, &signer)
            .unwrap();
        assert_eq!(packet.signed_cms(), cms);
        assert_eq!(packet.json(), json);
    }
}
#[test]
fn rejects_wrong_identity_and_damage() {
    let key = store();
    let r = cert("recipient");
    let o = cert("originator");
    let s = cert("signer");
    let bad =
        |raw: &[u8], recipient: &Certificate, senders: &[Certificate], signer: &Certificate| {
            assert!(matches!(
                key.open_bankid(&STANDARD.encode(raw), recipient, senders, signer),
                Err(Error::InvalidPacket)
            ))
        };
    bad(STATIC, &r, &[], &s);
    bad(STATIC, &o, std::slice::from_ref(&o), &s);
    bad(DYNAMIC, &r, &[], &o);
    bad(
        include_bytes!("data/v6/unsigned.p7m"),
        &r,
        std::slice::from_ref(&o),
        &s,
    );
    for i in [220, STATIC.len() - 1] {
        let mut changed = STATIC.to_vec();
        changed[i] ^= 1;
        bad(&changed, &r, std::slice::from_ref(&o), &s);
    }
    assert!(key.open_bankid("!", &r, &[], &s).is_err());
}
