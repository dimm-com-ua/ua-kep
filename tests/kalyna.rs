#![cfg(all(feature = "keys", feature = "asice"))]
use ua_kep::keys::KeyStore;
#[test]
fn iit_kalyna() {
    // Generated with IIT GeneratePrivateKey on throwaway credentials.
    let file = include_bytes!("data/iit-kalyna.pfx").to_vec();
    assert!(matches!(
        KeyStore::open_all(&file, Some("incorrect")),
        Err(ua_kep::Error::ContainerIntegrity)
    ));
    let mut damaged = file.clone();
    damaged[320] ^= 1;
    assert!(KeyStore::open_all(&damaged, Some("example")).is_err());
    let keys = KeyStore::open_all(&file, Some("example")).unwrap();
    assert_eq!(keys.len(), 2);
    let r = KeyStore::cmp_request(&keys).unwrap();
    assert_eq!(
        &r[30..94],
        &hex_literal::hex!(
            "db5bd3806a1655fa315af314df8e1a8a030e2f828983d4b3017caf73186e7cf09789e1e800beb0f7e06ec5e08adbef4a6860555dd65ae1db23de9eae26d39aa6"
        )
    );
}

#[test]
fn iit_ecdsa_lookup() {
    let keys = KeyStore::open_all(include_bytes!("data/iit-ecdsa.pfx"), Some("example")).unwrap();
    assert_eq!(keys.len(), 1);
    let r = KeyStore::cmp_request(&keys).unwrap();
    assert_eq!(
        &r[30..50],
        &hex_literal::hex!("05f88ccbd196da7fbcfbe3054acd4d898f946835")
    );
}
