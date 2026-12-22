#![cfg(feature = "asice")]
use sha2::{Digest, Sha256};
use ua_kep::{
    Certificate, Decode,
    asice::trust::{TrustStore, TrustedList},
};

#[test]
fn czo_roots() {
    for file in ["r0", "r1", "r3", "r4"] {
        let raw = std::fs::read(format!("tests/data/v4/{file}.cer")).unwrap();
        let mut c = Certificate::from_der(&raw).unwrap();
        TrustStore::new(vec![c.clone()]).unwrap_or_else(|e| panic!("{file}: {e}"));
        c.tbs_certificate.serial_number = 42u32.into();
        assert!(TrustStore::new(vec![c]).is_err());
    }
}
#[test]
#[ignore = "parser smoke test for current public XML snapshots in .samples"]
fn public_lists() {
    for (file, territory) in [("ua", "UA"), ("dstu", "UA"), ("at", "AT")] {
        let xml = std::fs::read(format!(".samples/{file}.xml")).unwrap();
        // Parser test only. In production the pin must come from an independent source.
        let list = TrustedList::pinned(&xml, Sha256::digest(&xml).into(), territory, 1)
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(!list.certificates().is_empty());
        assert_eq!(list.territory(), territory);
    }
}
