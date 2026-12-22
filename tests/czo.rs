//! Official public CMS samples. Test signature integrity, never infer qualification.
#![cfg(feature = "pure-rust")]
use ua_kep::{
    DigestAlgorithm, PureRust,
    report::{Status, VerificationReport},
};

#[test]
#[ignore = "download and pin official samples with sh tests/interop.sh"]
fn official_czo_cades() {
    for (alg, hash) in [
        ("RSA", DigestAlgorithm::Sha256),
        ("ECDSA", DigestAlgorithm::Sha256),
        ("DSTU", DigestAlgorithm::Gost34311),
        ("DSTU-7564", DigestAlgorithm::Kupyna256),
    ] {
        for profile in [
            "CAdES-BES",
            "CAdES-T",
            "CAdES-C",
            "CAdES-X_Long",
            "CAdES-X_Long-Full",
        ] {
            let path = format!(".samples/{alg}-{profile}.p7s");
            let mut bytes = std::fs::read(&path).unwrap();
            let checked =
                PureRust::verify_embedded(&bytes, None).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(checked.content, b"Test\r\n");
            assert_eq!(checked.digest, hash);
            let report = VerificationReport::auto(&bytes, None);
            assert_eq!(report.integrity, Status::Valid);
            assert_eq!(report.signers[0].digest, hash);
            assert_eq!(report.status, Status::Indeterminate);
            assert_eq!(report.qualification, Status::Indeterminate);
            let pos = bytes.windows(6).position(|s| s == b"Test\r\n").unwrap();
            bytes[pos] ^= 1;
            assert_eq!(
                VerificationReport::auto(&bytes, None).integrity,
                Status::Invalid,
                "{path}"
            );
        }
    }
}
