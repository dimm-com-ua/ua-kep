//! Synthetic OpenSSL 3 fixtures only. No production credentials.
#![cfg(feature = "keys")]
use ua_kep::{
    DigestAlgorithm::{self, *},
    Provider, PureRust, RsaScheme,
    keys::KeyStore,
    report::VerificationReport,
};
const DATA: &[u8] = include_bytes!("data/message.bin");
fn signer(name: &str) -> PureRust {
    let path = format!("tests/data/v3/{name}.p12");
    KeyStore::open(&std::fs::read(path).unwrap(), Some("example"))
        .unwrap()
        .signer(None)
        .unwrap()
}
#[test]
fn independent_cades() {
    for (name, key, hash) in [
        ("rsa", "rsa", Sha256),
        ("pss", "rsa", Sha384),
        ("p384", "p384", Sha384),
        ("p521", "p521", Sha512),
    ] {
        let signature = std::fs::read(format!("tests/data/v3/{name}.p7s")).unwrap();
        let provider = signer(key);
        provider
            .verify_detached(DATA, &signature)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(provider.verify_detached(b"tampered", &signature).is_err());
        let report = VerificationReport::cms(&signature, Some(DATA));
        assert_eq!(report.signers[0].digest, hash);
    }
}
fn profiles() -> impl Iterator<Item = (PureRust, DigestAlgorithm, &'static str)> {
    [
        (signer("p384"), Sha384, "1.2.840.10045.4.3.3"),
        (signer("p521"), Sha512, "1.2.840.10045.4.3.4"),
    ]
    .into_iter()
    .chain([Sha256, Sha384, Sha512].into_iter().flat_map(|hash| {
        [RsaScheme::Pss, RsaScheme::Pkcs1v15].map(|scheme| {
            let oid = match (scheme, hash) {
                (RsaScheme::Pss, _) => "1.2.840.113549.1.1.10",
                (_, Sha256) => "1.2.840.113549.1.1.11",
                (_, Sha384) => "1.2.840.113549.1.1.12",
                (_, Sha512) => "1.2.840.113549.1.1.13",
                _ => unreachable!(),
            };
            (
                signer("rsa").with_rsa_scheme(scheme, hash).unwrap(),
                hash,
                oid,
            )
        })
    }))
}
#[test]
fn round_trip() {
    for (provider, hash, oid) in profiles() {
        let sig = provider.sign_detached(DATA).unwrap();
        let verified = PureRust::verify_embedded(&sig, Some(DATA)).unwrap();
        assert_eq!(verified.digest, hash);
        assert_eq!(verified.signature_oid, oid);
        assert!(PureRust::verify_embedded(&sig, Some(b"changed")).is_err());
        #[cfg(feature = "asice")]
        {
            use ua_kep::asice::Package;
            let bytes = Package::sign(
                "message.bin",
                "application/octet-stream",
                DATA.to_vec(),
                &provider,
            )
            .unwrap()
            .to_bytes()
            .unwrap();
            assert_eq!(Package::read(&bytes).unwrap().document(), DATA);
        }
    }
    assert!(
        signer("p384")
            .with_rsa_scheme(RsaScheme::Pss, Sha256)
            .is_err()
    );
    assert!(
        signer("rsa")
            .with_rsa_scheme(RsaScheme::Pss, Kupyna256)
            .is_err()
    );
}
#[test]
fn pss_parameter_mismatch() {
    let sig = include_bytes!("data/v3/pss.p7s");
    for pattern in [
        &[0xa2, 3, 2, 1, 48][..],
        &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2],
    ] {
        let mut bad = sig.to_vec();
        let i = bad
            .windows(pattern.len())
            .rposition(|w| w == pattern)
            .unwrap();
        bad[i + pattern.len() - 1] ^= 1;
        assert!(PureRust::verify_embedded(&bad, Some(DATA)).is_err());
    }
}
#[test]
#[ignore = "requires OpenSSL 3 CLI as independent verifier"]
fn openssl_verifies() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let first = signer("p384").sign_detached(DATA).unwrap();
    let both = signer("rsa").co_sign(&first, Some(DATA)).unwrap();
    let signatures = profiles()
        .map(|(p, _, _)| p.sign_detached(DATA).unwrap())
        .chain([both]);
    for signature in signatures {
        let mut child = Command::new("openssl")
            .args([
                "cms",
                "-verify",
                "-binary",
                "-noverify",
                "-inform",
                "DER",
                "-content",
                "tests/data/message.bin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&signature).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, DATA);
    }
}

/// Published examples from DSTU 7564:2014.
#[test]
fn kupyna_standard_examples() {
    use hex_literal::hex;
    let data: Vec<u8> = (0..=255).collect();
    for (input, expected) in [
        (
            &[][..],
            hex!("cd5101d1ccdf0d1d1f4ada56e888cd724ca1a0838a3521e7131d4fb78d0f5eb6"),
        ),
        (
            &[0xff],
            hex!("ea7677ca4526555680441c117982ea14059ea6d0d7124d6ecdb3deec49e890f4"),
        ),
        (
            &data[..64],
            hex!("08f4ee6f1be6903b324c4e27990cb24ef69dd58dbe84813ee0a52f6631239875"),
        ),
        (
            &data[..95],
            hex!("1075c8b0cb910f116bda5fa1f19c29cf8ecc75caff7208ba2994b68fc56e8d16"),
        ),
        (
            &data,
            hex!("d305a32b963d149dc765f68594505d4077024f836c1bf03806e1624ce176c08f"),
        ),
    ] {
        assert_eq!(DigestAlgorithm::Kupyna256.hash(input), expected);
    }
}
