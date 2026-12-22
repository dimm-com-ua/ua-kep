#![cfg(feature = "pure-rust")]
use p256::{
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    pkcs8::DecodePrivateKey,
};
use ua_kep::{
    Certificate, Decode, DigestSigner, Error, Provider, PureRust, Result, SigningAlgorithm as Alg,
};

fn cert() -> Certificate {
    Certificate::from_der(include_bytes!("data/test.cer")).unwrap()
}
struct Demo(bool);
impl DigestSigner for Demo {
    fn sign_digest(&self, alg: Alg, digest: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(alg, Alg::EcdsaP256);
        assert_eq!(digest.len(), 32);
        let key = SigningKey::from_pkcs8_der(include_bytes!("data/test-only.pk8")).unwrap();
        let signature: Signature = key
            .sign_prehash(if self.0 { digest } else { &[0; 32] })
            .unwrap();
        Ok(signature.to_bytes().to_vec())
    }
}
fn exercise(signer: &PureRust) {
    let doc = b"test external provider";
    let sig = signer.sign_detached(doc).unwrap();
    signer.verify_detached(doc, &sig).unwrap();
    assert!(signer.verify_detached(b"changed", &sig).is_err());
    let attached = signer.sign_attached(doc).unwrap();
    assert_eq!(signer.verify_attached(&attached).unwrap(), doc);
    #[cfg(feature = "asice")]
    {
        use ua_kep::asice::Package;
        let pkg = Package::sign("a.txt", "text/plain", doc.to_vec(), signer).unwrap();
        assert_eq!(
            Package::read(&pkg.to_bytes().unwrap()).unwrap().document(),
            doc
        );
        let simple = Package::sign_simple("a.txt", doc.to_vec(), signer).unwrap();
        assert_eq!(
            Package::read_any(&simple.to_bytes().unwrap())
                .unwrap()
                .document(),
            doc
        );
    }
    #[cfg(feature = "xades")]
    {
        let xml = ua_kep::xades::sign(doc, signer).unwrap();
        assert_eq!(ua_kep::xades::verify(&xml).unwrap().content, doc);
    }
    #[cfg(feature = "pades")]
    {
        let data = include_bytes!("data/v8/pyhanko.pdf");
        let end = data.windows(5).position(|w| w == b"%%EOF").unwrap() + 6;
        let pdf = ua_kep::pades::sign(&data[..end], signer).unwrap();
        ua_kep::pades::verify(&pdf).unwrap();
    }
}
#[test]
fn external() {
    exercise(&PureRust::external_signer(cert(), Alg::EcdsaP256, Demo(true)).unwrap());
    let bad = PureRust::external_signer(cert(), Alg::EcdsaP256, Demo(false)).unwrap();
    assert!(matches!(
        bad.sign_detached(b"test"),
        Err(Error::InvalidSignature)
    ));
    assert!(PureRust::external_signer(cert(), Alg::RsaPssSha256, Demo(true)).is_err());
}

#[cfg(all(feature = "pkcs11", feature = "keys"))]
#[test]
#[ignore = "requires isolated SoftHSM test token"]
fn softhsm() {
    use ua_kep::pkcs11::{
        self,
        cryptoki::{
            context::{CInitializeArgs, CInitializeFlags, Pkcs11},
            types::AuthPin,
        },
    };
    // Native libraries can register thread-local destructors. Keep the module
    // loaded through test worker shutdown, even after C_Finalize.
    static MODULE: std::sync::OnceLock<Pkcs11> = std::sync::OnceLock::new();
    let module =
        MODULE.get_or_init(|| Pkcs11::new(std::env::var("UA_KEP_TEST_SOFTHSM").unwrap()).unwrap());
    module
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let pin = AuthPin::new("123456".into());
    let login =
        |id, cert, alg| pkcs11::login(module, "ua-kep-fixture", None, &pin, &[id], cert, alg);
    assert!(matches!(
        login(3, cert(), Alg::EcdsaP256),
        Err(Error::KeySelection)
    ));
    exercise(&login(1, cert(), Alg::EcdsaP256).unwrap());
    let rsa =
        ua_kep::keys::KeyStore::open(include_bytes!("data/v3/rsa.p12"), Some("example")).unwrap();
    for algorithm in [Alg::RsaPkcs1Sha256, Alg::RsaPssSha256] {
        exercise(&login(2, rsa.certificates()[0].clone(), algorithm).unwrap());
    }
    module.clone().finalize().unwrap();
}
