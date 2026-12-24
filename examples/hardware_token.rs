//! Sign on a hardware token or HSM through PKCS#11. The private key never leaves it.
//!
//! ```sh
//! UA_KEP_PIN=... cargo run --features pkcs11 --example hardware_token -- \
//!     /usr/lib/softhsm/libsofthsm2.so "Signing token" 01 signer.cer report.pdf report.pdf.p7s
//! ```
//!
//! This example expects an ECDSA P-256 key and its DER certificate.
use std::{env, fs};
use ua_kep::{
    Certificate, Decode, Provider, SigningAlgorithm,
    pkcs11::{
        self,
        cryptoki::{
            context::{CInitializeArgs, CInitializeFlags, Pkcs11},
            types::AuthPin,
        },
    },
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [module, label, id, certificate, document, output] = args.as_slice() else {
        return Err("usage: hardware_token MODULE LABEL KEY-ID-HEX SIGNER.cer FILE OUTPUT".into());
    };
    let id = (0..id.len())
        .step_by(2)
        .map(|i| {
            id.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("the key ID must be hexadecimal")?;
    let pin = AuthPin::new(env::var("UA_KEP_PIN")?.into());

    let context = Pkcs11::new(module)?;
    context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
    let signer = pkcs11::login(
        &context,
        label,
        None,
        &pin,
        &id,
        Certificate::from_der(&fs::read(certificate)?)?,
        SigningAlgorithm::EcdsaP256,
    )?;
    // One login attempt and one signature. The result is verified before it is returned.
    fs::write(output, signer.sign_detached(&fs::read(document)?)?)?;
    println!("signed");
    Ok(())
}
