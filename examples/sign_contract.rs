//! Two parties sign one PDF contract, then a third party checks it.
//!
//! ```sh
//! # Try it with the public test key:
//! cargo run --example sign_contract -- --demo contract.pdf signed.pdf
//! # Sign with your own container. Run it again on the result for the next party:
//! UA_KEP_PASSWORD=... cargo run --example sign_contract -- key.pfx contract.pdf signed.pdf
//! ```
use std::{env, fs};
use ua_kep::{Certificate, Decode, PureRust, keys::KeyStore, pades};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [key, input, output] = args.as_slice() else {
        return Err("usage: sign_contract KEY.pfx|--demo INPUT.pdf OUTPUT.pdf".into());
    };
    let mut pdf = fs::read(input)?;
    if key == "--demo" {
        // The same public test key plays both parties. Never use it for real documents.
        for party in ["seller", "buyer"] {
            let cert = Certificate::from_der(include_bytes!("../tests/data/test.cer"))?;
            let signer = PureRust::signer(cert, include_bytes!("../tests/data/test-only.pk8"))?;
            pdf = pades::sign_additional(&pdf, &signer)?;
            println!("signed by the {party}");
        }
    } else {
        let password = env::var("UA_KEP_PASSWORD")?;
        let keys = KeyStore::open_all(&fs::read(key)?, Some(&password))?;
        let signer = KeyStore::select_signer(&keys, &[], None, |_| true)?;
        pdf = pades::sign_additional(&pdf, &signer)?;
    }
    // Fails if anything except signatures was added after the first signature.
    for signature in pades::verify_all(&pdf)? {
        println!(
            "{}: {}, covers the whole file: {}",
            signature.field_name,
            signature.verified.certificate.tbs_certificate.subject,
            signature.covers_document
        );
    }
    fs::write(output, pdf)?;
    println!("Integrity verified. Check signer trust separately, see the check_incoming example.");
    Ok(())
}
