//! Sign a PDF for long-term storage: PAdES-B-LT with a trusted timestamp, certificates
//! and revocation data inside the file. Later checks need no network.
//!
//! Contacts public State Tax Service, Diia and CZO endpoints. The timestamp service
//! receives a digest only, the document stays on this machine.
//!
//! ```sh
//! UA_KEP_PASSWORD=... cargo run --features online --example long_term_pdf -- key.pfx act.pdf act-signed.pdf
//! ```
use std::{env, fs};
use ua_kep::{
    asice::trust::{Https, Service, Transport, TrustStore},
    keys::KeyStore,
    pades::{self, Level},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [key, input, output] = args.as_slice() else {
        return Err("usage: long_term_pdf KEY.pfx INPUT.pdf OUTPUT.pdf".into());
    };
    let password = env::var("UA_KEP_PASSWORD")?;
    let keys = KeyStore::open_all(&fs::read(key)?, Some(&password))?;
    let signer = KeyStore::select_signer(&keys, &[], None, |_| true)?;

    // Only listed endpoints are contacted. Roots are pinned inside the library.
    let network = Https::ukraine()?;
    let store =
        TrustStore::czo(&network.fetch(Service::Issuer, TrustStore::CZO_BUNDLE_URL, &[])?)?;
    let signed = pades::sign_with_level(&fs::read(input)?, &signer, Level::Lt, &store, &network)?;

    let result = pades::validate_lt(&signed, &store)?;
    fs::write(output, signed)?;
    println!(
        "timestamp {} (Unix time), chain of {} certificates",
        result.timestamp_unix,
        result.signer_path.len()
    );
    Ok(())
}
