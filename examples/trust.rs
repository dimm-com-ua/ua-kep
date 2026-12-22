//! Explicit opt-in to two demonstration root pins, never an implicit library default.
use hex_literal::hex;
use ua_kep::asice::{
    Package,
    trust::{Https, Service, Transport, TrustStore},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .ok_or("expected .asice [CAs.json CACertificates.zip]")?;
    let p = Package::read(&std::fs::read(path)?)?;
    let ca = "https://czo.gov.ua/download/certificates/CACertificates.p7b";
    let client = Https::diia()?;
    let pins = [
        hex!("7b3b7d03b2af284774fd8a46722defcb38eee6771c65ae5cb113e936386ebdd4"),
        hex!("944f1e01408f0fd0a20820bcb92044971e5f15ac5dc69871149bfcd0bbf3016d"),
    ];
    let store = match (args.next(), args.next(), args.next()) {
        (None, None, None) => TrustStore::pinned(&client.fetch(Service::Issuer, ca, &[])?, &pins)?,
        (Some(json), Some(zip), None) => TrustStore::from_files(json, zip, &pins)?,
        _ => return Err("expected .asice [CAs.json CACertificates.zip]".into()),
    };
    println!(
        "{} providers, {} local certificates, issuer matched: {}",
        store.directory().entries().len(),
        store.local_certificates().len(),
        store.directory().for_certificate(p.signer()).is_some()
    );
    let report = store.validate_with(&p, &client)?;
    store.validate(&p, &report.crls)?;
    println!(
        "Timestamp {}, signer path {}, TSA path {}, full CRLs {}. Offline replay OK.",
        report.timestamp_unix,
        report.signer_path.len(),
        report.tsa_path.len(),
        report.crls.len()
    );
    Ok(())
}
