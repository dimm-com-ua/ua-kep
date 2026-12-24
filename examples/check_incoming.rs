//! Check a signed file from a counterparty without knowing its format in advance:
//! .p7s, ASiC-E, ASiC-S, PDF or XML. Prints a JSON report for a journal or an API.
//!
//! ```sh
//! cargo run --example check_incoming -- contract.asice
//! cargo run --example check_incoming -- act.pdf.p7s --original act.pdf
//! # Add a trust decision using the official CZO bundle, downloaded beforehand from
//! # https://czo.gov.ua/download/certificates/CACertificates.p7b
//! cargo run --example check_incoming -- contract.asice --czo CACertificates.p7b
//! ```
use std::{env, fs, process::ExitCode};
use ua_kep::{Status, VerificationPolicy, VerificationReport, asice::trust::TrustStore};

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let input = args
        .next()
        .ok_or("usage: check_incoming FILE [--original FILE] [--czo CACertificates.p7b]")?;
    let (mut original, mut store) = (None, None);
    while let Some(option) = args.next() {
        let bytes = fs::read(args.next().ok_or("missing option value")?)?;
        match option.as_str() {
            "--original" => original = Some(bytes),
            "--czo" => store = Some(TrustStore::czo(&bytes)?),
            _ => return Err(format!("unknown option {option}").into()),
        }
    }
    let policy = match &store {
        Some(store) => VerificationPolicy::Lt(store),
        None => VerificationPolicy::Integrity,
    };
    let report =
        VerificationReport::auto_with_policy(&fs::read(input)?, original.as_deref(), policy);
    // The report contains personal data of the signer. Protect it like the document.
    println!("{}", serde_json::to_string_pretty(&report)?);

    // Three different outcomes. Never collapse them into a single yes or no.
    let (verdict, code) = if report.is_trusted() {
        (
            "trusted: signature, chain, time and status are confirmed",
            0,
        )
    } else if report.integrity == Status::Invalid || report.trust == Status::Invalid {
        (
            "rejected: changed document, bad signature or revoked certificate",
            2,
        )
    } else if report.integrity == Status::Valid {
        ("intact, but the signer is not confirmed", 1)
    } else {
        ("not checked: unsupported or incomplete input", 1)
    };
    eprintln!("{verdict}");
    Ok(ExitCode::from(code))
}
