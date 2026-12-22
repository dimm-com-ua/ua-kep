use ua_kep::{Certificate, Decode, PureRust, asice::Package};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("expected path to .asice")?;
    let p = if path == "--demo" {
        let cert = Certificate::from_der(include_bytes!("../tests/data/test.cer"))?;
        let signer = PureRust::signer(cert, include_bytes!("../tests/data/test-only.pk8"))?;
        Package::sign(
            "example.json",
            "application/json",
            br#"{"ok":true}"#.to_vec(),
            &signer,
        )?
    } else {
        Package::read(&std::fs::read(path)?)?
    };
    println!(
        "{} bytes, {}, {} extra certs, {} OCSP, timestamp present = {}. Integrity OK, trust unchecked.",
        p.document().len(),
        p.mime_type(),
        p.evidence().certificates.len(),
        p.evidence().ocsp_responses.len(),
        p.evidence().timestamp_token.is_some()
    );
    let copy = Package::read(&p.to_bytes()?)?;
    assert!(p.document() == copy.document());
    assert!(p.manifest() == copy.manifest());
    assert!(p.signature() == copy.signature());
    Ok(())
}
