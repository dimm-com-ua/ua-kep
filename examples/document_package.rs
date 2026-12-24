//! Send an invoice and an act as one signed ASiC-E package, then unpack it safely.
//!
//! ```sh
//! cargo run --example document_package -- package.asice
//! ```
use ua_kep::{
    Certificate, Decode, PureRust,
    asice::{Document, Package},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::env::args_os().nth(1).ok_or("expected output path")?;
    // Public test key. Use KeyStore::select_signer for a real one, see sign_with_key.
    let signer = PureRust::signer(
        Certificate::from_der(include_bytes!("../tests/data/test.cer"))?,
        include_bytes!("../tests/data/test-only.pk8"),
    )?;
    let documents = vec![
        Document {
            name: "invoice-1042.json".into(),
            mime: "application/json".into(),
            data: br#"{"number":1042,"total":"12500.00","currency":"UAH"}"#.to_vec(),
        },
        Document {
            name: "act-1042.txt".into(),
            mime: "text/plain".into(),
            data: "Роботи виконано в повному обсязі".into(),
        },
    ];
    std::fs::write(&output, Package::sign_many(documents, &signer)?.to_bytes()?)?;

    // The receiving side. Reading fails if any file was added, removed or changed.
    let received = Package::read_any(&std::fs::read(&output)?)?;
    println!("signed by {}", received.signer().tbs_certificate.subject);
    for doc in received.documents() {
        println!("{} ({}), {} bytes", doc.name, doc.mime, doc.data.len());
    }
    Ok(())
}
