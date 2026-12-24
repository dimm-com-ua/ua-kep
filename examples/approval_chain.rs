//! Internal approval: an accountant and a director sign the same order,
//! then the chancellery certifies the director's signature with a countersignature.
//!
//! ```sh
//! cargo run --example approval_chain
//! ```
use ua_kep::{Provider, PureRust, keys::KeyStore};

fn person(container: &[u8]) -> ua_kep::Result<PureRust> {
    // Public test containers from this repository.
    KeyStore::open(container, Some("example"))?.signer(None)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let order = "Наказ № 17 про відрядження".as_bytes();
    let accountant = person(include_bytes!("../tests/data/v3/p384.p12"))?;
    let director = person(include_bytes!("../tests/data/v3/rsa.p12"))?;
    let chancellery = person(include_bytes!("../tests/data/v3/p521.p12"))?;

    let one = accountant.sign_detached(order)?;
    let two = director.co_sign(&one, Some(order))?;
    let set = PureRust::check_signatures(&two, Some(order))?;
    let target = set
        .signatures
        .iter()
        .find(|s| &s.certificate == director.certificate())
        .ok_or("the director has not signed")?
        .id;
    let complete = chancellery.countersign(&two, Some(order), target)?;

    let set = PureRust::check_signatures(&complete, Some(order))?;
    set.require_valid()?;
    // Validity alone does not tell who is missing. Enforce the expected list.
    for required in [&accountant, &director] {
        if !set
            .signatures
            .iter()
            .any(|s| s.parent.is_none() && &s.certificate == required.certificate())
        {
            return Err("a required signature is missing".into());
        }
    }
    for s in &set.signatures {
        let role = if s.parent.is_some() {
            "countersignature"
        } else {
            "signature"
        };
        println!("{role}: {}", s.certificate.tbs_certificate.subject);
    }
    Ok(())
}
