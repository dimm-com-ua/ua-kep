//! Sign any file with a Ukrainian key container: Key-6.dat, Key-6.pfx, .pfx, .p12 or PKCS#8.
//! The result is a detached `document.p7s` that travels next to the document.
//!
//! ```sh
//! UA_KEP_PASSWORD=... cargo run --example sign_with_key -- Key-6.dat report.xml report.xml.p7s cert.cer
//! ```
//!
//! Certificates are optional when the container already includes them. Pass every
//! `.cer` you received from the provider: the matching signing certificate is selected.
use std::{env, fs};
use ua_kep::{Certificate, Decode, DecodePem, Error, Provider, PureRust, keys::KeyStore};

fn certificate(path: &str) -> Result<Certificate, Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    Ok(if bytes.starts_with(b"-----BEGIN") {
        Certificate::from_pem(&bytes)?
    } else {
        Certificate::from_der(&bytes)?
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [key, document, output, certs @ ..] = args.as_slice() else {
        return Err("usage: sign_with_key KEY DOCUMENT OUTPUT.p7s [CERTIFICATE ...]".into());
    };
    let certificates = certs
        .iter()
        .map(|p| certificate(p))
        .collect::<Result<Vec<_>, _>>()?;
    // Leave the variable unset for an unencrypted PKCS#8 key.
    let password = env::var("UA_KEP_PASSWORD").ok();
    let keys = KeyStore::open_all(&fs::read(key)?, password.as_deref())?;
    for key in &keys {
        println!("key: {:?}, {} bits", key.algorithm(), key.bits());
    }
    // A container usually holds a signing key and an encryption key.
    // The certificate decides which one may sign.
    let signer = match KeyStore::select_signer(&keys, &certificates, None, |_| true) {
        Ok(signer) => signer,
        Err(Error::MissingCertificate) => {
            return Err("no certificate in the container, pass the .cer from your provider".into());
        }
        Err(e) => return Err(e.into()),
    };
    let data = fs::read(document)?;
    let signature = signer.sign_detached(&data)?;
    // Check with the independent verification path before sending anything out.
    let checked = PureRust::verify_embedded(&signature, Some(&data))?;
    fs::write(output, &signature)?;
    println!(
        "signed by {} with {:?}",
        checked.certificate.tbs_certificate.subject, checked.digest
    );
    Ok(())
}
