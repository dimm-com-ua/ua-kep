//! A Key-6.dat file came without certificates. Prepare a lookup request for the
//! provider's CMP service and pick the signing certificate from its reply.
//!
//! ```sh
//! export UA_KEP_PASSWORD=...
//! cargo run --example find_certificate -- request Key-6.dat request.der
//! curl --data-binary @request.der https://YOUR-PROVIDER/services/cmp/ -o response.der
//! cargo run --example find_certificate -- select Key-6.dat response.der signer.cer
//! ```
//!
//! The request reveals identifiers of your public keys. Send it to your own provider only.
use std::{env, fs};
use ua_kep::keys::KeyStore;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let keys = |path: &str| -> Result<Vec<KeyStore>, Box<dyn std::error::Error>> {
        let password = env::var("UA_KEP_PASSWORD")?;
        Ok(KeyStore::open_all(&fs::read(path)?, Some(&password))?)
    };
    match args.as_slice() {
        ["request", key, output] => {
            // Containers with two RSA or ECDSA keys need one request per key.
            for (i, request) in KeyStore::cmp_requests(&keys(key)?)?.iter().enumerate() {
                let path = if i == 0 {
                    output.to_string()
                } else {
                    format!("{output}.{i}")
                };
                fs::write(&path, request)?;
                println!("{path}");
            }
        }
        ["select", key, response, output] => {
            use der::Encode;
            let found = KeyStore::cmp_certificates(&fs::read(response)?)?;
            // The reply is untrusted. Selection checks the key, validity and usage.
            let signer = KeyStore::select_signer(&keys(key)?, &found, None, |_| true)?;
            fs::write(output, signer.certificate().to_der()?)?;
            println!("{}", signer.certificate().tbs_certificate.subject);
        }
        _ => {
            return Err("usage: find_certificate request KEY REQUEST.der | \
                        select KEY RESPONSE.der CERTIFICATE.cer"
                .into());
        }
    }
    Ok(())
}
