use der::Decode;
use std::{env, fs};
use ua_kep::{Certificate, Provider, PureRust};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.iter().all(|p| {
        std::path::Path::new(p)
            .extension()
            .is_some_and(|e| e == "p7s")
    }) && !args.is_empty()
    {
        let mut failed = false;
        for path in args {
            match PureRust::verify_embedded(&fs::read(&path)?, None) {
                Ok(v) => println!(
                    "{path:?} {:?} {} bytes, integrity OK, trust unchecked",
                    v.digest,
                    v.content.len()
                ),
                Err(e) => {
                    eprintln!("{path:?} {e:?}");
                    failed = true;
                }
            }
        }
        if failed {
            return Err("verification failed".into());
        }
        return Ok(());
    }
    let [certificate, document, signature] = args.as_slice() else {
        return Err(
            "usage: verify attached.p7s ... | verify signer.cer document detached.p7s".into(),
        );
    };
    let verifier = PureRust::verifier(Certificate::from_der(&fs::read(certificate)?)?)?;
    verifier.verify_detached(&fs::read(document)?, &fs::read(signature)?)?;
    println!("Integrity verified against supplied certificate. Trust and qualification unchecked.");
    Ok(())
}
