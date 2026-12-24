//! Damaged input must end in an error or an invalid report, never in a panic.
//! Deterministic mutations of the bundled fixtures. The `fuzz` directory goes deeper.
#![cfg(all(
    feature = "asice",
    feature = "keys",
    feature = "pades",
    feature = "xades"
))]
use ua_kep::{
    PureRust, Status, VerificationReport,
    asice::{self, Package},
    keys::KeyStore,
    pades,
};

struct Rng(u64);
impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(data.len());
        match rng.below(5) {
            0 => data.truncate(at),
            1 if !data.is_empty() => data[at] ^= 1 << rng.below(8),
            2 if !data.is_empty() => data[at] = [0, 0x7f, 0x80, 0xff][rng.below(4)],
            3 => {
                let end = (at + rng.below(64)).min(data.len());
                data.drain(at..end);
            }
            _ => {
                let end = (at + rng.below(64)).min(data.len());
                let part = data[at..end].to_vec();
                data.splice(at..at, part);
            }
        }
    }
    data
}

#[test]
fn damaged_signatures() {
    let document = include_bytes!("data/message.bin");
    let archive = Package::assemble_simple(
        "message.bin",
        document.to_vec(),
        include_bytes!("data/openssl.p7s").to_vec(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let seeds: [&[u8]; 6] = [
        include_bytes!("data/openssl.p7s"),
        include_bytes!("data/v6/attached.p7s"),
        include_bytes!("data/v8/pyhanko.pdf"),
        include_bytes!("data/v8/pyhanko-two.pdf"),
        include_bytes!("data/v8/xmlsec.xml"),
        &archive,
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for seed in seeds {
        for _ in 0..150 {
            let data = mutate(&mut rng, seed);
            let report = VerificationReport::auto(&data, None);
            // No trust store was supplied, so nothing may ever look trusted.
            assert_ne!(report.trust, Status::Valid);
            assert!(!report.is_trusted());
            let _ = PureRust::check_signatures(&data, None);
            let _ = asice::verify_detached(document, &data);
            let _ = Package::read_any(&data);
            let _ = pades::verify_all(&data);
        }
    }
}

#[test]
fn damaged_keys() {
    let seeds: [(&[u8], Option<&str>); 3] = [
        (include_bytes!("data/test-only.pk8"), None),
        (include_bytes!("data/test-modern.p12"), Some("example")),
        (include_bytes!("data/test-legacy.pfx"), Some("example")),
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for (seed, password) in seeds {
        for _ in 0..12 {
            let _ = KeyStore::open_all(&mutate(&mut rng, seed), password);
        }
    }
}
