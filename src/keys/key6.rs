//! Ukrainian PBES2 and IIT StoreIIT envelopes. Passwords use UTF-8.
use super::*;
use gost94::{Digest, Gost94UA};
use subtle::ConstantTimeEq;
use ua_cryptography_gost::{DEFAULT_DKE, Gost28147};

pub(super) const CFB: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.1.1.3");
const OFB: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.1.1.2");
pub(super) fn supports(oid: Oid) -> bool {
    matches!(oid, CFB | OFB)
}

#[derive(der::Sequence)]
struct Kdf<'a> {
    salt: OctetStringRef<'a>,
    rounds: u32,
    length: Option<u32>,
    prf: Algorithm,
}
#[derive(der::Sequence)]
struct Mode<'a> {
    iv: OctetStringRef<'a>,
    dke: Option<OctetStringRef<'a>>,
}
#[derive(der::Sequence)]
struct Legacy<'a> {
    mac: OctetStringRef<'a>,
    tail: Option<OctetStringRef<'a>>,
}

fn cipher(key: &[u8; 32]) -> Result<Gost28147> {
    let table = Gost28147::expand_dke(&DEFAULT_DKE).map_err(|_| Error::Key)?;
    let mut c = Gost28147::new(&table).map_err(|_| Error::Key)?;
    c.set_key(key);
    Ok(c)
}

pub(super) fn pbes2(params: Params, bytes: &[u8], password: &str) -> Result<Secret> {
    let kdf: Kdf = params
        .kdf
        .parameters
        .as_ref()
        .ok_or(Error::Key)?
        .decode_as()?;
    let mode: Mode = params
        .cipher
        .parameters
        .as_ref()
        .ok_or(Error::Key)?
        .decode_as()?;
    if params.kdf.oid != Oid::new_unwrap("1.2.840.113549.1.5.12")
        || kdf.prf.oid != Oid::new_unwrap("1.2.804.2.1.1.1.1.1.2")
        || kdf.length.is_some_and(|n| n != 32)
        || !(1..=100_000).contains(&kdf.rounds)
        || !(8..=128).contains(&kdf.salt.as_bytes().len())
        || mode.dke.is_some_and(|d| d.as_bytes() != DEFAULT_DKE)
    {
        return Err(Error::Unsupported);
    }
    let feedback: [u8; 8] = mode.iv.as_bytes().try_into().map_err(|_| Error::Key)?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Gost94UA>(
        password.as_bytes(),
        kdf.salt.as_bytes(),
        kdf.rounds,
        &mut key[..],
    );
    feedback_decrypt(&key, feedback, bytes, params.cipher.oid == CFB)
}
pub(super) fn feedback_decrypt(
    key: &[u8; 32],
    mut feedback: [u8; 8],
    bytes: &[u8],
    cfb: bool,
) -> Result<Secret> {
    let mut c = cipher(key)?;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    for chunk in bytes.chunks(8) {
        let stream = c.encrypt_block(&feedback);
        out.extend(chunk.iter().zip(stream).map(|(a, b)| a ^ b));
        if cfb {
            feedback[..chunk.len()].copy_from_slice(chunk)
        } else {
            feedback = stream
        }
    }
    c.set_key(&[0; 32]);
    Ok(out)
}

// GOST 28147 imitation insert: two ascending passes, no final word exchange.
pub(super) fn mac(key: &[u8; 32], plain: &[u8]) -> Result<[u8; 4]> {
    let s = Gost28147::expand_dke(&DEFAULT_DKE).map_err(|_| Error::Key)?;
    Ok(mac_with_table(key, plain, &s))
}
fn mac_with_table(key: &[u8; 32], plain: &[u8], s: &[u8; 128]) -> [u8; 4] {
    let mut state = [0u8; 8];
    for block in plain.chunks(8) {
        for (dst, src) in state.iter_mut().zip(block) {
            *dst ^= src
        }
        let mut a = u32::from_le_bytes(state[..4].try_into().unwrap());
        let mut b = u32::from_le_bytes(state[4..].try_into().unwrap());
        for word in key.chunks_exact(4).cycle().take(16) {
            let x = a.wrapping_add(u32::from_le_bytes(word.try_into().unwrap()));
            let mut y = 0u32;
            for j in 0..8 {
                y |= (s[16 * j + ((x >> (4 * j)) & 15) as usize] as u32) << (4 * j);
            }
            (a, b) = (b ^ y.rotate_left(11), a);
        }
        state[..4].copy_from_slice(&a.to_le_bytes());
        state[4..].copy_from_slice(&b.to_le_bytes());
    }
    state[..4].try_into().unwrap()
}

pub(super) fn iit(enc: &Encrypted<'_>, password: &str) -> Result<Secret> {
    let p: Legacy = enc
        .algorithm
        .parameters
        .as_ref()
        .ok_or(Error::Key)?
        .decode_as()?;
    let body = enc.data.as_bytes();
    let tail = p.tail.map_or(&[][..], |t| t.as_bytes());
    if p.mac.as_bytes().len() != 4
        || body.is_empty()
        || tail.len() > 7
        || (body.len() + tail.len()) % 8 != 0
    {
        return Err(Error::Key);
    }
    let mut key = Zeroizing::new(<[u8; 32]>::from(Gost94UA::digest(password.as_bytes())));
    for _ in 1..10_000 {
        *key = Gost94UA::digest(*key).into()
    }
    let mut c = cipher(&key)?;
    let mut out = Zeroizing::new([body, tail].concat());
    for block in out.chunks_exact_mut(8) {
        let plain = c.decrypt_block((&*block).try_into().unwrap());
        block.copy_from_slice(&plain);
    }
    c.set_key(&[0; 32]);
    out.truncate(body.len());
    if !bool::from(mac(&key, &out)?.ct_eq(p.mac.as_bytes())) {
        return Err(Error::Key);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;
    #[test]
    fn gost_mac_vector() {
        // UAPKI gost28147_mac_self_test, DKE 11.
        let table=Gost28147::expand_dke(&hex!("4a92d80e6b1c7f53 eb4c6dfa23810759 581da342efc7609b 7da1089fe46cb253 6c715fd84a9e03b2 4ba0721d36859cfe db413f590ae7682c 1fd057a4923e6b8c")).unwrap();
        assert_eq!(
            mac_with_table(
                &hex!("0100000002000000030000000400000005000000060000000700000008000000"),
                &hex!("d1ce841aa50de523b0ab76646f0d1ee8ae02aa0c4e8eafb3"),
                &table
            ),
            hex!("7e4a9667")
        );
    }

    #[test]
    #[ignore = "public third-party fixtures downloaded by tests/interop.sh"]
    fn reference_key6() {
        use sha2::Digest as _;
        let expected = hex!("6db2bc24e792d53e992475887b290ad03751a0fdf87c0d391ad51c863d3fea47");
        let encrypted = std::fs::read(".samples/jkurwa-store-a040.dat").unwrap();
        let key = KeyStore::open(&encrypted, Some("password")).unwrap();
        assert_eq!(key.format, KeyFormat::Key6Pbes2);
        assert_eq!(sha2::Sha256::digest(&*key.key)[..], expected);
        assert!(KeyStore::open(&encrypted, Some("invalid")).is_err());
        let mut legacy = std::fs::read(".samples/jkurwa-key6-40a0.dat").unwrap();
        // This synthetic fixture ships with a placeholder tag. Reject it, then use the known MAC.
        assert!(KeyStore::open(&legacy, Some("password")).is_err());
        legacy[24..28].copy_from_slice(&hex!("a3c6380b"));
        let key = KeyStore::open(&legacy, Some("password")).unwrap();
        assert_eq!(key.format, KeyFormat::Key6Iit);
        assert_eq!(sha2::Sha256::digest(&*key.key)[..], expected);
        assert!(KeyStore::open(&legacy, Some("invalid")).is_err());
    }
}
