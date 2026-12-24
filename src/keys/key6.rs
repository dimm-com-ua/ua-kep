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

pub(super) const KALYNA_CBC: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.1.3.5.2");
const KUPYNA_MAC: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.2.2.4");

pub(super) fn kupyna_mac(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use tc_macs::{KeyRef, Mac, MacInit};
    let mut mac = tc_dstu_macs::Dstu7564Mac::new(256);
    mac.init(&KeyRef::new(key)).map_err(|_| Error::Key)?;
    mac.update(data).map_err(|_| Error::Key)?;
    let mut out = Zeroizing::new([0; 32]);
    mac.do_final(&mut out[..]).map_err(|_| Error::Key)?;
    Ok(out)
}

pub(super) fn kalyna(params: Params, bytes: &[u8], password: &str) -> Result<Secret> {
    use ua_cryptography_dstu7624::{BlockSize, Cbc};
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
        || kdf.prf.oid != KUPYNA_MAC
        || kdf.length.is_some_and(|n| n != 32)
        || !(1..=100_000).contains(&kdf.rounds)
        || !(8..=128).contains(&kdf.salt.as_bytes().len())
        || mode.iv.as_bytes().len() != 32
        || mode.dke.is_some()
        || bytes.is_empty()
        || !bytes.len().is_multiple_of(32)
    {
        return Err(Error::Unsupported);
    }
    // Only called for a MAC-authenticated PFX. PBKDF2 uses the supplied UTF-8
    // password directly as its PRF key, or the IIT fixed-width KMAC input.
    let mut fixed = Zeroizing::new([0; 32]);
    let n = password.len().min(32);
    fixed[..n].copy_from_slice(&password.as_bytes()[..n]);
    let raw = password.as_bytes();
    let variable = (!raw.is_empty() && raw.len() != 32).then_some(raw);
    for input in std::iter::once(&fixed[..]).chain(variable) {
        let key = kalyna_key(&kdf, input)?;
        let cipher = Cbc::new(BlockSize::Bits256, &key[..]).map_err(|_| Error::Key)?;
        let mut plain = Zeroizing::new(
            cipher
                .decrypt(mode.iv.as_bytes(), bytes)
                .map_err(|_| Error::Key)?,
        );
        if let Some(len) = unpadded_key(&plain) {
            plain.truncate(len);
            return Ok(plain);
        }
    }
    Err(Error::Key)
}

fn kalyna_key(kdf: &Kdf<'_>, pass: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = kdf.salt.as_bytes().to_vec();
    seed.extend_from_slice(&1u32.to_be_bytes());
    let mut u = kupyna_mac(pass, &seed)?;
    let mut key = u.clone();
    for _ in 1..kdf.rounds {
        u = kupyna_mac(pass, &u[..])?;
        for (x, y) in key.iter_mut().zip(u.iter()) {
            *x ^= *y;
        }
    }
    Ok(key)
}

// Require one complete DER sequence (parsed as PrivateKeyInfo by KeyStore) and a
// valid PKCS#7 or byte-aligned DSTU 7624 B.2 padding suffix.
fn unpadded_key(plain: &[u8]) -> Option<usize> {
    let block = plain.last_chunk::<32>()?;
    let pad = match block[31] {
        n @ 1..=32 if block[32 - n as usize..].iter().all(|&v| v == n) => n as usize,
        0 | 0x80 => {
            let end = block.iter().rposition(|&v| v != 0)?;
            if block[end] != 0x80 {
                return None;
            }
            32 - end
        }
        _ => return None,
    };
    let len = plain.len() - pad;
    use der::Tagged;
    let seq = der::asn1::AnyRef::from_der(&plain[..len]).ok()?;
    if seq.tag() != der::Tag::Sequence || seq.value().is_empty() {
        return None;
    }
    Some(len)
}

#[cfg(test)]
#[test]
fn kalyna_variable_kmac_password() {
    use ua_cryptography_dstu7624::{BlockSize, Cbc};
    let salt = OctetStringRef::new(&[1; 32]).unwrap();
    let iv = OctetStringRef::new(&[2; 32]).unwrap();
    let kdf = Kdf {
        salt,
        rounds: 1000,
        length: None,
        prf: Algorithm {
            oid: KUPYNA_MAC,
            parameters: None,
        },
    };
    let params = Params {
        kdf: Algorithm {
            oid: Oid::new_unwrap("1.2.840.113549.1.5.12"),
            parameters: Some(Any::encode_from(&kdf).unwrap()),
        },
        cipher: Algorithm {
            oid: KALYNA_CBC,
            parameters: Some(Any::encode_from(&Mode { iv, dke: None }).unwrap()),
        },
    };
    let key = kalyna_key(&kdf, b"example").unwrap();
    let original = PrivateKeyInfo::new(
        pkcs8::AlgorithmIdentifierRef {
            oid: crate::dstu::LE,
            parameters: None,
        },
        &[1; 32],
    )
    .to_der()
    .unwrap();
    let mut padded = original.clone();
    padded.push(0x80);
    padded.resize(padded.len().next_multiple_of(32), 0);
    let encrypted = Cbc::new(BlockSize::Bits256, &key[..])
        .unwrap()
        .encrypt(iv.as_bytes(), &padded)
        .unwrap();
    assert_eq!(
        &kalyna(params, &encrypted, "example").unwrap()[..],
        original
    );
}

#[cfg(test)]
#[test]
fn kalyna_checked_padding() {
    let key = PrivateKeyInfo::new(
        pkcs8::AlgorithmIdentifierRef {
            oid: crate::dstu::LE,
            parameters: None,
        },
        &[1; 32],
    )
    .to_der()
    .unwrap();
    for marker in [false, true] {
        let mut padded = key.clone();
        let n = 32 - key.len() % 32;
        padded.resize(key.len() + n, if marker { 0 } else { n as u8 });
        if marker {
            padded[key.len()] = 0x80;
        }
        assert_eq!(unpadded_key(&padded), Some(key.len()));
        padded[key.len()] = 0;
        assert_eq!(unpadded_key(&padded), None);
    }
    assert_eq!(unpadded_key(&[32; 32]), None);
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
        || !(body.len() + tail.len()).is_multiple_of(8)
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
