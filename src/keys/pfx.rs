use super::*;
use cms::{content_info::ContentInfo, encrypted_data::EncryptedData};
use hmac::{Hmac, Mac};
use pkcs12::{
    kdf::{Pkcs12KeyType, derive_key_utf8},
    pfx::Pfx,
};

#[derive(der::Sequence)]
struct Bag<'a> {
    id: Oid,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    value: der::asn1::AnyRef<'a>,
    attributes: Option<x509_cert::attr::Attributes>,
}
#[derive(der::Sequence)]
struct Cert<'a> {
    id: Oid,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    value: OctetStringRef<'a>,
}
#[derive(der::Sequence)]
struct Pbe<'a> {
    salt: OctetStringRef<'a>,
    iterations: i32,
}

fn open(alg: &Algorithm, ciphertext: &[u8], pass: &str) -> Result<Secret> {
    if alg.oid == PBES2 {
        return Ok(decrypt(alg, ciphertext, pass)?.1);
    }
    if alg.oid != Oid::new_unwrap("1.2.840.113549.1.12.1.3") {
        return Err(Error::Unsupported);
    }
    use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    let p: Pbe = alg.parameters.as_ref().ok_or(Error::Key)?.decode_as()?;
    if !(1..=1_000_000).contains(&p.iterations) || p.salt.as_bytes().len() > 128 {
        return Err(Error::Key);
    }
    let derive = |id, len| {
        derive_key_utf8::<sha1::Sha1>(pass, p.salt.as_bytes(), id, p.iterations, len)
            .map(Zeroizing::new)
    };
    let key = derive(Pkcs12KeyType::EncryptionKey, 24)?;
    let iv = derive(Pkcs12KeyType::Iv, 8)?;
    let mut out = Zeroizing::new(ciphertext.to_vec());
    let len = cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
        .map_err(|_| Error::Key)?
        .decrypt_padded_mut::<Pkcs7>(&mut out)
        .map_err(|_| Error::Key)?
        .len();
    out.truncate(len);
    Ok(out)
}

pub(super) fn read(pfx: Pfx, pass: &str) -> Result<(Vec<Secret>, Vec<Certificate>)> {
    let mac = pfx.mac_data.ok_or(Error::Key)?;
    if pfx.auth_safe.content_type != DATA
        || !(1..=1_000_000).contains(&mac.iterations)
        || mac.mac_salt.as_bytes().len() > 128
    {
        return Err(Error::Key);
    }
    let bytes = pfx
        .auth_safe
        .content
        .decode_as::<OctetStringRef>()?
        .as_bytes();
    macro_rules! check {
        ($digest:ty,$size:expr) => {{
            let key = Zeroizing::new(derive_key_utf8::<$digest>(
                pass,
                mac.mac_salt.as_bytes(),
                Pkcs12KeyType::Mac,
                mac.iterations,
                $size,
            )?);
            let mut h = Hmac::<$digest>::new_from_slice(&key).map_err(|_| Error::Key)?;
            h.update(bytes);
            h.verify_slice(mac.mac.digest.as_bytes())
                .map_err(|_| Error::Key)?;
        }};
    }
    match mac.mac.algorithm.oid.to_string().as_str() {
        "1.2.804.2.1.1.1.1.2.1" => {
            use gost94::{Digest, Gost94UA};
            use hmac13::{KeyInit, Mac as _};
            if mac.iterations > 100_000 {
                return Err(Error::Key);
            }
            // RFC 7292 Appendix B, one 32-byte block for HMAC-GOST 34.311.
            let password = Zeroizing::new(
                pass.encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_be_bytes)
                    .collect::<Vec<_>>(),
            );
            let mut hash = Gost94UA::new();
            hash.update([3; 32]);
            for input in [mac.mac_salt.as_bytes(), password.as_slice()] {
                let mut block = Zeroizing::new([0; 32]);
                let mut data = input.iter().cycle();
                for _ in 0..input.len().div_ceil(32) {
                    for b in block.iter_mut() {
                        *b = *data.next().ok_or(Error::Key)?;
                    }
                    hash.update(&block[..]);
                }
            }
            let mut k = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
            for _ in 1..mac.iterations {
                *k = Gost94UA::digest(&k[..]).into()
            }
            let mut h = hmac13::Hmac::<Gost94UA>::new_from_slice(&k[..]).map_err(|_| Error::Key)?;
            h.update(bytes);
            h.verify_slice(mac.mac.digest.as_bytes())
                .map_err(|_| Error::Key)?;
        }
        "1.3.14.3.2.26" => check!(sha1::Sha1, 20),
        "2.16.840.1.101.3.4.2.1" => check!(sha2::Sha256, 32),
        "2.16.840.1.101.3.4.2.2" => check!(sha2::Sha384, 48),
        "2.16.840.1.101.3.4.2.3" => check!(sha2::Sha512, 64),
        _ => return Err(Error::Unsupported),
    }
    let safes = Vec::<ContentInfo>::from_der(bytes)?;
    if safes.len() > 8 {
        return Err(Error::Unsupported);
    }
    let mut keys = Vec::new();
    let mut certs = vec![];
    for safe in safes {
        let buf = if safe.content_type == DATA {
            Zeroizing::new(
                safe.content
                    .decode_as::<OctetStringRef>()?
                    .as_bytes()
                    .to_vec(),
            )
        } else if safe.content_type == Oid::new_unwrap("1.2.840.113549.1.7.6") {
            let enc = safe.content.decode_as::<EncryptedData>()?.enc_content_info;
            if enc.content_type != DATA {
                return Err(Error::Unsupported);
            }
            open(
                &enc.content_enc_alg,
                enc.encrypted_content.ok_or(Error::Key)?.as_bytes(),
                pass,
            )?
        } else {
            return Err(Error::Unsupported);
        };
        for bag in Vec::<Bag>::from_der(&buf)? {
            match bag.id.to_string().as_str() {
                "1.2.840.113549.1.12.10.1.1" if keys.len() < 8 => {
                    keys.push(Zeroizing::new(bag.value.to_der()?))
                }
                "1.2.840.113549.1.12.10.1.2" if keys.len() < 8 => {
                    let enc: Encrypted = bag.value.decode_as()?;
                    keys.push(open(&enc.algorithm, enc.data.as_bytes(), pass)?);
                }
                "1.2.840.113549.1.12.10.1.3" if certs.len() < 32 => {
                    let cert: Cert = bag.value.decode_as()?;
                    if cert.id != Oid::new_unwrap("1.2.840.113549.1.9.22.1") {
                        return Err(Error::Unsupported);
                    }
                    certs.push(Certificate::from_der(cert.value.as_bytes())?);
                }
                _ => return Err(Error::Unsupported),
            }
        }
    }
    if keys.is_empty() {
        return Err(Error::Key);
    }
    Ok((keys, certs))
}
