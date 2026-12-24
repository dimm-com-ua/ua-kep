//! Password-based, in-memory import. Certificates carried by a container are untrusted.
use crate::{Certificate, DATA, Decode, Error, PureRust, Result};
use der::{
    Encode,
    asn1::{Any, ObjectIdentifier as Oid, OctetStringRef},
};
use p256::pkcs8::DecodePrivateKey;
use pkcs8::PrivateKeyInfo;
use x509_cert::spki::AlgorithmIdentifierOwned as Algorithm;
use zeroize::Zeroizing;

#[cfg(feature = "asice")]
mod cmp;
mod envelope;
mod key6;
pub use envelope::BankIdPacket;
mod pfx;
mod selection;

const PBES2: Oid = Oid::new_unwrap("1.2.840.113549.1.5.13");
const IIT: Oid = Oid::new_unwrap("1.3.6.1.4.1.19398.1.1.1.2");
const MAX_KEY: usize = 64 * 1024;
type Secret = Zeroizing<Vec<u8>>;

/// Container a key was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFormat {
    /// Unencrypted PKCS#8.
    Pkcs8,
    /// Password-protected PKCS#8.
    EncryptedPkcs8,
    /// PFX or P12.
    Pkcs12,
    /// Key-6.dat in the IIT format.
    Key6Iit,
    /// Key-6.dat with Ukrainian PBES2 encryption.
    Key6Pbes2,
}
/// Type of a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// ECDSA P-256.
    P256,
    /// ECDSA P-384.
    P384,
    /// ECDSA P-521.
    P521,
    /// RSA with 2048, 3072 or 4096 bits.
    Rsa,
    /// DSTU 4145-2002.
    Dstu4145,
}

/// Deliberately neither Debug nor Serialize. Only the primary signing key is exposed.
pub struct KeyStore {
    /// Container this key was read from.
    pub format: KeyFormat,
    algorithm: KeyAlgorithm,
    local_id: Option<[u8; 32]>,
    bits: u16,
    key: Secret,
    certificates: Vec<Certificate>,
}

#[derive(der::Sequence)]
struct Encrypted<'a> {
    algorithm: Algorithm,
    data: OctetStringRef<'a>,
}
#[derive(der::Sequence)]
struct Params {
    kdf: Algorithm,
    cipher: Algorithm,
}

impl KeyStore {
    /// Import DER or PEM. Supply None for plaintext PKCS#8 and Some(password) otherwise.
    pub fn open(bytes: &[u8], password: Option<&str>) -> Result<Self> {
        let mut keys = Self::open_all(bytes, password)?;
        if keys.len() != 1 {
            return Err(Error::Key);
        }
        keys.pop().ok_or(Error::Key)
    }

    /// Preserve PKCS#12 bag order. Select the signing key by certificate, never by position alone.
    pub fn open_all(bytes: &[u8], password: Option<&str>) -> Result<Vec<Self>> {
        if bytes.is_empty()
            || bytes.len() > 2 * 1024 * 1024
            || password.is_some_and(|p| p.len() > 1024 || p.contains('\0'))
        {
            return Err(Error::Key);
        }
        let pem;
        let mut encrypted_pem = None;
        let bytes = if bytes.starts_with(b"-----BEGIN ") {
            let (label, doc) =
                der::SecretDocument::from_pem(std::str::from_utf8(bytes).map_err(|_| Error::Key)?)?;
            if !matches!(label, "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY") {
                return Err(Error::Unsupported);
            }
            encrypted_pem = Some(label == "ENCRYPTED PRIVATE KEY");
            pem = doc;
            pem.as_bytes()
        } else {
            bytes
        };
        if let Ok(pfx) = pkcs12::pfx::Pfx::from_der(bytes) {
            if encrypted_pem.is_some() {
                return Err(Error::Key);
            }
            let (keys, certs) = pfx::read(pfx, password.ok_or(Error::Key)?)?;
            return keys
                .into_iter()
                .map(|(key, local_id)| {
                    let mut store = Self::parse(KeyFormat::Pkcs12, key, certs.clone()).map_err(
                        |e| match e {
                            Error::Unsupported => e,
                            _ => Error::KeyEncoding,
                        },
                    )?;
                    store.local_id = local_id;
                    Ok(store)
                })
                .collect();
        }
        if bytes.len() > MAX_KEY {
            return Err(Error::Key);
        }
        if let Ok(enc) = Encrypted::from_der(bytes) {
            if encrypted_pem == Some(false) {
                return Err(Error::Key);
            }
            let password = password.ok_or(Error::Key)?;
            let (format, key) = match enc.algorithm.oid {
                IIT => (KeyFormat::Key6Iit, key6::iit(&enc, password)?),
                PBES2 => decrypt(&enc.algorithm, enc.data.as_bytes(), password)?,
                _ => return Err(Error::Unsupported),
            };
            Self::parse(format, key, vec![])
                .map(|key| vec![key])
                .map_err(|_| Error::Key)
        } else {
            if password.is_some() || encrypted_pem == Some(true) {
                return Err(Error::Key);
            }
            Self::parse(KeyFormat::Pkcs8, Zeroizing::new(bytes.to_vec()), vec![])
                .map(|key| vec![key])
        }
    }

    fn parse(format: KeyFormat, key: Secret, certificates: Vec<Certificate>) -> Result<Self> {
        if key.len() > MAX_KEY {
            return Err(Error::Key);
        }
        let info = PrivateKeyInfo::from_der(&key)?;
        let (algorithm, bits) = match info.algorithm.oid {
            crate::dstu::LE | crate::dstu::WITH_KUPYNA => {
                let params =
                    Any::from_der(&info.algorithm.parameters.ok_or(Error::Key)?.to_der()?)?;
                let size = crate::dstu::validate_scalar(&params, info.private_key)?;
                (
                    KeyAlgorithm::Dstu4145,
                    match size {
                        32 => 257,
                        39 => 307,
                        46 => 367,
                        54 => 431,
                        _ => return Err(Error::Unsupported),
                    },
                )
            }
            crate::pure::EC => match info.algorithm.parameters_oid().map_err(|_| Error::Key)? {
                crate::pure::P384 => {
                    p384::SecretKey::from_pkcs8_der(&key).map_err(|_| Error::Key)?;
                    (KeyAlgorithm::P384, 384)
                }
                crate::pure::P521 => {
                    p521::SecretKey::from_pkcs8_der(&key).map_err(|_| Error::Key)?;
                    (KeyAlgorithm::P521, 521)
                }
                _ => {
                    p256::SecretKey::from_pkcs8_der(&key).map_err(|_| Error::Key)?;
                    (KeyAlgorithm::P256, 256)
                }
            },
            crate::pure::rsa_cms::RSA => {
                let rsa = crate::pure::rsa_cms::private(&key)?;
                (KeyAlgorithm::Rsa, crate::pure::rsa_cms::check_size(&rsa)?)
            }
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            format,
            key,
            algorithm,
            local_id: None,
            bits,
            certificates,
        })
    }
    // IIT may use the generic DSTU OID for both hash profiles. Treat the
    // authenticated localKeyId as a hint only if it matches the actual SPKI bits.
    fn dstu_digest(&self, oid: Oid, public: &[u8]) -> crate::DigestAlgorithm {
        use crate::DigestAlgorithm::{Gost34311, Kupyna256};
        if oid == crate::dstu::WITH_KUPYNA
            || self
                .local_id
                .as_ref()
                .is_some_and(|id| id[..] == Kupyna256.hash(public))
        {
            Kupyna256
        } else {
            Gost34311
        }
    }
    /// Field size in bits.
    pub fn bits(&self) -> u16 {
        self.bits
    }
    /// Type of the private key.
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }
    /// Untrusted certificates found in the container.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }
    /// Bind an ECDSA or RSA key to a supplied certificate or a unique matching certificate in the PFX.
    pub fn signer(&self, cert: Option<&Certificate>) -> Result<PureRust> {
        if self.algorithm == KeyAlgorithm::Dstu4145 {
            return Self::select_signer(
                std::slice::from_ref(self),
                cert.map(std::slice::from_ref).unwrap_or_default(),
                None,
                |_| true,
            );
        }
        if let Some(c) = cert {
            return PureRust::signer(c.clone(), &self.key);
        }
        let mut matches = self
            .certificates
            .iter()
            .filter_map(|c| PureRust::signer(c.clone(), &self.key).ok());
        let signer = matches.next().ok_or(Error::Key)?;
        if matches.next().is_some() {
            return Err(Error::Key);
        }
        Ok(signer)
    }
    /// Bind an explicit signing certificate and digest. Use select_signer for certificate policy.
    #[cfg(feature = "dstu-sign")]
    pub fn dstu_signer(
        &self,
        cert: &Certificate,
        hash: crate::DigestAlgorithm,
    ) -> Result<PureRust> {
        let scalar = self.dstu_scalar(cert)?;
        crate::dstu::Public::parse(&cert.tbs_certificate.subject_public_key_info)?
            .check_signing_key(scalar)?;
        PureRust::dstu_signer(cert.clone(), scalar, hash)
    }
    fn dstu_scalar(&self, cert: &Certificate) -> Result<&[u8]> {
        if self.algorithm != KeyAlgorithm::Dstu4145
            || cert.tbs_certificate.subject_public_key_info.algorithm.oid != crate::dstu::LE
        {
            return Err(Error::Unsupported);
        }
        let info = PrivateKeyInfo::from_der(&self.key)?;
        let params = Any::from_der(&info.algorithm.parameters.ok_or(Error::Key)?.to_der()?)?;
        let (_, size) = crate::dstu::domain(&params)?;
        let pub_params = cert
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .as_ref()
            .ok_or(Error::Key)?;
        if crate::dstu::domain(pub_params)?.1 != size {
            return Err(Error::Key);
        }
        info.private_key.get(..size).ok_or(Error::Key)
    }
}

fn decrypt(algorithm: &Algorithm, data: &[u8], password: &str) -> Result<(KeyFormat, Secret)> {
    if algorithm.oid != PBES2 {
        return Err(Error::Unsupported);
    }
    let params = algorithm.parameters.as_ref().ok_or(Error::Key)?;
    let p: Params = params.decode_as()?;
    if key6::supports(p.cipher.oid) {
        return Ok((KeyFormat::Key6Pbes2, key6::pbes2(p, data, password)?));
    }
    let raw = params.to_der()?;
    let p = pkcs5::pbes2::Parameters::from_der(&raw).map_err(|_| Error::Unsupported)?;
    let pkcs5::pbes2::Kdf::Pbkdf2(kdf) = p.kdf else {
        return Err(Error::Unsupported);
    };
    if !(1..=1_000_000).contains(&kdf.iteration_count) || kdf.salt.len() > 128 {
        return Err(Error::Key);
    }
    let mut out = Zeroizing::new(data.to_vec());
    let len = p
        .decrypt_in_place(password, &mut out)
        .map_err(|_| Error::Key)?
        .len();
    out.truncate(len);
    Ok((KeyFormat::EncryptedPkcs8, out))
}
