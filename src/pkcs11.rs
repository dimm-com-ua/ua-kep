//! PKCS#11 signing through an application-initialized cryptoki context.
//! Only load trusted vendor modules. Keep the context initialized while signers exist.
use crate::{Certificate, DigestSigner, Error, PureRust, Result, SigningAlgorithm as Alg};
pub use cryptoki;
use cryptoki::{
    context::Pkcs11,
    mechanism::{
        Mechanism, MechanismType,
        rsa::{PkcsMgfType, PkcsPssParams},
    },
    object::{Attribute, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::AuthPin,
};
use std::sync::Mutex;

struct TokenKey {
    session: Mutex<Session>,
    handle: ObjectHandle,
}

/// Open one read-only user session selected by exact token label and optional serial.
/// The caller owns the PIN. A failed login is never retried.
pub fn login(
    module: &Pkcs11,
    label: &str,
    serial: Option<&str>,
    pin: &AuthPin,
    id: &[u8],
    certificate: Certificate,
    algorithm: Alg,
) -> Result<PureRust> {
    if label.trim().is_empty() || serial.is_some_and(|s| s.trim().is_empty()) || id.is_empty() {
        return Err(Error::KeySelection);
    }
    key_type(algorithm)?;
    let mut selected = None;
    for slot in module
        .get_slots_with_token()
        .map_err(|_| Error::ExternalProvider)?
    {
        let info = module
            .get_token_info(slot)
            .map_err(|_| Error::ExternalProvider)?;
        if info.label() == label
            && serial.is_none_or(|s| s == info.serial_number())
            && selected.replace(slot).is_some()
        {
            return Err(Error::KeySelection);
        }
    }
    let session = module
        .open_ro_session(selected.ok_or(Error::KeySelection)?)
        .map_err(|_| Error::ExternalProvider)?;
    session
        .login(UserType::User, Some(pin))
        .map_err(|_| Error::Authorization)?;
    from_session(session, id, certificate, algorithm)
}

fn key_type(algorithm: Alg) -> Result<KeyType> {
    match algorithm {
        Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 => Ok(KeyType::EC),
        Alg::RsaPkcs1Sha256 | Alg::RsaPssSha256 => Ok(KeyType::RSA),
        _ => Err(Error::Unsupported),
    }
}

/// Take ownership of an already authenticated session. The key ID is binary CKA_ID.
pub fn from_session(
    session: Session,
    id: &[u8],
    certificate: Certificate,
    algorithm: Alg,
) -> Result<PureRust> {
    if id.is_empty() {
        return Err(Error::KeySelection);
    }
    let keys = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Token(true),
            Attribute::KeyType(key_type(algorithm)?),
            Attribute::Sign(true),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|_| Error::ExternalProvider)?;
    let [handle] = keys.as_slice() else {
        return Err(Error::KeySelection);
    };
    PureRust::external_signer(
        certificate,
        algorithm,
        TokenKey {
            handle: *handle,
            session: Mutex::new(session),
        },
    )
}

impl DigestSigner for TokenKey {
    fn sign_digest(&self, algorithm: Alg, digest: &[u8]) -> Result<Vec<u8>> {
        let mut info = Vec::new();
        let (mechanism, input) = match algorithm {
            Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 => (Mechanism::Ecdsa, digest),
            Alg::RsaPssSha256 => (
                Mechanism::RsaPkcsPss(PkcsPssParams {
                    hash_alg: MechanismType::SHA256,
                    mgf: PkcsMgfType::MGF1_SHA256,
                    s_len: 32.into(),
                }),
                digest,
            ),
            Alg::RsaPkcs1Sha256 => {
                // RFC 8017 §9.2 DigestInfo with SHA-256 and NULL parameters.
                info.extend_from_slice(&hex_literal::hex!(
                    "3031300d060960864801650304020105000420"
                ));
                info.extend_from_slice(digest);
                (Mechanism::RsaPkcs, info.as_slice())
            }
            _ => return Err(Error::Unsupported),
        };
        self.session
            .lock()
            .map_err(|_| Error::ExternalProvider)?
            .sign(&mechanism, self.handle, input)
            .map_err(|_| Error::ExternalProvider)
    }
}
