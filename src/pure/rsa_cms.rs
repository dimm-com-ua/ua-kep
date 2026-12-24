//! RSA profiles allowed for CMS. Accept only SHA-2 with matching MGF1 and digest-length PSS salt.
use super::*;
use pkcs1::RsaPssParams;
use rsa::{
    Pkcs1v15Sign, PrivateKey as RsaPrivateKey, Pss, PublicKey as RsaPublicKey,
    pkcs8::DecodePrivateKey as _, traits::PublicKeyParts,
};
use sha2::{Sha384, Sha512};

pub(crate) const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(super) const PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const RSA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");

/// RSA signature padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RsaScheme {
    /// PKCS#1 v1.5, for recipients that require it.
    Pkcs1v15,
    /// PSS with MGF1 and a digest-length salt, the default.
    Pss,
}

pub(crate) fn private(bytes: &[u8]) -> Result<RsaPrivateKey> {
    if bytes.len() > 8192 {
        return Err(Error::Key);
    }
    let key = RsaPrivateKey::from_pkcs8_der(bytes).map_err(|_| Error::Key)?;
    check_size(&key)?;
    key.validate().map_err(|_| Error::Key)?;
    Ok(key)
}
pub(crate) fn check_size(key: &impl PublicKeyParts) -> Result<u16> {
    match key.n().bit_width() {
        n @ (2048 | 3072 | 4096) => Ok(n as u16),
        _ => Err(Error::Unsupported),
    }
}

impl DigestAlgorithm {
    fn rsa_oid(self) -> Result<ObjectIdentifier> {
        match self {
            Self::Sha256 => Ok(RSA256),
            Self::Sha384 => Ok(RSA384),
            Self::Sha512 => Ok(RSA512),
            _ => Err(Error::Unsupported),
        }
    }
    fn pss_params(self) -> Result<RsaPssParams<'static>> {
        match self {
            Self::Sha256 => Ok(RsaPssParams::new::<Sha256>(32)),
            Self::Sha384 => Ok(RsaPssParams::new::<Sha384>(48)),
            Self::Sha512 => Ok(RsaPssParams::new::<Sha512>(64)),
            _ => Err(Error::Unsupported),
        }
    }
}

// The CMS codec uses DER 0.7. Only the RSA operation needs the newer Digest trait.
macro_rules! with_padding {
    ($hash:expr, $scheme:expr, |$padding:ident| $operation:expr) => {{
        macro_rules! apply {
            ($digest:ty) => {
                match $scheme {
                    RsaScheme::Pss => {
                        let $padding = Pss::<$digest>::new_blinded();
                        $operation
                    }
                    RsaScheme::Pkcs1v15 => {
                        let $padding = Pkcs1v15Sign::new::<$digest>();
                        $operation
                    }
                }
            };
        }
        match $hash {
            DigestAlgorithm::Sha256 => apply!(rsa::sha2::Sha256),
            DigestAlgorithm::Sha384 => apply!(rsa::sha2::Sha384),
            DigestAlgorithm::Sha512 => apply!(rsa::sha2::Sha512),
            _ => return Err(Error::Unsupported),
        }
    }};
}

impl RsaScheme {
    pub(super) fn identifier(self, hash: DigestAlgorithm) -> Result<AlgorithmIdentifierOwned> {
        let (oid, parameters) = match self {
            Self::Pkcs1v15 => (hash.rsa_oid()?, Some(Any::null())),
            Self::Pss => (PSS, Some(Any::encode_from(&hash.pss_params()?)?)),
        };
        Ok(AlgorithmIdentifierOwned { oid, parameters })
    }
    pub(super) fn sign(
        self,
        key: &RsaPrivateKey,
        hash: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let digest = hash.hash(data);
        let mut rng = rand::rng();
        with_padding!(hash, self, |padding| key
            .sign_with_rng(&mut rng, padding, &digest))
        .map_err(|_| Error::Key)
    }
}
pub(super) fn digest(signer: &SignerInfo) -> Result<DigestAlgorithm> {
    let alg = &signer.signature_algorithm;
    let hash = match signer.digest_alg.oid {
        SHA256 => DigestAlgorithm::Sha256,
        SHA384 => DigestAlgorithm::Sha384,
        SHA512 => DigestAlgorithm::Sha512,
        _ => return Err(Error::Unsupported),
    };
    if alg.oid == PSS {
        let params: RsaPssParams = alg
            .parameters
            .as_ref()
            .ok_or(Error::Unsupported)?
            .decode_as()?;
        let expected = hash.pss_params()?;
        let mgf = params.mask_gen.parameters.ok_or(Error::Unsupported)?;
        if params.hash.oid != hash.oid()
            || mgf.oid != hash.oid()
            || params.mask_gen.oid != expected.mask_gen.oid
            || params.hash.parameters.is_some_and(|v| !v.is_null())
            || mgf.parameters.is_some_and(|v| !v.is_null())
            || params.salt_len != expected.salt_len
            || params.trailer_field != expected.trailer_field
        {
            return Err(Error::Unsupported);
        }
    } else if (alg.oid != RSA && alg.oid != hash.rsa_oid()?)
        || alg.parameters.as_ref().is_some_and(|p| !p.is_null())
    {
        return Err(Error::Unsupported);
    }
    Ok(hash)
}
pub(super) fn verify_bytes(
    key: &RsaPublicKey,
    pss: bool,
    hash: DigestAlgorithm,
    data: &[u8],
    sig: &[u8],
) -> Result<()> {
    if sig.len() != key.size() {
        return Err(Error::InvalidSignature);
    }
    let digest = hash.hash(data);
    let scheme = if pss {
        RsaScheme::Pss
    } else {
        RsaScheme::Pkcs1v15
    };
    with_padding!(hash, scheme, |padding| key.verify(padding, &digest, sig))
        .map_err(|_| Error::InvalidSignature)
}
