//! External signing. Construct the signed attributes locally and check the returned signature.
use super::*;

/// Algorithm requested from an external signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// ECDSA P-256 with SHA-256.
    EcdsaP256,
    /// ECDSA P-384 with SHA-384.
    EcdsaP384,
    /// ECDSA P-521 with SHA-512.
    EcdsaP521,
    /// RSA PKCS#1 v1.5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSA-PSS with SHA-256 and a 32-byte salt.
    RsaPssSha256,
    /// DSTU 4145 with GOST 34.311.
    DstuGost34311,
    /// DSTU 4145 with Kupyna-256.
    DstuKupyna256,
}

impl SigningAlgorithm {
    /// Hash function applied before the external call.
    pub fn digest(self) -> DigestAlgorithm {
        match self {
            Self::EcdsaP256 | Self::RsaPkcs1Sha256 | Self::RsaPssSha256 => DigestAlgorithm::Sha256,
            Self::EcdsaP384 => DigestAlgorithm::Sha384,
            Self::EcdsaP521 => DigestAlgorithm::Sha512,
            Self::DstuGost34311 => DigestAlgorithm::Gost34311,
            Self::DstuKupyna256 => DigestAlgorithm::Kupyna256,
        }
    }
    pub(crate) fn identifier(self) -> Result<AlgorithmIdentifierOwned> {
        Ok(match self {
            Self::EcdsaP256 => algorithm(ECDSA),
            Self::EcdsaP384 => algorithm(ECDSA384),
            Self::EcdsaP521 => algorithm(ECDSA512),
            Self::RsaPkcs1Sha256 => RsaScheme::Pkcs1v15.identifier(self.digest())?,
            Self::RsaPssSha256 => RsaScheme::Pss.identifier(self.digest())?,
            Self::DstuGost34311 => algorithm(dstu::LE),
            Self::DstuKupyna256 => algorithm(dstu::WITH_KUPYNA),
        })
    }
}

/// Sign a precomputed digest exactly once. Return fixed-width big-endian r || s
/// for ECDSA, little-endian r || s for DSTU and the full signature for RSA.
/// PSS uses SHA-256, MGF1-SHA256 and a 32-byte salt.
pub trait DigestSigner: Send + Sync {
    /// Sign `digest` as is. Do not hash it again.
    fn sign_digest(&self, algorithm: SigningAlgorithm, digest: &[u8]) -> Result<Vec<u8>>;
}

pub(super) struct ExternalKey {
    pub(super) algorithm: SigningAlgorithm,
    signer: Box<dyn DigestSigner>,
}

impl PureRust {
    /// Bind the external operation to a caller-selected certificate and algorithm.
    /// Every returned signature is verified before use. No local key fallback.
    pub fn external_signer(
        cert: Certificate,
        algorithm: SigningAlgorithm,
        signer: impl DigestSigner + 'static,
    ) -> Result<Self> {
        use SigningAlgorithm::*;
        let mut provider = Self::verifier(cert)?;
        if !matches!(
            (&provider.public, algorithm),
            (PublicKey::P256(_), EcdsaP256)
                | (PublicKey::P384(_), EcdsaP384)
                | (PublicKey::P521(_), EcdsaP521)
                | (PublicKey::Rsa(_), RsaPkcs1Sha256 | RsaPssSha256)
                | (PublicKey::Dstu(_), DstuGost34311 | DstuKupyna256)
        ) {
            return Err(Error::Key);
        }
        provider.key = Some(PrivateKey::External(ExternalKey {
            algorithm,
            signer: Box::new(signer),
        }));
        Ok(provider)
    }
}

impl ExternalKey {
    pub(super) fn sign_checked(
        &self,
        public: &PublicKey,
        bytes: &[u8],
        xml: bool,
    ) -> Result<Vec<u8>> {
        let hash = self.algorithm.digest();
        let raw = self.signer.sign_digest(self.algorithm, &hash.hash(bytes))?;
        let der = match self.algorithm {
            SigningAlgorithm::EcdsaP256 => Signature::from_slice(&raw)
                .map_err(|_| Error::InvalidSignature)?
                .to_der()
                .as_bytes()
                .to_vec(),
            SigningAlgorithm::EcdsaP384 => p384::ecdsa::Signature::from_slice(&raw)
                .map_err(|_| Error::InvalidSignature)?
                .to_der()
                .as_bytes()
                .to_vec(),
            SigningAlgorithm::EcdsaP521 => p521::ecdsa::Signature::from_slice(&raw)
                .map_err(|_| Error::InvalidSignature)?
                .to_der()
                .as_bytes()
                .to_vec(),
            _ => {
                if raw.len() > 1024 {
                    return Err(Error::InvalidSignature);
                }
                public.verify_bytes(
                    hash,
                    self.algorithm == SigningAlgorithm::RsaPssSha256,
                    bytes,
                    &raw,
                )?;
                return Ok(raw);
            }
        };
        public.verify_bytes(hash, false, bytes, &der)?;
        Ok(if xml { raw } else { der })
    }
}
