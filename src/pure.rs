pub mod external;
pub(crate) mod multiple;
pub(crate) mod rsa_cms;
use super::*;
use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::CmsVersion,
    signed_data::{
        CertificateSet, EncapsulatedContentInfo, SignerIdentifier, SignerInfo, SignerInfos,
    },
};
use der::asn1::{Any, OctetString, SetOfVec};
use p256::{
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
pub use rsa_cms::RsaScheme;
use sha2::{Digest, Sha256};
use x509_cert::{
    attr::{Attribute, Attributes},
    spki::AlgorithmIdentifierOwned,
};

const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const ECDSA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
pub(crate) const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub(crate) const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
pub(crate) const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const ECDSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const CONTENT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

// RFC 5035. SHA-256 is DEFAULT and therefore omitted in DER.
#[derive(der::Sequence)]
struct IssuerSerial {
    issuer: Vec<x509_cert::ext::pkix::name::GeneralName>,
    serial_number: x509_cert::serial_number::SerialNumber,
}
#[derive(der::Sequence)]
struct EssCertIdV2 {
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    issuer_serial: Option<IssuerSerial>,
}
#[derive(der::Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

fn algorithm(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

/// Supported hash functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// GOST 34.311 with the Ukrainian DKE 1 table.
    Gost34311,
    /// DSTU 7564 (Kupyna) with a 256-bit result.
    Kupyna256,
}

impl DigestAlgorithm {
    pub(crate) fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => SHA256,
            Self::Sha384 => SHA384,
            Self::Sha512 => SHA512,
            Self::Gost34311 => dstu::GOST,
            Self::Kupyna256 => dstu::KUPYNA,
        }
    }
    /// Hash data and return the raw digest.
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        use gost94::Digest as _;
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
            Self::Gost34311 => gost94::Gost94UA::digest(data).to_vec(),
            Self::Kupyna256 => kupyna::Kupyna256::digest(data).to_vec(),
        }
    }
}

fn certificate_binding(
    cert: &Certificate,
    with_issuer: bool,
    hash: DigestAlgorithm,
    explicit: bool,
) -> Result<Any> {
    let binding = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: (explicit || hash != DigestAlgorithm::Sha256)
                .then(|| algorithm(hash.oid())),
            issuer_serial: with_issuer.then(|| IssuerSerial {
                issuer: vec![x509_cert::ext::pkix::name::GeneralName::DirectoryName(
                    cert.tbs_certificate.issuer.clone(),
                )],
                serial_number: cert.tbs_certificate.serial_number.clone(),
            }),
            cert_hash: OctetString::new(hash.hash(&cert.to_der()?))?,
        }],
    };
    Ok(Any::encode_from(&binding)?)
}

fn attributes(
    message_digest: &[u8],
    cert: &Certificate,
    hash: DigestAlgorithm,
    content_type: Option<ObjectIdentifier>,
) -> Result<Attributes> {
    let mut attrs = Attributes::new();
    if let Some(oid) = content_type {
        attrs.insert(Attribute {
            oid: CONTENT,
            values: SetOfVec::from_iter([Any::encode_from(&oid)?])?,
        })?;
    }
    for (oid, value) in [
        (
            DIGEST,
            Any::encode_from(&OctetString::new(message_digest)?)?,
        ),
        (
            SIGNING_CERT_V2,
            certificate_binding(cert, true, hash, false)?,
        ),
    ] {
        attrs.insert(Attribute {
            oid,
            values: SetOfVec::from_iter([value])?,
        })?;
    }
    Ok(attrs)
}

enum PrivateKey {
    External(external::ExternalKey),
    P256(SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Rsa(Box<rsa::PrivateKey>, RsaScheme, DigestAlgorithm),
    #[cfg(feature = "dstu-sign")]
    Dstu(zeroize::Zeroizing<Vec<u8>>, DigestAlgorithm),
}

enum PublicKey {
    P256(VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
    Dstu(Box<dstu::Public>),
}

/// Integrity only. The embedded signer certificate is not a trust anchor.
pub struct VerifiedContent {
    /// Exact signed bytes.
    pub content: Vec<u8>,
    /// Signer certificate from the container, not trusted yet.
    pub certificate: Certificate,
    /// Hash function used by the signature.
    pub digest: DigestAlgorithm,
    /// Dotted OID of the CMS signature algorithm.
    pub signature_oid: String,
}

/// Uses an explicitly pinned certificate for both signing and verification.
pub struct PureRust {
    cert: Certificate,
    public: PublicKey,
    key: Option<PrivateKey>,
}

impl PureRust {
    /// Verify against one pinned certificate, without a signing key.
    pub fn verifier(cert: Certificate) -> Result<Self> {
        let public = PublicKey::parse(&cert.tbs_certificate.subject_public_key_info)?;
        Ok(Self {
            cert,
            public,
            key: None,
        })
    }

    /// Unencrypted EC or RSA PKCS#8 DER. RSA defaults to PSS/SHA-256. The caller owns and clears the input buffer.
    pub fn signer(cert: Certificate, pkcs8: &[u8]) -> Result<Self> {
        let mut provider = Self::verifier(cert)?;
        provider.key = Some(match &provider.public {
            PublicKey::P256(p) => {
                let key = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Key)?;
                if key.verifying_key() != p {
                    return Err(Error::Key);
                }
                PrivateKey::P256(key)
            }
            PublicKey::P384(p) => {
                let key = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Key)?;
                if key.verifying_key() != p {
                    return Err(Error::Key);
                }
                PrivateKey::P384(key)
            }
            PublicKey::P521(p) => {
                let key = p521::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Key)?;
                if key.verifying_key() != p {
                    return Err(Error::Key);
                }
                PrivateKey::P521(key)
            }
            PublicKey::Rsa(p) => {
                let key = rsa_cms::private(pkcs8)?;
                if &key.to_public_key() != p {
                    return Err(Error::Key);
                }
                PrivateKey::Rsa(Box::new(key), RsaScheme::Pss, DigestAlgorithm::Sha256)
            }
            PublicKey::Dstu(_) => return Err(Error::Unsupported),
        });
        Ok(provider)
    }

    /// Select RSA padding and SHA-2 explicitly. Never switches on failure.
    pub fn with_rsa_scheme(mut self, scheme: RsaScheme, hash: DigestAlgorithm) -> Result<Self> {
        scheme.identifier(hash)?;
        let Some(PrivateKey::Rsa(_, mode, digest)) = &mut self.key else {
            return Err(Error::Unsupported);
        };
        *mode = scheme;
        *digest = hash;
        Ok(self)
    }

    /// The certificate bound to the provider. This does not establish trust.
    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }

    /// Low-level import of a fixed-width little-endian scalar. For PFX use
    /// KeyStore::select_signer to check validity, key usage and ambiguity.
    /// Key correspondence is checked on signing.
    #[cfg(feature = "dstu-sign")]
    pub fn dstu_signer(cert: Certificate, scalar: &[u8], hash: DigestAlgorithm) -> Result<Self> {
        use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
        let t = &cert.tbs_certificate;
        if t.get::<BasicConstraints>()?.is_some_and(|(_, bc)| bc.ca)
            || t.get::<KeyUsage>()?.is_some_and(|(_, k)| {
                k.key_cert_sign() || !(k.digital_signature() || k.non_repudiation())
            })
        {
            return Err(Error::SigningUsage);
        }
        let mut provider = Self::verifier(cert)?;
        if !matches!(provider.public, PublicKey::Dstu(_))
            || !matches!(
                hash,
                DigestAlgorithm::Gost34311 | DigestAlgorithm::Kupyna256
            )
        {
            return Err(Error::Unsupported);
        }
        if !matches!(scalar.len(), 32 | 39 | 46 | 54) {
            return Err(Error::Key);
        }
        provider.key = Some(PrivateKey::Dstu(
            zeroize::Zeroizing::new(scalar.to_vec()),
            hash,
        ));
        Ok(provider)
    }

    fn sid(&self) -> SignerIdentifier {
        let tbs = &self.cert.tbs_certificate;
        SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer.clone(),
            serial_number: tbs.serial_number.clone(),
        })
    }
}

const PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.52");

#[derive(der::Sequence)]
struct AlgorithmProtection {
    digest: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT")]
    signature: AlgorithmIdentifierOwned,
}

#[derive(Clone, Copy)]
enum CmsProfile {
    Basic,
    #[cfg_attr(not(feature = "asice"), allow(dead_code))]
    Manifest,
    #[cfg(feature = "asice")]
    Timed,
}

impl PureRust {
    /// Create a detached CAdES-T signature with a signed clock reading and
    /// a validated RFC 3161 signature timestamp. No fallback to a basic CMS.
    #[cfg(feature = "asice")]
    pub fn sign_detached_t(
        &self,
        data: &[u8],
        store: &crate::asice::trust::TrustStore,
        transport: &dyn crate::asice::trust::Transport,
    ) -> Result<Vec<u8>> {
        let cms = self.sign_cms(data, CmsProfile::Timed, false)?;
        store.timestamp_detached(data, &cms, transport)
    }

    fn sign_info(&self, data: &[u8], profile: CmsProfile, counter: bool) -> Result<SignerInfo> {
        let key = self.key.as_ref().ok_or(Error::NoKey)?;
        let hash = match key {
            PrivateKey::External(k) => k.algorithm.digest(),
            PrivateKey::P256(_) => DigestAlgorithm::Sha256,
            PrivateKey::P384(_) => DigestAlgorithm::Sha384,
            PrivateKey::P521(_) => DigestAlgorithm::Sha512,
            PrivateKey::Rsa(_, _, hash) => *hash,
            #[cfg(feature = "dstu-sign")]
            PrivateKey::Dstu(_, hash) => *hash,
        };
        let mut attrs = attributes(
            &hash.hash(data),
            &self.cert,
            hash,
            (!counter).then_some(DATA),
        )?;
        let signature_algorithm = match key {
            PrivateKey::External(k) => k.algorithm.identifier()?,
            PrivateKey::P256(_) => algorithm(ECDSA),
            PrivateKey::P384(_) => algorithm(ECDSA384),
            PrivateKey::P521(_) => algorithm(ECDSA512),
            PrivateKey::Rsa(_, scheme, _) => scheme.identifier(hash)?,
            #[cfg(feature = "dstu-sign")]
            PrivateKey::Dstu(_, _) => algorithm(if hash == DigestAlgorithm::Gost34311 {
                dstu::LE
            } else {
                dstu::WITH_KUPYNA
            }),
        };
        if !matches!(profile, CmsProfile::Basic) {
            let now = der::asn1::UtcTime::from_system_time(std::time::SystemTime::now())?;
            attrs.insert(Attribute {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5"),
                values: SetOfVec::from_iter([Any::encode_from(&now)?])?,
            })?;
        }
        if matches!(profile, CmsProfile::Manifest) {
            let protection = AlgorithmProtection {
                digest: algorithm(hash.oid()),
                signature: signature_algorithm.clone(),
            };
            for (oid, value) in [
                (
                    ObjectIdentifier::new_unwrap("0.4.0.1733.2.1"),
                    Any::encode_from(&der::asn1::Utf8StringRef::new("text/xml")?)?,
                ),
                (PROTECTION, Any::encode_from(&protection)?),
            ] {
                attrs.insert(Attribute {
                    oid,
                    values: SetOfVec::from_iter([value])?,
                })?;
            }
        }
        let bytes = attrs.to_der()?;
        let signature = match key {
            PrivateKey::External(k) => k.sign_checked(&self.public, &bytes, false)?,
            PrivateKey::P256(key) => {
                let sig: Signature = key.try_sign(&bytes).map_err(|_| Error::Key)?;
                sig.to_der().as_bytes().to_vec()
            }
            PrivateKey::P384(key) => {
                let sig: p384::ecdsa::Signature = key.try_sign(&bytes).map_err(|_| Error::Key)?;
                sig.to_der().as_bytes().to_vec()
            }
            PrivateKey::P521(key) => {
                let sig: p521::ecdsa::Signature = key.try_sign(&bytes).map_err(|_| Error::Key)?;
                sig.to_der().as_bytes().to_vec()
            }
            PrivateKey::Rsa(key, scheme, _) => scheme.sign(key, hash, &bytes)?,
            #[cfg(feature = "dstu-sign")]
            PrivateKey::Dstu(scalar, _) => {
                let PublicKey::Dstu(public) = &self.public else {
                    return Err(Error::Key);
                };
                public.sign(scalar, &hash.hash(&bytes))?
            }
        };
        let signer = SignerInfo {
            version: CmsVersion::V1,
            sid: self.sid(),
            digest_alg: algorithm(hash.oid()),
            signed_attrs: Some(attrs),
            signature_algorithm,
            signature: OctetString::new(signature)?,
            unsigned_attrs: None,
        };
        Ok(signer)
    }
    fn sign_cms(&self, data: &[u8], profile: CmsProfile, attached: bool) -> Result<Vec<u8>> {
        let signer = self.sign_info(data, profile, false)?;
        let signed = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::from_iter([signer.digest_alg.clone()])?,
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: DATA,
                econtent: if attached {
                    Some(Any::encode_from(&OctetString::new(data)?)?)
                } else {
                    None
                },
            },
            certificates: Some(CertificateSet(SetOfVec::from_iter([
                CertificateChoices::Certificate(self.cert.clone()),
            ])?)),
            crls: None,
            signer_infos: SignerInfos(SetOfVec::from_iter([signer])?),
        };
        Ok(ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&signed)?,
        }
        .to_der()?)
    }
}

impl Provider for PureRust {
    fn sign_detached(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.sign_cms(data, CmsProfile::Basic, false)
    }
    #[cfg(feature = "asice")]
    fn sign_manifest(&self, xml: &[u8]) -> Result<Vec<u8>> {
        self.sign_cms(xml, CmsProfile::Manifest, false)
    }
    fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(data, &inspect(signature)?).map(|_| ())
    }
}

impl PureRust {
    /// Verify with an explicitly pinned certificate and return the signed bytes.
    pub fn verify_attached(&self, signature: &[u8]) -> Result<Vec<u8>> {
        let signed = parse_cms(signature)?;
        let content: OctetString = signed
            .encap_content_info
            .econtent
            .as_ref()
            .ok_or(Error::Unsupported)?
            .decode_as()?;
        self.verify(content.as_bytes(), &signed)?;
        Ok(content.into_bytes())
    }

    /// Select the embedded certificate by issuer and serial. This verifies
    /// integrity only. Require an external trust decision before using its identity.
    pub fn verify_embedded(signature: &[u8], detached: Option<&[u8]>) -> Result<VerifiedContent> {
        Self::verify_signed(parse_cms(signature)?, detached)
    }

    pub(crate) fn verify_signed(
        signed: SignedData,
        detached: Option<&[u8]>,
    ) -> Result<VerifiedContent> {
        if signed.signer_infos.0.len() != 1 {
            return Err(Error::Unsupported);
        }
        let data = match (&signed.encap_content_info.econtent, detached) {
            (Some(value), None) => value.decode_as::<OctetString>()?.into_bytes(),
            (None, Some(data)) => data.to_vec(),
            _ => return Err(Error::Unsupported),
        };
        let signer = signed.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        let cert = Self::find_certificate(&signed, signer)?;
        let verifier = Self::verifier(cert.clone())?;
        let digest = verifier.verify(&data, &signed)?;
        Ok(VerifiedContent {
            content: data,
            certificate: verifier.cert,
            signature_oid: signer.signature_algorithm.oid.to_string(),
            digest,
        })
    }

    fn find_certificate<'a>(
        signed: &'a SignedData,
        signer: &SignerInfo,
    ) -> Result<&'a Certificate> {
        let SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
            return Err(Error::Unsupported);
        };
        let mut certs = signed
            .certificates
            .as_ref()
            .ok_or(Error::Key)?
            .0
            .iter()
            .filter_map(|choice| match choice {
                CertificateChoices::Certificate(c)
                    if c.tbs_certificate.issuer == id.issuer
                        && c.tbs_certificate.serial_number == id.serial_number =>
                {
                    Some(c)
                }
                _ => None,
            });
        let cert = certs.next().ok_or(Error::Key)?;
        if certs.next().is_some() {
            return Err(Error::Key);
        }
        Ok(cert)
    }
    fn verify(&self, data: &[u8], signed: &SignedData) -> Result<DigestAlgorithm> {
        let signer = signed.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        if signed.digest_algorithms.len() != 1 || multiple::has_counters(signer) {
            return Err(Error::Unsupported);
        }
        self.verify_info(data, signed, signer, false, None)
    }
    /// Verify a detached CMS against a digest obtained independently of the signature.
    pub fn verify_detached_hash(
        &self,
        algorithm: DigestAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        if digest.len() != algorithm.hash(&[]).len() {
            return Err(Error::InvalidSignature);
        }
        let signed = inspect(signature)?;
        let signer = signed.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        if signed.digest_algorithms.len() != 1 || multiple::has_counters(signer) {
            return Err(Error::Unsupported);
        }
        self.verify_info(digest, &signed, signer, false, Some(algorithm))
            .map(|_| ())
    }
    fn verify_info(
        &self,
        data: &[u8],
        signed: &SignedData,
        signer: &SignerInfo,
        counter: bool,
        prehashed: Option<DigestAlgorithm>,
    ) -> Result<DigestAlgorithm> {
        let hash = match (&self.public, signer.signature_algorithm.oid) {
            (PublicKey::P256(_), ECDSA) => DigestAlgorithm::Sha256,
            (PublicKey::P384(_), ECDSA384) => DigestAlgorithm::Sha384,
            (PublicKey::P521(_), ECDSA512) => DigestAlgorithm::Sha512,
            (PublicKey::Rsa(_), _) => rsa_cms::digest(signer)?,
            (PublicKey::Dstu(_), dstu::LE) => DigestAlgorithm::Gost34311,
            (PublicKey::Dstu(_), dstu::WITH_KUPYNA) => DigestAlgorithm::Kupyna256,
            _ => return Err(Error::Unsupported),
        };
        // RFC 5754 section 2: accept absent or NULL SHA-2 digest parameters.
        let valid_digest = |a: &AlgorithmIdentifierOwned| {
            a.oid == hash.oid()
                && a.parameters.as_ref().is_none_or(|p| {
                    matches!(
                        hash,
                        DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512
                    ) && p.is_null()
                })
        };
        if !matches!(
            signed.version,
            CmsVersion::V1 | CmsVersion::V3 | CmsVersion::V5
        ) || signer.version != CmsVersion::V1
            || (!counter && !signed.digest_algorithms.iter().any(valid_digest))
            || !valid_digest(&signer.digest_alg)
            || (!matches!(self.public, PublicKey::Rsa(_))
                && signer.signature_algorithm.parameters.is_some())
        {
            return Err(Error::Unsupported);
        }
        if signer.sid != self.sid() {
            return Err(Error::InvalidSignature);
        }
        let attrs = signer.signed_attrs.as_ref().ok_or(Error::Unsupported)?;
        if attrs
            .iter()
            .any(|a| a.oid == multiple::COUNTER || counter && a.oid == CONTENT)
        {
            return Err(Error::InvalidSignature);
        }
        let mut protected = attrs.iter().filter(|attr| attr.oid == PROTECTION);
        if let Some(attr) = protected.next() {
            let expected = AlgorithmProtection {
                digest: signer.digest_alg.clone(),
                signature: signer.signature_algorithm.clone(),
            };
            if protected.next().is_some()
                || attr.values.len() != 1
                || attr.values.get(0) != Some(&Any::encode_from(&expected)?)
            {
                return Err(Error::InvalidSignature);
            }
        }
        let digest = match prehashed {
            None => hash.hash(data),
            Some(a) if a == hash => data.to_vec(),
            _ => return Err(Error::InvalidSignature),
        };
        for expected in attributes(
            &digest,
            &self.cert,
            hash,
            (!counter).then_some(signed.encap_content_info.econtent_type),
        )?
        .iter()
        {
            let mut matching = attrs.iter().filter(|a| a.oid == expected.oid);
            let actual = matching.next().ok_or(Error::InvalidSignature)?;
            if matching.next().is_some() || actual.values.len() != 1 {
                return Err(Error::InvalidSignature);
            }
            if actual == expected {
                continue;
            }
            // RFC 5035 also permits omitting issuerSerial. The certificate hash
            // and the SignerInfo issuer/serial must still match the pinned cert.
            if actual.oid != SIGNING_CERT_V2
                || (actual.values.get(0)
                    != Some(&certificate_binding(&self.cert, false, hash, false)?)
                    && actual.values.get(0)
                        != Some(&certificate_binding(&self.cert, true, hash, true)?)
                    && actual.values.get(0)
                        != Some(&certificate_binding(&self.cert, false, hash, true)?))
            {
                return Err(Error::InvalidSignature);
            }
        }
        let bytes = attrs.to_der()?;
        let sig = signer.signature.as_bytes();
        self.public.verify_bytes(
            hash,
            signer.signature_algorithm.oid == rsa_cms::PSS,
            &bytes,
            sig,
        )?;
        Ok(hash)
    }
}

impl PublicKey {
    fn parse(spki: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> Result<Self> {
        let public = if spki.algorithm.oid == dstu::LE {
            PublicKey::Dstu(Box::new(dstu::Public::parse(spki)?))
        } else if spki.algorithm.oid == rsa_cms::RSA {
            let key =
                rsa::PublicKey::from_public_key_der(&spki.to_der()?).map_err(|_| Error::Key)?;
            rsa_cms::check_size(&key)?;
            PublicKey::Rsa(key)
        } else if spki.algorithm.oid == EC
            && spki.algorithm.parameters == Some(Any::encode_from(&P384)?)
        {
            PublicKey::P384(
                p384::ecdsa::VerifyingKey::from_public_key_der(&spki.to_der()?)
                    .map_err(|_| Error::Key)?,
            )
        } else if spki.algorithm.oid == EC
            && spki.algorithm.parameters == Some(Any::encode_from(&P521)?)
        {
            PublicKey::P521(
                p521::ecdsa::VerifyingKey::from_public_key_der(&spki.to_der()?)
                    .map_err(|_| Error::Key)?,
            )
        } else {
            PublicKey::P256(
                VerifyingKey::from_public_key_der(&spki.to_der()?)
                    .map_err(|_| Error::Unsupported)?,
            )
        };
        Ok(public)
    }
    fn verify_bytes(
        &self,
        hash: DigestAlgorithm,
        pss: bool,
        bytes: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        match self {
            PublicKey::P256(key) => {
                let signature = Signature::from_der(sig).map_err(|_| Error::InvalidSignature)?;
                key.verify(bytes, &signature)
                    .map_err(|_| Error::InvalidSignature)?;
            }
            PublicKey::P384(key) => {
                let signature =
                    p384::ecdsa::Signature::from_der(sig).map_err(|_| Error::InvalidSignature)?;
                key.verify(bytes, &signature)
                    .map_err(|_| Error::InvalidSignature)?;
            }
            PublicKey::P521(key) => {
                let signature =
                    p521::ecdsa::Signature::from_der(sig).map_err(|_| Error::InvalidSignature)?;
                key.verify(bytes, &signature)
                    .map_err(|_| Error::InvalidSignature)?;
            }
            PublicKey::Rsa(key) => rsa_cms::verify_bytes(key, pss, hash, bytes, sig)?,
            PublicKey::Dstu(key) => key.verify(&hash.hash(bytes), sig)?,
        }
        Ok(())
    }
}
#[cfg(feature = "asice")]
pub(crate) fn verify_pki(
    spki: &x509_cert::spki::SubjectPublicKeyInfoOwned,
    hash: DigestAlgorithm,
    pss: bool,
    msg: &[u8],
    signature: &[u8],
) -> Result<()> {
    let public = PublicKey::parse(spki)?;
    if let PublicKey::Dstu(_) = public {
        let value = OctetString::from_der(signature)?;
        public.verify_bytes(hash, false, msg, value.as_bytes())
    } else {
        public.verify_bytes(hash, pss, msg, signature)
    }
}

#[cfg(feature = "xades")]
pub mod xades;
