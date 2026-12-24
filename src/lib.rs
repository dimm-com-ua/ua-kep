//! Sign and verify Ukrainian electronic documents: CMS / CAdES, ASiC-E/S, PDF and XML
//! with DSTU 4145, ECDSA and RSA keys.
//!
//! | Task | Start here |
//! | --- | --- |
//! | Open Key-6.dat, PFX or PKCS#8 | `keys::KeyStore` |
//! | Sign a file, get a detached `.p7s` | [`Provider::sign_detached`] |
//! | Check a file of any supported format | `VerificationReport::auto_with_policy` |
//! | Configure trusted roots | `asice::trust::TrustStore` |
//! | Work with archives | `asice::Package` |
//! | Sign a PDF, alone or with other parties | `pades::sign`, `pades::sign_additional` |
//! | Use a token, HSM or remote service | `pkcs11`, `remote`, `DigestSigner` |
//! | Receive documents from Diia or BankID | `diia`, `keys::KeyStore::open_bankid` |
//!
//! ```
//! # #[cfg(feature="pure-rust")]
//! # {
//! use ua_kep::{VerificationReport, Status};
//! let report = VerificationReport::auto(b"unknown", None);
//! assert_ne!(report.integrity, Status::Valid);
//! assert!(!report.is_trusted());
//! # }
//! ```
//!
//! An integrity check proves that the bytes match a key. A trust decision needs
//! your own trust anchors. Neither establishes legal authority.
//!
//! The [guide](https://github.com/dimm-com-ua/ua-kep/blob/main/docs/guide.md) lists the
//! exact profiles and limits. The
//! [examples](https://github.com/dimm-com-ua/ua-kep/tree/main/examples) are complete programs.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use cms::{content_info::ContentInfo, signed_data::SignedData};
pub use der::{Decode, DecodePem};
use der::{Encode, asn1::ObjectIdentifier};
pub use x509_cert::Certificate;

#[cfg(feature = "asice")]
pub mod asice;
#[cfg(feature = "pure-rust")]
mod dstu;
#[cfg(feature = "pure-rust")]
mod pure;
#[cfg(feature = "pure-rust")]
pub use pure::multiple::{SignatureCheck, SignatureSet};
#[cfg(feature = "pure-rust")]
pub use pure::{DigestAlgorithm, PureRust, RsaScheme, VerifiedContent};
#[cfg(feature = "iit")]
#[allow(unsafe_code)]
pub mod iit;

/// Reason an operation was refused. Messages contain no document or key data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A token, HSM or signing service failed.
    #[error("external signing provider failed")]
    ExternalProvider,
    /// Login or signature authorization was refused.
    #[error("external signing authorization failed")]
    Authorization,
    /// No token or key matched, or more than one did.
    #[error("expected exactly one matching token or key")]
    KeySelection,
    /// The container holds no certificate and none was supplied.
    #[error("a signer certificate is required")]
    MissingCertificate,
    /// None of the certificates matches a key and may sign.
    #[error("no matching signing certificate")]
    NoSigningCertificate,
    /// The matching certificate starts in the future.
    #[error("the signing certificate is not valid yet")]
    NotYetValid,
    /// The matching certificate has expired.
    #[error("the signing certificate has expired")]
    ExpiredCertificate,
    /// The certificate is meant for another purpose, such as encryption.
    #[error("the certificate cannot be used for document signing")]
    SigningUsage,
    /// Uniform failure for encrypted packets, without details by design.
    #[cfg(feature = "keys")]
    #[error("invalid encrypted packet, key or signature")]
    InvalidPacket,
    /// Authenticated evidence shows revocation at the validation time.
    #[cfg(feature = "asice")]
    #[error("certificate reported revoked")]
    Revoked,
    /// A trust policy check failed.
    #[cfg(feature = "asice")]
    #[error("trust validation: {0}")]
    Trust(&'static str),
    /// The certificate path was rejected.
    #[cfg(feature = "asice")]
    #[error("certificate path: {0}")]
    Path(#[from] webpki::Error),
    /// The archive is malformed or outside the supported profile.
    #[cfg(feature = "asice")]
    #[error("invalid or unsupported ASiC-E package: {0}")]
    Package(&'static str),
    /// ZIP structure error.
    #[cfg(any(feature = "asice", feature = "multi-sharing"))]
    #[error("ZIP: {0}")]
    Zip(#[from] zip::result::ZipError),
    /// File or stream error.
    #[cfg(any(feature = "asice", feature = "multi-sharing"))]
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// ASN.1 decoding error.
    #[error("invalid ASN.1: {0}")]
    Der(#[from] der::Error),
    /// The input uses a profile or algorithm that this library does not support.
    #[error("unsupported signature profile or algorithm")]
    Unsupported,
    /// Wrong password or a damaged PFX container.
    #[cfg(feature = "keys")]
    #[error("PKCS#12 integrity check failed")]
    ContainerIntegrity,
    /// The container is authentic, but its protected key cannot be opened.
    #[cfg(feature = "keys")]
    #[error("cannot open a protected key bag in authenticated PKCS#12")]
    ProtectedKeyBag,
    /// The container is authentic, but its key cannot be decoded.
    #[cfg(feature = "keys")]
    #[error("cannot decode the private key in authenticated PKCS#12")]
    KeyEncoding,
    /// The key is invalid or does not match the certificate.
    #[error("invalid private key or certificate mismatch")]
    Key,
    /// This provider can only verify.
    #[error("no signing key loaded")]
    NoKey,
    /// The document, signature or signed attributes were changed.
    #[error("signature or signed attributes do not match")]
    InvalidSignature,
    /// Another IIT SDK session is active.
    #[cfg(feature = "iit")]
    #[error("IIT SDK session already in use or poisoned")]
    IitBusy,
    /// The IIT bridge library could not be loaded.
    #[cfg(feature = "iit")]
    #[error("IIT bridge unavailable: {0}")]
    Bridge(#[from] libloading::Error),
    /// Error code returned by the IIT SDK.
    #[cfg(feature = "iit")]
    #[error("IIT operation failed with code {0}")]
    Iit(std::ffi::c_ulong),
}

/// Result with the library [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// A provider never switches implementations after a failed operation.
pub trait Provider {
    /// Create a detached DER CMS signature over the exact bytes.
    fn sign_detached(&self, data: &[u8]) -> Result<Vec<u8>>;
    /// Providers may include a signed XML MIME type for ASiC-E.
    #[cfg(feature = "asice")]
    fn sign_manifest(&self, xml: &[u8]) -> Result<Vec<u8>> {
        self.sign_detached(xml)
    }
    /// Success means integrity only. Check trust, identity and qualification separately.
    fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Result<()>;
}

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");

/// Parse a single-signer detached DER or Base64 container. All fields are untrusted.
pub fn inspect(signature: &[u8]) -> Result<SignedData> {
    let signed = parse_cms(signature)?;
    if signed.encap_content_info.econtent.is_some() {
        return Err(Error::Unsupported);
    }
    Ok(signed)
}

fn parse_cms(signature: &[u8]) -> Result<SignedData> {
    let signed = parse_signed_data(signature)?;
    if signed.signer_infos.0.len() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(signed)
}
fn parse_signed_data(signature: &[u8]) -> Result<SignedData> {
    parse_signed_der(&cms_bytes(signature)?)
}

const MAX_CMS_INPUT: usize = 68 * 1024 * 1024;

fn cms_bytes(signature: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    use base64::Engine;
    if signature.len() > MAX_CMS_INPUT {
        return Err(Error::Unsupported);
    }
    if signature.starts_with(b"-----BEGIN ") {
        let (label, data) = der::pem::decode_vec(signature).map_err(|_| Error::Unsupported)?;
        if !matches!(label, "CMS" | "PKCS7") {
            return Err(Error::Unsupported);
        }
        return Ok(data.into());
    }
    let decoded;
    if signature.first() == Some(&0x30) {
        Ok(signature.into())
    } else {
        let encoded: Vec<_> = signature
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| Error::Unsupported)?;
        Ok(decoded.into())
    }
}
fn parse_signed_der(der: &[u8]) -> Result<SignedData> {
    let container = ContentInfo::from_der(der)?;
    if container.content_type != SIGNED_DATA {
        return Err(Error::Unsupported);
    }
    let signed: SignedData = container.content.decode_as()?;
    if signed.encap_content_info.econtent_type != DATA
        || signed.signer_infos.0.is_empty()
        || signed.to_der()? != container.content.to_der()?
    {
        return Err(Error::Unsupported);
    }
    Ok(signed)
}

#[cfg(feature = "keys")]
pub mod diia;
#[cfg(feature = "keys")]
pub mod keys;
#[cfg(feature = "pure-rust")]
pub mod report;
#[cfg(feature = "asice")]
pub use report::VerificationPolicy;
#[cfg(feature = "pure-rust")]
pub use report::{
    Format, Issue, Policy, Qualification, REPORT_SCHEMA_VERSION, Status, VerificationReport,
};

#[cfg(any(feature = "asice", feature = "multi-sharing"))]
fn checked_zip(bytes: &[u8], limit: usize) -> Result<zip::ZipArchive<std::io::Cursor<&[u8]>>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    if archive.len() > limit
        || archive.has_duplicate_names()
        || archive.has_overlapping_entries()?
    {
        return Err(Error::Unsupported);
    }
    archive.validate_header_consistency()?;
    Ok(archive)
}

#[cfg(feature = "pades")]
pub mod pades;
#[cfg(feature = "xades")]
pub use pure::xades;

#[cfg(feature = "pure-rust")]
pub use pure::external::{DigestSigner, SigningAlgorithm};
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
#[cfg(feature = "remote")]
pub mod remote;

// Compile the code blocks of the documentation files as tests.
#[cfg(all(
    doctest,
    feature = "online",
    feature = "multi-sharing",
    feature = "pades",
    feature = "xades",
    feature = "pkcs11",
    feature = "remote"
))]
mod documentation {
    #[doc = include_str!("../README.md")]
    struct Readme;
    #[doc = include_str!("../README.uk.md")]
    struct ReadmeUk;
    #[doc = include_str!("../docs/guide.md")]
    struct Guide;
}
