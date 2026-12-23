//! Ukrainian electronic signatures and offline verification.
//!
//! [Provider] signs detached CMS and verifies it against a configured key.
//! With the default features, use `VerificationReport::auto` for format
//! detection and integrity checks. Use `auto_with_policy` and your own
//! trust anchors when you need a trust decision. Neither grants legal authority.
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
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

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

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("external signing provider failed")]
    ExternalProvider,
    #[error("external signing authorization failed")]
    Authorization,
    #[error("expected exactly one matching token or key")]
    KeySelection,
    #[error("a signer certificate is required")]
    MissingCertificate,
    #[error("no matching signing certificate")]
    NoSigningCertificate,
    #[error("the signing certificate is not valid yet")]
    NotYetValid,
    #[error("the signing certificate has expired")]
    ExpiredCertificate,
    #[error("the certificate cannot be used for document signing")]
    SigningUsage,
    #[cfg(feature = "keys")]
    #[error("invalid encrypted packet, key or signature")]
    InvalidPacket,
    #[cfg(feature = "asice")]
    #[error("certificate reported revoked")]
    Revoked,
    #[cfg(feature = "asice")]
    #[error("trust validation: {0}")]
    Trust(&'static str),
    #[cfg(feature = "asice")]
    #[error("certificate path: {0}")]
    Path(#[from] webpki::Error),
    #[cfg(feature = "asice")]
    #[error("invalid or unsupported ASiC-E package: {0}")]
    Package(&'static str),
    #[cfg(any(feature = "asice", feature = "multi-sharing"))]
    #[error("ZIP: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[cfg(any(feature = "asice", feature = "multi-sharing"))]
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid ASN.1: {0}")]
    Der(#[from] der::Error),
    #[error("unsupported signature profile or algorithm")]
    Unsupported,
    #[cfg(feature = "keys")]
    #[error("PKCS#12 integrity check failed")]
    ContainerIntegrity,
    #[cfg(feature = "keys")]
    #[error("cannot open a protected key bag in authenticated PKCS#12")]
    ProtectedKeyBag,
    #[cfg(feature = "keys")]
    #[error("cannot decode the private key in authenticated PKCS#12")]
    KeyEncoding,
    #[error("invalid private key or certificate mismatch")]
    Key,
    #[error("no signing key loaded")]
    NoKey,
    #[error("signature or signed attributes do not match")]
    InvalidSignature,
    #[cfg(feature = "iit")]
    #[error("IIT SDK session already in use or poisoned")]
    IitBusy,
    #[cfg(feature = "iit")]
    #[error("IIT bridge unavailable: {0}")]
    Bridge(#[from] libloading::Error),
    #[cfg(feature = "iit")]
    #[error("IIT operation failed with code {0}")]
    Iit(std::ffi::c_ulong),
}

pub type Result<T> = std::result::Result<T, Error>;

/// A provider never switches implementations after a failed operation.
pub trait Provider {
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
