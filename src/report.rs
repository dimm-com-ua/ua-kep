//! Offline verification. Valid means the selected integrity and trust checks passed.
//! It never grants a legal qualification or authority to act for an organization.
use crate::{Certificate, DigestAlgorithm, Encode, Error, PureRust, VerifiedContent};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Major version of the serialized verification report.
pub const REPORT_SCHEMA_VERSION: u16 = 1;

/// Outcome of one check.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The check passed.
    Valid,
    /// The check failed conclusively.
    Invalid,
    /// The check was not made or there is not enough evidence.
    Indeterminate,
}
/// Outcome of the technical qualified profile check.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Qualification {
    /// The check was not reached.
    NotEvaluated,
    /// No trusted list is configured.
    NoList,
    /// A configured list has expired.
    StaleList,
    /// The issuer had no granted service at the relevant time.
    NoListedIssuer,
    /// More than one service matches.
    AmbiguousService,
    /// The certificate lacks the required qualified statements.
    InsufficientStatements,
    /// All technical conditions are met. This is not a legal conclusion.
    QualifiedProfile,
}
/// Detected container format.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Format {
    /// CMS signature with the document inside.
    AttachedCms,
    /// CMS signature stored separately from the document.
    DetachedCms,
    /// ASiC-E archive.
    AsicE,
    /// ASiC-S archive.
    AsicS,
    /// Signed PDF.
    Pades,
    /// XML signature.
    Xades,
    /// Not a recognized container.
    Unknown,
}
/// Reason a report is not fully valid.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Issue {
    /// Only integrity was checked because no trust store was given.
    MissingTrustStore,
    /// Trust was not checked for this format or policy.
    TrustNotEvaluated,
    /// The profile or algorithm is not supported.
    Unsupported,
    /// The signature does not match.
    InvalidSignature,
    /// The input cannot be parsed.
    Malformed,
    /// Chain, timestamp or status evidence is missing or rejected.
    TrustNotEstablished,
    /// The certificate was revoked at the validation time.
    Revoked,
    /// A size limit was exceeded.
    InputTooLarge,
    /// A detached signature needs the original document.
    MissingOriginal,
    /// The supplied original differs from the signed document.
    DocumentMismatch,
    /// One original was supplied for several documents.
    AmbiguousOriginal,
    /// This format does not take a separate original.
    UnexpectedOriginal,
}

/// Signer certificate details. Contains personal data.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct SignerReport {
    /// Subject name of the certificate.
    pub subject: String,
    /// Issuer name of the certificate.
    pub issuer: String,
    /// Serial number in hexadecimal.
    pub serial_hex: String,
    /// SHA-256 of the DER certificate.
    pub fingerprint_sha256: String,
    /// Start of certificate validity.
    pub not_before: String,
    /// End of certificate validity.
    pub not_after: String,
    /// Hash function of the signature.
    pub digest: DigestAlgorithm,
    /// Dotted OID of the signature algorithm.
    pub signature_oid: String,
}
/// Result for one signature of a multi-signature container.
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct SignatureResult {
    /// SHA-256 of the signature value.
    pub signature_sha256: String,
    /// Identifier of the countersigned signature, if any.
    pub parent_sha256: Option<String>,
    /// SHA-256 of the signer certificate.
    pub certificate_sha256: String,
    /// Integrity of this signature.
    pub integrity: Status,
}
/// One signed document.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct DocumentReport {
    /// File name, for archives only.
    pub name: Option<String>,
    /// Size in bytes.
    pub size: usize,
    /// SHA-256 of the document.
    pub sha256: String,
}
/// Checks that were requested.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Policy {
    /// Integrity only.
    Integrity,
    /// LT evidence of a detached signature.
    DetachedTrust,
    /// LT evidence of an attached signature.
    AttachedTrust,
    /// Timestamp, chain and revocation evidence.
    Lt,
    /// The supported X-Long Type 1 profile.
    Xl,
    /// LT evidence plus archive timestamps.
    Lta,
}

/// Separate integrity, trust and qualification results for one input.
#[derive(Clone, Serialize)]
#[non_exhaustive]
#[must_use = "check integrity and trust before relying on the document"]
pub struct VerificationReport {
    /// Equals [`REPORT_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// Which checks were requested, regardless of whether they passed.
    pub policy: Policy,
    /// Detected container format.
    pub format: Format,
    /// Overall outcome under the requested policy.
    pub status: Status,
    /// Whether the signature matches the document.
    pub integrity: Status,
    /// Whether the signer is trusted under the requested policy.
    pub trust: Status,
    /// Whether the qualified profile check passed.
    pub qualification: Status,
    /// Details of the qualified profile check.
    pub qualification_reason: Qualification,
    /// Signer certificates.
    pub signers: Vec<SignerReport>,
    /// Individual results for multi-signature input.
    pub signature_results: Vec<SignatureResult>,
    /// Signed documents.
    pub documents: Vec<DocumentReport>,
    /// Reasons the report is not fully valid.
    pub issues: Vec<Issue>,
    /// Trusted timestamp in Unix seconds.
    pub timestamp_unix: Option<u64>,
    /// Archive timestamps in Unix seconds.
    pub archive_times: Vec<u64>,
    /// Signer chain fingerprints, leaf first.
    pub chain_sha256: Vec<String>,
    /// Timestamp authority chain fingerprints, leaf first.
    pub tsa_chain_sha256: Vec<String>,
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("infallible String write")
    }
    s
}
fn fingerprint(cert: &Certificate) -> crate::Result<String> {
    Ok(hex(&Sha256::digest(cert.to_der()?)))
}
const MAX_INPUT: usize = crate::MAX_CMS_INPUT;
impl Format {
    /// Identify the container only. This does not verify signatures or trust.
    pub fn detect(input: &[u8]) -> Self {
        Self::classify(input)
            .map(|(f, _)| f)
            .unwrap_or(Self::Unknown)
    }
    fn classify(input: &[u8]) -> crate::Result<(Self, std::borrow::Cow<'_, [u8]>)> {
        #[cfg(feature = "asice")]
        if input.starts_with(b"PK\x03\x04") {
            return Ok((
                if crate::asice::Package::detect(input)? {
                    Self::AsicS
                } else {
                    Self::AsicE
                },
                input.into(),
            ));
        }
        if input.len() > MAX_INPUT {
            return Err(Error::Unsupported);
        }
        #[cfg(feature = "pades")]
        if input.starts_with(b"%PDF-")
            && input
                .windows(b"/ETSI.CAdES.detached".len())
                .any(|w| w == b"/ETSI.CAdES.detached")
        {
            return Ok((Self::Pades, input.into()));
        }
        #[cfg(feature = "xades")]
        if crate::xades::recognizes(input) {
            return Ok((Self::Xades, input.into()));
        }
        let der = crate::cms_bytes(input)?;
        let attached =
            crate::parse_signed_der(&der).map(|s| s.encap_content_info.econtent.is_some());
        #[cfg(feature = "asice")]
        let attached = attached.or_else(|_| crate::asice::cms_attached(&der));
        Ok((
            if attached? {
                Self::AttachedCms
            } else {
                Self::DetachedCms
            },
            der,
        ))
    }
}

impl VerificationReport {
    /// True only for a successful trust policy with valid integrity.
    /// Does not imply qualification, signer authorization or a fresh online check.
    pub fn is_trusted(&self) -> bool {
        self.policy != Policy::Integrity
            && self.status == Status::Valid
            && self.integrity == Status::Valid
            && self.trust == Status::Valid
    }
    fn empty(format: Format) -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            policy: Policy::Integrity,
            format,
            status: Status::Indeterminate,
            integrity: Status::Indeterminate,
            trust: Status::Indeterminate,
            qualification: Status::Indeterminate,
            qualification_reason: Qualification::NotEvaluated,
            signers: vec![],
            signature_results: vec![],
            documents: vec![],
            issues: vec![],
            timestamp_unix: None,
            archive_times: vec![],
            chain_sha256: vec![],
            tsa_chain_sha256: vec![],
        }
    }
    fn fail(mut self, error: Error) -> Self {
        let issue = match error {
            Error::InvalidSignature => {
                self.integrity = Status::Invalid;
                self.status = Status::Invalid;
                Issue::InvalidSignature
            }
            Error::Unsupported | Error::Key => Issue::Unsupported,
            _ => Issue::Malformed,
        };
        self.issues.push(issue);
        self
    }
    fn record(
        &mut self,
        checked: &VerifiedContent,
        name: Option<&str>,
        data: &[u8],
    ) -> crate::Result<()> {
        self.record_signer(&checked.certificate, checked.digest, &checked.signature_oid)?;
        self.record_document(name, data);
        self.integrity = Status::Valid;
        Ok(())
    }
    fn record_signer(
        &mut self,
        cert: &Certificate,
        digest: DigestAlgorithm,
        oid: &str,
    ) -> crate::Result<()> {
        let tbs = &cert.tbs_certificate;
        self.signers.push(SignerReport {
            subject: tbs.subject.to_string(),
            issuer: tbs.issuer.to_string(),
            serial_hex: hex(tbs.serial_number.as_bytes()),
            fingerprint_sha256: fingerprint(cert)?,
            not_before: tbs.validity.not_before.to_string(),
            not_after: tbs.validity.not_after.to_string(),
            digest,
            signature_oid: oid.into(),
        });
        Ok(())
    }
    fn record_document(&mut self, name: Option<&str>, data: &[u8]) {
        self.documents.push(DocumentReport {
            name: name.map(str::to_owned),
            size: data.len(),
            sha256: hex(&Sha256::digest(data)),
        });
    }
    fn multiple(&mut self, set: crate::SignatureSet) -> crate::Result<()> {
        self.record_document(None, &set.content);
        self.integrity = Status::Valid;
        for entry in set.signatures {
            let integrity = match entry.digest {
                Ok(hash) => {
                    self.record_signer(&entry.certificate, hash, &entry.signature_oid)?;
                    Status::Valid
                }
                Err(Error::InvalidSignature) => {
                    self.integrity = Status::Invalid;
                    self.status = Status::Invalid;
                    self.issues.push(Issue::InvalidSignature);
                    Status::Invalid
                }
                Err(_) => {
                    if self.integrity == Status::Valid {
                        self.integrity = Status::Indeterminate;
                    }
                    self.issues.push(Issue::Unsupported);
                    Status::Indeterminate
                }
            };
            self.signature_results.push(SignatureResult {
                signature_sha256: hex(&entry.id),
                parent_sha256: entry.parent.map(|id| hex(&id)),
                certificate_sha256: fingerprint(&entry.certificate)?,
                integrity,
            });
        }
        self.issues.push(Issue::TrustNotEvaluated);
        Ok(())
    }
    /// For a detached signature always pass Some(original), even for an empty file.
    pub fn cms(signature: &[u8], original: Option<&[u8]>) -> Self {
        let mut report = Self::empty(if original.is_some() {
            Format::DetachedCms
        } else {
            Format::AttachedCms
        });
        if signature.len() > MAX_INPUT || original.is_some_and(|o| o.len() > 64 * 1024 * 1024) {
            report.issues.push(Issue::InputTooLarge);
            return report;
        }
        let verified = PureRust::verify_embedded(signature, original);
        if matches!(verified, Err(Error::Unsupported))
            && let Ok(set) = PureRust::check_signatures(signature, original)
            && set.signatures.len() > 1
        {
            if let Err(e) = report.multiple(set) {
                return report.fail(e);
            }
            return report;
        }
        #[cfg(feature = "asice")]
        let verified = match (verified, original) {
            (Err(Error::Der(_) | Error::Unsupported), Some(doc))
                if signature.len() <= 4 * 1024 * 1024 && signature.first() == Some(&0x30) =>
            {
                crate::asice::verify_detached(doc, signature)
            }
            (Err(Error::Der(_) | Error::Unsupported), None) if signature.first() == Some(&0x30) => {
                crate::asice::verify_attached(signature).map(|v| v.0)
            }
            (v, _) => v,
        };
        match verified.and_then(|v| report.record(&v, None, &v.content)) {
            Ok(()) => report.issues.push(if cfg!(feature = "asice") {
                Issue::MissingTrustStore
            } else {
                Issue::TrustNotEvaluated
            }),
            Err(e) => return report.fail(e),
        }
        report
    }
    #[cfg(feature = "asice")]
    fn trust(mut self, result: crate::Result<crate::asice::trust::Validation>) -> Self {
        self.issues.clear();
        let validation = result.and_then(|v| {
            self.chain_sha256 = v
                .signer_path
                .iter()
                .map(fingerprint)
                .collect::<crate::Result<_>>()?;
            self.tsa_chain_sha256 = v
                .tsa_path
                .iter()
                .map(fingerprint)
                .collect::<crate::Result<_>>()?;
            self.timestamp_unix = Some(v.timestamp_unix);
            self.archive_times = v.archive_times;
            self.qualification_reason = v.qualification;
            if v.qualification == Qualification::QualifiedProfile {
                self.qualification = Status::Valid;
            }
            Ok(())
        });
        match validation {
            Ok(()) => {
                self.status = Status::Valid;
                self.trust = Status::Valid
            }
            Err(Error::Revoked) => {
                self.status = Status::Invalid;
                self.trust = Status::Invalid;
                self.issues.push(Issue::Revoked);
            }
            Err(Error::Unsupported) => self.issues.push(Issue::Unsupported),
            Err(_) => self.issues.push(Issue::TrustNotEstablished),
        }
        self
    }
    /// Check an attached DER signature including trust.
    #[cfg(feature = "asice")]
    pub fn attached(signature: &[u8], store: &crate::asice::trust::TrustStore) -> Self {
        let mut report = Self::cms(signature, None);
        report.policy = Policy::AttachedTrust;
        if report.integrity != Status::Valid {
            return report;
        }
        report.trust(store.validate_attached(signature, &[]))
    }
    /// Check a detached DER signature including trust.
    #[cfg(feature = "asice")]
    pub fn detached(
        document: &[u8],
        signature: &[u8],
        store: &crate::asice::trust::TrustStore,
    ) -> Self {
        let mut report = Self::cms(signature, Some(document));
        report.policy = Policy::DetachedTrust;
        if report.integrity != Status::Valid {
            return report;
        }
        report.trust(store.validate_detached(document, signature, &[]))
    }
    /// Check a signature with archive timestamps.
    #[cfg(feature = "asice")]
    pub fn lta(
        signature: &[u8],
        original: Option<&[u8]>,
        store: &crate::asice::trust::TrustStore,
        statuses: &[crate::asice::trust::ArchiveStatus],
    ) -> Self {
        let mut r = Self::cms(signature, original);
        r.policy = Policy::Lta;
        if r.integrity != Status::Valid {
            return r;
        }
        r.trust(store.validate_lta(signature, original, statuses))
    }
    /// Detect the format and check integrity. For detached CMS supply the exact original.
    pub fn auto(input: &[u8], original: Option<&[u8]>) -> Self {
        #[cfg(feature = "asice")]
        {
            Self::auto_with_policy(input, original, AsicPolicy::Integrity)
        }
        #[cfg(not(feature = "asice"))]
        {
            Self::auto_inner(input, original)
        }
    }

    /// Detect the format and apply the selected policy. It never falls back to a weaker one.
    #[cfg(feature = "asice")]
    pub fn auto_with_policy(
        input: &[u8],
        original: Option<&[u8]>,
        policy: VerificationPolicy<'_>,
    ) -> Self {
        Self::auto_inner(input, original, policy)
    }

    fn auto_inner(
        input: &[u8],
        original: Option<&[u8]>,
        #[cfg(feature = "asice")] policy: AsicPolicy<'_>,
    ) -> Self {
        let mut report = Self::empty(Format::Unknown);
        #[cfg(feature = "asice")]
        {
            report.policy = policy.kind();
        }
        if input.len() > MAX_INPUT + 128 * 1024
            || (!input.starts_with(b"PK\x03\x04") && input.len() > MAX_INPUT)
            || original.is_some_and(|o| o.len() > 64 * 1024 * 1024)
        {
            report.issues.push(Issue::InputTooLarge);
            return report;
        }
        let (format, bytes) = match Format::classify(input) {
            Ok(v) => v,
            Err(e) => return report.fail(e),
        };
        report.format = format;
        #[cfg(any(feature = "pades", feature = "xades"))]
        if matches!(format, Format::Pades | Format::Xades) {
            #[cfg(all(feature = "asice", feature = "pades"))]
            if format == Format::Pades
                && let AsicPolicy::Lt(store) = &policy
            {
                if original.is_some() {
                    report.issues.push(Issue::UnexpectedOriginal);
                    return report;
                }
                let checked = match crate::pades::long_term::checked(input) {
                    Ok(v) => v,
                    Err(e) => return report.fail(e),
                };
                if let Err(e) = report.record(&checked.verified, None, input) {
                    return report.fail(e);
                }
                return report.trust(checked.validate_lt(store));
            }
            if report.policy != Policy::Integrity {
                return report.fail(Error::Unsupported);
            }
            let result = match format {
                #[cfg(feature = "pades")]
                Format::Pades => {
                    if original.is_some() {
                        report.issues.push(Issue::UnexpectedOriginal);
                        return report;
                    }
                    crate::pades::verify(input)
                }
                #[cfg(feature = "xades")]
                Format::Xades => crate::xades::verify(input),
                _ => return report.fail(Error::Unsupported),
            };
            let checked = match result {
                Ok(v) => v,
                Err(e) => return report.fail(e),
            };
            let document = if format == Format::Pades {
                input
            } else {
                &checked.content
            };
            if let Err(e) = report.record(&checked, None, document) {
                return report.fail(e);
            }
            if report.matches_original(original) {
                report.issues.push(Issue::TrustNotEvaluated)
            }
            return report;
        }
        #[cfg(feature = "asice")]
        if matches!(format, Format::AsicE | Format::AsicS) {
            return report.archive(&bytes, original, policy, false);
        }
        let detached = if format == Format::DetachedCms {
            if original.is_none() {
                report.issues.push(Issue::MissingOriginal);
                return report;
            }
            original
        } else {
            None
        };
        #[cfg(feature = "asice")]
        if matches!(policy, AsicPolicy::Xl(_)) {
            return report.fail(Error::Unsupported);
        }
        let mut checked = Self::cms(&bytes, detached);
        checked.policy = report.policy;
        if checked.integrity != Status::Valid {
            return checked;
        }
        if format == Format::AttachedCms && !checked.matches_original(original) {
            return checked;
        }
        #[cfg(feature = "asice")]
        return match policy {
            AsicPolicy::Integrity => checked,
            AsicPolicy::Lt(store) => checked.trust(match detached {
                Some(d) => store.validate_detached(d, &bytes, &[]),
                None => store.validate_attached(&bytes, &[]),
            }),
            AsicPolicy::Lta(store, statuses) => {
                checked.trust(store.validate_lta(&bytes, detached, statuses))
            }
            AsicPolicy::Xl(_) => checked.fail(Error::Unsupported),
        };
        #[cfg(not(feature = "asice"))]
        checked
    }

    fn matches_original(&mut self, original: Option<&[u8]>) -> bool {
        let Some(data) = original else { return true };
        let [doc] = self.documents.as_slice() else {
            self.integrity = Status::Indeterminate;
            self.issues = vec![Issue::AmbiguousOriginal];
            return false;
        };
        if data.len() != doc.size || hex(&Sha256::digest(data)) != doc.sha256 {
            self.status = Status::Invalid;
            self.integrity = Status::Invalid;
            self.issues = vec![Issue::DocumentMismatch];
            return false;
        }
        true
    }

    /// Explicit ASiC-E verification, including multi-document manifests.
    #[cfg(feature = "asice")]
    pub fn asice(bytes: &[u8], policy: AsicPolicy<'_>) -> Self {
        let mut report = Self::empty(Format::AsicE);
        report.policy = policy.kind();
        report.archive(bytes, None, policy, true)
    }
    #[cfg(feature = "asice")]
    fn archive(
        mut self,
        bytes: &[u8],
        original: Option<&[u8]>,
        policy: AsicPolicy<'_>,
        require_e: bool,
    ) -> Self {
        use crate::asice::Package;
        let p = match Package::read_any(bytes) {
            Ok(p) => p,
            Err(e) => return self.fail(e),
        };
        if require_e && p.is_simple() {
            return self.fail(Error::Unsupported);
        }
        if let Err(e) = self.record_signer(p.signer(), p.digest, &p.signature_oid) {
            return self.fail(e);
        }
        for doc in p.documents() {
            self.record_document(Some(&doc.name), &doc.data)
        }
        self.integrity = Status::Valid;
        if !self.matches_original(original) {
            return self;
        }
        match policy {
            AsicPolicy::Integrity => {
                self.issues.push(Issue::MissingTrustStore);
                self
            }
            AsicPolicy::Lt(s) => self.trust(s.validate(&p, &[])),
            AsicPolicy::Xl(s) => self.trust(s.validate_xl(&p)),
            AsicPolicy::Lta(s, statuses) => {
                self.trust(s.validate_lta(p.signature(), Some(p.signed_bytes()), statuses))
            }
        }
    }
}
#[cfg(feature = "asice")]
pub use AsicPolicy as VerificationPolicy;
#[cfg(feature = "asice")]
impl AsicPolicy<'_> {
    fn kind(&self) -> Policy {
        match self {
            Self::Integrity => Policy::Integrity,
            Self::Lt(_) => Policy::Lt,
            Self::Xl(_) => Policy::Xl,
            Self::Lta(..) => Policy::Lta,
        }
    }
}
/// Verification policy, also available as `VerificationPolicy`.
#[cfg(feature = "asice")]
#[non_exhaustive]
pub enum AsicPolicy<'a> {
    /// Integrity only.
    Integrity,
    /// Require timestamp, chain and revocation evidence.
    Lt(&'a crate::asice::trust::TrustStore),
    /// Require the supported X-Long Type 1 profile.
    Xl(&'a crate::asice::trust::TrustStore),
    /// Require LT evidence and archive timestamps.
    Lta(
        &'a crate::asice::trust::TrustStore,
        &'a [crate::asice::trust::ArchiveStatus],
    ),
}

// Keep certificate identities, document names and fingerprints out of ordinary logs.
// Explicit serialization retains the full report and must be access-controlled.
impl std::fmt::Debug for SignerReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerReport")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for DocumentReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentReport")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for VerificationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationReport")
            .field("schema_version", &self.schema_version)
            .field("format", &self.format)
            .field("policy", &self.policy)
            .field("status", &self.status)
            .field("integrity", &self.integrity)
            .field("trust", &self.trust)
            .field("signer_count", &self.signers.len())
            .field("document_count", &self.documents.len())
            .field("issues", &self.issues)
            .finish_non_exhaustive()
    }
}
