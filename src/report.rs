//! Offline verification. Valid means the selected integrity and trust checks passed.
//! It never grants a legal qualification or authority to act for an organization.
use crate::{Certificate, DigestAlgorithm, Encode, Error, PureRust, VerifiedContent};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Valid,
    Invalid,
    Indeterminate,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Qualification {
    NotEvaluated,
    NoList,
    StaleList,
    NoListedIssuer,
    AmbiguousService,
    InsufficientStatements,
    QualifiedProfile,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    AttachedCms,
    DetachedCms,
    AsicE,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    MissingTrustStore,
    TrustNotEvaluated,
    Unsupported,
    InvalidSignature,
    Malformed,
    TrustNotEstablished,
    Revoked,
    InputTooLarge,
}

#[derive(Clone, Debug, Serialize)]
pub struct SignerReport {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub not_before: String,
    pub not_after: String,
    pub digest: DigestAlgorithm,
    pub signature_oid: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct SignatureResult {
    pub signature_sha256: String,
    pub parent_sha256: Option<String>,
    pub certificate_sha256: String,
    pub integrity: Status,
}
#[derive(Clone, Debug, Serialize)]
pub struct DocumentReport {
    pub name: Option<String>,
    pub size: usize,
    pub sha256: String,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Integrity,
    DetachedTrust,
    AttachedTrust,
    Lt,
    Xl,
    Lta,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct VerificationReport {
    /// Which checks were requested, regardless of whether they passed.
    pub policy: Policy,
    pub format: Format,
    pub status: Status,
    pub integrity: Status,
    pub trust: Status,
    pub qualification: Status,
    pub qualification_reason: Qualification,
    pub signers: Vec<SignerReport>,
    pub signature_results: Vec<SignatureResult>,
    pub documents: Vec<DocumentReport>,
    pub issues: Vec<Issue>,
    pub timestamp_unix: Option<u64>,
    pub archive_times: Vec<u64>,
    pub chain_sha256: Vec<String>,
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
impl VerificationReport {
    fn empty(format: Format) -> Self {
        Self {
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
        if signature.len() > 68 * 1024 * 1024
            || original.is_some_and(|o| o.len() > 64 * 1024 * 1024)
        {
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
    #[cfg(feature = "asice")]
    pub fn attached(signature: &[u8], store: &crate::asice::trust::TrustStore) -> Self {
        let mut report = Self::cms(signature, None);
        report.policy = Policy::AttachedTrust;
        if report.integrity != Status::Valid {
            return report;
        }
        report.trust(store.validate_attached(signature, &[]))
    }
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
    /// Explicit trust policy. An X-L failure is never retried under the common LT policy.
    #[cfg(feature = "asice")]
    pub fn asice(bytes: &[u8], policy: AsicPolicy<'_>) -> Self {
        use crate::asice::{Package, verify_detached};
        let mut report = Self::empty(Format::AsicE);
        report.policy = match &policy {
            AsicPolicy::Integrity => Policy::Integrity,
            AsicPolicy::Lt(_) => Policy::Lt,
            AsicPolicy::Xl(_) => Policy::Xl,
            AsicPolicy::Lta(..) => Policy::Lta,
        };
        let p = match Package::read(bytes) {
            Ok(p) => p,
            Err(e) => return report.fail(e),
        };
        if let Err(e) = verify_detached(p.manifest(), p.signature())
            .and_then(|v| report.record(&v, Some(p.name()), p.document()))
        {
            return report.fail(e);
        }
        match policy {
            AsicPolicy::Integrity => {
                report.issues.push(Issue::MissingTrustStore);
                report
            }
            AsicPolicy::Lt(s) => report.trust(s.validate(&p, &[])),
            AsicPolicy::Xl(s) => report.trust(s.validate_xl(&p)),
            AsicPolicy::Lta(s, statuses) => {
                report.trust(s.validate_lta(p.signature(), Some(p.manifest()), statuses))
            }
        }
    }
}
#[cfg(feature = "asice")]
pub enum AsicPolicy<'a> {
    Integrity,
    Lt(&'a crate::asice::trust::TrustStore),
    Xl(&'a crate::asice::trust::TrustStore),
    Lta(
        &'a crate::asice::trust::TrustStore,
        &'a [crate::asice::trust::ArchiveStatus],
    ),
}
