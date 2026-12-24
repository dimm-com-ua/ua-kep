//! Explicit trust policy for ASiC-E packages. No implicit network I/O.
mod archive;
pub use archive::ArchiveStatus;
mod catalog;
mod list;
pub use catalog::{Authority, CaDirectory};
pub use list::TrustedList;
mod path;
mod revocation;
mod services;
mod xl;
use super::{Evidence, Package, evidence};
use crate::*;
use der::{
    Any,
    asn1::{SetOfVec, Uint},
};
use path::Role;
#[cfg(feature = "online")]
pub use services::Https;
pub use services::{Service, Transport};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_tsp::TimeStampReq;

const SKEW: u64 = 300;
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Trust("system clock"))?
        .as_secs())
}

/// Only caller-provisioned roots are trusted. Never pass all certificates from a package.
pub struct TrustStore {
    roots: Vec<Certificate>,
    local: Vec<Certificate>,
    directory: CaDirectory,
    lists: Vec<TrustedList>,
    policy: path::Policy,
}
/// A successful validation under the explicit trust store and this module's policy.
pub struct Validation {
    /// Trusted signature timestamp in Unix seconds, the instant of validation.
    pub timestamp_unix: u64,
    /// Archive timestamps in Unix seconds, oldest first.
    pub archive_times: Vec<u64>,
    /// Result of the separate qualified profile check.
    pub qualification: crate::report::Qualification,
    /// Leaf first, then intermediates and finally the configured trust anchor.
    pub signer_path: Vec<Certificate>,
    /// Timestamp authority first, then its issuers up to the anchor.
    pub tsa_path: Vec<Certificate>,
    /// DER CRLs used, including downloaded ones. Save them for offline replay.
    pub crls: Vec<Vec<u8>>,
}

struct Context<'a> {
    store: &'a TrustStore,
    transport: Option<&'a dyn Transport>,
    material: Evidence,
    crls: Vec<Vec<u8>>,
    now: u64,
    budget: usize,
    collect: bool,
}

// A certificate-only PKCS#7 bundle can contain unrelated legacy encodings.
// Parse each certificate independently and never promote fetched objects to roots.
#[derive(der::Sequence)]
struct Bundle {
    version: cms::content_info::CmsVersion,
    digests: SetOfVec<Any>,
    data: cms::signed_data::EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    certs: Vec<Any>,
    signers: SetOfVec<Any>,
}
pub(crate) fn certificates(bytes: &[u8]) -> Result<Vec<Certificate>> {
    if let Ok(c) = Certificate::from_der(bytes) {
        return Ok(vec![c]);
    }
    let info = ContentInfo::from_der(bytes)?;
    if info.content_type != SIGNED_DATA {
        return Err(Error::Unsupported);
    }
    let bundle: Bundle = info.content.decode_as()?;
    if bundle.certs.len() > 4096 {
        return Err(Error::Trust("certificate bundle size"));
    }
    Ok(bundle
        .certs
        .iter()
        .filter_map(|entry| entry.decode_as().ok())
        .collect())
}

impl TrustStore {
    /// Trust exactly these self-signed roots.
    pub fn new(roots: Vec<Certificate>) -> Result<Self> {
        if roots.is_empty() || roots.iter().any(|c| !path::issuer_of(c, c)) {
            return Err(Error::Trust(
                "expected explicit self-signed roots with supported algorithms",
            ));
        }
        Ok(Self {
            roots,
            local: Vec::new(),
            directory: CaDirectory::default(),
            lists: vec![],
            policy: path::Policy::default(),
        })
    }

    /// Admit further issuing CAs whose only extended key usage is the Gryada-301
    /// hardware marker, by SHA-256 of their DER. Known State Tax Service CAs are
    /// built in. Use this when a provider rotates its CA before a library update.
    ///
    /// This grants no trust. The CA must still chain to a configured root, and
    /// every other check applies. Obtain the fingerprints from an authenticated source.
    pub fn with_hardware_ca_pins(mut self, pins: &[[u8; 32]]) -> Self {
        self.policy.hardware_cas.extend_from_slice(pins);
        self
    }

    /// Accept an additional extended key usage on signer certificates, given as
    /// a dotted OID. By default a signer certificate either has no extended key
    /// usage or lists `id-kp-documentSigning`. Some providers mark organization
    /// seals with their own purpose. Check the certificate policy of the provider
    /// before accepting one. Timestamp and OCSP certificates are unaffected.
    ///
    /// ```
    /// # use ua_kep::{Certificate, Result, asice::trust::TrustStore};
    /// # fn configure(roots: Vec<Certificate>, seal_purpose: &str) -> Result<TrustStore> {
    /// TrustStore::new(roots)?.with_signer_purpose(seal_purpose)
    /// # }
    /// ```
    pub fn with_signer_purpose(mut self, oid: &str) -> Result<Self> {
        let oid = ObjectIdentifier::new(oid).map_err(|_| Error::Trust("invalid purpose OID"))?;
        // These purposes belong to services and must not identify a document signer.
        if ["1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9", "2.5.29.37.0"]
            .contains(&oid.to_string().as_str())
        {
            return Err(Error::Trust("purpose reserved for services"));
        }
        self.policy.signer_purposes.push(oid);
        Ok(self)
    }

    /// Official CZO certificate bundle. Fetch separately using a bounded transport.
    pub const CZO_BUNDLE_URL: &'static str =
        "https://czo.gov.ua/download/certificates/CACertificates.p7b";

    /// SHA-256 fingerprints of the DER anchors required by Self::czo.
    pub const CZO_ROOT_PINS: [[u8; 32]; 5] = [
        hex_literal::hex!("7b3b7d03b2af284774fd8a46722defcb38eee6771c65ae5cb113e936386ebdd4"),
        hex_literal::hex!("f23eb04f63ddc7f38baaacc78cbef26e62a506865d98bfcb3e5089164408a2cf"),
        hex_literal::hex!("96b44a350208c5e404c3638b82d335a10a9f670887f6ba519b0063b6621de0ea"),
        hex_literal::hex!("9db1740aa0cbe1da0b26fd7243653f85220ec2e7f6aff0927d190efd62f51878"),
        hex_literal::hex!("944f1e01408f0fd0a20820bcb92044971e5f15ac5dc69871149bfcd0bbf3016d"),
    ];

    /// Opt in to the CZO DSTU (2020, 2025, 2026) and ECDSA (2020, 2025)
    /// trust anchors. All five DER SHA-256 pins must match. Other entries
    /// are issuer candidates only. Rotation requires an explicit pin update.
    pub fn czo(bundle: &[u8]) -> Result<Self> {
        Self::pinned(bundle, &Self::CZO_ROOT_PINS)
    }

    /// Select only out-of-band SHA-256 fingerprints from DER, P7B or CACertificates.zip.
    pub fn pinned(bundle: &[u8], pins: &[[u8; 32]]) -> Result<Self> {
        use sha2::{Digest, Sha256};
        let mut roots = Vec::new();
        let candidates = if bundle.starts_with(b"PK\x03\x04") {
            catalog::archive(bundle)?
        } else {
            certificates(bundle)?
        };
        for cert in &candidates {
            let digest: [u8; 32] = Sha256::digest(cert.to_der()?).into();
            if pins.contains(&digest) && !roots.contains(cert) {
                roots.push(cert.clone());
            }
        }
        if roots.len() != pins.len() {
            return Err(Error::Trust("missing or duplicate root pin"));
        }
        let mut store = Self::new(roots)?;
        store.local = candidates;
        Ok(store)
    }

    /// Verify attached DER CMS with embedded timestamp and validation evidence.
    pub fn validate_attached(&self, signature: &[u8], crls: &[Vec<u8>]) -> Result<Validation> {
        self.attached(signature, crls, None)
    }

    /// Resolve missing issuers and CRLs through the caller's explicit transport.
    pub fn validate_attached_with(
        &self,
        signature: &[u8],
        transport: &dyn Transport,
    ) -> Result<Validation> {
        self.attached(signature, &[], Some(transport))
    }
    fn attached(
        &self,
        signature: &[u8],
        crls: &[Vec<u8>],
        transport: Option<&dyn Transport>,
    ) -> Result<Validation> {
        let (verified, material) = super::verify_attached(signature)?;
        let mut ctx = Context::from_parts(self, signature, material, transport)?;
        ctx.crls.extend_from_slice(crls);
        ctx.validate(&verified.certificate)
    }

    /// Check a detached DER CMS (including certificate-values/revocation-values)
    /// without assuming the signed payload is a ZIP manifest.
    pub fn validate_detached(
        &self,
        document: &[u8],
        signature: &[u8],
        crls: &[Vec<u8>],
    ) -> Result<Validation> {
        self.detached(document, signature, crls, None)
    }

    fn detached(
        &self,
        document: &[u8],
        signature: &[u8],
        crls: &[Vec<u8>],
        transport: Option<&dyn Transport>,
    ) -> Result<Validation> {
        if signature.len() > super::MAX_SIG || document.len() > super::MAX_DATA {
            return Err(Error::Trust("input size limit"));
        }
        let (verified, material) = evidence::verify(signature, document)?;
        let mut ctx = Context::from_parts(self, signature, material, transport)?;
        ctx.crls.extend_from_slice(crls);
        ctx.validate(&verified.certificate)
    }

    /// Online equivalent for external CMS. Does not invent historical responses.
    pub fn validate_detached_with(
        &self,
        document: &[u8],
        signature: &[u8],
        transport: &dyn Transport,
    ) -> Result<Validation> {
        self.detached(document, signature, &[], Some(transport))
    }

    /// No downloads. The caller may supply independently cached, signed full CRLs.
    pub fn validate(&self, p: &Package, crls: &[Vec<u8>]) -> Result<Validation> {
        let mut ctx = Context::new(self, p, None)?;
        ctx.crls.extend_from_slice(crls);
        ctx.validate(p.signer())
    }

    /// Fetch missing issuers and CA/responder CRLs, never replace historical timestamps.
    pub fn validate_with(&self, p: &Package, transport: &dyn Transport) -> Result<Validation> {
        Context::new(self, p, Some(transport))?.validate(p.signer())
    }

    /// Upgrade a basic signature. No output is returned unless the result also verifies offline.
    pub fn complete(&self, p: &Package, transport: &dyn Transport) -> Result<Package> {
        if p.evidence.timestamp_token.is_some() || !p.evidence.ocsp_responses.is_empty() {
            return Err(Error::Trust("expected a base package"));
        }
        let mut ctx = Context::new(self, p, Some(transport))?;
        ctx.chain(p.signer(), Role::Signer, ctx.now)?;
        ctx.obtain_timestamp(p.signer(), p.signature())?;
        ctx.collect = true;
        ctx.validate(p.signer())?;
        let signature = evidence::extend_with_crls(&p.signature, ctx.material, &ctx.crls)?;
        let result = p.replace_signature(signature)?;
        self.validate(&result, &[])?;
        Ok(result)
    }
}

impl<'a> Context<'a> {
    fn new(
        store: &'a TrustStore,
        p: &Package,
        transport: Option<&'a dyn Transport>,
    ) -> Result<Self> {
        Self::from_parts(store, p.signature(), p.evidence.clone(), transport)
    }

    fn from_parts(
        store: &'a TrustStore,
        signature: &[u8],
        material: Evidence,
        transport: Option<&'a dyn Transport>,
    ) -> Result<Self> {
        if material.certificates.len() > 64 || material.ocsp_responses.len() > 32 {
            return Err(Error::Trust("too many validation objects"));
        }
        Ok(Self {
            store,
            transport,
            material,
            crls: evidence::crls(signature)?,
            now: now()?,
            budget: 20,
            collect: false,
        })
    }
    fn obtain_timestamp(&mut self, signer: &Certificate, cms: &[u8]) -> Result<()> {
        let mut request = TimeStampReq::from_der(&evidence::request(cms)?)?;
        request.nonce = Some(Uint::new(&rand::random::<[u8; 16]>())?.into());
        let tsr = self.fetch(signer, Service::Timestamp, &request.to_der()?)?;
        let response = Evidence::from_responses(&tsr, Vec::new(), Vec::new())?;
        self.material.timestamp_token = response.timestamp_token;
        let (_, tst) = self.timestamp()?;
        if tst.nonce != request.nonce
            || tst.message_imprint.hashed_message != request.message_imprint.hashed_message
            || tst.message_imprint.hash_algorithm.oid != request.message_imprint.hash_algorithm.oid
            || tst
                .message_imprint
                .hash_algorithm
                .parameters
                .as_ref()
                .is_some_and(|p| !p.is_null())
            || tst.gen_time.to_unix_duration().as_secs().abs_diff(now()?) > SKEW
        {
            return Err(Error::Trust("TSA request mismatch or stale response"));
        }
        Ok(())
    }
    fn timestamp(&self) -> Result<(Certificate, x509_tsp::TstInfo)> {
        let raw = self
            .material
            .timestamp_token
            .as_ref()
            .ok_or(Error::Trust("missing signature timestamp"))?;
        evidence::token_details(&Any::from_der(raw)?)
    }
    fn chain(&mut self, leaf: &Certificate, role: Role, at: u64) -> Result<Vec<Certificate>> {
        let mut current = leaf.clone();
        for _ in 0..8 {
            if self
                .store
                .roots
                .iter()
                .any(|r| path::issuer_of(&current, r))
            {
                break;
            }
            if let Some(parent) = self
                .material
                .certificates
                .iter()
                .find(|p| path::issuer_of(&current, p))
            {
                if parent == &current {
                    return Err(Error::Trust("untrusted root"));
                }
                current = parent.clone();
                continue;
            }
            // Imported certificates are untrusted candidates, never additional anchors.
            if let Some(parent) = self.store.local.iter().find(|p| {
                p.tbs_certificate.subject == current.tbs_certificate.issuer
                    && path::ca(p, at, 0).is_ok()
                    && path::issuer_of(&current, p)
            }) {
                if parent == &current {
                    return Err(Error::Trust("untrusted local root"));
                }
                self.material.certificates.push(parent.clone());
                current = parent.clone();
                continue;
            }
            let bytes = self.fetch(&current, Service::Issuer, &[])?;
            let parent = certificates(&bytes)?
                .into_iter()
                .find(|p| path::issuer_of(&current, p))
                .ok_or(Error::Trust("issuer not found"))?;
            path::ca(&parent, at, 0)?;
            self.material.certificates.push(parent.clone());
            current = parent;
        }
        path::path(
            leaf,
            &self.material.certificates,
            &self.store.roots,
            role,
            at,
            &self.store.policy,
        )
    }
    fn validate(&mut self, signer: &Certificate) -> Result<Validation> {
        let (tsa, tst) = self.timestamp()?;
        let at = tst.gen_time.to_unix_duration().as_secs();
        if at > self.now + SKEW {
            return Err(Error::Trust("future timestamp"));
        }
        let tsa_path = self.chain(&tsa, Role::Tsa, at)?;
        let signer_path = self.chain(signer, Role::Signer, at)?;
        for chain in [&tsa_path, &signer_path] {
            for (i, pair) in chain.windows(2).enumerate() {
                self.status(&pair[0], &pair[1], at, i == 0)?;
            }
        }
        Ok(Validation {
            timestamp_unix: at,
            archive_times: vec![],
            qualification: self.store.qualification(&signer_path, at, self.now),
            signer_path,
            tsa_path,
            crls: self.crls.clone(),
        })
    }
}

#[cfg(all(test, feature = "online"))]
mod live;

#[cfg(test)]
mod offline;

impl TrustStore {
    /// Add a timestamp to a single-signer detached CMS after checking the original.
    /// The TSA attests to existence at issuance. No claimed signing time is backfilled.
    /// The signer path and its revocation status require separate validation.
    pub fn timestamp_detached(
        &self,
        document: &[u8],
        signature: &[u8],
        transport: &dyn Transport,
    ) -> Result<Vec<u8>> {
        if document.len() > super::MAX_DATA || signature.len() > super::MAX_SIG {
            return Err(Error::Unsupported);
        }
        let (stamped, _, _) = self.timestamp_evidence(document, signature, transport, false)?;
        if stamped.len() > super::MAX_SIG {
            return Err(Error::Unsupported);
        }
        Ok(stamped)
    }

    pub(crate) fn timestamp_evidence(
        &self,
        data: &[u8],
        cms: &[u8],
        transport: &dyn Transport,
        lt: bool,
    ) -> Result<(Vec<u8>, Evidence, Vec<Vec<u8>>)> {
        let (verified, material) = evidence::verify(cms, data)?;
        if material.timestamp_token.is_some() {
            return Err(Error::Unsupported);
        }
        let mut ctx = Context::from_parts(self, cms, material, Some(transport))?;
        ctx.obtain_timestamp(&verified.certificate, cms)?;
        let stamped = evidence::timestamp_only(
            cms,
            ctx.material
                .timestamp_token
                .as_deref()
                .ok_or(Error::Unsupported)?,
        )?;
        evidence::verify(&stamped, data)?;
        ctx.collect = true;
        if lt {
            let validation = ctx.validate(&verified.certificate)?;
            for c in validation
                .signer_path
                .into_iter()
                .chain(validation.tsa_path)
            {
                if !ctx.material.certificates.contains(&c) {
                    ctx.material.certificates.push(c);
                }
            }
        } else {
            let (tsa, tst) = ctx.timestamp()?;
            let at = tst.gen_time.to_unix_duration().as_secs();
            let path = ctx.chain(&tsa, Role::Tsa, at)?;
            for (i, pair) in path.windows(2).enumerate() {
                ctx.status(&pair[0], &pair[1], at, i == 0)?;
            }
        }
        Ok((stamped, ctx.material, ctx.crls))
    }
    #[cfg(feature = "pades")]
    pub(crate) fn pdf_validation(
        &self,
        cms: &[u8],
        material: Evidence,
        crls: Vec<Vec<u8>>,
        signer: &Certificate,
    ) -> Result<Validation> {
        let mut ctx = Context::from_parts(self, cms, material, None)?;
        ctx.crls.extend(crls);
        ctx.validate(signer)
    }
}

#[cfg(feature = "pades")]
pub(crate) fn pdf_cms(cms: &[u8], data: &[u8]) -> Result<(VerifiedContent, Evidence)> {
    evidence::verify(cms, data)
}
