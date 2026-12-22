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
}
/// A successful validation under the explicit trust store and this module's policy.
pub struct Validation {
    pub timestamp_unix: u64,
    pub archive_times: Vec<u64>,
    pub qualification: crate::report::Qualification,
    /// Leaf first, then intermediates and finally the configured trust anchor.
    pub signer_path: Vec<Certificate>,
    pub tsa_path: Vec<Certificate>,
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
fn certificates(bytes: &[u8]) -> Result<Vec<Certificate>> {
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
        })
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
        let mut request = TimeStampReq::from_der(&p.timestamp_request()?)?;
        request.nonce = Some(Uint::new(&rand::random::<[u8; 16]>())?.into());
        let tsr = ctx.fetch(p.signer(), Service::Timestamp, &request.to_der()?)?;
        let response = Evidence::from_responses(&tsr, Vec::new(), Vec::new())?;
        ctx.material.timestamp_token = response.timestamp_token;
        let (_, tst) = ctx.timestamp()?;
        if tst.nonce != request.nonce
            || tst.message_imprint != request.message_imprint
            || tst.gen_time.to_unix_duration().as_secs().abs_diff(now()?) > SKEW
        {
            return Err(Error::Trust("TSA request mismatch or stale response"));
        }
        ctx.collect = true;
        ctx.validate(p.signer())?;
        let signature = evidence::extend_with_crls(&p.signature, ctx.material, &ctx.crls)?;
        let result = Package::assemble(&p.name, p.data.clone(), p.xml.clone(), signature)?;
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
