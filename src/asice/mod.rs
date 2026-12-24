//! ASiC-E manifests and ASiC-S payloads with one detached CMS signature.
//! Verification establishes integrity only. No extraction or network access.
mod evidence;
pub mod trust;
use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
pub use evidence::Evidence;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const SIMPLE: &[u8] = b"application/vnd.etsi.asic-s+zip";
const SIMPLE_SIG: &str = "META-INF/signature.p7s";
const MAX_DOCS: usize = 32;
const MIME: &[u8] = b"application/vnd.etsi.asic-e+zip";
const MANIFEST: &str = "META-INF/ASiCManifest001.xml";
const SIGNATURE: &str = "META-INF/signature001.p7s";
const ASIC: &str = "http://uri.etsi.org/02918/v1.2.1#";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const HASH: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const MAX_DATA: usize = 64 * 1024 * 1024;
const MAX_SIG: usize = 4 * 1024 * 1024;
// Long-term packages can include a full DPS CRL larger than 4 MiB.
const MAX_PACKAGE_SIGNATURE: usize = 12 * 1024 * 1024;
const MAX_XML: usize = 64 * 1024;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.eq_ignore_ascii_case("mimetype")
        && !name.eq_ignore_ascii_case("META-INF")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-~.".contains(&b))
}

fn valid_mime(value: &str) -> bool {
    value.len() <= 128
        && value.split_once('/').is_some_and(|(a, b)| {
            [a, b].iter().all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.+-".contains(&c))
            })
        })
}

fn digest(data: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(data))
}

fn check_manifest(xml: &[u8], docs: &mut [Document]) -> Result<()> {
    let bad = || Error::Package("invalid ASiC manifest");
    let doc = roxmltree::Document::parse_with_options(
        std::str::from_utf8(xml).map_err(|_| bad())?,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 512,
            ..Default::default()
        },
    )
    .map_err(|_| bad())?;
    let root = doc.root_element();
    let refs = root
        .children()
        .filter(|n| n.is_element())
        .collect::<Vec<_>>();
    let [sig, objects @ ..] = refs.as_slice() else {
        return Err(bad());
    };
    if objects.len() != docs.len() {
        return Err(bad());
    }
    for (idx, obj) in objects.iter().enumerate() {
        let name = obj.attribute("URI").ok_or_else(bad)?;
        let pos = docs[idx..]
            .iter()
            .position(|d| d.name == name)
            .ok_or_else(bad)?;
        docs.swap(idx, idx + pos);
        let data = &docs[idx].data;
        let fields = obj
            .children()
            .filter(|n| n.is_element())
            .collect::<Vec<_>>();
        let [method, value] = fields.as_slice() else {
            return Err(bad());
        };
        let mime = obj.attribute("MimeType").ok_or_else(bad)?;
        if !root.has_tag_name((ASIC, "ASiCManifest"))
            || !sig.has_tag_name((ASIC, "SigReference"))
            || sig.attribute("URI") != Some(SIGNATURE)
            || sig.attribute("MimeType") != Some("application/pkcs7-signature")
            || !obj.has_tag_name((ASIC, "DataObjectReference"))
            || !valid_mime(mime)
            || !method.has_tag_name((DS, "DigestMethod"))
            || method.attribute("Algorithm") != Some(HASH)
            || !value.has_tag_name((DS, "DigestValue"))
            || value.children().count() != 1
            || sig.has_children()
            || method.has_children()
            || root.attributes().len() != 0
            || sig.attributes().len() != 2
            || obj.attributes().len() != 2
            || method.attributes().len() != 1
            || value.attributes().len() != 0
        {
            return Err(bad());
        }
        if value.text().map(str::trim) != Some(digest(data).as_str()) {
            return Err(Error::InvalidSignature);
        }
        docs[idx].mime = mime.to_owned();
    }
    Ok(())
}

/// Generate the exact UTF-8 bytes to send to a detached signer.
pub fn manifest(name: &str, mime: &str, data: &[u8]) -> Result<Vec<u8>> {
    if !valid_name(name) || !valid_mime(mime) || data.len() > MAX_DATA {
        return Err(Error::Package("invalid document"));
    }
    Ok(render([(name, mime, data)]))
}

fn render<'a>(docs: impl IntoIterator<Item = (&'a str, &'a str, &'a [u8])>) -> Vec<u8> {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?><asic:ASiCManifest xmlns:asic="{ASIC}"><asic:SigReference MimeType="application/pkcs7-signature" URI="{SIGNATURE}"/>"#
    );
    for (name, mime, data) in docs {
        let hash = digest(data);
        xml.push_str(&format!(r#"<asic:DataObjectReference MimeType="{mime}" URI="{name}"><ds:DigestMethod Algorithm="{HASH}" xmlns:ds="{DS}"/><ds:DigestValue xmlns:ds="{DS}">{hash}</ds:DigestValue></asic:DataObjectReference>"#));
    }
    xml.push_str("</asic:ASiCManifest>");
    xml.into_bytes()
}

/// One payload of an archive.
#[derive(Clone)]
pub struct Document {
    /// Flat ASCII file name.
    pub name: String,
    /// Media type recorded in the signed manifest.
    pub mime: String,
    /// Exact file bytes.
    pub data: Vec<u8>,
}
fn validate_docs(docs: &[Document]) -> Result<()> {
    let mut names = std::collections::BTreeSet::new();
    let mut remaining = MAX_DATA;
    if !(1..=MAX_DOCS).contains(&docs.len()) {
        return Err(Error::Package("document count"));
    }
    for d in docs {
        if !valid_name(&d.name)
            || !valid_mime(&d.mime)
            || !names.insert(d.name.to_ascii_lowercase())
            || d.data.len() > remaining
        {
            return Err(Error::Package("invalid or duplicate document"));
        }
        remaining -= d.data.len();
    }
    Ok(())
}
/// Generate the exact manifest bytes for several documents, for a detached signer.
pub fn manifest_many(docs: &[Document]) -> Result<Vec<u8>> {
    validate_docs(docs)?;
    Ok(render(docs.iter().map(|d| {
        (d.name.as_str(), d.mime.as_str(), d.data.as_slice())
    })))
}

/// Immutable verified payloads in manifest order. Trust must be checked separately.
pub struct Package {
    docs: Vec<Document>,
    xml: Option<Vec<u8>>,
    signature: Vec<u8>,
    signer: Certificate,
    pub(crate) digest: DigestAlgorithm,
    pub(crate) signature_oid: String,
    evidence: Evidence,
}

impl Package {
    /// All payloads in manifest order.
    pub fn documents(&self) -> &[Document] {
        &self.docs
    }
    /// True for ASiC-S, false for ASiC-E.
    pub fn is_simple(&self) -> bool {
        self.xml.is_none()
    }
    /// Exact bytes covered by the CMS signature: the manifest for ASiC-E, the payload for ASiC-S.
    pub fn signed_bytes(&self) -> &[u8] {
        self.xml.as_deref().unwrap_or_else(|| self.document())
    }
    /// First payload in manifest order.
    pub fn name(&self) -> &str {
        &self.docs[0].name
    }
    /// Media type of the first payload.
    pub fn mime_type(&self) -> &str {
        &self.docs[0].mime
    }
    /// Bytes of the first payload.
    pub fn document(&self) -> &[u8] {
        &self.docs[0].data
    }
    /// For ASiC-S this returns the signed document bytes. Prefer signed_bytes().
    pub fn manifest(&self) -> &[u8] {
        self.signed_bytes()
    }
    /// Detached DER CMS signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// Certificate that made the signature. Its trust is not established here.
    pub fn signer(&self) -> &Certificate {
        &self.signer
    }
    /// Embedded timestamp, certificates and OCSP responses, not yet validated.
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// Create a single-document ASiC-E archive.
    pub fn sign(name: &str, mime: &str, data: Vec<u8>, provider: &dyn Provider) -> Result<Self> {
        let xml = manifest(name, mime, &data)?;
        let signature = provider.sign_manifest(&xml)?;
        Self::assemble(name, data, xml, signature)
    }

    /// Accepts externally signed CMS too. Never reformat XML after signing.
    pub fn assemble(name: &str, data: Vec<u8>, xml: Vec<u8>, signature: Vec<u8>) -> Result<Self> {
        Self::assemble_many(vec![(name.to_owned(), data)], xml, signature)
    }

    /// Create an ASiC-E archive with 1 to 32 documents under one signature.
    pub fn sign_many(docs: Vec<Document>, provider: &dyn Provider) -> Result<Self> {
        let xml = manifest_many(&docs)?;
        let signature = provider.sign_manifest(&xml)?;
        Self::build(docs, Some(xml), signature)
    }

    /// Combine files, their exact manifest and an external signature. All three are checked.
    pub fn assemble_many(
        files: Vec<(String, Vec<u8>)>,
        xml: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<Self> {
        Self::build(
            files
                .into_iter()
                .map(|(name, data)| Document {
                    name,
                    data,
                    mime: "application/octet-stream".into(),
                })
                .collect(),
            Some(xml),
            signature,
        )
    }

    /// Create an ASiC-S archive with one payload.
    pub fn sign_simple(name: &str, data: Vec<u8>, provider: &dyn Provider) -> Result<Self> {
        if !valid_name(name) || data.len() > MAX_DATA {
            return Err(Error::Package("invalid document"));
        }
        let signature = provider.sign_detached(&data)?;
        Self::assemble_simple(name, data, signature)
    }

    /// Combine one payload and its existing detached DER signature into ASiC-S.
    pub fn assemble_simple(name: &str, data: Vec<u8>, signature: Vec<u8>) -> Result<Self> {
        Self::build(
            vec![Document {
                name: name.into(),
                data,
                mime: "application/octet-stream".into(),
            }],
            None,
            signature,
        )
    }

    fn replace_signature(&self, signature: Vec<u8>) -> Result<Self> {
        Self::build(self.docs.clone(), self.xml.clone(), signature)
    }

    fn build(mut docs: Vec<Document>, xml: Option<Vec<u8>>, signature: Vec<u8>) -> Result<Self> {
        validate_docs(&docs)?;
        if signature.len() > MAX_PACKAGE_SIGNATURE
            || xml.as_ref().is_some_and(|v| v.len() > MAX_XML)
        {
            return Err(Error::Package("size limit"));
        }
        let signed = if let Some(bytes) = &xml {
            check_manifest(bytes, &mut docs)?;
            bytes.as_slice()
        } else {
            if docs.len() != 1 {
                return Err(Error::Package("expected one payload"));
            }
            &docs[0].data
        };
        let (verified, evidence) = evidence::verify(&signature, signed)?;
        Ok(Self {
            docs,
            xml,
            signature,
            signer: verified.certificate,
            digest: verified.digest,
            signature_oid: verified.signature_oid,
            evidence,
        })
    }

    /// DER TimeStampReq over the CMS signature value, for a caller-selected TSA.
    pub fn timestamp_request(&self) -> Result<Vec<u8>> {
        evidence::request(&self.signature)
    }

    /// Attach externally obtained material without changing the signed attributes.
    pub fn with_evidence(self, evidence: Evidence) -> Result<Self> {
        let signature = evidence::extend(&self.signature, evidence)?;
        Self::build(self.docs, self.xml, signature)
    }

    /// Read a single-document ASiC-E archive and check its integrity. See [`Package::read_any`].
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let p = Self::read_any(bytes)?;
        if p.is_simple() || p.docs.len() != 1 {
            return Err(Error::Package("expected single-document ASiC-E"));
        }
        Ok(p)
    }

    pub(crate) fn detect(bytes: &[u8]) -> Result<bool> {
        Self::open_archive(bytes).map(|(simple, _)| simple)
    }
    fn open_archive(bytes: &[u8]) -> Result<(bool, zip::ZipArchive<Cursor<&[u8]>>)> {
        if bytes.len() > MAX_DATA + MAX_PACKAGE_SIGNATURE + 2 * MAX_XML {
            return Err(Error::Package("archive too large"));
        }
        let mut zip = crate::checked_zip(bytes, MAX_DOCS + 3)?;
        // ASiC-S permits omission of the media type. Require exactly the
        // signature and one flat payload before accepting that layout.
        if zip.len() == 2 && zip.offset() == 0 {
            let mut saw_sig = false;
            let mut saw_data = false;
            for i in 0..2 {
                let entry = zip.by_index_raw(i)?;
                let name = std::str::from_utf8(entry.name_raw())
                    .map_err(|_| Error::Package("filename encoding"))?;
                saw_sig |= name == SIMPLE_SIG;
                saw_data |= valid_name(name);
            }
            if saw_sig && saw_data {
                return Ok((true, zip));
            }
        }
        let entry = zip.by_name("mimetype")?;
        if entry.header_start() != 0
            || entry.compression() != CompressionMethod::Stored
            || entry.size() != MIME.len() as u64
        {
            return Err(Error::Package("invalid mimetype"));
        }
        let mut buf = Vec::new();
        entry.take(MIME.len() as u64 + 1).read_to_end(&mut buf)?;
        match buf.as_slice() {
            MIME => Ok((false, zip)),
            SIMPLE => Ok((true, zip)),
            _ => Err(Error::Package("unknown mimetype")),
        }
    }

    /// Verify all entries of a supported ASiC-E or ASiC-S archive.
    pub fn read_any(bytes: &[u8]) -> Result<Self> {
        let (simple, mut archive) = Self::open_archive(bytes)?;
        let mut payload = Vec::new();
        let mut remaining = MAX_DATA;
        let sig_name = if simple { SIMPLE_SIG } else { SIGNATURE };
        let mut xml = None;
        let mut signature = None;
        for i in 0..archive.len() {
            let file = archive.by_index(i)?;
            let name = std::str::from_utf8(file.name_raw())
                .map_err(|_| Error::Package("filename encoding"))?
                .to_owned();
            if !file.is_file()
                || file.is_symlink()
                || file.encrypted()
                || !matches!(
                    file.compression(),
                    CompressionMethod::Stored | CompressionMethod::Deflated
                )
            {
                return Err(Error::Package("unsupported ZIP entry"));
            }
            let limit = match name.as_str() {
                "mimetype"
                    if file.header_start() == 0
                        && file.compression() == CompressionMethod::Stored =>
                {
                    MIME.len()
                }
                MANIFEST if !simple => MAX_XML,
                n if n == sig_name => MAX_PACKAGE_SIGNATURE,
                _ if valid_name(&name) => remaining,
                _ => return Err(Error::Package("unexpected filename")),
            };
            let size = file.size();
            if size > limit as u64 {
                return Err(Error::Package("entry too large"));
            }
            let mut buf = Vec::new();
            file.take(size + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 != size {
                return Err(Error::Package("entry length mismatch"));
            }
            match name.as_str() {
                "mimetype" => (),
                MANIFEST => xml = Some(buf),
                n if n == sig_name => signature = Some(buf),
                _ => {
                    remaining -= buf.len();
                    payload.push((name, buf));
                }
            }
        }
        let signature = signature.ok_or(Error::Package("missing signature"))?;
        if simple {
            if payload.len() != 1 {
                return Err(Error::Package("expected one payload"));
            }
            let (name, data) = payload.pop().ok_or(Error::Unsupported)?;
            Self::assemble_simple(&name, data, signature)
        } else {
            Self::assemble_many(
                payload,
                xml.ok_or(Error::Package("missing manifest"))?,
                signature,
            )
        }
    }

    /// Serialize the archive.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let mut files = vec![("mimetype", if self.is_simple() { SIMPLE } else { MIME })];
        files.extend(
            self.docs
                .iter()
                .map(|d| (d.name.as_str(), d.data.as_slice())),
        );
        files.push((
            if self.is_simple() {
                SIMPLE_SIG
            } else {
                SIGNATURE
            },
            self.signature(),
        ));
        if let Some(xml) = &self.xml {
            files.push((MANIFEST, xml.as_slice()));
        }
        for (name, bytes) in files {
            let method = if name == "mimetype" {
                CompressionMethod::Stored
            } else {
                CompressionMethod::Deflated
            };
            zip.start_file(
                name,
                SimpleFileOptions::default().compression_method(method),
            )?;
            zip.write_all(bytes)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

/// Check detached DER CMS integrity, including envelopes containing LT evidence.
/// This does not authenticate the evidence or the certificate chain.
pub fn verify_detached(document: &[u8], signature: &[u8]) -> Result<VerifiedContent> {
    evidence::verify(signature, document).map(|(content, _)| content)
}

pub(crate) fn verify_attached(signature: &[u8]) -> Result<(VerifiedContent, Evidence)> {
    if signature.len() > MAX_DATA + MAX_SIG {
        return Err(Error::Trust("input size limit"));
    }
    let (verified, material) = evidence::verify_cms(signature, None)?;
    if verified.content.len() > MAX_DATA || signature.len() - verified.content.len() > MAX_SIG {
        return Err(Error::Trust("input size limit"));
    }
    Ok((verified, material))
}

pub(crate) fn cms_attached(bytes: &[u8]) -> Result<bool> {
    Ok(evidence::parse_cms_envelope(bytes)?
        .encap_content_info
        .econtent
        .is_some())
}
