//! Single-document ASiC-E, one detached CMS signature over the original XML bytes.
//! Verification establishes integrity only. No extraction or network access.
mod evidence;
pub mod trust;
use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
pub use evidence::Evidence;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MIME: &[u8] = b"application/vnd.etsi.asic-e+zip";
const MANIFEST: &str = "META-INF/ASiCManifest001.xml";
const SIGNATURE: &str = "META-INF/signature001.p7s";
const ASIC: &str = "http://uri.etsi.org/02918/v1.2.1#";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const HASH: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const MAX_DATA: usize = 64 * 1024 * 1024;
const MAX_SIG: usize = 4 * 1024 * 1024;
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

fn check_manifest(xml: &[u8], name: &str, data: &[u8]) -> Result<String> {
    let bad = || Error::Package("invalid ASiC manifest");
    let doc = roxmltree::Document::parse_with_options(
        std::str::from_utf8(xml).map_err(|_| bad())?,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 64,
            ..Default::default()
        },
    )
    .map_err(|_| bad())?;
    let root = doc.root_element();
    let refs = root
        .children()
        .filter(|n| n.is_element())
        .collect::<Vec<_>>();
    let [sig, obj] = refs.as_slice() else {
        return Err(bad());
    };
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
        || obj.attribute("URI") != Some(name)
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
    Ok(mime.to_owned())
}

/// Generate the exact UTF-8 bytes to send to a detached signer.
pub fn manifest(name: &str, mime: &str, data: &[u8]) -> Result<Vec<u8>> {
    if !valid_name(name) || !valid_mime(mime) || data.len() > MAX_DATA {
        return Err(Error::Package("invalid document"));
    }
    let hash = digest(data);
    Ok(format!(r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?><asic:ASiCManifest xmlns:asic="{ASIC}"><asic:SigReference MimeType="application/pkcs7-signature" URI="{SIGNATURE}"/><asic:DataObjectReference MimeType="{mime}" URI="{name}"><ds:DigestMethod Algorithm="{HASH}" xmlns:ds="{DS}"/><ds:DigestValue xmlns:ds="{DS}">{hash}</ds:DigestValue></asic:DataObjectReference></asic:ASiCManifest>"#).into_bytes())
}

/// Immutable verified payload. Signer identity, TSA trust and OCSP status remain untrusted.
pub struct Package {
    name: String,
    mime: String,
    data: Vec<u8>,
    xml: Vec<u8>,
    signature: Vec<u8>,
    signer: Certificate,
    evidence: Evidence,
}

impl Package {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn mime_type(&self) -> &str {
        &self.mime
    }
    pub fn document(&self) -> &[u8] {
        &self.data
    }
    pub fn manifest(&self) -> &[u8] {
        &self.xml
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn signer(&self) -> &Certificate {
        &self.signer
    }
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    pub fn sign(name: &str, mime: &str, data: Vec<u8>, provider: &dyn Provider) -> Result<Self> {
        let xml = manifest(name, mime, &data)?;
        let signature = provider.sign_manifest(&xml)?;
        Self::assemble(name, data, xml, signature)
    }

    /// Accepts externally signed CMS too. Never reformat XML after signing.
    pub fn assemble(name: &str, data: Vec<u8>, xml: Vec<u8>, signature: Vec<u8>) -> Result<Self> {
        if !valid_name(name)
            || data.len() > MAX_DATA
            || xml.len() > MAX_XML
            || signature.len() > MAX_SIG
        {
            return Err(Error::Package("name or size limit"));
        }
        let mime = check_manifest(&xml, name, &data)?;
        let (verified, evidence) = evidence::verify(&signature, &xml)?;
        Ok(Self {
            name: name.to_owned(),
            mime,
            data,
            xml,
            signature,
            signer: verified.certificate,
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
        Self::assemble(&self.name, self.data, self.xml, signature)
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DATA + MAX_SIG + 2 * MAX_XML {
            return Err(Error::Package("archive too large"));
        }
        let mut archive = ZipArchive::new(Cursor::new(bytes))?;
        if archive.len() != 4
            || archive.has_duplicate_names()
            || archive.has_overlapping_entries()?
        {
            return Err(Error::Package("unexpected ZIP entries"));
        }
        archive.validate_header_consistency()?;
        let mut payload = None;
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
                MANIFEST => MAX_XML,
                SIGNATURE => MAX_SIG,
                _ if valid_name(&name) => MAX_DATA,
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
                "mimetype" if buf == MIME => (),
                "mimetype" => return Err(Error::Package("wrong mimetype")),
                MANIFEST => xml = Some(buf),
                SIGNATURE => signature = Some(buf),
                _ if payload.is_none() => payload = Some((name, buf)),
                _ => return Err(Error::Package("unsigned entry")),
            }
        }
        let (name, data) = payload.ok_or(Error::Package("missing payload"))?;
        Self::assemble(
            &name,
            data,
            xml.ok_or(Error::Package("missing manifest"))?,
            signature.ok_or(Error::Package("missing signature"))?,
        )
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in [
            ("mimetype", MIME),
            (self.name(), self.document()),
            (SIGNATURE, self.signature()),
            (MANIFEST, self.manifest()),
        ] {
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
