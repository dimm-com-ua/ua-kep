use super::*;
use crate::{
    Certificate, Encode,
    asice::{
        Evidence,
        trust::{Transport, TrustStore, Validation, pdf_cms},
    },
};
use lopdf::Stream;

/// Target for a timestamped signature. The basic profile remains available via sign().
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Basic signature without trusted time.
    B,
    /// Signature with a trusted timestamp.
    T,
    /// Timestamp plus certificates and revocation evidence for offline validation.
    Lt,
}

#[derive(Default)]
struct Dss {
    certs: Vec<Vec<u8>>,
    ocsp: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
}

impl Dss {
    fn append(&self, signed: &[u8]) -> Result<Vec<u8>> {
        let source = load(signed)?;
        let root = source
            .trailer
            .get(b"Root")
            .and_then(Object::as_reference)
            .map_err(|_| Error::Unsupported)?;
        if source
            .catalog()
            .map_err(|_| Error::Unsupported)?
            .has(b"DSS")
        {
            return Err(Error::Unsupported);
        }
        let mut revision = IncrementalDocument::create_from(signed.to_vec(), source);
        revision
            .opt_clone_object_to_new_document(root)
            .map_err(|_| Error::Unsupported)?;
        let doc = &mut revision.new_document;
        let mut dss = dictionary! {};
        for (key, values) in [
            ("Certs", &self.certs),
            ("OCSPs", &self.ocsp),
            ("CRLs", &self.crls),
        ] {
            if values.is_empty() {
                continue;
            }
            let mut refs = Vec::<Object>::new();
            for bytes in values {
                refs.push(
                    doc.add_object(Stream::new(dictionary! {}, bytes.clone()))
                        .into(),
                );
            }
            dss.set(key, refs);
        }
        let id = doc.add_object(dss);
        doc.get_dictionary_mut(root)
            .map_err(|_| Error::Unsupported)?
            .set("DSS", id);
        let mut out = Vec::new();
        revision.save_to(&mut out).map_err(|_| Error::Unsupported)?;
        if out.len() > LIMIT || !out.starts_with(signed) {
            return Err(Error::Unsupported);
        }
        Ok(out)
    }

    fn read(doc: &Document) -> Option<Self> {
        let catalog = doc.catalog().ok()?;
        let dss = doc.get_dict_in_dict(catalog, b"DSS").ok()?;
        let mut remaining = 16 * 1024 * 1024usize;
        let mut read = |key: &[u8], max: usize| -> Option<Vec<Vec<u8>>> {
            if !dss.has(key) {
                return Some(vec![]);
            }
            let refs = dss.get(key).ok()?.as_array().ok()?;
            if refs.len() > max {
                return None;
            }
            refs.iter()
                .map(|r| {
                    let stream = doc
                        .get_object(r.as_reference().ok()?)
                        .ok()?
                        .as_stream()
                        .ok()?;
                    if stream.dict.has(b"Filter") || stream.content.is_empty() {
                        return None;
                    }
                    remaining = remaining.checked_sub(stream.content.len())?;
                    Some(stream.content.clone())
                })
                .collect()
        };
        Some(Self {
            certs: read(b"Certs", 64)?,
            ocsp: read(b"OCSPs", 32)?,
            crls: read(b"CRLs", 32)?,
        })
    }
}

pub(crate) struct Checked {
    pub(crate) verified: VerifiedContent,
    cms: Vec<u8>,
    material: Evidence,
    crls: Vec<Vec<u8>>,
    level: Level,
}

pub(crate) fn checked(pdf: &[u8]) -> Result<Checked> {
    let doc = load(pdf)?;
    let mut dss = None;
    let (left, right, cms, end) = if let Some((l, r, c)) = extract(&doc, pdf) {
        (l, r, c, pdf.len())
    } else {
        // Never ignore an unsigned suffix. Recreate the only allowed incremental
        // update from the signed prefix and the raw evidence, then compare all bytes.
        let values = Dss::read(&doc).ok_or(Error::InvalidSignature)?;
        if values.certs.is_empty() || values.ocsp.is_empty() {
            return Err(Error::InvalidSignature);
        }
        let ranges = doc
            .objects
            .values()
            .filter_map(|obj| obj.as_dict().ok()?.get(b"ByteRange").ok()?.as_array().ok())
            .next()
            .ok_or(Error::InvalidSignature)?;
        let number = |i: usize| {
            ranges
                .get(i)
                .and_then(|o| o.as_i64().ok())
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(Error::InvalidSignature)
        };
        let end = number(2)?
            .checked_add(number(3)?)
            .filter(|n| *n < pdf.len())
            .ok_or(Error::InvalidSignature)?;
        let signed = &pdf[..end];
        let (l, r, c) = extract(&load(signed)?, signed).ok_or(Error::InvalidSignature)?;
        if values.append(signed)? != pdf {
            return Err(Error::InvalidSignature);
        }
        dss = Some(values);
        (l, r, c, end)
    };
    let data = [&pdf[..left], &pdf[right..end]].concat();
    let (verified, mut material) = pdf_cms(&cms, &data)?;
    let mut level = if material.timestamp_token.is_some() {
        Level::T
    } else {
        Level::B
    };
    let mut crls = vec![];
    if let Some(values) = dss {
        if level != Level::T {
            return Err(Error::InvalidSignature);
        }
        for raw in values.certs {
            let c = Certificate::from_der(&raw)?;
            if !material.certificates.contains(&c) {
                material.certificates.push(c);
            }
        }
        for raw in &values.ocsp {
            x509_ocsp::OcspResponse::from_der(raw)?;
        }
        for raw in &values.crls {
            x509_cert::crl::CertificateList::from_der(raw)?;
        }
        material.ocsp_responses.extend(values.ocsp);
        crls = values.crls;
        level = Level::Lt;
    }
    Ok(Checked {
        verified,
        cms,
        material,
        crls,
        level,
    })
}

/// Inspect the structure after integrity verification. This does not grant trust.
pub fn level(pdf: &[u8]) -> Result<Level> {
    Ok(checked(pdf)?.level)
}

/// Check signer and TSA paths and revocation evidence offline against explicit anchors.
pub fn validate_lt(pdf: &[u8], store: &TrustStore) -> Result<Validation> {
    checked(pdf)?.validate_lt(store)
}

impl Checked {
    pub(crate) fn validate_lt(self, store: &TrustStore) -> Result<Validation> {
        let c = self;
        if c.level != Level::Lt {
            return Err(Error::Trust("missing PDF validation evidence"));
        }
        store.pdf_validation(&c.cms, c.material, c.crls, &c.verified.certificate)
    }
}

/// Sign a PDF; T and LT fail closed on unavailable or invalid evidence.
pub fn sign_with_level(
    pdf: &[u8],
    signer: &PureRust,
    level: Level,
    store: &TrustStore,
    transport: &dyn Transport,
) -> Result<Vec<u8>> {
    let basic = sign(pdf, signer)?;
    if level == Level::B {
        return Ok(basic);
    }
    upgrade(&basic, level, store, transport)
}

/// Timestamp a basic signature in its original Contents reservation. The timestamp
/// attests to existence at issuance, not the original claimed signing time.
pub fn upgrade(
    pdf: &[u8],
    target: Level,
    store: &TrustStore,
    transport: &dyn Transport,
) -> Result<Vec<u8>> {
    if target == Level::B {
        return Err(Error::Unsupported);
    }
    let (left, right, cms) = extract(&load(pdf)?, pdf).ok_or(Error::InvalidSignature)?;
    let data = [&pdf[..left], &pdf[right..]].concat();
    let (stamped, material, crls) =
        store.timestamp_evidence(&data, &cms, transport, target == Level::Lt)?;
    if stamped.len() > (right - left - 2) / 2 {
        return Err(Error::Package("insufficient PDF Contents reservation"));
    }
    let mut signed = pdf.to_vec();
    let slot = &mut signed[left + 1..right - 1];
    slot.fill(b'0');
    for (pair, b) in slot.chunks_exact_mut(2).zip(stamped) {
        pair[0] = HEX[(b >> 4) as usize];
        pair[1] = HEX[(b & 15) as usize];
    }
    if target == Level::Lt {
        let dss = Dss {
            certs: material
                .certificates
                .iter()
                .map(|c| c.to_der())
                .collect::<der::Result<_>>()?,
            ocsp: material.ocsp_responses,
            crls,
        };
        signed = dss.append(&signed)?;
        validate_lt(&signed, store)?;
    } else if level(&signed)? != Level::T {
        return Err(Error::InvalidSignature);
    }
    Ok(signed)
}
