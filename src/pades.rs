//! One invisible PDF signature. Only a reproducible validation-only DSS revision
//! may follow the signed revision.
#[cfg(feature = "asice")]
pub(crate) mod long_term;
use crate::{Decode, Error, Provider, PureRust, Result, VerifiedContent};
use der::Reader;
#[cfg(feature = "asice")]
pub use long_term::{Level, level, sign_with_level, upgrade, validate_lt};
mod multiple;
use lopdf::{Document, IncrementalDocument, Object, StringFormat, dictionary, xref::XrefEntry};
pub use multiple::{PdfSignature, sign_additional, verify_all};

const LIMIT: usize = 64 * 1024 * 1024;
const SPACE: usize = 32768;
const PLACEHOLDER: &[u8] = b"[0 1000000001 1000000002 1000000003]";
const HEX: &[u8] = b"0123456789ABCDEF";

fn load(bytes: &[u8]) -> Result<Document> {
    if bytes.len() > LIMIT
        || !bytes.starts_with(b"%PDF-")
        || !bytes.trim_ascii_end().ends_with(b"%%EOF")
    {
        return Err(Error::Unsupported);
    }
    let doc = Document::load_mem(bytes).map_err(|_| Error::Unsupported)?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(Error::Unsupported);
    }
    Ok(doc)
}

/// Add an unsigned signature dictionary and its invisible widget to a new revision.
fn add_signature(
    doc: &mut Document,
    page: lopdf::ObjectId,
    name: &str,
    time: der::DateTime,
) -> (lopdf::ObjectId, lopdf::ObjectId) {
    let date = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    let sig = doc.add_object(dictionary! {
        "Type"=>"Sig","Filter"=>"Adobe.PPKLite","SubFilter"=>"ETSI.CAdES.detached",
        "M"=>Object::string_literal(date),
        "ByteRange"=>vec![0.into(),1000000001.into(),1000000002.into(),1000000003.into()],
        "Contents"=>Object::String(vec![0;SPACE],StringFormat::Hexadecimal)
    });
    let widget = doc.add_object(dictionary! {
        "Type"=>"Annot","Subtype"=>"Widget","FT"=>"Sig","F"=>132,
        "Rect"=>vec![0.into();4],"T"=>Object::string_literal(name),"P"=>page,"V"=>sig
    });
    (sig, widget)
}

fn append(bytes: &[u8], source: Document, time: der::DateTime) -> Option<Vec<u8>> {
    let root = source.trailer.get(b"Root").ok()?.as_reference().ok()?;
    let catalog = source.catalog().ok()?;
    if catalog.has(b"AcroForm")
        || catalog.has(b"Perms")
        || source
            .objects
            .values()
            .any(|o| o.as_dict().is_ok_and(|d| d.has(b"ByteRange")))
    {
        return None;
    }
    let page = source.page_iter().next()?;
    let mut annotations = Vec::new();
    if let Ok(a) = source.get_dictionary(page).ok()?.get(b"Annots") {
        annotations = source.dereference(a).ok()?.1.as_array().ok()?.clone();
    }
    let mut revision = IncrementalDocument::create_from(bytes.to_vec(), source);
    for id in [root, page] {
        revision.opt_clone_object_to_new_document(id).ok()?;
    }
    let doc = &mut revision.new_document;
    let (_, widget) = add_signature(doc, page, "Signature1", time);
    annotations.push(widget.into());
    doc.get_dictionary_mut(page)
        .ok()?
        .set("Annots", annotations);
    let form = doc.add_object(dictionary! {"SigFlags"=>3,"Fields"=>vec![widget.into()]});
    doc.get_dictionary_mut(root).ok()?.set("AcroForm", form);
    let mut output = Vec::new();
    revision.save_to(&mut output).ok()?;
    Some(output)
}

// Some scanners omit the space before a single LF in classic xref
// entries. Strict readers step by 20 bytes and lose the entire signature
// field tree. Pad only exact 19-byte rows of the final table. The objects
// and startxref target are all before the insertion points.
fn signing_input(pdf: &[u8], start: usize) -> Result<std::borrow::Cow<'_, [u8]>> {
    use std::borrow::Cow;
    let Some(table) = pdf.get(start..).and_then(|v| v.strip_prefix(b"xref")) else {
        return Ok(Cow::Borrowed(pdf));
    };
    let mut out = Vec::new();
    let mut copied = 0;
    let mut offset = start + 4;
    for line in table.split_inclusive(|&b| b == b'\n') {
        let text = line.trim_ascii();
        if text.starts_with(b"trailer") {
            if copied == 0 {
                return Ok(Cow::Borrowed(pdf));
            }
            out.extend_from_slice(&pdf[copied..]);
            return Ok(Cow::Owned(out));
        }
        offset += line.len();
        if line.len() == 19
            && line.ends_with(b"\n")
            && line[10] == b' '
            && line[16] == b' '
            && matches!(line[17], b'n' | b'f')
            && line[..10].iter().all(u8::is_ascii_digit)
            && line[11..16].iter().all(u8::is_ascii_digit)
        {
            if out.len() + pdf.len() - copied >= LIMIT {
                return Err(Error::Unsupported);
            }
            out.extend_from_slice(&pdf[copied..offset - 1]);
            out.push(b' ');
            copied = offset - 1;
        } else if !text.is_empty()
            && !text
                .iter()
                .all(|b| b.is_ascii_digit() || b.is_ascii_whitespace() || matches!(b, b'n' | b'f'))
        {
            break;
        }
    }
    Ok(Cow::Borrowed(pdf))
}

/// Append a signature revision to an unencrypted PDF with no previous form or signatures.
/// Malformed LF-only scanner xref rows are padded before computing the signature.
pub fn sign(pdf: &[u8], signer: &PureRust) -> Result<Vec<u8>> {
    let source = load(pdf)?;
    let input = signing_input(pdf, source.xref_start)?;
    let pdf = input.as_ref();
    let out = append(
        pdf,
        source,
        der::DateTime::from_system_time(std::time::SystemTime::now())?,
    )
    .ok_or(Error::Unsupported)?;
    let out = seal(pdf, out, signer)?;
    verify(&out)?;
    Ok(out)
}

/// Fill the ByteRange and Contents placeholders of the revision appended to `pdf`.
fn seal(pdf: &[u8], mut out: Vec<u8>, signer: &PureRust) -> Result<Vec<u8>> {
    if out.len() > LIMIT || !out.starts_with(pdf) {
        return Err(Error::Unsupported);
    }
    let mut locations = out[pdf.len()..]
        .windows(PLACEHOLDER.len())
        .enumerate()
        .filter(|(_, w)| *w == PLACEHOLDER);
    let at = pdf.len() + locations.next().ok_or(Error::Unsupported)?.0;
    if locations.next().is_some() {
        return Err(Error::Unsupported);
    }
    let end = at + PLACEHOLDER.len();
    let left = end + b"/Contents".len();
    let right = left + SPACE * 2 + 2;
    if out.get(end..=left) != Some(b"/Contents<") || out.get(right - 1) != Some(&b'>') {
        return Err(Error::Unsupported);
    }
    let range = format!("[0 {left:010} {right:010} {:010}]", out.len() - right);
    out[at..end].copy_from_slice(range.as_bytes());
    let cms = signer.sign_detached(&[&out[..left], &out[right..]].concat())?;
    if cms.len() > SPACE {
        return Err(Error::Unsupported);
    }
    for (pair, b) in out[left + 1..right - 1].chunks_exact_mut(2).zip(cms) {
        pair[0] = HEX[(b >> 4) as usize];
        pair[1] = HEX[(b & 15) as usize];
    }
    Ok(out)
}

fn extract(doc: &Document, pdf: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let form = doc
        .get_dict_in_dict(doc.catalog().ok()?, b"AcroForm")
        .ok()?;
    let [field] = doc
        .dereference(form.get(b"Fields").ok()?)
        .ok()?
        .1
        .as_array()
        .ok()?
        .as_slice()
    else {
        return None;
    };
    let field = doc.get_dictionary(field.as_reference().ok()?).ok()?;
    if field.get(b"FT").ok()?.as_name().ok()? != b"Sig" {
        return None;
    }
    let id = field.get(b"V").ok()?.as_reference().ok()?;
    if doc
        .objects
        .values()
        .filter(|o| o.as_dict().is_ok_and(|d| d.has(b"ByteRange")))
        .count()
        != 1
    {
        return None;
    }
    contents(doc, pdf, id)
}

/// Locate and strictly check one signature dictionary whose ByteRange ends with `pdf`.
fn contents(doc: &Document, pdf: &[u8], id: lopdf::ObjectId) -> Option<(usize, usize, Vec<u8>)> {
    let dict = doc.get_dictionary(id).ok()?;
    if dict.get(b"Type").ok()?.as_name().ok()? != b"Sig"
        || dict.get(b"SubFilter").ok()?.as_name().ok()? != b"ETSI.CAdES.detached"
        || !dict.get(b"M").ok()?.as_str().ok()?.starts_with(b"D:")
    {
        return None;
    }
    let ranges = dict
        .get(b"ByteRange")
        .ok()?
        .as_array()
        .ok()?
        .iter()
        .map(|v| usize::try_from(v.as_i64().ok()?).ok())
        .collect::<Option<Vec<_>>>()?;
    let [0, left, right, tail]: [usize; 4] = ranges.try_into().ok()? else {
        return None;
    };
    if right.checked_add(tail)? != pdf.len()
        || tail == 0
        || right.checked_sub(left)? <= 2
        || right > doc.xref_start
    {
        return None;
    }
    let XrefEntry::Normal { offset, generation } = doc.reference_table.get(id.0)? else {
        return None;
    };
    let before = pdf.get(*offset as usize..left)?;
    if *generation != id.1
        || !before.starts_with(format!("{} {} obj", id.0, id.1).as_bytes())
        || !before.trim_ascii_end().ends_with(b"/Contents")
        || before.windows(6).any(|w| w == b"endobj")
    {
        return None;
    }
    let raw = pdf
        .get(left..right)?
        .strip_prefix(b"<")?
        .strip_suffix(b">")?;
    let padded = dict.get(b"Contents").ok()?.as_str().ok()?;
    if padded.len() > 4 * 1024 * 1024 || raw.len() != 2 * padded.len() {
        return None;
    }
    for (pair, &b) in raw.chunks_exact(2).zip(padded) {
        if pair[0].to_ascii_uppercase() != HEX[(b >> 4) as usize]
            || pair[1].to_ascii_uppercase() != HEX[(b & 15) as usize]
        {
            return None;
        }
    }
    let mut reader = der::SliceReader::new(padded).ok()?;
    der::asn1::AnyRef::decode(&mut reader).ok()?;
    let n = usize::try_from(reader.position()).ok()?;
    if padded[n..].iter().any(|b| *b != 0) {
        return None;
    }
    Some((left, right, padded[..n].to_vec()))
}

/// Returns the exact concatenated ByteRange as content. Integrity only.
pub fn verify(pdf: &[u8]) -> Result<VerifiedContent> {
    #[cfg(feature = "asice")]
    {
        Ok(long_term::checked(pdf)?.verified)
    }
    #[cfg(not(feature = "asice"))]
    {
        let (left, right, cms) = extract(&load(pdf)?, pdf).ok_or(Error::InvalidSignature)?;
        let data = [&pdf[..left], &pdf[right..]].concat();
        PureRust::verify_embedded(&cms, Some(&data))
    }
}
