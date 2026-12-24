//! Several signatures in one PDF, each in its own incremental revision.
//!
//! Later revisions are compared with the signed ones object by object. Only new
//! signature fields and validation evidence may be added after a signature.
use super::*;
use lopdf::{Dictionary, ObjectId};
use std::collections::BTreeSet;

/// One verified signature of a PDF. Integrity only, no trust decision.
#[non_exhaustive]
pub struct PdfSignature {
    /// Partial name (`T`) of the signature field, for example `Signature1`.
    pub field_name: String,
    /// Length of the revision this signature covers, counted from the start of the file.
    pub signed_len: usize,
    /// Whether the signature covers the entire file. Earlier signatures do not
    /// cover the revisions that later signers appended.
    pub covers_document: bool,
    /// Whether the field shows something on the page. An appearance added by a
    /// later signer can hide content, so show the signed revision when it matters.
    pub visible: bool,
    /// Signed bytes, signer certificate and algorithms.
    pub verified: VerifiedContent,
}

fn direct<'a>(doc: &'a Document, value: &'a Object) -> Option<&'a Object> {
    Some(doc.dereference(value).ok()?.1)
}

fn array(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<Vec<Object>> {
    match dict.get(key) {
        Ok(value) => direct(doc, value)?.as_array().ok().cloned(),
        Err(_) => Some(vec![]),
    }
}

fn form(doc: &Document) -> Option<Option<&Dictionary>> {
    match doc.catalog().ok()?.get(b"AcroForm") {
        Ok(value) => direct(doc, value)?.as_dict().ok().map(Some),
        Err(_) => Some(None),
    }
}

fn is_signature_field(field: &Dictionary) -> bool {
    field
        .get(b"FT")
        .and_then(Object::as_name)
        .is_ok_and(|n| n == b"Sig")
}

fn visible(doc: &Document, field: &Dictionary) -> bool {
    let rect = array(doc, field, b"Rect").unwrap_or_default();
    let n: Vec<f64> = rect
        .iter()
        .filter_map(|v| match v {
            Object::Integer(i) => Some(*i as f64),
            Object::Real(r) => Some(*r),
            _ => None,
        })
        .collect();
    match n.as_slice() {
        [x0, y0, x1, y1] => x0 != x1 && y0 != y1,
        [] => field.has(b"Kids"),
        _ => true,
    }
}

/// Sign a PDF that already contains a form, other signatures, or neither.
///
/// The original bytes are kept and a new revision with one invisible signature
/// field is appended, so earlier signatures stay valid. Use this for a second
/// party signing the same contract. [`sign`] keeps rejecting such files.
///
/// Existing signatures are not verified here. Call [`verify_all`] first when
/// you rely on them. Encrypted files, XFA forms and documents with certification
/// permissions are unsupported. The result is a basic signature without a timestamp.
///
/// ```no_run
/// # fn run(contract: &[u8], seller: &ua_kep::PureRust, buyer: &ua_kep::PureRust) -> ua_kep::Result<()> {
/// use ua_kep::pades;
/// let first = pades::sign_additional(contract, seller)?;
/// let both = pades::sign_additional(&first, buyer)?;
/// assert_eq!(pades::verify_all(&both)?.len(), 2);
/// # Ok(())
/// # }
/// ```
pub fn sign_additional(pdf: &[u8], signer: &PureRust) -> Result<Vec<u8>> {
    let source = load(pdf)?;
    let input = signing_input(pdf, source.xref_start)?;
    let signed_before = source
        .objects
        .values()
        .any(|o| o.as_dict().is_ok_and(|d| d.has(b"ByteRange")));
    // Repairing the old cross-reference table would break existing signatures.
    if signed_before && input.len() != pdf.len() {
        return Err(Error::Unsupported);
    }
    let pdf = input.as_ref();
    let time = der::DateTime::from_system_time(std::time::SystemTime::now())?;
    let (out, id) = append_field(pdf, source, time).ok_or(Error::Unsupported)?;
    if out.len() > LIMIT || !out.starts_with(pdf) {
        return Err(Error::Unsupported);
    }
    let out = seal(pdf, out, signer)?;
    let (left, right, cms) = contents(&load(&out)?, &out, id).ok_or(Error::InvalidSignature)?;
    PureRust::verify_embedded(&cms, Some(&[&out[..left], &out[right..]].concat()))?;
    Ok(out)
}

fn append_field(
    bytes: &[u8],
    source: Document,
    time: der::DateTime,
) -> Option<(Vec<u8>, ObjectId)> {
    let root = source.trailer.get(b"Root").ok()?.as_reference().ok()?;
    let catalog = source.catalog().ok()?;
    if catalog.has(b"Perms") {
        return None;
    }
    let old_form = form(&source)?.cloned().unwrap_or_default();
    if old_form.has(b"XFA") {
        return None;
    }
    let form_id = catalog
        .get(b"AcroForm")
        .ok()
        .and_then(|v| v.as_reference().ok());
    let mut fields = array(&source, &old_form, b"Fields")?;
    let flags = match old_form.get(b"SigFlags") {
        Ok(v) => direct(&source, v)?.as_i64().ok()?,
        Err(_) => 0,
    };
    let page = source.page_iter().next()?;
    let mut annotations = array(&source, source.get_dictionary(page).ok()?, b"Annots")?;
    let names: BTreeSet<Vec<u8>> = source
        .objects
        .values()
        .filter_map(|o| Some(o.as_dict().ok()?.get(b"T").ok()?.as_str().ok()?.to_vec()))
        .collect();
    let name = (1..=names.len() + 1)
        .map(|n| format!("Signature{n}"))
        .find(|n| !names.contains(n.as_bytes()))?;

    let mut revision = IncrementalDocument::create_from(bytes.to_vec(), source);
    for id in [Some(root), Some(page), form_id].into_iter().flatten() {
        revision.opt_clone_object_to_new_document(id).ok()?;
    }
    let doc = &mut revision.new_document;
    let (sig, widget) = add_signature(doc, page, &name, time);
    annotations.push(widget.into());
    fields.push(widget.into());
    doc.get_dictionary_mut(page)
        .ok()?
        .set("Annots", annotations);
    let mut new_form = old_form;
    new_form.set("Fields", fields);
    new_form.set("SigFlags", flags | 3);
    if let Some(id) = form_id {
        *doc.get_dictionary_mut(id).ok()? = new_form;
    } else {
        let id = doc.add_object(new_form);
        doc.get_dictionary_mut(root).ok()?.set("AcroForm", id);
    }
    let mut output = Vec::new();
    revision.save_to(&mut output).ok()?;
    Some((output, sig))
}

/// Verify every signature of a PDF and all changes made between them.
///
/// Signatures are returned oldest first. The call fails if any signature is
/// invalid or unsupported, or if a revision after a signature does more than add
/// signature fields or validation evidence. It accepts everything [`verify`] accepts.
/// Trust in the signers is a separate decision.
///
/// Check who signed, and how many times, against your own expectations: a file
/// with one missing signature is still valid on its own.
pub fn verify_all(pdf: &[u8]) -> Result<Vec<PdfSignature>> {
    let doc = load(pdf)?;
    let fields = signature_fields(&doc).ok_or(Error::InvalidSignature)?;
    let total = doc
        .objects
        .values()
        .filter(|o| o.as_dict().is_ok_and(|d| d.has(b"ByteRange")))
        .count();
    if fields.is_empty() || fields.len() != total || total > MAX_SIGNATURES {
        return Err(Error::InvalidSignature);
    }
    let mut ordered = fields
        .into_iter()
        .map(|(name, shown, id)| {
            let end = revision_end(&doc, id).filter(|n| *n <= pdf.len())?;
            Some((end, name, shown, id))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::InvalidSignature)?;
    ordered.sort_by_key(|v| v.0);
    if ordered
        .windows(2)
        .any(|w| w[0].0 == w[1].0 || w[0].3 == w[1].3)
    {
        return Err(Error::InvalidSignature);
    }
    let mut result = Vec::new();
    let mut previous: Option<Document> = None;
    let mut last_end = 0;
    for (end, field_name, visible, id) in ordered {
        let signed = &pdf[..end];
        let revision = load(signed).map_err(|_| Error::InvalidSignature)?;
        if let Some(old) = &previous {
            permitted(old, &revision, last_end).ok_or(Error::InvalidSignature)?;
        }
        let (left, right, cms) = contents(&revision, signed, id).ok_or(Error::InvalidSignature)?;
        let data = [&signed[..left], &signed[right..]].concat();
        result.push(PdfSignature {
            field_name,
            signed_len: end,
            covers_document: end == pdf.len(),
            visible,
            verified: check(&cms, &data)?,
        });
        previous = Some(revision);
        last_end = end;
    }
    if let Some(old) = &previous
        && result.last().is_some_and(|s| !s.covers_document)
    {
        permitted(old, &doc, last_end).ok_or(Error::InvalidSignature)?;
    }
    Ok(result)
}

const MAX_SIGNATURES: usize = 32;

fn check(cms: &[u8], data: &[u8]) -> Result<VerifiedContent> {
    // The archive-aware reader also accepts embedded timestamps and evidence.
    #[cfg(feature = "asice")]
    {
        crate::asice::trust::pdf_cms(cms, data).map(|v| v.0)
    }
    #[cfg(not(feature = "asice"))]
    {
        PureRust::verify_embedded(cms, Some(data))
    }
}

fn revision_end(doc: &Document, id: ObjectId) -> Option<usize> {
    let range = doc
        .get_dictionary(id)
        .ok()?
        .get(b"ByteRange")
        .ok()?
        .as_array()
        .ok()?;
    let number = |i: usize| usize::try_from(range.get(i)?.as_i64().ok()?).ok();
    number(2)?.checked_add(number(3)?)
}

/// Signed fields of the form as (name, visible, signature dictionary).
fn signature_fields(doc: &Document) -> Option<Vec<(String, bool, ObjectId)>> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue = array(doc, form(doc)??, b"Fields")?;
    while let Some(item) = queue.pop() {
        let id = item.as_reference().ok()?;
        if !seen.insert(id) || seen.len() > 10_000 {
            return None;
        }
        let field = doc.get_dictionary(id).ok()?;
        if is_signature_field(field) {
            if let Ok(value) = field.get(b"V") {
                let name = field
                    .get(b"T")
                    .and_then(Object::as_str)
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                found.push((name, visible(doc, field), value.as_reference().ok()?));
            }
        } else {
            queue.extend(array(doc, field, b"Kids")?);
        }
    }
    Some(found)
}

fn references(value: &Object, out: &mut Vec<ObjectId>) {
    match value {
        Object::Reference(id) => out.push(*id),
        Object::Array(items) => items.iter().for_each(|v| references(v, out)),
        Object::Dictionary(dict) => dict.iter().for_each(|(_, v)| references(v, out)),
        Object::Stream(stream) => stream.dict.iter().for_each(|(_, v)| references(v, out)),
        _ => (),
    }
}

/// Cross-reference and object streams. They repeat trailer keys such as Info.
fn is_structure(value: &Object) -> bool {
    value.as_stream().is_ok_and(|s| {
        s.dict
            .get(b"Type")
            .and_then(Object::as_name)
            .is_ok_and(|n| n == b"XRef" || n == b"ObjStm")
    })
}

/// Every key outside `except` must be the same in both dictionaries.
fn same_except(old: &Dictionary, new: &Dictionary, except: &[&[u8]]) -> bool {
    let kept = |a: &Dictionary, b: &Dictionary| {
        a.iter()
            .all(|(k, v)| except.contains(&k.as_slice()) || b.get(k).is_ok_and(|w| w == v))
    };
    kept(old, new) && kept(new, old)
}

/// Some(()) if `new` only adds signature fields or evidence to `old`.
/// The addition must be a real revision with its own cross-reference section
/// after the `signed_len` bytes of `old`, never loose trailing data.
fn permitted(old: &Document, new: &Document, signed_len: usize) -> Option<()> {
    if new.xref_start < signed_len {
        return None;
    }
    let root = old.trailer.get(b"Root").ok()?.as_reference().ok()?;
    if new.trailer.get(b"Root").ok()?.as_reference().ok()? != root {
        return None;
    }
    let mut refs = Vec::new();
    for value in old.objects.values().filter(|v| !is_structure(v)) {
        references(value, &mut refs);
    }
    old.trailer
        .iter()
        .for_each(|(_, v)| references(v, &mut refs));
    // A new object must not give a meaning to a reference that dangled when signed.
    let known: BTreeSet<_> = refs.iter().copied().collect();
    if new
        .objects
        .keys()
        .any(|id| !old.objects.contains_key(id) && known.contains(id))
    {
        return None;
    }

    // Objects that may differ. Each is checked below or used in a single place.
    let mut allowed = BTreeSet::from([root]);
    let (old_catalog, new_catalog) = (old.catalog().ok()?, new.catalog().ok()?);
    if !same_except(
        old_catalog,
        new_catalog,
        &[b"AcroForm", b"DSS", b"Extensions", b"Metadata", b"Version"],
    ) {
        return None;
    }
    let sole = |value: Option<&Object>| {
        value
            .and_then(|v| v.as_reference().ok())
            .filter(|id| refs.iter().filter(|r| *r == id).count() == 1)
            .filter(|id| {
                [old, new].iter().all(|doc| {
                    doc.get_object(*id).is_ok_and(|o| {
                        o.as_dict().is_ok()
                            // XMP metadata is a stream that viewers never paint.
                            || o.as_stream().is_ok_and(|s| {
                                s.dict.has_type(b"Metadata")
                            })
                    })
                })
            })
    };
    allowed.extend(sole(old_catalog.get(b"Metadata").ok()));
    allowed.extend(sole(old.trailer.get(b"Info").ok()));
    allowed.extend(sole(old_catalog.get(b"DSS").ok()));

    let empty = Dictionary::new();
    let had_form = form(old)?;
    let old_form = had_form.unwrap_or(&empty);
    let new_form = match form(new)? {
        Some(v) => v,
        None if had_form.is_none() => &empty,
        None => return None,
    };
    let form_keys: &[&[u8]] = if had_form.is_some() {
        &[b"Fields", b"SigFlags"]
    } else {
        &[b"Fields", b"SigFlags", b"DA", b"DR"]
    };
    if !same_except(old_form, new_form, form_keys) {
        return None;
    }
    let pointer =
        |dict: &Dictionary, key: &[u8]| dict.get(key).ok().and_then(|v| v.as_reference().ok());
    allowed.extend(pointer(old_catalog, b"AcroForm"));
    allowed.extend(pointer(old_form, b"Fields"));
    let fields = array(new, new_form, b"Fields")?;
    let added = fields
        .strip_prefix(array(old, old_form, b"Fields")?.as_slice())?
        .iter()
        .map(|v| v.as_reference().ok())
        .collect::<Option<BTreeSet<_>>>()?;
    for id in &added {
        let field = new.get_dictionary(*id).ok()?;
        if old.objects.contains_key(id) || !is_signature_field(field) || field.has(b"Kids") {
            return None;
        }
    }

    for page in old.page_iter() {
        let (before, after) = (
            old.get_dictionary(page).ok()?,
            new.get_dictionary(page).ok()?,
        );
        if !same_except(before, after, &[b"Annots"]) {
            return None;
        }
        let annotations = array(new, after, b"Annots")?;
        let extra = annotations.strip_prefix(array(old, before, b"Annots")?.as_slice())?;
        if !extra
            .iter()
            .all(|v| v.as_reference().is_ok_and(|id| added.contains(&id)))
        {
            return None;
        }
        allowed.insert(page);
        allowed.extend(pointer(before, b"Annots"));
    }

    for (id, before) in &old.objects {
        // Containers of the file structure itself. Their contents are compared as objects.
        if !known.contains(id) && is_structure(before) {
            continue;
        }
        let after = new.objects.get(id)?;
        if before == after || allowed.contains(id) {
            continue;
        }
        // An empty signature field prepared in advance may be signed later.
        let (before, after) = (before.as_dict().ok()?, after.as_dict().ok()?);
        if !is_signature_field(before)
            || before.has(b"V")
            || !after.has(b"V")
            || !same_except(before, after, &[b"V", b"AP", b"AS", b"M"])
        {
            return None;
        }
    }
    Some(())
}
