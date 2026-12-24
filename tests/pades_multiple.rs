#![cfg(feature = "pades")]
//! Forms, second signatures and forbidden changes between signatures.
use lopdf::{Document, IncrementalDocument, Object, dictionary};
use ua_kep::{Certificate, Decode, PureRust, pades};

include!("data/blank.rs");

fn signer() -> PureRust {
    PureRust::signer(
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap(),
        include_bytes!("data/test-only.pk8"),
    )
    .unwrap()
}

/// Append an arbitrary incremental revision, as an editor or an attacker would.
fn edit(pdf: &[u8], change: impl FnOnce(&mut IncrementalDocument)) -> Vec<u8> {
    let doc = Document::load_mem(pdf).unwrap();
    let mut revision = IncrementalDocument::create_from(pdf.to_vec(), doc);
    change(&mut revision);
    let mut out = Vec::new();
    revision.save_to(&mut out).unwrap();
    assert!(out.starts_with(pdf));
    out
}
fn root(pdf: &[u8]) -> lopdf::ObjectId {
    let doc = Document::load_mem(pdf).unwrap();
    doc.trailer.get(b"Root").unwrap().as_reference().unwrap()
}
fn page(pdf: &[u8]) -> lopdf::ObjectId {
    Document::load_mem(pdf).unwrap().page_iter().next().unwrap()
}

/// A text field plus an indirect form, field array and annotation array.
fn with_form() -> Vec<u8> {
    let pdf = blank();
    let (root, page) = (root(&pdf), page(&pdf));
    edit(&pdf, |r| {
        for id in [root, page] {
            r.opt_clone_object_to_new_document(id).unwrap();
        }
        let d = &mut r.new_document;
        let field = d.add_object(dictionary! {
            "Type"=>"Annot","Subtype"=>"Widget","FT"=>"Tx","P"=>page,
            "T"=>Object::string_literal("Signature1"),"V"=>Object::string_literal("100"),
            "Rect"=>vec![10.into(),10.into(),90.into(),30.into()]
        });
        let fields = d.add_object(vec![Object::from(field)]);
        let annots = d.add_object(vec![Object::from(field)]);
        let form = d.add_object(dictionary! {"Fields"=>fields});
        d.get_dictionary_mut(root).unwrap().set("AcroForm", form);
        d.get_dictionary_mut(page).unwrap().set("Annots", annots);
    })
}

#[test]
fn two_parties_sign_one_contract() {
    for original in [blank(), with_form(), scanner_pdf().1] {
        let first = pades::sign_additional(&original, &signer()).unwrap();
        assert!(first.starts_with(&original));
        let one = pades::verify_all(&first).unwrap();
        assert_eq!(one.len(), 1);
        assert!(one[0].covers_document && !one[0].visible);
        let second = pades::sign_additional(&first, &signer()).unwrap();
        let third = pades::sign_additional(&second, &signer()).unwrap();
        assert!(third.starts_with(&second) && second.starts_with(&first));
        let all = pades::verify_all(&third).unwrap();
        assert_eq!(
            all.iter().map(|s| s.signed_len).collect::<Vec<_>>(),
            [first.len(), second.len(), third.len()]
        );
        assert_eq!(
            all.iter().map(|s| s.covers_document).collect::<Vec<_>>(),
            [false, false, true]
        );
        let names: std::collections::BTreeSet<_> = all.iter().map(|s| &s.field_name).collect();
        assert_eq!(names.len(), 3);
        // The established entry points keep their single-signature contract.
        assert!(pades::verify(&third).is_err());
        assert!(pades::sign(&first, &signer()).is_err());
    }
}

#[test]
fn single_signature_files_are_accepted() {
    let signed = pades::sign(&blank(), &signer()).unwrap();
    assert_eq!(pades::verify_all(&signed).unwrap().len(), 1);
    assert_eq!(
        pades::verify_all(include_bytes!("data/v8/pyhanko.pdf"))
            .unwrap()
            .len(),
        1
    );
    let both = pades::sign_additional(include_bytes!("data/v8/pyhanko.pdf"), &signer()).unwrap();
    assert_eq!(pades::verify_all(&both).unwrap().len(), 2);
    assert!(pades::verify_all(&blank()).is_err());
    // Both signatures and the second revision were written by pyHanko.
    let independent = include_bytes!("data/v8/pyhanko-two.pdf");
    let all = pades::verify_all(independent).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].field_name, "Buyer");
    let three = pades::sign_additional(independent, &signer()).unwrap();
    assert_eq!(pades::verify_all(&three).unwrap().len(), 3);
}

#[test]
fn every_byte_range_is_checked() {
    let first = pades::sign_additional(&with_form(), &signer()).unwrap();
    let both = pades::sign_additional(&first, &signer()).unwrap();
    for at in [
        both.windows(5).position(|w| w == b"(100)").unwrap() + 1,
        first.len() + 20,
        both.len() - 8,
    ] {
        let mut altered = both.clone();
        altered[at] ^= 1;
        assert!(pades::verify_all(&altered).is_err(), "byte {at}");
    }
    assert!(pades::verify_all(&[&both[..], b" "].concat()).is_err());
}

#[test]
fn content_changes_between_signatures_are_rejected() {
    let first = pades::sign_additional(&with_form(), &signer()).unwrap();
    let (root, page) = (root(&first), page(&first));
    let field = Document::load_mem(&first)
        .unwrap()
        .objects
        .iter()
        .find(|(_, o)| {
            o.as_dict().is_ok_and(|d| {
                d.get(b"FT").and_then(Object::as_name).ok() == Some(b"Tx".as_slice())
            })
        })
        .map(|(id, _)| *id)
        .unwrap();
    type Change = Box<dyn FnOnce(&mut IncrementalDocument)>;
    let set = |id, key: &'static str, value: Object| -> Change {
        Box::new(move |r| {
            r.opt_clone_object_to_new_document(id).unwrap();
            let dict = r.new_document.get_dictionary_mut(id).unwrap();
            dict.set(key, value);
        })
    };
    let changes: Vec<(&str, Change)> = vec![
        ("form value", set(field, "V", Object::string_literal("999"))),
        ("page size", set(page, "MediaBox", vec![0.into(); 4].into())),
        (
            "catalog action",
            set(root, "OpenAction", vec![page.into()].into()),
        ),
        (
            "dropped annotations",
            set(page, "Annots", Vec::<Object>::new().into()),
        ),
        ("dropped form", set(root, "AcroForm", dictionary! {}.into())),
        (
            "new page content",
            Box::new(move |r| {
                r.opt_clone_object_to_new_document(page).unwrap();
                let d = &mut r.new_document;
                let s = d.add_object(lopdf::Stream::new(dictionary! {}, b"q Q".to_vec()));
                d.get_dictionary_mut(page).unwrap().set("Contents", s);
            }),
        ),
        (
            "overlay annotation",
            Box::new(move |r| {
                r.opt_clone_object_to_new_document(page).unwrap();
                let d = &mut r.new_document;
                let a = d.add_object(dictionary! {"Type"=>"Annot","Subtype"=>"FreeText"});
                d.get_dictionary_mut(page)
                    .unwrap()
                    .set("Annots", vec![Object::from(a)]);
            }),
        ),
    ];
    for (name, change) in changes {
        let changed = edit(&first, change);
        assert!(pades::verify_all(&changed).is_err(), "{name}, unsigned");
        // A second signature must not launder the change.
        let signed = pades::sign_additional(&changed, &signer()).unwrap();
        assert!(pades::verify_all(&signed).is_err(), "{name}, signed");
    }
}

#[test]
fn dangling_reference_cannot_be_defined_later() {
    let pdf = blank();
    let page = page(&pdf);
    let target = (900, 0);
    let prepared = edit(&pdf, |r| {
        r.opt_clone_object_to_new_document(page).unwrap();
        r.new_document
            .get_dictionary_mut(page)
            .unwrap()
            .set("Contents", Object::Reference(target));
    });
    let signed = pades::sign_additional(&prepared, &signer()).unwrap();
    assert!(pades::verify_all(&signed).is_ok());
    let changed = edit(&signed, |r| {
        r.new_document.set_object(
            target,
            lopdf::Stream::new(dictionary! {}, b"0 0 9 9 re f".to_vec()),
        );
    });
    assert!(pades::verify_all(&changed).is_err());
    let again = pades::sign_additional(&changed, &signer()).unwrap();
    assert!(pades::verify_all(&again).is_err());
}

#[test]
fn unsupported_documents_are_refused() {
    let pdf = blank();
    let root = root(&pdf);
    for (key, value) in [
        ("Perms", Object::from(dictionary! {})),
        (
            "AcroForm",
            dictionary! {"XFA"=>Object::string_literal("x")}.into(),
        ),
    ] {
        let input = edit(&pdf, |r| {
            r.opt_clone_object_to_new_document(root).unwrap();
            r.new_document
                .get_dictionary_mut(root)
                .unwrap()
                .set(key, value);
        });
        assert!(pades::sign_additional(&input, &signer()).is_err(), "{key}");
    }
}

#[test]
#[ignore = "requires an isolated pyHanko, see docs/interoperability.md"]
fn independent_reader() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let python =
        std::env::var_os("UA_KEP_INTEROP_PYTHON").expect("select a test virtual environment");
    let first = pades::sign_additional(&with_form(), &signer()).unwrap();
    let both = pades::sign_additional(&first, &signer()).unwrap();
    let mut child = Command::new(python)
        .args(["-I", "tests/verify_pdf_signatures.py"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&both).unwrap();
    assert!(child.wait().unwrap().success());
}
