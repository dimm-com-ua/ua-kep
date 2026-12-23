#![cfg(any(feature = "pades", feature = "xades"))]
use ua_kep::{
    Certificate, Decode, PureRust,
    report::{Format, Status, VerificationReport},
};

fn signer() -> PureRust {
    PureRust::signer(
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap(),
        include_bytes!("data/test-only.pk8"),
    )
    .unwrap()
}
#[cfg(feature = "pades")]
include!("data/blank.rs");
#[cfg(feature = "pades")]
#[test]
fn pdf_integrity() {
    use ua_kep::pades;
    let original = blank();
    let bytes = pades::sign(&original, &signer()).unwrap();
    assert!(bytes.starts_with(&original));
    #[cfg(feature = "asice")]
    {
        use ua_kep::asice::trust::{Service, Transport, TrustStore};
        struct Offline;
        impl Transport for Offline {
            fn fetch(&self, _: Service, _: &str, _: &[u8]) -> ua_kep::Result<Vec<u8>> {
                Err(ua_kep::Error::Unsupported)
            }
        }
        let root = Certificate::from_der(include_bytes!("data/test.cer")).unwrap();
        let store = TrustStore::new(vec![root]).unwrap();
        assert_eq!(pades::level(&bytes).unwrap(), pades::Level::B);
        assert!(pades::validate_lt(&bytes, &store).is_err());
        for target in [pades::Level::T, pades::Level::Lt] {
            assert!(pades::upgrade(&bytes, target, &store, &Offline).is_err());
        }
    }
    let r = VerificationReport::auto(&bytes, None);
    assert_eq!(r.format, Format::Pades);
    assert_eq!(r.integrity, Status::Valid);
    assert_eq!(r.status, Status::Indeterminate);
    assert_eq!(r.documents[0].size, bytes.len());
    assert!(pades::sign(&bytes, &signer()).is_err());
    assert!(pades::verify(&[&bytes[..], b" "].concat()).is_err());
    assert_ne!(
        VerificationReport::auto(&bytes, Some(&original)).integrity,
        Status::Valid
    );
    for needle in [
        b"612".as_slice(),
        b"/ByteRange[0",
        b"/Contents<",
        b"00000000>",
    ] {
        let mut altered = bytes.clone();
        let i = altered
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        altered[i + needle.len() - 1] ^= 1;
        assert!(pades::verify(&altered).is_err());
    }
}
#[cfg(feature = "xades")]
#[test]
fn xml_integrity() {
    use ua_kep::xades;
    for doc in [b"".as_slice(), b"hello", b"\xff\x00<test/>"] {
        let xml = xades::sign(doc, &signer()).unwrap();
        assert_eq!(xades::verify(&xml).unwrap().content, doc);
        let r = VerificationReport::auto(&xml, Some(doc));
        assert_eq!(r.format, Format::Xades);
        assert_eq!(r.integrity, Status::Valid);
        assert_eq!(r.status, Status::Indeterminate);
        assert_eq!(
            VerificationReport::auto(&xml, Some(b"wrong")).status,
            Status::Invalid
        );
    }
    let xml = String::from_utf8(xades::sign(b"hello", &signer()).unwrap()).unwrap();
    for (old, new) in [
        ("aGVsbG8=", "aGVsbGE="),
        ("#payload", "https://example.org"),
        ("Id=\"payload\"", "Id=\"props\""),
        ("application/octet-stream", "text/plain"),
        (
            "</ds:Signature>",
            "<ds:Object Id=\"payload\"/></ds:Signature>",
        ),
        ("<ds:SignatureValue>", "<ds:SignatureValue>AA"),
    ] {
        assert!(xml.contains(old));
        assert!(xades::verify(xml.replace(old, new).as_bytes()).is_err());
    }
}
#[cfg(all(feature = "xades", feature = "keys"))]
#[test]
fn other_xml_keys() {
    for bytes in [
        include_bytes!("data/v3/p384.p12").as_slice(),
        include_bytes!("data/v3/p521.p12"),
        include_bytes!("data/v3/rsa.p12"),
    ] {
        let key = ua_kep::keys::KeyStore::open(bytes, Some("example"))
            .unwrap()
            .signer(None)
            .unwrap();
        let xml = ua_kep::xades::sign(b"abc", &key).unwrap();
        assert_eq!(ua_kep::xades::verify(&xml).unwrap().content, b"abc");
    }
}

#[cfg(feature = "pades")]
#[test]
fn pyhanko_signature() {
    let pdf = include_bytes!("data/v8/pyhanko.pdf");
    let signed = ua_kep::pades::verify(pdf).unwrap();
    assert_eq!(
        signed.certificate,
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap()
    );
    assert_eq!(VerificationReport::auto(pdf, None).integrity, Status::Valid);
}

#[cfg(feature = "xades")]
#[test]
fn xmlsec_signature() {
    let xml = include_bytes!("data/v8/xmlsec.xml");
    let checked = ua_kep::xades::verify(xml).unwrap();
    assert_eq!(checked.content, b"hello");
    assert_eq!(
        checked.certificate,
        Certificate::from_der(include_bytes!("data/test.cer")).unwrap()
    );
}

#[cfg(all(feature = "pades", feature = "xades"))]
#[test]
#[ignore = "requires a trusted Python interpreter with pyHanko and XMLSec"]
fn independent_readers() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let python =
        std::env::var_os("UA_KEP_INTEROP_PYTHON").expect("select a test virtual environment");
    let mut child = Command::new(python)
        .args(["-I", "tests/verify_ades.py"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let xml = ua_kep::xades::sign(b"hello", &signer()).unwrap();
    let pdf = ua_kep::pades::sign(&blank(), &signer()).unwrap();
    {
        let mut stream = child.stdin.take().unwrap();
        stream.write_all(&(xml.len() as u32).to_be_bytes()).unwrap();
        stream.write_all(&xml).unwrap();
        stream.write_all(&pdf).unwrap();
    }
    assert!(child.wait().unwrap().success());
}

#[cfg(feature = "pades")]
#[test]
fn scanner_xref_is_fixed_before_pdf_signing() {
    use ua_kep::pades;
    let (short, standard) = scanner_pdf();
    for input in [&short, &standard] {
        let signed = pades::sign(input, &signer()).unwrap();
        assert!(signed.starts_with(&standard));
        pades::verify(&signed).unwrap();
        assert!(pades::sign(&signed, &signer()).is_err());
    }
}
