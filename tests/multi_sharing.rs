#![cfg(feature = "multi-sharing")]
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::{Cursor, Read, Write};
use ua_kep::{Certificate, Decode, diia::SharingReceiver, keys::KeyStore};
use zip::{AesMode, ZipArchive, ZipWriter, write::SimpleFileOptions};

const ZIP: &[u8] = include_bytes!("data/multi/multi-sharing.zip");
const PASS: &str = "test-password";
fn fixture(run: impl FnOnce(SharingReceiver<'_>, Certificate, String)) {
    let key = KeyStore::open(include_bytes!("data/v6/recipient.pk8"), None).unwrap();
    let recipient = Certificate::from_der(include_bytes!("data/v6/recipient.cer")).unwrap();
    let seal = Certificate::from_der(include_bytes!("data/multi/seal.cer")).unwrap();
    let user = Certificate::from_der(include_bytes!("data/multi/user.cer")).unwrap();
    run(
        SharingReceiver {
            key: &key,
            recipient: &recipient,
            originators: &[],
            seal: &seal,
        },
        user,
        STANDARD.encode(include_bytes!("data/multi/reference.p7m")),
    );
}

#[test]
fn independent_callback() {
    fixture(|r, user, data| {
        let req = r
            .multi_sharing_request("req-42", "offer-75", &data)
            .unwrap();
        assert_eq!(req.offer_request_id(), "offer-75");
        assert_eq!(
            req.password_path(),
            "/api/v1/acquirers/offer-request/offer-75/password"
        );
        for packet in [
            req.open(ZIP, PASS.as_bytes(), &user).unwrap(),
            req.open_base64(&STANDARD.encode(ZIP), PASS.as_bytes(), &user)
                .unwrap(),
        ] {
            assert_eq!(packet.documents.len(), 2);
            assert_eq!(packet.signed_metadata()[0], 0x30);
            for (i, d) in packet.documents.iter().enumerate() {
                assert_eq!(d.document_type, "vehicle-license");
                assert_eq!(d.file_name, format!("vehicle-license:{}.pdf", i + 1));
                assert_eq!(
                    d.pdf(),
                    format!("%PDF-1.7\n% TEST {}\n%%EOF\n", d.file_name).as_bytes()
                );
                assert_ne!(d.user_signature().unwrap(), d.signed_cms());
            }
        }
    });
}
#[test]
fn request_and_credentials() {
    fixture(|r, user, data| {
        for (id, offer) in [
            ("other", "offer-75"),
            ("req-42", "wrong"),
            ("req-42", "../offer"),
        ] {
            assert!(r.multi_sharing_request(id, offer, &data).is_err());
        }
        assert!(
            r.multi_sharing_request("req-42", "offer-75", &data[4..])
                .is_err()
        );
        let req = r
            .multi_sharing_request("req-42", "offer-75", &data)
            .unwrap();
        assert!(req.open(ZIP, b"wrong", &user).is_err());
        assert!(req.open(ZIP, PASS.as_bytes(), r.seal).is_err());
        let other = Certificate::from_der(include_bytes!("data/v6/signer.cer")).unwrap();
        assert!(req.open(ZIP, PASS.as_bytes(), &other).is_err());
        let mut damaged = ZIP.to_vec();
        let mut reader = ZipArchive::new(Cursor::new(ZIP)).unwrap();
        let file = reader.by_index_raw(0).unwrap();
        damaged[(file.data_start().unwrap() + file.compressed_size() - 1) as usize] ^= 1;
        assert!(req.open(&damaged, PASS.as_bytes(), &user).is_err());
    });
}

#[test]
fn reject_repacked_entries() {
    fixture(|r, user, data| {
        let req = r
            .multi_sharing_request("req-42", "offer-75", &data)
            .unwrap();
        let mut reader = ZipArchive::new(Cursor::new(ZIP)).unwrap();
        let mut entries = Vec::new();
        for i in 0..reader.len() {
            let mut f = reader.by_index_decrypt(i, PASS.as_bytes()).unwrap();
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes).unwrap();
            entries.push((f.name().unwrap().into_owned(), bytes));
        }
        for case in [
            "valid",
            "plaintext",
            "weak",
            "pdf",
            "metadata",
            "role",
            "path",
            "missing",
        ] {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            for (mut name, mut data) in entries.clone() {
                let mut opts =
                    SimpleFileOptions::default().with_aes_encryption(AesMode::Aes256, PASS);
                if name == "vehicle-license:1.pdf" {
                    match case {
                        "pdf" => data.push(1),
                        "path" => name = "../bad.pdf".into(),
                        "plaintext" => opts = SimpleFileOptions::default(),
                        "weak" => {
                            opts = SimpleFileOptions::default()
                                .with_aes_encryption(AesMode::Aes128, PASS)
                        }
                        _ => {}
                    }
                }
                if case == "metadata" && name == "metadata.json" {
                    data.push(b' ');
                }
                if name == "user_vehicle-license:1.pdf.p7s" {
                    if case == "missing" {
                        continue;
                    }
                    if case == "role" {
                        data = entries
                            .iter()
                            .find(|e| e.0 == "vehicle-license:1.pdf.p7s")
                            .unwrap()
                            .1
                            .clone();
                    }
                }
                writer.start_file(name, opts).unwrap();
                writer.write_all(&data).unwrap();
            }
            let zip = writer.finish().unwrap().into_inner();
            assert_eq!(
                req.open(&zip, PASS.as_bytes(), &user).is_ok(),
                case == "valid",
                "{case}"
            );
        }
    });
}
