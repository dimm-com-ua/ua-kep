//! Handle a Diia.Signature callback on a backend: the user signed files in the app.
//! Works offline with a synthetic DSTU signature from the test suite.
//!
//! ```sh
//! cargo run --example diia_signing
//! ```
use base64::{Engine, engine::general_purpose::STANDARD};
use ua_kep::{
    Certificate, Decode, DigestAlgorithm,
    diia::{Original, verify_signing},
};

const APPLICATION: &[u8] = br#"{"type":"synthetic","value":42}"#;

/// Stand-in for the `encodeData` form field that Diia posts to your endpoint.
fn simulated_callback() -> String {
    let signature = STANDARD.encode(include_bytes!("../tests/data/v6/detached.p7s"));
    let body = serde_json::json!({"signedItems": [
        {"name": "application.json", "signature": signature},
        {"name": "archived-copy.json", "signature": signature},
    ]});
    STANDARD.encode(body.to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let encode_data = simulated_callback();
    // The certificate you already associate with this user.
    let user = Certificate::from_der(include_bytes!("../tests/data/v6/signer.cer"))?;

    // Load the expected files from your own request record, never from the callback.
    // Keeping only the digest is enough when a file is stored elsewhere.
    let digest = DigestAlgorithm::Gost34311.hash(APPLICATION);
    let expected = [
        ("application.json", Original::File(APPLICATION)),
        (
            "archived-copy.json",
            Original::Hash(DigestAlgorithm::Gost34311, &digest),
        ),
    ];
    for file in verify_signing(&encode_data, &expected, &user)? {
        println!("{}: {} byte signature", file.name, file.signature.len());
    }

    // An incomplete set or a changed file is refused as a whole.
    assert!(verify_signing(&encode_data, &expected[..1], &user).is_err());
    let changed = [
        ("application.json", Original::File(b"{}")),
        ("archived-copy.json", Original::File(APPLICATION)),
    ];
    assert!(verify_signing(&encode_data, &changed, &user).is_err());
    println!("Files match the request. Check signer trust and revocation separately.");
    Ok(())
}
