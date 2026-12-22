# ua-kep

Rust tools for signing and verifying Ukrainian electronic documents. Read an attached CMS signature, verify a detached `.p7s` against a document, or create and inspect a single-document ASiC-E archive.

**Experimental.** A successful integrity check means the signature matches the bytes and the public key. Use a trusted certificate or validate the certificate path separately. The library makes no determination of legal qualification or signing authority.

```toml
[dependencies]
ua-kep = "0.1"
```

## Verify a document

Pass the exact original bytes, including line endings. For attached signatures, pass `None` and read the returned content.

```rust
use ua_kep::PureRust;

fn verify(document: &[u8], signature: &[u8]) -> ua_kep::Result<String> {
    let checked = PureRust::verify_embedded(signature, Some(document))?;
    Ok(checked.certificate.tbs_certificate.subject.to_string())
}
```

Try the bundled OpenSSL fixture from the crate directory.

```sh
cargo run --example verify -- tests/data/test.cer tests/data/message.bin tests/data/openssl.p7s
```

The certificate and private key under `tests/data` are public synthetic fixtures. Never use them for real documents.

## Choose a provider

| Cargo feature | Capabilities |
| --- | --- |
| `pure-rust` (default) | Sign with ECDSA P-256/SHA-256. Verify ECDSA and selected DSTU 4145-2002 signatures. |
| `asice` (default) | ASiC-E archives, detached DER CMS with LT evidence and offline trust validation. Enables `pure-rust`. |
| `online` | Blocking HTTPS transport for evidence retrieval. Explicit opt-in. |
| `dstu-sign` | Experimental DSTU signing with synthetic keys only. |
| `iit` | Experimental Unix adapter for a separately installed IIT EUSignCP SDK. |

Providers implement `Provider`. The caller chooses a provider and failures propagate to the caller.

### Sign with a P-256 key

Supply a matching X.509 certificate and unencrypted PKCS#8 DER key. For PEM certificates use `DecodePem` and `Certificate::from_pem`. Clear the key buffer after import. The Rust provider does not open PFX or Key-6.dat containers.

```rust
use ua_kep::{Certificate, Decode, Provider, PureRust};

fn sign(cert_der: &[u8], key_der: &[u8], data: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let cert = Certificate::from_der(cert_der)?;
    let signer = PureRust::signer(cert.clone(), key_der)?;
    let signature = signer.sign_detached(data)?;
    let verifier = PureRust::verifier(cert)?;
    verifier.verify_detached(data, &signature)?;
    Ok(signature)
}
```

The basic CMS reader accepts DER or whitespace-separated Base64, SignedData v1, one signer, issuer and serial number, and id-data. It checks the signed attributes including contentType, messageDigest and SigningCertificateV2. BER and multiple signers are unsupported. `inspect` only parses the container. For detached DER with additional evidence use `asice::verify_detached(document, signature)`.

### Ukrainian DSTU signatures

Supported parameters include little-endian DSTU 4145-2002 polynomial basis curves 6 (257 bits) and 9 (431 bits), plus a specific explicit encoding of curve 6. Hashes include GOST 34.311 with Gost94UA and DSTU 7564 Kupyna-256. Arbitrary parameters and custom substitution tables are rejected.

Use `cargo test --features dstu-sign --test dstu` to exercise both curves and hashes. The optional `PureRust::dstu_signer` accepts a little-endian test scalar and `DigestAlgorithm::Kupyna256` or `DigestAlgorithm::Gost34311`. **Keep production keys out of this API.** The [backend](https://github.com/TomiCheng/tc_signer/blob/main/tc_dstu4145/src/signer.rs) documents platform-dependent timing limitations.

## Create and read ASiC-E

```rust
use ua_kep::{asice::Package, Provider};

fn create(json: Vec<u8>, signer: &dyn Provider) -> ua_kep::Result<Vec<u8>> {
    let package = Package::sign("report.json", "application/json", json, signer)?;
    package.to_bytes()
}

fn read(bytes: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let package = Package::read(bytes)?;
    Ok(package.document().to_vec())
}
```

The archive contains exactly four entries. The first is an uncompressed `mimetype`, followed by the document and two metadata files, `META-INF/ASiCManifest001.xml` and `META-INF/signature001.p7s`. The signature covers the original XML bytes. Reading also checks the document reference and SHA-256 digest. Processing stays in memory and requires no network.

Use a flat ASCII filename containing letters, digits or `_-.~`, without a leading dot. Store and Deflate are supported. Limits are 64 MiB for the document, 64 KiB for the manifest and 4 MiB for CMS. For an external signer, sign the exact output of `asice::manifest` and call `Package::assemble(name, data, xml, signature_der)`.

## Configure trust

Choose roots independently of the document. Supply trusted self-signed certificates to `TrustStore::new`, or select roots from a bundle with SHA-256 fingerprints. Missing pins or missing roots cause an error.

```rust
use ua_kep::asice::trust::TrustStore;

fn load(pins: &[[u8; 32]]) -> ua_kep::Result<TrustStore> {
    let trust = TrustStore::from_files("CAs.json", "CACertificates.zip", pins)?;
    if let Some(ca) = trust.directory().by_edrpou("43395033") {
        println!("{}", ca.address);
    }
    Ok(trust)
}
```

Use `from_bytes` for embedded resources. The UTF-8 directory (up to 1 MiB) supports issuer and EDRPOU lookups. The certificate archive supplies chain candidates. Limits are 4096 entries, 16 MiB compressed, 32 MiB expanded and 256 KiB per DER certificate. Importing a directory never grants network access.

### Retrieve evidence and validate a package

Enable `online` for this example. Run blocking calls away from an async executor's worker threads.

```rust
use ua_kep::{Certificate, Provider, asice::{Package, trust::{TrustStore, Https}}};

fn sign_lt(json: Vec<u8>, key: &dyn Provider, roots: Vec<Certificate>)
    -> ua_kep::Result<Vec<u8>>
{
    let trust = TrustStore::new(roots)?;
    let client = Https::diia()?;
    let signed = Package::sign("report.json", "application/json", json, key)?;
    let lt = trust.complete(&signed, &client)?;
    trust.validate(&lt, &[])?;
    lt.to_bytes()
}
```

For existing signatures use `validate_with` or `validate_detached_with`. Save the returned CRLs and any missing issuer certificates for offline replay with `validate` or `validate_detached`. Historical signer and TSA OCSP responses must already be present. Fresh responses cannot establish historical status. For manual assembly pass a DER timestamp response, certificate chain and OCSP responses to `Evidence::from_responses`, then call `Package::with_evidence` and validate the result.

`Https::diia()` allows specific Diia and Ukrainian central certification authority endpoints. Configure exact service, URI and HTTPS destination triples with `Https::new` or implement `Transport`. Redirects are disabled. Limits are 15 seconds and 4 MiB per request, up to 20 requests for LT plus one more for X-L. The example uses two demonstration [CZO roots](https://czo.gov.ua/certificates). Review the fingerprints independently before deployment.

```sh
cargo run --features online --example trust -- document.asice CAs.json CACertificates.zip
```

### Choose LT or X-L

Call `store.complete(&base, &transport)` for LT evidence in CMS v5. Use `store.complete_xl(&base, &transport)` for the [RFC 5126](https://www.rfc-editor.org/rfc/rfc5126.html#section-6.3.5) CAdES-X Long Type 1 profile. X-L includes certificate and revocation references and values. A second request to the same TSA covers the original signature, its timestamp and both reference attributes.

Use `store.validate_xl(&package)` for offline checking of this specific Type 1 encoding. It requires the second timestamp, the same TSA certificate and the SHA-256 references generated for the signing path. The generic `validate` method only checks the common chain and status policy. Neither method asserts acceptance by a particular regulator.

### Validation scope

The ECDSA P-256/SHA-256 profile checks certificate signatures and validity at timestamp time, CA constraints, path length, key usage, EKU, timestamp signature and imprint, OCSP issuer hashes, responder identity, authorization and signature. TSA certificates require exclusive critical timeStamping EKU. Delegates without OCSP No Check require a full CRL. Intermediate CAs need suitable OCSP or full CRL evidence.

Clock tolerance is 300 seconds. OCSP production must fall between five minutes before and 24 hours after the timestamp. Without nextUpdate, freshness is limited to one day. A full CRL must cover the event or be issued within the following 24 hours. Missing required evidence, revoked or unknown status and unsupported profiles fail validation.

Evidence may be carried in CMS v5 or CAdES-X-L certificate-values and revocation-values. Scope excludes arbitrary third-party X-L encodings, LTA archive timestamps, historical qualified-service lists, general ETSI policy validation, DSTU or RSA chains, indirect CRLs and delta CRLs.

## IIT adapter

Install the [vendor SDK](https://iit.com.ua/downloads) separately. Check the ABI, paths and dependencies for your version. Build the bridge manually on Linux.

```sh
c++ -std=c++17 -fPIC -shared -I"$SDK" native/bridge.cpp "$SDK/EUSignCP.cpp" -ldl -o libua_kep_iit.so
```

Enable `iit` and configure the SDK certificate store and verification policy. Load only a trusted absolute library path. The adapter requires exclusive SDK access within the process. Clear both input buffers even when key import fails.

```rust,ignore
use std::path::Path;
use ua_kep::{Provider, iit::Iit};

let mut provider = unsafe { Iit::open(Path::new("/opt/ua-kep/libua_kep_iit.so"))? };
provider.load_key(&mut key_bytes, &mut password_with_trailing_nul)?;
let signature = provider.sign_detached(&document)?;
provider.verify_detached(&document, &signature)?;
```

The ignored integration test expects `UA_KEP_BRIDGE`, `UA_KEP_DOCUMENT` and `UA_KEP_SIGNATURE` in a trusted environment.

```sh
cargo test --features iit --test iit -- --ignored
```

## License

Available under either the MIT license or the Apache License, Version 2.0, at your option.
