# ua-kep

Rust tools for signing and verifying Ukrainian electronic documents. Read an attached CMS signature, verify a detached `.p7s` against a document, or create and inspect multi-document ASiC-E and single-document ASiC-S archives. Sign PDFs and binary payloads with the supported PAdES and XAdES profiles.

**Security scope.** A successful integrity check means the signature matches the bytes and the public key. Use a trusted certificate or validate the certificate path separately. The library makes no determination of legal qualification or signing authority.

```toml
[dependencies]
ua-kep = "1.2.2"
```

## Stable API

Version 1.0 targets Rust 1.93 or newer. The public Rust API follows SemVer.
Use the crate root for common verification types. Existing paths in
`ua_kep::report` remain available. For certificate and provider setup see
[Choose a provider](#choose-a-provider) and [Configure trust](#configure-trust).

```rust
use ua_kep::{VerificationPolicy, VerificationReport, asice::trust::TrustStore};

fn check(input: &[u8], original: Option<&[u8]>, store: &TrustStore) -> bool {
    let report = VerificationReport::auto_with_policy(
        input, original, VerificationPolicy::Lt(store),
    );
    report.is_trusted()
}
```

`is_trusted()` requires a successful trust policy, integrity check and trust
decision. Use the locally computed result. A serialized report is neither
signed nor evidence of trust on its own. For details and deployment limits
read the [security notes](https://github.com/dimm-com-ua/ua-kep/blob/v1.2.2/SECURITY.md).

### Upgrading from 0.9

- Update exhaustive matches on extensible enums such as `Error`, `Issue`,
  `Format`, `DigestAlgorithm` and `VerificationPolicy`. Handle unfamiliar
  outcomes conservatively. The three `Status` values remain exhaustive.
- Read report output through the public fields. Signer, document and signature
  results are non-exhaustive. Debug formatting deliberately omits personal
  data from the main report. Explicit Serde output still contains it.
- JSON reports include `schema_version` equal to `REPORT_SCHEMA_VERSION` (1).
  Existing field names, types and enum spellings are retained. Consumers
  should tolerate extra fields and new diagnostic codes. Breaking schema
  changes require a new schema major. Do not infer success from absent fields.
- The generic CMS parser limits encoded input to 68 MiB before decoding.
  The report API also limits an external original to 64 MiB.
- API stability covers function signatures and documented behavior. Security
  fixes can reject previously accepted malformed or unsupported input. The
  native IIT adapter retains its stated limits.

## External signing

Enable the adapters your application uses. The default build does not load
a PKCS#11 module or contact a signing service.

```toml
[dependencies]
ua-kep = { version = "1.2.2", features = ["pkcs11", "remote"] }
```

Both adapters return a `PureRust` value that implements `Provider`. The
library builds CMS signed attributes or XML SignedInfo locally, requests
a signature of their digest, then verifies the returned signature against
the supplied certificate. An incorrect result fails the operation. There is
no automatic retry or fallback to another signing key. Authenticate the
certificate and its association with the intended signer independently.

Use the same signer for detached and attached CMS, ASiC-E/S, PAdES and the
supported XAdES profiles. The external operations are synchronous. Run them
outside async executor threads. A timeout can leave the remote operation
outcome unknown. Reconcile it before resubmitting.

### PKCS#11 tokens and HSMs

Use the [cryptoki](https://docs.rs/cryptoki/0.12.1/cryptoki/) re-export to load
a trusted native module from a deployment-controlled absolute path. Initialize
it once per application. Keep it loaded through worker shutdown because native
libraries can register thread-local destructors. Drop every signer and session
before calling `finalize` on the application-owned context.

```rust
use ua_kep::{Certificate, Provider, SigningAlgorithm, pkcs11};
use pkcs11::cryptoki::{context::Pkcs11, types::AuthPin};

fn sign_on_token(module: &Pkcs11, pin: &AuthPin, cert: Certificate,
                 document: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let signer = pkcs11::login(module, "Signing token", Some("000123"),
        pin, &[0x01], cert, SigningAlgorithm::EcdsaP256)?;
    signer.sign_detached(document)
}
```

The caller supplies the PIN. The adapter opens a read-only session and makes
one login attempt. Select the token by exact label and optional serial number.
Supply the raw bytes of CKA_ID. Selection requires exactly one matching token
and one persistent private signing key of the expected type. If your application
manages token-wide authentication, use `pkcs11::from_session` with an already
authenticated session. Signing operations on a given session are serialized.

Supported mechanisms are CKM_ECDSA for P-256/384/521, CKM_RSA_PKCS for
SHA-256 and CKM_RSA_PKCS_PSS with SHA-256, MGF1-SHA256 and a 32-byte salt.
The adapter never requests the private key value. Device provisioning,
non-exportability and key access policy are managed on the token.

### Remote signing

`remote::csc_v1` implements a single-digest subset of
[CSC v1 signatures/signHash](https://cloudsignatureconsortium.org/wp-content/uploads/2020/01/CSC_API_V1_1.0.4.0.pdf).
Configure the full trusted HTTPS endpoint and credential ID. Obtain the bearer
token and any required signature activation data (SAD) in the callback. It
receives the algorithm and exact digest for each operation. OAuth, user
consent and credential authorization are managed by the application.

```rust
use ua_kep::{Certificate, PureRust, SigningAlgorithm, remote};

fn connect(cert: Certificate, credential_id: &str,
           authorize: impl Fn(SigningAlgorithm, &[u8]) -> ua_kep::Result<remote::Authorization>
                      + Send + Sync + 'static) -> ua_kep::Result<PureRust> {
    remote::csc_v1("https://sign.example.org/csc/v1/signatures/signHash",
                   credential_id, cert, SigningAlgorithm::EcdsaP256, authorize)
}
```

Build `remote::Authorization` from owned strings with
`remote::Authorization { bearer: token.into(), sad: activation.map(Into::into) }`
where `activation` is an `Option<String>`. Never log tokens, PINs or SAD.
The client uses HTTPS, disables redirects and proxies, limits replies to 16 KiB
and sets a 30-second request timeout. It accepts one Base64 signature, either
DER ECDSA P-256/384/521 or RSA PKCS#1 v1.5 with SHA-256.

### Other providers

Implement `DigestSigner` and pass it to `PureRust::external_signer` with a
certificate and `SigningAlgorithm`. Sign the precomputed digest without
hashing it again. Return fixed-width big-endian r || s for ECDSA, the full RSA
signature for RSA or fixed-width little-endian r || s for the supported DSTU
profiles. Vendor-specific DSTU mechanisms need a custom adapter. XML signing
remains restricted to the algorithms in the XAdES section.

The regression tests use isolated SoftHSM tokens with public synthetic keys
and an in-process CSC HTTP mock. Physical devices and live CSC services have
not been validated. Update exhaustive matches for the new error variants
`ExternalProvider`, `Authorization` and `KeySelection`.

## Automatic format detection and verification

Use a single entry point for attached and detached CMS (DER,
Base64 or PEM with a CMS or PKCS7 label), ASiC-E, ASiC-S, PAdES and XAdES. Detection uses
the contents. No filename or extension is needed.

```rust
use ua_kep::report::{VerificationReport, VerificationPolicy};
use ua_kep::asice::trust::TrustStore;

fn verify(input: &[u8], original: Option<&[u8]>, store: &TrustStore) -> VerificationReport {
    VerificationReport::auto_with_policy(input, original, VerificationPolicy::Lt(store))
}
```

Use `Format::detect(input)` for an untrusted format hint. For integrity only,
call `VerificationReport::auto(input, original)`. Overall status stays
indeterminate until the selected trust checks pass. The default `asice`
feature enables both archive formats and offline policy selection. CMS
integrity checks also work with just `pure-rust`.

- Pass `Some(document)` for detached CMS, even for an empty document.
  Omitting it yields `Issue::MissingOriginal`.
- For attached CMS or a single archived document, pass `None` or supply the
  expected original for a size and SHA-256 comparison. A mismatch is invalid.
- For multi-document ASiC-E, pass `None` and inspect every entry in
  `report.documents`. A single expected file yields `Issue::AmbiguousOriginal`.
- Use `Lt` for common evidence checks, `Lta` for archive timestamp checks
  or `Xl` for the supported ASiC X-L profile. Standalone CMS under `Xl`
  returns unsupported. The verifier never retries with a weaker policy.

When upgrading, update exhaustive matches for the new `Format` and `Issue`
variants. The original format-specific methods remain available.

## Timestamped detached signatures

With the default features, use
`signer.sign_detached_t(document, &store, &transport)` for a new detached
CAdES-T signature. It includes the signer's clock reading in the signed
attributes and a verified RFC 3161 timestamp over the signature value.
If the timestamp or TSA status check fails, signing returns an error.

For an existing basic detached DER signature, use
`store.timestamp_detached(document, &signature, &transport)`. This checks
the original bytes and preserves the signature and signed attributes.
The timestamp confirms existence at issuance. It cannot reconstruct the
original signing time. Keep the original document alongside the new signature.
Signer trust, qualification and long-term validation are separate checks.

## PAdES and XAdES

Version 0.8 enables `pades` and `xades` by default. Both use the Rust signing
backend. A minimal build can enable either feature with default features off.
The examples expect a configured `PureRust` signer.

```rust
use ua_kep::{PureRust, pades, xades, report::{Status, VerificationReport}};

fn sign_documents(pdf: &[u8], payload: &[u8], signer: &PureRust)
    -> ua_kep::Result<(Vec<u8>, Vec<u8>)>
{
    let signed_pdf = pades::sign(pdf, signer)?;
    let signed_xml = xades::sign(payload, signer)?;
    let pdf_report = VerificationReport::auto(&signed_pdf, None);
    let xml_report = VerificationReport::auto(&signed_xml, Some(payload));
    assert_eq!(pdf_report.integrity, Status::Valid);
    assert_eq!(xml_report.integrity, Status::Valid);
    Ok((signed_pdf, signed_xml))
}
```

The examples above check integrity only. The overall result remains indeterminate.
Supply an independent trust decision before relying on the certificate.
XAdES has no LT policy. PDF supports LT as described below.
The embedded signing times are signer claims. No trusted timestamp is added.

### PDF

`pades::sign` appends a revision containing one invisible signature field
and an ETSI.CAdES.detached CMS signature. Use unencrypted PDFs without existing
forms, permissions or signatures. The final PDF limit is 64 MiB and the signer
reserves 32 KiB for CMS. The reader supports a single signature field, a
four-integer ByteRange covering the final file except the hexadecimal Contents,
and zero padding after DER. Only the evidence revision described below may follow.

Some scanners emit 19-byte entries in the final classic cross-reference table.
Before signing, ua-kep inserts the missing space before LF in those entries so
that strict readers can locate the signature. This changes the unsigned input
prefix. For an affected signed PDF, sign the original unsigned document again.
Editing the table after signing invalidates the signature.

With the default features, pass a configured trust store and a transport to
`pades::sign_with_level(pdf, signer, pades::Level::T, store, transport)`
for PAdES-B-T. The signer requests an RFC 3161 timestamp on the signature
and checks the response, TSA chain and status. Choose `Level::Lt` for
PAdES-B-LT to also validate the signer and append a PDF DSS with certificates,
OCSP responses and CRLs. Neither operation silently falls back to B-B.
`pades::upgrade` accepts a basic signature with enough spare Contents space.
The timestamp confirms existence at issuance, not the original signing time.

Enable `online` for `asice::trust::Https::ukraine()`, which includes selected
DPS, Diia and CZO routes. Trust anchors remain caller supplied. To opt into the official Ukrainian
bundle, fetch `TrustStore::CZO_BUNDLE_URL` and pass its bytes to
`TrustStore::czo`. This requires all five pinned CZO roots (DSTU 2020,
2025, 2026 and ECDSA 2020, 2025). Additional certificates are only
untrusted chain candidates. Review changes to root fingerprints separately
from bundle refreshes. This does not assert qualified status.
`pades::level` inspects the profile after integrity checks. For offline LT
validation use `pades::validate_lt` or `VerificationPolicy::Lt` with independent
anchors. Only the reproducible DSS revision written by this library is
accepted. Third-party PDF revisions, additional signatures and B-LTA
are outside this profile.

`pades::verify` returns the concatenated signed byte ranges and signer details.
The report hashes the entire signed PDF for identification. Pass `None` as
the original. A pre-signing PDF is not the CMS input. Rendering, active content
safety, visual comparisons and certification permissions are outside the check.

### XML

`xades::sign` embeds up to 16 MiB of binary data as a Base64 XMLDSig object.
`xades::verify` returns the decoded bytes in `content`. The profile signs
the payload reference and XAdES SignedProperties including UTC signing time,
SigningCertificateV2 and the data object format. It uses inclusive C14N 1.0
on a fixed XML layout, ECDSA on P-256/384/521 or RSA with SHA-256 (PSS or
PKCS#1 v1.5). DSTU XML signatures are outside this profile.

The reader reconstructs the supported layout, including IDs, namespace
prefixes and transforms. It accepts expanded or self-closing algorithm nodes.
Other serializations, external references, enveloped signatures and detached
XML files are unsupported. Preserve the original XML bytes.

### Interoperability and scope

The profiles cover a subset of [PAdES](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf)
and [XAdES](https://www.etsi.org/deliver/etsi_EN/319100_319199/31913201/01.02.01_60/en_31913201v010201p.pdf).
The test suite includes a synthetic pyHanko PDF and an XMLSec signature on
the supported envelope template. Both tools also verified P-256 examples
created with ua-kep. They are independent test tools only. This release
does not claim complete ETSI conformance or legal qualification.

## Diia.Signature and Diia.Sharing callbacks

Version 0.6.1 adds the classic callback profiles under the default `keys` feature. The library consumes fields after your HTTP layer parses the callback. It does not call the Diia API.

### Signing files and hashes

Supply the Base64 `encodeData` field containing JSON `signedItems` with `name` and Base64 `signature`. Load the original file set from the local request record. The following call checks the exact set of names and detached CMS signatures under one independently authenticated signing certificate.

```rust
use ua_kep::{Certificate, DigestAlgorithm, diia::{Original, SignedFile, verify_signing}};

fn verify_callback(encoded: &str, file: &[u8], saved_digest: &[u8],
                   signer: &Certificate) -> ua_kep::Result<Vec<SignedFile>> {
    let expected = [
        ("application.pdf", Original::File(file)),
        ("contract.pdf", Original::Hash(DigestAlgorithm::Gost34311, saved_digest)),
    ];
    verify_signing(encoded, &expected, signer)
}
```

Use `DigestAlgorithm::hash` to calculate raw digest bytes before sending a signing request. Retain the algorithm and exact digest. The hash path compares those bytes directly with the authenticated messageDigest. The callback cannot select a replacement digest. Filenames are transport labels and are not proof of identity or consent. Check the session, signer authorization, trust and revocation separately.

### Encrypted sharing

Pass the encrypted Base64 `encodeData` and each separate Base64 PDF envelope from the multipart callback. Pin the expected seal certificate. The same Ukrainian CMS envelope profile used for BankID decrypts and checks the signed metadata and each PDF.

```rust
use ua_kep::diia::{DocumentPart, SharingPacket, SharingReceiver};

fn receive(receiver: &SharingReceiver<'_>, request_id: &str,
           encoded: &str, pdf: &str) -> ua_kep::Result<SharingPacket> {
    let part = DocumentPart {
        document_type: "taxpayer-card",
        file_name: "card.pdf",
        encoded: pdf,
    };
    receiver.open(request_id, encoded, &[part])
}
```

This profile requires a signed `requestId` matching local state, `documentTypes` and `data` records containing `fileName`. Each type accepts an object or an array. The receiver rejects partial results, duplicates and missing or extra parts. The metadata links documents by type and filename. Those labels alone cannot exclude substitution of another valid PDF from the same issuer. Check signed identifiers or independent hashes where required. Retain request IDs for replay prevention and treat all returned bytes as sensitive.

The classic profile allows up to 32 items and excludes vendor transport wrappers. The tests use synthetic CMS messages and public callback descriptions from [diia-php](https://github.com/grinchenkoedu/diia-php) and [go-diia](https://github.com/stremovskyy/go-diia). Live Diia compatibility has not been certified.

### Encrypted multi-sharing ZIP

Version 0.6.2 enables the `multi-sharing` feature by default. Use the same
`SharingReceiver` as for classic sharing. Load the expected IDs from a pending
request in your application. Verify the encrypted `encodeData` field before
requesting the archive password.

```rust
use ua_kep::{Certificate, diia::{SharingPacket, SharingReceiver}};

fn multi(receiver: &SharingReceiver<'_>, request_id: &str, offer_id: &str,
         encode_data: &str, zip_field: &str, user: &Certificate,
         fetch_password: impl FnOnce(&str) -> ua_kep::Result<zeroize::Zeroizing<Vec<u8>>>)
         -> ua_kep::Result<SharingPacket> {
    let request = receiver.multi_sharing_request(request_id, offer_id, encode_data)?;
    let password = fetch_password(&request.password_path())?;
    request.open_base64(zip_field, &password, user)
}
```

The example uses the `zeroize` crate for the caller's password buffer. Implement
`fetch_password` with an authenticated GET against your configured Diia host
and return the UTF-8 bytes of the JSON `password` value. Keep passwords and
tokens out of logs. For decoded ZIP bytes use `request.open(bytes, &password, user)`.
See the [go-diia multi-sharing example](https://pkg.go.dev/github.com/stremovskyy/go-diia/examples/multisharing)
for the callback flow.

The receiver matches the signed offer reference and checks optional request
identifiers when present. Use the password for that specific offer, enforce
one-time consumption and check any required signed business identifiers.
Metadata may omit request IDs. A filename alone cannot bind a PDF to a request.

Every entry must use WinZip AES-256. The receiver verifies the detached Diia
seal on the original `metadata.json` and both the seal and the user's detached
signature on every PDF. Supply independently trusted certificates for both
roles and check validity and revocation in your application. Access the bytes
through `pdf()`, `signed_cms()` and `user_signature()`. Detached signatures
are returned as DER, including those supplied as Base64.

The supported profile accepts complete, flat archives with up to 32 PDFs,
16 MiB per PDF, 4 MiB per signature or metadata file and 64 MiB each for the
archive and total expanded data. Extra entries, incomplete sets and ZIP
comments are rejected. Tests use an independently generated synthetic archive.
Live Diia callbacks have not been verified.

## Open a BankID customerCrypto envelope

The default `keys` feature supports a bounded [NBU BankID](https://bank.gov.ua/admin_uploads/article/Specification_BankID_NBU_Bank_v_2.0.2025.10.01.pdf) profile. Pass the Base64 field itself, a recipient key-agreement certificate matching the private key, independently authenticated static originator certificates, and the expected bank signing certificate. An ephemeral originator needs no static certificate.

```rust
use ua_kep::{Certificate, keys::{BankIdPacket, KeyStore}};

fn receive(encoded: &str, key: &KeyStore, recipient: &Certificate,
           senders: &[Certificate], bank: &Certificate) -> ua_kep::Result<BankIdPacket> {
    key.open_bankid(encoded, recipient, senders, bank)
}
```

Only an attached CMS signature verified against the pinned bank certificate can release a JSON object. `packet.json()` returns its original bytes. `packet.signed_cms()` retains the signature for audit or a separate trust policy. Never log either buffer. The caller must authorize certificates, check their status, validate the business schema, bind the response to the expected session and prevent replay.

Supported inputs are DER EnvelopedData v2 (up to 16 MiB), KARI v3, DSTU 4145 little-endian cofactor agreement with GOST 34.311, 64-byte UKM, GOST 28147 key wrap and CFB with the default DKE. The API returns a uniform packet error. This experimental software backend has no timing-security certification. Tests cover synthetic static and dynamic exchanges with an independent implementation. Live NBU interoperability has not been established.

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

## Open a key in memory

The default `keys` feature uses Rust code and requires no installed OpenSSL or IIT SDK. The API identifies the container from its contents. Use `None` for plaintext PKCS#8 and `Some(password)` for an encrypted key or a PFX. Use `Some("")` only for a PFX that was created with an empty password.

```rust
use ua_kep::{Provider, keys::KeyStore};

fn sign_pfx(pfx: &[u8], password: &str, document: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let store = KeyStore::open(pfx, Some(password))?;
    let signer = store.signer(None)?;
    let cms = signer.sign_detached(document)?;
    signer.verify_detached(document, &cms)?;
    Ok(cms)
}
```

| Input | Supported profile |
| --- | --- |
| PKCS#8 | DER and PEM, plaintext or PBES2 with PBKDF2 and AES-CBC |
| PFX / P12 | DER PKCS#12 v3 with a mandatory MAC. PBES2/AES, legacy SHA-1/3DES and Ukrainian GOST or Kalyna-256-CBC profiles (PBKDF2 with Kupyna-256 MAC for Kalyna). SHA-1, SHA-256, SHA-384, SHA-512 GOST 34.311 and Kupyna-256 MACs. |
| Key-6.dat | PKCS#12 as above, IIT StoreIIT with a verified four-byte MAC, or Ukrainian PBES2 with HMAC-GOST 34.311 and GOST 28147 CFB/OFB using DKE 1 |
| Private keys | RSA, ECDSA P-256/P-384/P-521 and little-endian DSTU 4145 curves 6–9. Use the signing certificate selection API below. |

`KeyStore::open` requires exactly one supported private key. Use `KeyStore::open_all` for multiple PKCS#12 key bags. Inspect each entry's `format`, `algorithm()`, `bits()` and `certificates()`. Each entry carries the archive's untrusted certificates. A second key encoded inside vendor-specific private-key attributes is not separately extracted.

For ECDSA and RSA, `signer(None)` requires exactly one matching certificate in the archive. Pass `signer(Some(&certificate))` to supply one explicitly. The caller must check certificate validity, purpose, trust and signing authority. Plain PKCS#8 and encrypted PKCS#8 without a MAC require independent key confirmation. Use `select_signer` for a multi-key PFX.

The import limit is 2 MiB per container, 64 KiB per PKCS#8 key, eight safes, eight private keys and 32 certificates. Unsupported algorithms, missing PFX MACs and invalid IIT check values fail closed. The caller owns the input buffers and should clear them after use. Stored private bytes are zeroized on drop. No guarantee is made about all allocator or dependency temporaries.

## Structured verification reports

```rust
use ua_kep::report::{Status, VerificationReport};

fn integrity_matches(document: &[u8], signature: &[u8]) -> bool {
    let report = VerificationReport::cms(signature, Some(document));
    report.integrity == Status::Valid
}
```

Use `VerificationReport::cms(signature, None)` for attached CMS. For offline trust checks, call `VerificationReport::attached(signature, &store)`, `VerificationReport::detached(document, signature, &store)` with DER or `VerificationReport::asice(bytes, policy)` with `AsicPolicy::Lt(&store)` or `AsicPolicy::Xl(&store)`. Select `AsicPolicy::Integrity` when no store is available. The X-L policy never falls back to LT.

Reports implement Serde serialization. They include the requested policy, document hash and size, signer identity and certificate fingerprint, separate integrity and trust statuses, and issue codes. Successful trust checks add the timestamp and chain fingerprints. The overall status stays `indeterminate` after an integrity-only check. A `valid` result applies only to the requested technical policy. `qualification_reason` describes a separate technical profile check. Reports include personal certificate information, so protect them accordingly.

## Interoperability tests

`cargo test --locked --lib offline_trust` exercises the mixed RSA-PSS/ECDSA hierarchy, authenticated OCSP, signed CRLs, historical service changes and public Ukrainian DSTU certificates. The parser smoke test uses fresh local snapshots named `.samples/ua.xml`, `.samples/dstu.xml` and `.samples/at.xml` from the [Ukrainian EC](https://czo.gov.ua/download/tl/TL-UA-EC.xml), [Ukrainian DSTU](https://czo.gov.ua/download/tl/TL-UA-DSTU.xml) and [Austrian](https://www.signatur.rtr.at/vertrauensliste.xml) feeds. Run `cargo test --locked --test trust_profiles -- --include-ignored` after downloading them. This optional parsing test does not authenticate live providers.

`cargo test --locked` runs offline tests. Run `sh tests/interop.sh` from a checkout to also fetch public test data, verify SHA-256 pins in `tests/fixtures.txt`, and run the interoperability cases. GitHub Actions runs both on pushes and pull requests. Downloaded files remain under the excluded `.samples/` directory.

- [Official Ukrainian CZO samples](https://czo.gov.ua/testexamples) cover 20 attached CMS combinations across DSTU, DSTU-7564, RSA and ECDSA. Tests check the original payload, signature, digest, report and rejection after a payload change. They do not certify the CAdES level or legal status.
- [Public key-container fixtures](https://github.com/h0rn3t/uacrypto/tree/main/pki/testdata) exercise PBES2, a two-key Ukrainian PFX and an IIT example with a placeholder tag. The test rejects the placeholder, then supplies the fixed expected tag and checks the plaintext fingerprint. A separate MAC test uses the [UAPKI known-answer vector](https://github.com/specinfo-ua/UAPKI/blob/main/library/uapkic/src/gost28147.c).
- The bundled encrypted PKCS#8, AES P12 and 3DES PFX files wrap the existing public test key with the password `example`. They were generated independently with the OpenSSL command-line tool. The library and test runner use no OpenSSL bindings.

- The synthetic fixtures in `tests/data/v3` contain public test keys (P12 password `example`) and detached OpenSSL signatures. Run `cargo test --locked --test algorithms -- --include-ignored` with OpenSSL 3 installed to check interoperability in both directions. The CLI verifies CMS signatures only.

## Choose a provider

| Cargo feature | Capabilities |
| --- | --- |
| `keys` (default) | Import PKCS#8, PFX/P12 and supported Key-6.dat containers. Enables `pure-rust`. |
| `pure-rust` (default) | Sign and verify RSA and ECDSA. Verify selected DSTU 4145-2002 signatures. |
| `asice` (default) | ASiC-E archives, detached DER CMS with LT evidence and offline trust validation. Enables `pure-rust`. |
| `pkcs11` | PKCS#11 hardware tokens and HSMs through a native module. |
| `remote` | CSC v1 HTTPS digest signing. |
| `online` | Blocking HTTPS transport for evidence retrieval. Explicit opt-in. |
| `dstu-sign` | Local DSTU signing, enabled by the keys feature. |
| `iit` | Experimental Unix adapter for a separately installed IIT EUSignCP SDK. |

Providers implement `Provider`. The caller chooses a provider and failures propagate to the caller.

### CMS signing profiles

| Key | Supported signatures |
| --- | --- |
| ECDSA | P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512 |
| RSA (2048, 3072 or 4096 bits, rsaEncryption key) | PSS or PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512 |

RSA defaults to PSS with SHA-256. PSS requires MGF1 with the same hash and a salt the length of the digest. For a recipient requiring PKCS#1 v1.5, select it explicitly before signing.

```rust
use ua_kep::{DigestAlgorithm, Provider, RsaScheme, keys::KeyStore};

fn sign_rsa(store: &KeyStore, data: &[u8]) -> ua_kep::Result<Vec<u8>> {
    store.signer(None)?
        .with_rsa_scheme(RsaScheme::Pkcs1v15, DigestAlgorithm::Sha256)?
        .sign_detached(data)
}
```

The verified content and signer report expose the CMS signature algorithm OID in `signature_oid` alongside `digest`. These profiles also apply to CMS inside ASiC-E. The path validator also supports these key families.

### Sign with a P-256 key

Supply a matching X.509 certificate and unencrypted PKCS#8 DER key. For PEM certificates use `DecodePem` and `Certificate::from_pem`. Clear the key buffer after import. Use the higher-level `KeyStore` API for encrypted containers.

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

The basic CMS reader accepts DER or whitespace-separated Base64, SignedData v1, one signer, issuer and serial number, and id-data. It checks the signed attributes including contentType, messageDigest and SigningCertificateV2. Single-signer calls reject additional signers and countersignatures. BER is unsupported. `inspect` only parses the container. For detached DER with additional evidence use `asice::verify_detached(document, signature)`.

### Multiple signatures and countersignatures

Use `PureRust::sign_attached` to embed a document or `Provider::sign_detached` to keep it separate. Each co-signer signs the original bytes. A [CMS countersignature](https://www.rfc-editor.org/rfc/rfc5652#section-11.4) signs a selected signature value. CMS SET ordering does not prove signing order.

```rust
use ua_kep::{Provider, PureRust};

fn approve(doc: &[u8], first: &PureRust, second: &PureRust, reviewer: &PureRust)
    -> ua_kep::Result<Vec<u8>>
{
    let initial = first.sign_detached(doc)?;
    let set = PureRust::check_signatures(&initial, Some(doc))?;
    set.require_valid()?;
    let target = set.signatures[0].id;
    let both = second.co_sign(&initial, Some(doc))?;
    reviewer.countersign(&both, Some(doc), target)
}
```

Pass `None` for attached content. `check_signatures` returns individual checks even if a signature fails. Always call `require_valid()` and enforce your own expected signer and approval policy. A signature can be removed from an unprotected set. For JSON, `VerificationReport::cms` exposes signature IDs, parent IDs, certificate fingerprints and individual integrity in `signature_results` for multi-signature input.

This is a CMS v1 integrity profile with embedded certificates, signed attributes and SigningCertificateV2. It allows 32 primary and 64 total signatures, checks four levels of countersignatures and creates countersignatures on primary signatures. Existing signatures are checked before and after each append. LT, X-L, LTA and ASiC-E trust APIs remain single-signer.

### Ukrainian DSTU signatures

Supported parameters include little-endian DSTU 4145-2002 polynomial basis curves 6 (257 bits), 7 (307 bits), 8 (367 bits) and 9 (431 bits), plus specific explicit encodings of curves 6 and 9. Hashes include GOST 34.311 with Gost94UA and DSTU 7564 Kupyna-256. Arbitrary parameters and custom substitution tables are rejected.

### Signing with Key-6.pfx

Use the default features. Pass the PFX as bytes and the password from a secret input.
The following example accepts separate DER/PEM certificates after parsing them as
`Certificate`. Pass an empty slice to use embedded certificates.

```rust
# #[cfg(all(feature="keys", feature="asice"))]
# {
use ua_kep::{Certificate, Provider, Result, keys::KeyStore, asice::trust::CaDirectory};

fn sign(pfx: &[u8], password: &str, document: &[u8], certificates: &[Certificate],
        directory: &CaDirectory, selected_cn: Option<&str>) -> Result<Vec<u8>> {
    let keys = KeyStore::open_all(pfx, Some(password))?;
    let signer = KeyStore::select_signer(&keys, certificates, None, |cert| {
        selected_cn.is_none_or(|cn| directory.for_certificate(cert)
            .is_some_and(|ca| ca.issuer_cns.iter().any(|name| name == cn)))
    })?;
    let detected = directory.for_certificate(signer.certificate());
    let signature = signer.sign_detached(document)?;
    signer.verify_detached(document, &signature)?;
    Ok(signature)
}
# }
```

The selector requires exactly one currently valid signing identity. DSTU certificates
must allow digital signature or content commitment. An agreement-only key, a CA,
an ambiguous selection or a missing certificate cannot sign. Explicit certificates
replace embedded candidates. The private key must match the selected public key.
The default digest follows the private key algorithm OID. Pass
`Some(DigestAlgorithm::Kupyna256)` or `Some(DigestAlgorithm::Gost34311)` to choose
a DSTU profile explicitly. No automatic retry with a different profile occurs.
Issuer names are routing hints. Verify the chain, status and authorization separately.
No provider contact or automatic certificate download occurs during local signing.
Review [deployment constraints](SECURITY.md) before using private keys.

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

This single-document archive contains exactly four entries. The first is an uncompressed `mimetype`, followed by the document and two metadata files, `META-INF/ASiCManifest001.xml` and `META-INF/signature001.p7s`. The signature covers the original XML bytes. Reading also checks the document reference and SHA-256 digest. Processing stays in memory and requires no network.

Use a flat ASCII filename containing letters, digits or `_-.~`, without a leading dot. Store and Deflate are supported. Limits are 64 MiB for the document, 64 KiB for the manifest and 12 MiB for the package signature including CRLs. For an external signer, sign the exact output of `asice::manifest` and call `Package::assemble(name, data, xml, signature_der)`.

### Multiple documents and ASiC-S

```rust
use ua_kep::{Provider, asice::{Document, Package}};

fn create_pair(signer: &dyn Provider) -> ua_kep::Result<Vec<u8>> {
    let files = vec![
        Document { name: "a.txt".into(), mime: "text/plain".into(), data: b"one".to_vec() },
        Document { name: "b.txt".into(), mime: "text/plain".into(), data: b"two".to_vec() },
    ];
    Package::sign_many(files, signer)?.to_bytes()
}

fn create_simple(signer: &dyn Provider, data: Vec<u8>) -> ua_kep::Result<Vec<u8>> {
    Package::sign_simple("payload.bin", data, signer)?.to_bytes()
}
```

Use `Package::read_any(bytes)` for either archive type. Iterate over
`documents()` to get all payloads in manifest order. The legacy accessors
`name()`, `mime_type()` and `document()` return the first item only.
`Package::read` remains restricted to single-document ASiC-E.

ASiC-E supports 1 to 32 flat files with a combined size of up to 64 MiB.
One detached CMS signs the original manifest. Each file must appear exactly
once with a matching SHA-256 digest. External signers can use
`manifest_many` and `Package::assemble_many`.

ASiC-S uses one payload and `META-INF/signature.p7s`. Supply an existing
detached DER signature through `Package::assemble_simple`. The writer includes
an uncompressed `mimetype`. The reader also accepts the two-entry layout
without it. The signature covers only the file bytes. Treat the archive
filename as untrusted. The reported media type defaults to
`application/octet-stream`. Use `signed_bytes()` for the exact CMS input.

These profiles implement a subset of [ETSI EN 319 162-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p.pdf).
The archive tests use synthetic documents, including an OpenSSL signature.
Multiple signature files, encrypted entries, XML signatures and nested paths
are outside this release.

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

For existing signatures use `validate_with`, `validate_attached_with` or `validate_detached_with`. Save the returned CRLs and any missing issuer certificates for offline replay with `validate`, `validate_attached` or `validate_detached`. Historical signer and TSA OCSP responses must already be present. Fresh responses cannot establish historical status. For manual assembly pass a DER timestamp response, certificate chain and OCSP responses to `Evidence::from_responses`, then call `Package::with_evidence` and validate the result.

`Https::diia()` allows specific Diia and Ukrainian central certification authority endpoints. Configure exact service, URI and HTTPS destination triples with `Https::new` or implement `Transport`. Redirects are disabled. Limits are 15 seconds and 4 MiB per response (10 MiB for CRLs), up to 20 requests for LT plus one more for X-L. The example uses two demonstration [CZO roots](https://czo.gov.ua/certificates). Review the fingerprints independently before deployment.

```sh
cargo run --features online --example trust -- document.asice CAs.json CACertificates.zip
```

### Choose LT or X-L

Call `store.complete(&base, &transport)` for LT evidence in CMS v5. Use `store.complete_xl(&base, &transport)` for the [RFC 5126](https://www.rfc-editor.org/rfc/rfc5126.html#section-6.3.5) CAdES-X Long Type 1 profile. X-L embeds every referenced issuer certificate, including the root, for interoperability with IIT. Only independently configured anchors establish trust. A second request to the same TSA covers the original signature, its timestamp and both reference attributes.

Use `store.validate_xl(&package)` for offline checking of this specific Type 1 encoding. It requires the second timestamp, the same TSA certificate and the SHA-256 references generated for the signing path. The generic `validate` method only checks the common chain and status policy. Neither method asserts acceptance by a particular regulator.

### Archive timestamps and renewal

The SHA-256 archive profile implements ArchiveTimeStampV3 and ATSHashIndexV3 from [ETSI EN 319 122-1, clauses 5.5.2 and 5.5.3](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf). Start with a validated LT signature. For an ASiC-E package, call `store.complete_lta(&lt, &transport)` and verify with `AsicPolicy::Lta(&store, &[])`.

For attached or detached DER CMS, use `store.archive_request(signature, original, statuses)`. Submit the DER request to your TSA, retain the request and pass it together with the full DER response to `store.apply_archive(signature, original, request, response, statuses)`. Repeat to renew. Use `VerificationReport::lta(signature, original, &store, statuses)` to require at least one archive timestamp and inspect `archive_times`. Ordinary LT validation does not check the archive chain.

This bounded profile requires the original TSA certificate, strictly increasing archive times and exact coverage of the original certificates, revocation objects, unsigned attribute values and earlier stamps. It accepts up to 16 archive timestamps. When original evidence no longer covers the archive TSA at a later instant, retain independent `ArchiveStatus` records alongside the document in chronological order. Supply the existing records for request generation and include the new record for application and replay. Empty entries use the embedded evidence. Automatic completion requires sufficient embedded evidence. TSA rollover and arbitrary evidence changes between renewals are outside this profile.

### Pinned Ukrainian and European trusted lists

Use national XML snapshots from the [Ukrainian CZO](https://czo.gov.ua/trustedlist) or an EU national authority. Versions 5 and 6 of UAlist and EUgeneric are supported with UTC timestamps in whole seconds. Obtain the exact file digest through an independent authenticated channel. Persist the latest accepted sequence per feed and use it as the minimum on refresh. Rebuild the store when replacing a snapshot.

```rust
use ua_kep::{Certificate, asice::trust::{TrustStore, TrustedList}};

fn configure(roots: Vec<Certificate>, xml: &[u8], pin: [u8; 32], floor: u64)
    -> ua_kep::Result<TrustStore>
{
    let list = TrustedList::pinned(xml, pin, "UA", floor)?;
    TrustStore::new(roots)?.with_trusted_list(list)
}
```

The parser checks the SHA-256 pin, territory, sequence and publication window. It does not authenticate XMLDSig, follow the EU list of lists or refresh feeds. List certificates are issuer candidates only. Explicitly provision the roots. A digest calculated from an untrusted download provides no authentication.

After successful timestamp, path and status checks, the report evaluates a narrow qualified signature profile. The direct issuer must match one unambiguous granted CA/QC service for electronic signatures in the same list at certificate validity start and trusted timestamp time. The leaf must explicitly assert QC compliance, QSCD and the electronic signature type. Missing evidence, seals alone, conflicting history, stale snapshots and unsupported service qualifiers leave qualification indeterminate. A positive result describes these checks only. It cannot establish the exact signing time, legal effect, actual use of a particular device or a person's authority.

### Validation scope

Certificate, OCSP and CRL signatures share the Rust verification backend with CMS. Supported profiles include P-256/384/521 with their matching SHA-2 digests, RSA PKCS#1 v1.5 or PSS with the standard WebPKI identifiers, and little-endian DSTU 4145 with GOST or Kupyna. RFC 3161 signature imprints accept SHA-256/384/512, GOST 34.311 and Kupyna-256. The trusted timestamp provides the validation instant. A claimed CMS signing time alone is insufficient. A later revocation without conclusive historical evidence leaves trust indeterminate.


The validator checks certificate signatures and validity at timestamp time, CA constraints, path length, key usage, EKU, timestamp signature and imprint, OCSP issuer hashes, responder identity, authorization and signature. TSA certificates require exclusive critical timeStamping EKU. Delegates without OCSP No Check require a full CRL. Intermediate CAs need suitable OCSP or full CRL evidence.

Clock tolerance is 300 seconds. OCSP production must fall between five minutes before and 24 hours after the timestamp. Without nextUpdate, freshness is limited to one day. A full CRL must cover the event or be issued within the following 24 hours. Missing required evidence, revoked or unknown status and unsupported profiles fail validation.

Evidence may be carried in CMS v5 or CAdES-X-L certificate-values and revocation-values. Scope excludes arbitrary third-party X-L and LTA encodings, unrestricted ETSI policy evaluation, indirect CRLs and delta CRLs.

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

## IIT CMP certificate discovery

With the `keys` and `asice` features, call `KeyStore::cmp_requests(&keys)` on one or two imported keys after checking for an embedded certificate. A DSTU 4145 LE pair (GOST or Kupyna digest) uses one request. ECDSA P-256, P-384, P-521 and RSA use one request per distinct public key. The single-request API `KeyStore::cmp_request` accepts a DSTU pair or any one supported key. Combine all candidates before selecting a signer.

Requests contain stable public-key identifiers. The international profile uses SHA-1 over the subjectPublicKey bits solely for directory lookup. Certificate selection checks the full key independently. Availability depends on the issuer's CMP service and publication policy. Obtain consent before sending it to a selected provider. Use a bounded HTTPS POST to the provider's trusted CMP endpoint with redirects disabled. No network access is performed by these methods.

Parse up to 512 KiB with `KeyStore::cmp_certificates(&response)`. Pass the candidates to `KeyStore::select_signer` with an issuer filter. This checks key binding, validity and signing usage. Validate the certificate chain and revocation separately. Discovery does not grant trust.

## Release history

- 0.7.0 — Automatic CMS and ASiC verification, multi-document ASiC-E and ASiC-S.
- 0.8.0 — Single-signature PAdES and enveloping XAdES integrity profiles.
- 0.9.0 — PKCS#11, hardware security modules and remote providers.
- 1.0.0 — Stable API, versioned reports, internal security review and interoperability checks.
- 1.1.0 — Portable DSTU signing, multi-key PFX selection and issuer identification.
- 1.1.1 — IIT CMP request and response support for discovering signing certificates by DSTU public-key identifiers.
- 1.2.0 — PAdES-B-T and B-LT signing, offline PDF LT validation and selected DPS service routes.
- 1.2.2 — Include the referenced trust anchor in X-Long certificate values. Import IIT PKCS#12 containers with Kalyna and Kupyna. Match authenticated key identifiers against the derived public key for CMP and signer selection.
- 1.2.1 — IIT CMP lookup for RSA and ECDSA, including two-key containers.

## License

Available under either the MIT license or the Apache License, Version 2.0, at your option.
