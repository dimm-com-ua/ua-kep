# ua-kep

[![crates.io](https://img.shields.io/crates/v/ua-kep.svg)](https://crates.io/crates/ua-kep)
[![docs.rs](https://docs.rs/ua-kep/badge.svg)](https://docs.rs/ua-kep)
[![CI](https://github.com/dimm-com-ua/ua-kep/actions/workflows/interop.yml/badge.svg)](https://github.com/dimm-com-ua/ua-kep/actions/workflows/interop.yml)

Sign and verify Ukrainian electronic documents (КЕП) in Rust. The default build is
Rust code with no OpenSSL, vendor SDK or network access.

[Українською](https://github.com/dimm-com-ua/ua-kep/blob/main/README.uk.md) ·
[Guide](https://github.com/dimm-com-ua/ua-kep/blob/main/docs/guide.md) ·
[Examples](https://github.com/dimm-com-ua/ua-kep/tree/main/examples) ·
[Changelog](https://github.com/dimm-com-ua/ua-kep/blob/main/CHANGELOG.md)

| | Supported |
| --- | --- |
| Signatures | DSTU 4145 with GOST 34.311 or Kupyna, ECDSA P-256/384/521, RSA |
| Formats | CMS / CAdES (`.p7s`), ASiC-E, ASiC-S, PDF (PAdES), XML (XAdES) |
| Long-term evidence | Timestamps, OCSP, CRL. Levels T and LT for PDF, LT, X-L and LTA for CAdES and ASiC-E |
| Keys | Key-6.dat, PFX / P12, PKCS#8, PKCS#11 tokens, remote CSC v1 services |
| Services | Diia.Signature and Diia.Sharing callbacks, BankID envelopes, certificate lookup by key |

## Install

```toml
[dependencies]
ua-kep = "1"
```

Requires Rust 1.93 or newer.

## Sign

```rust
use ua_kep::{Provider, keys::KeyStore};

fn sign(key: &[u8], password: &str, document: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let keys = KeyStore::open_all(key, Some(password))?;
    let signer = KeyStore::select_signer(&keys, &[], None, |_| true)?;
    signer.sign_detached(document)
}
```

The container format is detected from its contents. If it has no certificate inside, pass
yours instead of `&[]`.

## Verify

```rust
use ua_kep::{VerificationPolicy, VerificationReport, asice::trust::TrustStore};

fn check(file: &[u8], original: Option<&[u8]>, store: &TrustStore) -> bool {
    VerificationReport::auto_with_policy(file, original, VerificationPolicy::Lt(store))
        .is_trusted()
}
```

The format is detected too. `VerificationReport::auto(file, original)` checks integrity
only, needs no trust store and never reports a signer as trusted.

## Real-world examples

| Task | Example |
| --- | --- |
| Sign a file with Key-6.dat or a PFX | [`sign_with_key`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/sign_with_key.rs) |
| Two parties sign one PDF contract | [`sign_contract`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/sign_contract.rs) |
| Check a signed file from a counterparty | [`check_incoming`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/check_incoming.rs) |
| Send an invoice and an act in one ASiC-E | [`document_package`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/document_package.rs) |
| Approve an order by several people | [`approval_chain`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/approval_chain.rs) |
| Sign a PDF for long-term storage | [`long_term_pdf`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/long_term_pdf.rs) |
| Handle a Diia.Signature callback | [`diia_signing`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/diia_signing.rs) |
| Find the certificate for a bare key | [`find_certificate`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/find_certificate.rs) |
| Sign on a hardware token | [`hardware_token`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/hardware_token.rs) |

Some run without keys of your own:

```sh
cargo run --example approval_chain
cargo run --example sign_contract -- --demo tests/data/v8/pyhanko.pdf signed.pdf
```

## Before you rely on it

- A valid signature proves that the bytes match the key. Who signed, and whether to trust
  them, depends on the roots you configure. The library does not decide legal qualification.
- There has been no independent security audit. DSTU signing in software has no side-channel
  certification. Use a token or a remote signer where that matters.
- Physical tokens, live CSC, BankID and Diia services were not tested. The tests use
  synthetic data, a software token and the public CZO samples.
- The library reads defined profiles, not every ETSI variant. Unsupported input is rejected.

See the [security notes](https://github.com/dimm-com-ua/ua-kep/blob/main/SECURITY.md) for
details and how to report a vulnerability, and the
[guide](https://github.com/dimm-com-ua/ua-kep/blob/main/docs/guide.md) for exact profiles and limits.

## Stability

The public API follows SemVer, and CI compares every change with the published release.
Security fixes may reject malformed input that was accepted before.

## License

MIT or Apache-2.0, at your option.
