# Security

## Reporting a vulnerability

Please do not open a public issue. Use
[private vulnerability reporting](https://github.com/dimm-com-ua/ua-kep/security/advisories/new)
on GitHub. Include the affected version, feature flags and a minimal synthetic
example. Never attach real private keys, PINs, access tokens or personal documents.

Fixes are made for the latest 1.x release.

## Private keys

The signing path uses the Rust `tc_dstu4145` signer and a private adapter of the
MIT-licensed `tc_f2m_curve` 0.1.1 ladder. Its field multiplication uses fixed
public loop bounds and masked selection on all CPUs. Inversion uses the same
product. This avoids the upstream fallback table for signing, key matching and
the key agreement of BankID and Diia envelopes.
A new RNG is seeded from the operating system per signature. Verification uses
the upstream public point implementation. The symmetric
decryption of legacy containers has no constant-time claim.

The implementation has no independent side-channel audit or cryptographic
certification. Protect private keys and passwords from other local processes.
Use a hardware or remote signer where required. Real provider acceptance and
legal qualification require separate validation. The test suite covers the
four supported domains, both digest profiles, public CZO verification vectors
and a public two-key PFX with synthetic certificate shells. This does not
constitute a live qualified signature or a trust-chain test for that PFX.
Check signing authorization, chain and revocation before relying on a result.

## PDF

PDF timestamp issuance verifies the TSA. Only successful LT validation checks
the signer path and revocation evidence. The PDF reader rejects unsigned
updates except a byte-for-byte reproducible DSS revision. Qualification needs
independent trusted-list evidence. The DPS compatibility rule accepts a sole
noncritical Gryada-301 EKU marker only on fingerprint-matched intermediate
CAs. Leaf permissions, CA constraints, signatures and trust anchors still apply.

`pades::verify_all` accepts several signatures. A revision after a signature may
only add signature fields and validation evidence, anything else is rejected. It
does not compare rendered pages and does not establish trust in the signers.

## Certificate discovery

CMP requests disclose stable public-key identifiers. Send them only to a provider selected by the user over authenticated HTTPS. Treat returned certificates as untrusted candidates and check key binding, issuer, chain and revocation independently.

## Testing

CI runs the test suite on Linux, macOS and Windows, audits dependencies, checks
output with OpenSSL, pyHanko and XMLSec, and fuzzes the parsers for a short time.
A weekly run repeats the tests with the newest compatible dependencies.

## Internal review of 1.0.0

Review date 2026-12-22. This is an internal engineering review and dependency
audit. No independent security audit, cryptographic certification or general
ETSI compliance assessment has been performed. The review covers the Rust
crate. Applications, vendor binaries, device configuration and deployment
trust anchors have separate security requirements.

### Dependency findings and resolution

The 0.9.0 lockfile contained two packages with RustSec vulnerability advisories
and one maintenance warning.

| Advisory | 0.9.0 | Release action |
| --- | --- | --- |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | crypto-bigint 0.5.5 | Upgraded P-256, P-384 and P-521 to the 0.14 series. The lockfile selects crypto-bigint 0.7.12. |
| [RUSTSEC-2026-0187](https://rustsec.org/advisories/RUSTSEC-2026-0187.html) | lopdf 0.38.0 | Upgraded to 0.48.0 and repeated PDF interoperability tests. |
| [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192.html) | ttf-parser 0.25.1 | Removed from the resolved dependency graph by the PDF upgrade. |

Cargo-audit 0.23.0 reported zero known vulnerabilities and zero warnings in
the 218-dependency release lockfile against RustSec revision
`29d9e4e844651b31bd6068413007e75158cdb6e4`. Run `cargo audit --deny warnings`
again on the consuming application's own lockfile. A clean advisory scan
cannot establish the absence of defects.

### Controls and remaining obligations

| Area | Review and action | Application responsibility |
| --- | --- | --- |
| Trust | The policy, integrity, trust, qualification and overall status are separate. Tests exercise integrity-only, trusted, revoked and missing-evidence results. | Choose the required policy, independently provision roots, check expected identity, authorization and freshness. Never accept indeterminate results as trusted. |
| Input handling | A shared CMS input cap is applied before Base64 or PEM decoding. Archive profiles check entry counts, names, overlapping entries and declared and actual sizes. XML accepts a bounded layout. | Limit incoming data before buffering. Isolate untrusted PDF and archive processing with resource budgets. A valid signature does not make active content safe. |
| Secrets | Key import and sharing use zeroizing buffers for sensitive material. Report Debug output omits signer identities, document names and hashes. | Protect serialized reports and originals. Clear caller-owned keys and passwords. Memory zeroization cannot cover all copies made by the caller, runtime or dependencies. |
| Network | Offline verification needs no network. Evidence transport uses explicit routes. CSC signs a digest and the library checks the result locally. | Restrict destinations and egress. Keep authorization data out of logs. Confirm user consent and handle uncertain remote outcomes before retrying. |
| Native modules | Unsafe code in this crate is denied outside the optional IIT bridge. PKCS#11 uses cryptoki and an operator-selected native library. | Load only trusted modules. Keep modules loaded until worker threads stop. Restrict key access and test each device. This review does not cover unsafe code in dependencies. |

### Compatibility evidence

These checks are scoped to the named profiles and fixtures. See the
[release workflow](.github/workflows/interop.yml) and [pinned vectors](tests/fixtures.txt).

- CMS integrity uses 20 public CZO CAdES samples covering RSA, ECDSA, DSTU
  with GOST and DSTU with Kupyna across five profiles. Modified copies must
  fail. This does not establish historical trust of every signer.
- OpenSSL checks generated CMS. The import tests include synthetic PKCS#8,
  PKCS#12 and public Key-6.dat and PFX fixtures.
- PAdES and XAdES tests read a synthetic pyHanko PDF and an XMLSec signature
  over the supported template. The reverse test uses pyHanko 0.38.2 and
  Python XMLSec 1.3.18 on newly signed P-256 examples and altered copies.
- ASiC-E and ASiC-S use synthetic packages, including an OpenSSL CMS fixture.
  Offline trust tests cover synthetic chains, timestamps, revocation and
  policy selection. Public list parsing does not authenticate the source.
- SoftHSM exercises PKCS#11 ECDSA and RSA. CSC uses an HTTP mock. BankID
  and Diia use synthetic fixtures. Physical HSMs, live CSC, BankID and
  Diia services, and the proprietary IIT SDK remain unconfirmed.

To repeat the independent reader test, install the two pinned Python packages
in an isolated environment, set `UA_KEP_INTEROP_PYTHON` to that interpreter and
run `cargo test --locked --test ades independent_readers -- --ignored`.
No Python packages are needed by the library itself.
