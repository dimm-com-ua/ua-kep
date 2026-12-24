# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 1.3.0 - 2026-12-24

No breaking changes to the public API.

### Added

- `pades::sign_additional` signs a PDF that already has a form or other signatures, and
  `pades::verify_all` checks every signature and the changes between them. `pades::sign`,
  `pades::verify` and `VerificationReport::auto` behave as before.
- `TrustStore::with_hardware_ca_pins` admits further issuing CAs with the Gryada-301
  marker without waiting for a library update.
- `TrustStore::with_signer_purpose` accepts an additional extended key usage on signer
  certificates, such as a provider's organization seal purpose.
- Nine examples for common tasks: signing with a key file, a two-party PDF contract, checking
  incoming files, document packages, approvals, long-term PDF, Diia.Signature callbacks,
  certificate lookup and hardware tokens.
- Documentation for every public item, a separate guide and a Ukrainian README.
- Fuzz targets, tests on damaged input, and the published examples of DSTU 4145 and DSTU 7564.

### Security

- BankID and Diia envelopes use the same table-free private arithmetic as signing when they
  derive the shared key. Results are unchanged.

## 1.2.2 - 2026-12-23

- X-Long certificate values include the referenced trust anchor.
- Import IIT PKCS#12 containers with Kalyna and Kupyna.
- Match authenticated key identifiers against the derived public key for CMP and signer selection.

## 1.2.1 - 2026-12-23

- IIT CMP lookup for RSA and ECDSA, including two-key containers.

## 1.2.0 - 2026-12-23

- PAdES-B-T and B-LT signing, offline PDF LT validation, detached timestamps and selected
  State Tax Service routes.

## 1.1.1 - 2026-12-23

- IIT CMP request and response support for finding signing certificates by DSTU key identifiers.

## 1.1.0 - 2026-12-23

- Portable DSTU signing, multi-key PFX selection and issuer identification.

## 1.0.0 - 2026-12-22

- Stable API, versioned reports, internal security review and interoperability checks.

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

## 0.9.0 - 2026-12-22

- PKCS#11 tokens, hardware security modules and CSC v1 remote signing.
- New error variants `ExternalProvider`, `Authorization` and `KeySelection`.

## 0.8.0 - 2026-12-22

- Single-signature PAdES and enveloping XAdES integrity profiles.

## 0.7.0 - 2026-12-22

- Automatic CMS and ASiC verification, multi-document ASiC-E and ASiC-S.

## 0.6.2 - 2026-12-22

- Encrypted Diia multi-sharing ZIP archives with both signature roles.

## 0.6.1 - 2026-12-22

- Diia signing callbacks and encrypted multipart document sharing.

## 0.6.0 - 2026-12-22

- BankID customerCrypto envelopes with DSTU key agreement.

## 0.5.0 - 2026-12-22

- Key import, trust profiles, CMS co-signing, CAdES-X Long and archive timestamps.

## 0.1.2 - 2026-12-22

- Repository link in the package metadata.

## 0.1.1 - 2026-12-22

- CMS and ASiC-E providers.
