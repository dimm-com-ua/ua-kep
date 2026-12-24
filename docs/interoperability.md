# Interoperability tests

`cargo test --locked --lib offline_trust` exercises the mixed RSA-PSS/ECDSA hierarchy, authenticated OCSP, signed CRLs, historical service changes and public Ukrainian DSTU certificates. The parser smoke test uses fresh local snapshots named `.samples/ua.xml`, `.samples/dstu.xml` and `.samples/at.xml` from the [Ukrainian EC](https://czo.gov.ua/download/tl/TL-UA-EC.xml), [Ukrainian DSTU](https://czo.gov.ua/download/tl/TL-UA-DSTU.xml) and [Austrian](https://www.signatur.rtr.at/vertrauensliste.xml) feeds. Run `cargo test --locked --test trust_profiles -- --include-ignored` after downloading them. This optional parsing test does not authenticate live providers.

`cargo test --locked` runs offline tests. Run `sh tests/interop.sh` from a checkout to also fetch public test data, verify SHA-256 pins in `tests/fixtures.txt`, and run the interoperability cases. GitHub Actions runs both on pushes and pull requests. Downloaded files remain under the excluded `.samples/` directory.

- [Official Ukrainian CZO samples](https://czo.gov.ua/testexamples) cover 20 attached CMS combinations across DSTU, DSTU-7564, RSA and ECDSA. Tests check the original payload, signature, digest, report and rejection after a payload change. They do not certify the CAdES level or legal status.
- [Public key-container fixtures](https://github.com/h0rn3t/uacrypto/tree/main/pki/testdata) exercise PBES2, a two-key Ukrainian PFX and an IIT example with a placeholder tag. The test rejects the placeholder, then supplies the fixed expected tag and checks the plaintext fingerprint. A separate MAC test uses the [UAPKI known-answer vector](https://github.com/specinfo-ua/UAPKI/blob/main/library/uapkic/src/gost28147.c).
- The bundled encrypted PKCS#8, AES P12 and 3DES PFX files wrap the existing public test key with the password `example`. They were generated independently with the OpenSSL command-line tool. The library and test runner use no OpenSSL bindings.

- The synthetic fixtures in `tests/data/v3` contain public test keys (P12 password `example`) and detached OpenSSL signatures. Run `cargo test --locked --test algorithms -- --include-ignored` with OpenSSL 3 installed to check interoperability in both directions. The CLI verifies CMS signatures only.

## Independent PDF and XML readers

pyHanko and XMLSec check files signed by this library, including a PDF with two signatures.
Install the pinned packages in an isolated environment. The library itself needs no Python.

```sh
python3 -m venv /tmp/readers
/tmp/readers/bin/pip install --only-binary=:all: pyHanko==0.38.2 xmlsec==1.3.18
export UA_KEP_INTEROP_PYTHON=/tmp/readers/bin/python
cargo test --locked --test ades independent_readers -- --ignored
cargo test --locked --test pades_multiple independent_reader -- --ignored
```

## Fuzzing

The targets `report`, `archive`, `pdf` and `keys` need nightly Rust and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

```sh
sh fuzz/seed.sh
cd fuzz && cargo +nightly fuzz run report -- -max_total_time=300
```
