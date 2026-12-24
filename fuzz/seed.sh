#!/bin/sh
# Start each corpus from the public fixtures of the test suite.
set -eu
cd "$(dirname "$0")"
data=../tests/data
mkdir -p corpus/report corpus/archive corpus/pdf corpus/keys
cp $data/openssl.p7s $data/v6/attached.p7s $data/v3/*.p7s $data/v8/* corpus/report/
cp $data/v8/*.pdf corpus/pdf/
cp $data/test-only.pk8 $data/test-encrypted.pem $data/test-*.p* $data/iit-*.pfx corpus/keys/
cargo run --quiet --manifest-path ../Cargo.toml --example document_package -- "$PWD/corpus/archive/pair.asice" > /dev/null
