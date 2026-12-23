#!/bin/sh
# Download only public test vectors, never production documents.
set -eu
cd "$(dirname "$0")/.."
mkdir -p .samples
dir=$(mktemp -d)
trap 'rm -f "$dir/input"; rmdir "$dir"' EXIT
while read -r digest name url; do
    curl --proto '=https' --proto-redir '=https' --max-time 30 --max-filesize 1048576 --retry 2 -fsSL "$url" -o "$dir/input"
    printf '%s  %s\n' "$digest" "$dir/input" | shasum -a 256 -c -
    mv "$dir/input" ".samples/$name"
done < tests/fixtures.txt
if [ "${1:-}" != '--fetch-only' ]; then
    cargo test --locked --test czo -- --ignored
    cargo test --locked --lib reference_key6 -- --ignored
    cargo test --locked --test keys iit_pfx -- --ignored
    cargo test --locked --lib iit_pfx_signing -- --ignored
fi
