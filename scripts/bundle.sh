#!/usr/bin/env bash
# Build the Roc package bundle (.tar.zst named by content hash).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${root}/dist"
mkdir -p "${out}"

# Drop previous bundles so dist/ only holds the current hash.
rm -f "${out}"/*.tar.zst

roc bundle "${root}/package/main.roc" --output-dir "${out}"

bundle="$(ls -1 "${out}"/*.tar.zst | head -n1)"
hash_name="$(basename "${bundle}" .tar.zst)"

echo
echo "bundle: ${bundle}"
echo "hash:   ${hash_name}"
echo
echo "After tagging a GitHub release (e.g. 0.1.0), users depend on:"
echo
echo "  ldap3: \"https://github.com/0xbbuddha/ldap3-roc/releases/download/0.2.0/${hash_name}.tar.zst\","
echo
