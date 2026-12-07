#!/usr/bin/env bash
# Bundle the package and create/upload a GitHub release asset.
# Usage: ./scripts/release.sh 0.1.0
set -euo pipefail

version="${1:-}"
if [[ -z "${version}" ]]; then
  echo "usage: $0 <semver>" >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
"${root}/scripts/bundle.sh"

bundle="$(ls -1 "${root}/dist"/*.tar.zst | head -n1)"
hash_name="$(basename "${bundle}" .tar.zst)"
url="https://github.com/0xbbuddha/ldap3-roc/releases/download/${version}/${hash_name}.tar.zst"

notes="$(cat <<EOF
Roc package bundle for ldap3-roc ${version}.

Import in an app header (same basic-cli as the package):

\`\`\`roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "${url}",
}
\`\`\`
EOF
)"

if gh release view "${version}" >/dev/null 2>&1; then
  gh release upload "${version}" "${bundle}" --clobber
else
  gh release create "${version}" "${bundle}" --title "${version}" --notes "${notes}"
fi

echo
echo "published: ${url}"
echo "paste that URL into app headers as the ldap3 dependency."
