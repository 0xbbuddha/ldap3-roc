#!/usr/bin/env bash
# Make a throwaway CA and a server certificate for the test containers, named
# for localhost, 127.0.0.1 and the Samba DC's name. Written to certs/, which
# git ignores: no private key is ever committed. Delete certs/ to start over.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${here}/certs"
mkdir -p "${out}"
cd "${out}"

if [[ -f ca.crt && -f server.crt && -f server.key ]]; then
    echo "certs: already present in ${out}"
    exit 0
fi

# MSYS (Git Bash) would rewrite the leading / of -subj as a Windows path.
export MSYS_NO_PATHCONV=1

openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout ca.key -out ca.crt -subj "/CN=ldap3-roc throwaway test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -nodes \
    -keyout server.key -out server.csr -subj "/CN=localhost"

cat > server.ext <<'EXT'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:dc1.example.test,DNS:dc1
EXT

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 30 -out server.crt -extfile server.ext

rm -f server.csr server.ext ca.srl
# The CA key has done its job; nothing else should ever sign with it.
rm -f ca.key
echo "certs: wrote ca.crt, server.crt, server.key to ${out}"
