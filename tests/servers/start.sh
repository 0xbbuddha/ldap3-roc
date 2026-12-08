#!/usr/bin/env bash
# Start both test directory servers and wait until they answer.
#
#   tests/servers/start.sh          # build, start, wait
#   tests/servers/start.sh down     # stop and remove them
#
# OpenLDAP: ldap://127.0.0.1:47850, ldaps://127.0.0.1:47851
# Samba AD: ldap://127.0.0.1:47852, ldaps://127.0.0.1:47853
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

if [[ "${1:-}" == "down" ]]; then
    exec docker compose -f "${here}/compose.yaml" down
fi

"${here}/make-certs.sh"
docker compose -f "${here}/compose.yaml" up -d --build --wait
