#!/usr/bin/env bash
# Run the live specs against the test containers, with the dev variant.
#
#   tests/servers/start.sh                                  # from the repo root
#   cp tests/servers/certs/ca.crt examples/windows/config/dev/extra-roots.pem
#   examples/windows/tests/live/run.sh                      # from anywhere
#
# The platform's launcher runs the specs in tests/specs, so this lends it
# the live ones for one run, as tests/specs/live-*.scm, and removes them
# again however the run ends. Set WINDOWS_ROC to the launcher if the
# platform is not checked out next to this repository.
set -euo pipefail
app="$(cd "$(dirname "$0")/../.." && pwd)"
launcher="${WINDOWS_ROC:-${app}/../../../roc-native-windows/cli/windows.roc}"
cd "${app}"
cleanup() { rm -f tests/specs/live-*.scm; }
trap cleanup EXIT
for spec in tests/live/*.scm; do
    cp "${spec}" "tests/specs/live-$(basename "${spec}")"
done
roc "${launcher}" -- test --config dev "$@"
