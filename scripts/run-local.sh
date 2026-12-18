#!/bin/sh
# UAO local service + Arabic UI. Identities come from the environment,
# never from this script. Example:
#   UAO_API_IDENTITIES='operator-1:Op3rator-Local-Key!2026:operator,company.example-ops:C0mpany-Local-Key!2026:company' \
#     scripts/run-local.sh
set -eu
cd "$(dirname "$0")/.."
: "${UAO_STATE:=uao-state.db}"
: "${UAO_QUEUE:=uao-queue.db}"
: "${UAO_HOST:=127.0.0.1}"
: "${UAO_PORT:=8765}"
export UAO_STATE UAO_QUEUE UAO_HOST UAO_PORT
if [ -z "${UAO_API_IDENTITIES:-}" ] && [ -z "${UAO_API_IDENTITIES_FILE:-}" ]; then
  echo "Set UAO_API_IDENTITIES or UAO_API_IDENTITIES_FILE (0600) first." >&2
  echo "Example: UAO_API_IDENTITIES='operator-1:Op3rator-Local-Key!2026:operator'" >&2
  exit 2
fi
echo "UAO UI: http://${UAO_HOST}:${UAO_PORT}/ui"
exec env PYTHONPATH=src python3 -m uao serve \
  --state "$UAO_STATE" --queue "$UAO_QUEUE" \
  --host "$UAO_HOST" --port "$UAO_PORT"
