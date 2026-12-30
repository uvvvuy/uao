#!/bin/sh
# UAO local service + Arabic UI. Identities come from the environment,
# never from this script. Generate a long random key per identity
# (e.g. `openssl rand -hex 32` or python3 -c 'import secrets;
# print(secrets.token_hex(32))'), put them in a 0600 identities file,
# and run: UAO_API_IDENTITIES_FILE=~/.uao/identities.json sh scripts/run-local.sh
# Placeholder/sample keys are refused by the service (F-03).
set -eu
cd "$(dirname "$0")/.."
: "${UAO_STATE:=uao-state.db}"
: "${UAO_QUEUE:=uao-queue.db}"
: "${UAO_HOST:=127.0.0.1}"
: "${UAO_PORT:=8765}"
export UAO_STATE UAO_QUEUE UAO_HOST UAO_PORT
if [ -z "${UAO_API_IDENTITIES:-}" ] && [ -z "${UAO_API_IDENTITIES_FILE:-}" ]; then
  echo "Set UAO_API_IDENTITIES or UAO_API_IDENTITIES_FILE (0600) first." >&2
  echo "Generate random keys (secrets.token_hex(32)) into a 0600 identities file; placeholder keys are refused." >&2
  exit 2
fi
echo "UAO UI: http://${UAO_HOST}:${UAO_PORT}/ui"
exec env PYTHONPATH=src python3 -m uao serve \
  --state "$UAO_STATE" --queue "$UAO_QUEUE" \
  --host "$UAO_HOST" --port "$UAO_PORT"
