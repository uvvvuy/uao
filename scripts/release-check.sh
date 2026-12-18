#!/bin/sh
# One-command local UAO release check: unit tests, evaluation,
# scale proof, benchmark, chaos/load, gate report (Arabic + JSON).
# Local only; no network, no provider, no distributed claim.
set -eu
cd "$(dirname "$0")/.."
exec env PYTHONPATH=src python3 -m uao.release "$@"
