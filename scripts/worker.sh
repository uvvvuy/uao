#!/bin/sh
# One UAO worker process on this host. Run several for parallelism;
# leases + fencing tokens keep recovery safe. Not cross-machine.
set -eu
cd "$(dirname "$0")/.."
: "${UAO_QUEUE:=uao-queue.db}"
exec env PYTHONPATH=src python3 -m uao worker --queue "$UAO_QUEUE" "$@"
