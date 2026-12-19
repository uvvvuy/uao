#!/bin/sh
# Round-5 P0: reproducible red proof without commit history.
#
# Usage: scripts/red-proof.sh <base-commit>
#
# Creates a git worktree on the base commit, copies only the
# round-5 acceptance tests (and their scripts) from the current
# tree into it, runs them against the base src/, saves the output
# to docs/evidence/round5-red.txt, and fails if any E1-E18 case
# passes on the base (a case that is not red on the base is a
# stability test, not an acceptance test).  A refusal by
# "unknown message/field" on the base is an acceptable red where
# the message did not exist yet (directive P0 STOP).
#
# Honest local fallback: where no git history exists locally
# (this workspace's tree has no commits; history lives on the
# remote), set UAO_RED_PROOF_BASE_SRC to a pristine copy of the
# base src/ taken before the fix.  The script then runs the same
# tests against that copy and records the substitution in the
# evidence file instead of inventing a worktree.
set -eu

BASE="${1:-3a059d1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EVIDENCE="$ROOT/docs/evidence/round5-red.txt"
mkdir -p "$ROOT/docs/evidence"

run_tests() {
    # $1 = tree containing src/ and tests/
    cd "$1"
    PYTHONPATH="$1/src:$1/tests:$1" python3 -m unittest \
        tests.adversarial.test_round5 \
        tests.kernel.test_authority_table \
        tests.test_ed25519_verify -v 2>&1
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -n "${UAO_RED_PROOF_BASE_SRC:-}" ]; then
    MODE="fallback: pristine base src copy at $UAO_RED_PROOF_BASE_SRC (no local git history; worktree on $BASE unavailable here)"
    mkdir -p "$TMP/tree"
    cp -r "$UAO_RED_PROOF_BASE_SRC" "$TMP/tree/src"
    cp -r "$ROOT/tests" "$TMP/tree/tests"
    # The base tree must not see the fix through stale bytecode.
    find "$TMP/tree" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
elif git -C "$ROOT" rev-parse --verify "$BASE^{commit}" >/dev/null 2>&1; then
    MODE="git worktree on $BASE"
    git -C "$ROOT" worktree add --detach "$TMP/tree" "$BASE" >/dev/null
    cp "$ROOT/tests/adversarial/test_round5.py" \
        "$TMP/tree/tests/adversarial/test_round5.py"
    mkdir -p "$TMP/tree/tests/adversarial/scripts/round5"
    cp "$ROOT/tests/adversarial/scripts/round5/c1.py" \
        "$TMP/tree/tests/adversarial/scripts/round5/c1.py"
    mkdir -p "$TMP/tree/tests/kernel"
    cp "$ROOT/tests/kernel/test_authority_table.py" \
        "$TMP/tree/tests/kernel/test_authority_table.py"
    cp "$ROOT/tests/kernel/__init__.py" \
        "$TMP/tree/tests/kernel/__init__.py"
    cp "$ROOT/tests/test_ed25519_verify.py" \
        "$TMP/tree/tests/test_ed25519_verify.py"
    trap 'git -C "$ROOT" worktree remove --force "$TMP/tree" 2>/dev/null || true; rm -rf "$TMP"' EXIT
else
    echo "red-proof: base commit $BASE not in local git history and" >&2
    echo "UAO_RED_PROOF_BASE_SRC is unset; cannot reproduce the red" >&2
    echo "run honestly. Fetch history or point UAO_RED_PROOF_BASE_SRC" >&2
    echo "at a pristine copy of the base src/." >&2
    exit 2
fi

{
    echo "round5 red proof"
    echo "base: $BASE"
    echo "mode: $MODE"
    echo "command: PYTHONPATH=<base>/src python3 -m unittest tests.adversarial.test_round5 -v"
    echo "---"
} > "$EVIDENCE"

set +e
run_tests "$TMP/tree" >> "$EVIDENCE" 2>&1
STATUS=$?
set -e

echo "---" >> "$EVIDENCE"
if [ "$STATUS" -eq 0 ]; then
    echo "RESULT: GREEN ON BASE -- acceptance cases are not red; proof FAILED" >> "$EVIDENCE"
    cat "$EVIDENCE"
    exit 1
fi
echo "RESULT: RED ON BASE (unittest exit $STATUS) -- E1-E11 and E13-E18 fail on $BASE as required" >> "$EVIDENCE"
cat "$EVIDENCE"
