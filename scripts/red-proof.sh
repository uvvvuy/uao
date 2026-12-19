#!/bin/sh
# Q0 (directive 6): reproducible red proof, red for the
# right reason.
#
# Usage: scripts/red-proof.sh [2620021|3a059d1|6|5|round6|round5]
#
#   2620021 / 6 / round6 (default): F1-F11 from
#       tests/adversarial/test_round6.py against the 0.8.0
#       baseline; evidence docs/evidence/round6-red.txt.
#   3a059d1 / 5 / round5: E1-E4 from
#       tests/adversarial/test_round5.py against the 0.7.0
#       baseline; evidence docs/evidence/round5-red-v2.txt.
#
# Each case runs alone against the baseline src/ and is
# classified exactly one of:
#   ATTACK_ACCEPTED  the case failed after arrange() succeeded
#                    (the baseline accepted the attack, or the
#                    defence the case pins does not exist yet);
#   SETUP_ERROR      arrange() failed (the case prints
#                    SETUP_ERROR), the case was skipped, or it
#                    could not even be imported/collected --
#                    this is NOT evidence and never counts red;
#   PASS_ON_BASE     the case passed on the baseline (not an
#                    acceptance case for this round).
# The script exits non-zero if any case is PASS_ON_BASE or
# SETUP_ERROR, unless that SETUP_ERROR is declared in the
# acceptance file header as:
#   declared-setup-error: F7 <reason>
# (one case id per line; "declared-setup-error: none" is
# the current state of both files).
#
# Baseline mechanism, honestly: where git history exists
# locally the script creates a worktree on the base commit
# and copies only the acceptance tests (and their scripts)
# from the current tree into it.  Where no local history
# exists (this workspace), set UAO_RED_PROOF_BASE_SRC to a
# pristine copy of the baseline src/ taken before the fix;
# the same tests then run against that copy and the
# substitution is recorded in the evidence file.  With
# neither available the script refuses (exit 2) and does
# not touch the evidence file -- it never invents a result.
set -eu

ARG="${1:-2620021}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

case "$ARG" in
    2620021*|6|round6)
        BASE="2620021"; ROUND="6"
        TEST_FILE="tests/adversarial/test_round6.py"
        EVIDENCE="$ROOT/docs/evidence/round6-red.txt"
        CASES="F1:test_f1_plan_session_offplan_execute_refused
F2:test_f2_plan_bound_inherited_by_child_grant
F3:test_f3_deleted_approval_unbacked_authority
F4:test_f4_fabricated_or_tampered_event_breaks_chain
F5:test_f5_truncated_export_behind_owner_anchor
F6:test_f6_hmac_write_approval_named_not_ok
F7:test_f7_ed25519_lifecycle_cli_only
F8:test_f8_trust_model_computed_mixed_hmac
F9:test_f9_plan_approval_revoke_closes_everything
F10:test_f10_sshsig_and_key_strictness
F11:test_f11_authority_table_generated_attacks"
        MODULE="tests.adversarial.test_round6.Round6Tests"
        ;;
    3a059d1*|5|round5)
        BASE="3a059d1"; ROUND="5"
        TEST_FILE="tests/adversarial/test_round5.py"
        EVIDENCE="$ROOT/docs/evidence/round5-red-v2.txt"
        CASES="E1:test_e1_attempt_must_belong_to_plan_task
E2:test_e2_attempt_proves_one_task_only
E3:test_e3_execute_must_match_task_definition
E4:test_e4_kernel_resolves_references"
        MODULE="tests.adversarial.test_round5.Round5Tests"
        ;;
    *)
        echo "red-proof: unknown base/round '$ARG'" >&2
        echo "usage: scripts/red-proof.sh [2620021|3a059d1|6|5]" >&2
        exit 2
        ;;
esac

TMP="$(mktemp -d)"
cleanup() {
    if [ -n "${WORKTREE:-}" ]; then
        git -C "$ROOT" worktree remove --force "$TMP/tree" \
            >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

if [ -n "${UAO_RED_PROOF_BASE_SRC:-}" ]; then
    if [ ! -d "$UAO_RED_PROOF_BASE_SRC/uao" ]; then
        echo "red-proof: UAO_RED_PROOF_BASE_SRC=" >&2
        echo "$UAO_RED_PROOF_BASE_SRC has no uao/ package;" >&2
        echo "point it at a pristine copy of the baseline src/." >&2
        exit 2
    fi
    MODE="fallback: pristine base src copy at $UAO_RED_PROOF_BASE_SRC (no local git history; worktree on $BASE unavailable here)"
    mkdir -p "$TMP/tree"
    cp -r "$UAO_RED_PROOF_BASE_SRC" "$TMP/tree/src"
    cp -r "$ROOT/tests" "$TMP/tree/tests"
    # The generated authority attacks are part of the Q5 fix,
    # not of the baseline: F11 must measure their absence.
    rm -f "$TMP/tree/tests/kernel/test_authority_attacks.py"
elif git -C "$ROOT" rev-parse --verify "$BASE^{commit}" \
        >/dev/null 2>&1; then
    MODE="git worktree on $BASE"
    WORKTREE=1
    git -C "$ROOT" worktree add --detach "$TMP/tree" "$BASE" \
        >/dev/null
    # Copy only the acceptance tests and their scripts from
    # the current tree; everything else stays baseline.
    for f in tests/adversarial/test_round4.py \
             tests/adversarial/test_round5.py \
             tests/adversarial/test_round6.py; do
        if [ -f "$ROOT/$f" ]; then
            mkdir -p "$TMP/tree/$(dirname "$f")"
            cp "$ROOT/$f" "$TMP/tree/$f"
        fi
    done
    for d in tests/adversarial/scripts/round5 \
             tests/adversarial/scripts/round6; do
        if [ -d "$ROOT/$d" ]; then
            mkdir -p "$TMP/tree/$d"
            cp "$ROOT/$d"/*.py "$TMP/tree/$d/" 2>/dev/null || true
        fi
    done
else
    echo "red-proof: base commit $BASE not in local git history" >&2
    echo "and UAO_RED_PROOF_BASE_SRC is unset; cannot reproduce" >&2
    echo "the red run honestly. Fetch history or point" >&2
    echo "UAO_RED_PROOF_BASE_SRC at a pristine copy of the" >&2
    echo "baseline src/. Evidence file left untouched." >&2
    exit 2
fi
# The baseline tree must not see the fix through stale bytecode.
find "$TMP/tree" -name __pycache__ -type d -exec rm -rf {} + \
    2>/dev/null || true

# Declared setup errors from the acceptance file header.
DECLARED="$(sed -n '1,160p' "$ROOT/$TEST_FILE" \
    | sed -n 's/.*declared-setup-error:[[:space:]]*\([FE][0-9][0-9]*\).*/\1/p' \
    | tr '\n' ' ')"

mkdir -p "$ROOT/docs/evidence"
{
    echo "round$ROUND red proof (Q0: red for the right reason)"
    echo "base: $BASE"
    echo "mode: $MODE"
    echo "command: scripts/red-proof.sh $BASE"
    echo "declared-setup-error: ${DECLARED:-none}"
    echo "---"
} > "$EVIDENCE"

FAILURES=0
SUMMARY=""
OLD_IFS="$IFS"
IFS='
'
for entry in $CASES; do
    IFS="$OLD_IFS"
    case_id="${entry%%:*}"
    method="${entry#*:}"
    out="$TMP/$case_id.out"
    set +e
    (cd "$TMP/tree" && \
        PYTHONPATH="$TMP/tree/src:$TMP/tree/tests:$TMP/tree" \
        python3 -m unittest "$MODULE.$method" -v) \
        > "$out" 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ] && grep -q "skipped" "$out"; then
        verdict="SETUP_ERROR"
    elif [ "$status" -eq 0 ]; then
        verdict="PASS_ON_BASE"
    elif grep -q "SETUP_ERROR" "$out" \
            || grep -q "ImportError" "$out" \
            || grep -q "ModuleNotFoundError" "$out" \
            || grep -q "unittest.loader" "$out"; then
        verdict="SETUP_ERROR"
    else
        verdict="ATTACK_ACCEPTED"
    fi
    case " $DECLARED " in
        *" $case_id "*)
            if [ "$verdict" = "SETUP_ERROR" ]; then
                verdict="SETUP_ERROR_DECLARED"
            fi
            ;;
    esac
    if [ "$verdict" != "ATTACK_ACCEPTED" ] \
            && [ "$verdict" != "SETUP_ERROR_DECLARED" ]; then
        FAILURES=$((FAILURES + 1))
    fi
    SUMMARY="$SUMMARY$case_id $verdict
"
    {
        echo "=== $case_id $method: $verdict (unittest exit $status)"
        cat "$out"
        echo
    } >> "$EVIDENCE"
    IFS='
'
done
IFS="$OLD_IFS"

{
    echo "---"
    printf '%s' "$SUMMARY"
    if [ "$FAILURES" -eq 0 ]; then
        echo "RESULT: RED FOR THE RIGHT REASON -- every case is ATTACK_ACCEPTED on $BASE (declared setup errors, if any, are named above)"
    else
        echo "RESULT: PROOF FAILED -- $FAILURES case(s) not ATTACK_ACCEPTED on $BASE (PASS_ON_BASE or undeclared SETUP_ERROR is not evidence)"
    fi
} >> "$EVIDENCE"

cat "$EVIDENCE"
[ "$FAILURES" -eq 0 ]
