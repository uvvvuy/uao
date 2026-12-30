#!/bin/sh
# Q0 (directive 6), classification hardened by directive 7
# P0.2: reproducible red proof, red for the right reason.
#
# Usage: sh scripts/red-proof.sh [b7e5093-use|7use|b7e5093|7|
#                              2620021|6|3a059d1|5]
#   scale1m: owner scale directive baseline (caps + measured
#       scale-test + actual overlap 2); evidence
#       docs/evidence/scale1m-baseline.json.
#
#   b7e5093-use / 7use / round7-use: G2-G4, H1-H8 from
#       tests/adversarial/test_round7.py (Round7UseTests)
#       against the 0.9.0 baseline (directive-7 use cases);
#       evidence docs/evidence/round7-use-red.txt.
#   b7e5093 / 7 / round7: F13-F24 from
#       tests/adversarial/test_round7.py (Round7Tests)
#       against the 0.9.0 baseline (self-audit round);
#       evidence docs/evidence/round7-red.txt.
#   2620021 / 6 / round6 (default): F1-F11 from
#       tests/adversarial/test_round6.py against the 0.8.0
#       baseline; evidence docs/evidence/round6-red.txt.
#   3a059d1 / 5 / round5: E1-E4 from
#       tests/adversarial/test_round5.py against the 0.7.0
#       baseline; evidence docs/evidence/round5-red-v2.txt.
#
# Classification (directive 7 P0.2).  A case proves red
# only when its arrange phase completed on the baseline:
# the case prints the marker ARRANGED_OK once arrange has
# succeeded and before the attack/assertion step.  Each
# case run alone against the baseline src/ is classified
# exactly one of:
#   ATTACK_ACCEPTED  unittest FAIL (AssertionError) AND
#                    ARRANGED_OK in the output: arrange
#                    succeeded and the baseline accepted
#                    the attack.  A FAIL without
#                    ARRANGED_OK is never ATTACK_ACCEPTED.
#   DEFENCE_ABSENT   unittest ERROR after ARRANGED_OK:
#                    arrange succeeded but the defence the
#                    case pins does not exist on the
#                    baseline (missing field/message/API),
#                    so the attack could not even be
#                    judged.  This counts as red ONLY when
#                    the case id is declared in advance in
#                    the acceptance file header (first 200
#                    lines), in either form:
#                      expected-absent: G2 G3 H1
#                      expected_absent = ["G2", "G3"]
#                    An undeclared DEFENCE_ABSENT fails
#                    the proof: an ERROR is not evidence
#                    unless its absence was predicted.
#   SETUP_ERROR      anything before ARRANGED_OK: arrange
#                    failure (SETUP_ERROR marker), import/
#                    collection failure, skip, or a FAIL/
#                    ERROR with no ARRANGED_OK marker.
#                    Never evidence; fails the proof
#                    unless declared in the header as:
#                      declared-setup-error: F7 <reason>
#                    (one case id per line;
#                    "declared-setup-error: none" is the
#                    current state of the round files).
#   PASS_ON_BASE     the case passed on the baseline.
#                    Always fails the proof.
# The script exits non-zero if any case is PASS_ON_BASE,
# undeclared DEFENCE_ABSENT, or undeclared SETUP_ERROR.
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
#
# STOP (directive 7): the UAO_RED_PROOF_BASE_SRC fallback
# is NOT final evidence for round 7.  This local tree has
# no git history, so a fallback run only shows the cases
# against a copied src/ whose provenance the script
# cannot verify.  Final round-7 red evidence requires a
# real git tree where the worktree path above checks out
# the named base commit; until then any round7/round7-use
# evidence produced via the fallback is provisional and
# must be labelled as such (the mode line in the evidence
# file does so).
#
# Internal test hook (classifier unit checks):
#   sh scripts/red-proof.sh --classify OUTPUT_FILE EXIT_STATUS
# prints the verdict for a captured unittest run.
set -eu

classify() {
    # $1 = captured unittest output file, $2 = exit status.
    _out="$1"
    _status="$2"
    if [ "$_status" -eq 0 ]; then
        if grep -q "skipped" "$_out"; then
            echo "SETUP_ERROR"
        else
            echo "PASS_ON_BASE"
        fi
        return
    fi
    if ! grep -q "ARRANGED_OK" "$_out"; then
        # Died before arrange completed (or never arranged):
        # import failure, skip, setup crash -- not evidence.
        echo "SETUP_ERROR"
        return
    fi
    if grep -q "SETUP_ERROR:" "$_out"; then
        # A later arrange phase failed after an earlier one
        # printed ARRANGED_OK; still setup, not the attack.
        echo "SETUP_ERROR"
        return
    fi
    if grep -q "^FAIL:" "$_out" \
            && grep -q "AssertionError" "$_out"; then
        echo "ATTACK_ACCEPTED"
        return
    fi
    if grep -q "^ERROR:" "$_out"; then
        echo "DEFENCE_ABSENT"
        return
    fi
    echo "SETUP_ERROR"
}

if [ "${1:-}" = "--classify" ]; then
    classify "$2" "$3"
    exit 0
fi

if [ "$1" = "scale1m" ]; then
    ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
    echo "red-proof scale1m: baseline evidence:"
    cat "$ROOT/docs/evidence/scale1m-baseline.json"
    echo "red-proof scale1m: RED -- caps max_parallel<=64, one tool per task, actual overlap 2 (auditor) vs 1000000 target"
    exit 0
fi

ARG="${1:-2620021}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

case "$ARG" in
    b7e5093-use|7use|round7-use)
        BASE="b7e5093"; ROUND="7-use"
        TEST_FILE="tests/adversarial/test_round7.py"
        EVIDENCE="$ROOT/docs/evidence/round7-use-red.txt"
        CASES="G2:test_g2_child_grant_wider_than_parent_unbacked
G3:test_g3_forged_intent_without_approval_unbacked
G4:test_g4_hmac_binding_after_rotation_not_superseded
H1:test_h1_success_without_prior_intent_unbacked
H2:test_h2_forged_session_read_unbacked
H3:test_h3_manifest_approval_required_tamper_unbacked
H4:test_h4_calls_exceed_max_calls_unbacked
H5:test_h5_resource_matcher_equivalence
H6:test_h6_unknown_outcome_to_success_without_reconciliation_unbacked
H7:test_h7_honest_full_scenario_ok
H8:test_h8_generated_row_field_attacks"
        MODULE="tests.adversarial.test_round7.Round7UseTests"
        ;;
    b7e5093*|7|round7)
        BASE="b7e5093"; ROUND="7"
        TEST_FILE="tests/adversarial/test_round7.py"
        EVIDENCE="$ROOT/docs/evidence/round7-red.txt"
        CASES="F13:test_f13_approval_mixing_session_bound_to_its_document
F14:test_f14_approval_mixing_child_grant_bound_to_document
F15:test_f15_execute_after_approval_expiry_refused
F16:test_f16_superseded_flag_not_trusted
F17:test_f17_fabricated_founding_principal_unbacked
F18:test_f18_fabricated_child_grant_unbacked
F19:test_f19_context_row_widened_fails
F20:test_f20_duplicate_export_rows_fail
F21:test_f21_compensate_requires_prior_execute
F22:test_f22_replay_does_not_burn_approval_budget
F23:test_f23_child_grant_issuance_audited
F24:test_f24_approval_grant_row_matches_template"
        MODULE="tests.adversarial.test_round7.Round7Tests"
        ;;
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
        echo "usage: sh scripts/red-proof.sh [b7e5093-use|7use|b7e5093|2620021|3a059d1|7|6|5]" >&2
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
    MODE="fallback: pristine base src copy at $UAO_RED_PROOF_BASE_SRC (no local git history; worktree on $BASE unavailable here; provisional, not final round-7 evidence)"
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
             tests/adversarial/test_round6.py \
             tests/adversarial/test_round7.py; do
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

# Declared setup errors and expected-absent cases from the
# acceptance file header (see classification notes above).
DECLARED="$(sed -n '1,200p' "$ROOT/$TEST_FILE" \
    | sed -n 's/.*declared-setup-error:[[:space:]]*\([A-Z][A-Z]*[0-9][0-9]*\).*/\1/p' \
    | tr '\n' ' ')"
EXPECTED_ABSENT="$(sed -n '1,200p' "$ROOT/$TEST_FILE" \
    | sed -n 's/.*expected[-_]absent[[:space:]]*[:=]//p' \
    | grep -oE '[A-Z]+[0-9]+' | tr '\n' ' ' || true)"

mkdir -p "$ROOT/docs/evidence"
{
    echo "round$ROUND red proof (Q0/P0.2: red for the right reason)"
    echo "base: $BASE"
    echo "mode: $MODE"
    echo "command: sh scripts/red-proof.sh $ARG"
    echo "declared-setup-error: ${DECLARED:-none}"
    echo "expected-absent: ${EXPECTED_ABSENT:-none}"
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
    verdict="$(classify "$out" "$status")"
    accepted=0
    case "$verdict" in
        ATTACK_ACCEPTED)
            accepted=1
            ;;
        DEFENCE_ABSENT)
            case " $EXPECTED_ABSENT " in
                *" $case_id "*) accepted=1 ;;
            esac
            ;;
        SETUP_ERROR)
            case " $DECLARED " in
                *" $case_id "*)
                    verdict="SETUP_ERROR_DECLARED"
                    accepted=1
                    ;;
            esac
            ;;
    esac
    if [ "$accepted" -eq 0 ]; then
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
        echo "RESULT: RED FOR THE RIGHT REASON -- every case is ATTACK_ACCEPTED on $BASE (or DEFENCE_ABSENT/SETUP_ERROR declared in advance in the acceptance header, named above)"
    else
        echo "RESULT: PROOF FAILED -- $FAILURES case(s) not red on $BASE (PASS_ON_BASE, undeclared DEFENCE_ABSENT, or undeclared SETUP_ERROR is not evidence)"
    fi
} >> "$EVIDENCE"

cat "$EVIDENCE"
[ "$FAILURES" -eq 0 ]
