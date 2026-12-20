# Self-audit of 0.10.0 (generative attack) -- fixed in 0.10.1

Base attacked: 0.10.0 (commit
`ed1c1498967305d7cf683571bd34239b93f0941c`) (750 tests, 120
mutations, 0 survivors).  Attacker model, unchanged from
round 7: a compromised kernel rewriting the export and
rechaining it, no owner anchor.  Red proof:
`docs/evidence/selfaudit010-red.txt` (16 acceptance tests,
28 failures incl. subtests, honest replay passing) plus the
original two-hole repro: honest export `ok=True`, one
consumed approval backing 4 cloned writes `ok=True`,
session-on-child/intent-on-parent `ok=True`.

Acceptance tests: `tests/adversarial/test_selfaudit010.py`
(S1-S15), built through the real kernel and export, mutated
and rechained like the attacker.  Every new check carries a
mutation (m105-m131) killed by a named S test.

## The two main holes

1. **Single-use authority was never counted.**  The external
   verifier checked that a matching approval existed for each
   write, never how many intents consumed one `approval_id`.
   One consumed approval backed unlimited cloned writes.
   Fix (`verify_use.py`): approvals are counted per intent;
   a second intent is `single-use approval reused`; a
   consumed approval with no intent, and an approved-but-
   unconsumed (or pending/rejected/revoked) approval backing
   a write, are named failures.  The class was swept, not
   the example: idempotency scope (actor+operation+key),
   plan-task phase success, envelope nonce per
   signer+purpose, grant/session/plan-approval/founding
   issuance events, exact-duplicate events, document
   `max_sessions`, and the single bootstrap document are all
   counted the same way (S1, S7).
2. **Session/grant descent was judged backwards.**  A session
   bound to the narrow child grant executing on the wide
   parent passed; the kernel's honest narrowing (session on
   parent, intent on child, `_require_actor_session`) was
   refused.  Fix: the session grant must be the intent grant
   or its ancestor (S2a/S2b).  The same direction audit was
   applied to child-parent narrowing (already re-forced),
   approval-action binding (recomputed digest, below),
   attempt-task binding (pinned operation, signed arguments,
   derived resource, kernel-derived idempotency key, phase
   history), and derived sessions (actor/context/bound
   runtime unchanged, grant descends, expiry capped).

## Secondary holes, closed

- **Forged write arguments/result.**  The intent now carries
  an `action_binding` and the digest preimage carries
  `arguments_digest`, so the verifier recomputes the exact
  human-signed `action_digest` from the export; recomputing
  public digests over forged arguments no longer keeps the
  signature (S3).  `action_fingerprint` recomputes the same
  way.  Result rows and outcome events must correspond
  exactly (below); see the STOP for result *content*.
- **Deleted success events.**  Attempt/outcome correspondence
  is bidirectional and exact per status: succeeded/failed/
  unknown/reconciled rows need exactly their event(s), every
  outcome event needs its intent and row, duplicates and
  success+failure mixtures fail, running/prepared rows are
  named incomplete evidence, never ok (S4).
- **`actor_binding` row unchecked.**  Now fully checked: id
  shape, kind, event agreement (kind/org/expiry/max-hours/
  creator), bound runtime principal with runtime role, actor
  kind agreement, human expiry and signer-is-the-human,
  machine signer is a human owner, signed envelope terms,
  tenant/deployment against the grant, and deletion without
  a revocation event (S5).  Sessions must name their bound
  runtime principal and match a live binding row.
- **Fake `replayed`/`recovered_unknown_outcome`.**  Every
  executable event type now needs its chain or fails by
  name: replayed (succeeded attempt, digest, actor/subject,
  after outcome), replay_denied, denied/approval_required
  (manifest, recomputed action digest from binding, context/
  grant/session exist), recovered (case row bound to the
  attempt, unknown/reconciled status), reconciled (prior
  unknown, case row resolved with matching resolution,
  result digest, probe only where the manifest declares
  `outcome_probe`, human attestation otherwise), handler
  register/replace/remove (manifest exists, identity matches
  the registration timeline at intent time, no use after
  removal/tamper) (S6, S11).

## Adjacent-door sweep (what was probed, what it found)

Probed on the honest export by delete/duplicate/tamper of
every row kind and event type, then pinned as S15 (generated
sweep) and S7/S8/S10/S14.  Found and closed beyond the
named holes:

| Door | Was | Now |
|---|---|---|
| consumed approval, no intent | ok | named failure |
| approved (unconsumed) approval backs write | ok | named failure |
| idempotency-key clone attempt | ok | named failure |
| duplicate authority events (grant/session/document/binding/enrollment/plan_saved) | ok | exact-duplicate + issuance-uniqueness failures |
| sessions above signed `max_sessions` | ok | counted per document |
| duplicate `bootstrap_document` | ok | exactly-one failure |
| deleted issuance/registration event for a live row (context/grant/document/plan/rotation attestation/enrollment) | ok | row->event failure |
| issuance event with no row | ok | event->row failure |
| unknown `authority_artifact` kind / orphan artifact | ok | named failure |
| plan definition tamper vs signed `plan_definition_digest` | ok | recomputed per document |
| revoked grant, no revocation event, backs use | ok | lifecycle-direction failure |
| session expiry forged to 2999 (row+event) | ok | kernel TTL cap (3600s) + document/parent caps |
| fake `actor_session.closed` | ok | no-opened-event failure |
| `context.trust=simulated` | ok | trust failure |
| `bound_runtime_principal` forged in opened event | ok | binding-row agreement failure |
| intent after approval expiry; `consumed_at` forged | ok | approval time binding |
| compensate phase with no execute attempt | ok | phase-history failure |
| unknown `external.*` event | skipped | allowlist, named failure |
| fake `orchestration.task_transition` | ok | plan/task/attempt must exist |
| deleted unused `operation_manifest` row | ok | signed component digest mismatch |
| parent session id in opened event | redacted by audit log | `parent_actor_session_ref`, derivation verifiable |
| manifest security terms unsigned | partial | terms in signed manifest digest; bootstrap digests regenerated |

Row-kind census: `audit_event`, `principal`,
`plan_approval`, `authority_artifact`, `grant`, `context`,
`actor_binding`, `approval`, `reconciliation_case`,
`actor_session`, `attempt`, `operation_manifest`,
`bootstrap_document`, `plan`, legacy `human_envelope`.
Every kind now has an exact schema or a named shape check;
unknown row kinds already failed by name.

## STOPs and named limits (not silently downgraded)

- **Result content without an anchor.**  No human signs an
  execution result.  Tampering the attempt row alone or the
  outcome event alone is caught; a compromised kernel that
  rewrites row, event and every unsigned mirror consistently
  can fabricate the *content* of a result for an intent that
  was genuinely authorised.  What the verifier proves is:
  an authorised intent was recorded, and a recorded outcome
  consistent with its event, status and mirrors.  Closing
  content forgery needs an owner anchor, an external receipt,
  a human attestation, or a verifiable probe -- tried:
  digest binding (catches single-sided tamper only).  Same
  limit, narrower, for read arguments not bound by an
  approval or signed plan: the verifier proves they stayed
  inside grant/context/manifest authority, not that they are
  the historical arguments.
- **Deleting one of several `handler_registered` events**
  for an operation that remains registered still verifies
  (S15's one named escape): registration history before the
  surviving registration is not independently anchored.
  Intent-time handler identity is still checked against the
  surviving timeline.  Same class: deleting an unused
  component's manifest rows together with its handler events
  exercises no authority and is not distinguishable from a
  component never registered in this state; re-adding forged
  rows fails the signed bootstrap digest, and deleting a
  used component's rows fails per intent.
- **Pre-0.10.1 exports** (intents without `action_binding`/
  `context_id`, session rows without bound runtime, approvals
  signed over the old digest preimage, bootstrap payloads
  with old manifest digests) verify unbacked by name or fail
  closed at consume time.  Declared, not retro-backed;
  re-issue/re-sign to migrate.
- Unchanged limits: local single host, kernel trusted for
  execution (the verifier detects, it does not prevent),
  a signature does not prove a human behind the key,
  `admin_join` is declared HMAC (`hmac_only_purposes`),
  no distributed production, no real network/devices/
  provider/KMS/HSM/IdP, no enforced container isolation,
  S0-013 open, licence is an owner decision (no LICENSE
  invented).

## Mutation-gate repair found by release-check

The first full 0.10.1 release-check reported 4 surviving
mutations: m101's anchor text had drifted in the verify_use
refactor, and three older killers (founding-self-asserted,
child-grant-event-not-required, m104) still passed because
0.10.1's redundant checks rejected the attacks for other
reasons.  m101 was retargeted to the refactored check, the
three killers now pin the named failure reason, R12 proves
every mutation anchor occurs exactly once, and release-check
retains failing test names and survivor ids instead of only
counts.  The four mutations were re-run and killed.

## Release state

This record states version and scope only; it makes no
self-referential publication-state claim (H-01, fixed in
0.10.2).

## Generative attack on verify_use 0.10.2, fixed in 0.10.3

Red: `docs/evidence/verifyuse0102-red.txt` -- honest export
ok, attacks 1/2/3/3b/4/5 all `ok:true unbacked:0` on 0.10.2.
Fixes by class: (1) context fields checked against their
signed-document derivation, tenant/deployment equal across
context/grant/binding/action_binding and the signing
envelopes; (2) compensate phase requires a signed
compensation definition pinning operation/arguments/resource,
poll phase is check_task-shaped only; (3) signed plan
arguments resolve $refs from succeeded execute results in
the export and arguments_digest must equal the resolved
digest -- $ref, redaction markers and non-dict shapes are
named refusals, never disabled comparisons, and attempt_no
is inside the signed retries bound; (4) grant.child_issued
carries the child's full historical terms plus
child_terms_digest, parent_terms_digest is mandatory, and
inheritance is total (tenant/deployment/context/depth/
issued window); pre-0.10.3 child events are unbacked by
name; (5) resource_pattern_is_narrower fixed in models.py
and the verify_use copy (strict /* parent bounds the
child's shortest matched resource; ** child segments never
hide under a parent *), brute-force tested against the
matcher semantics in both copies.  Low findings: fake
denied/approval_required/replay_denied/recovered events are
bound to their chain (real actor binding, system recovery
actor, manifest that actually requires approval), and
temporal coherence is causal with a documented 300s
tolerance (intent after session/context/grant/binding
existed, attempt created inside the intent window, outcome
after intent, sequence/time agreement).
Declared limits, unchanged in kind: without an owner
anchor a fully consistent rewrite + rechain can re-issue
child terms inside the parent's bounds and invent result
content for an authorised intent (the verifier proves
authorisation and consistency, not content truth); deleting
one handler_registered event of several remains a named
escape; a capability-only task's operation capability is
not provable from the export (the signed manifest carries
no capability field); redacted non-plan arguments are
unbacked by name because their digest cannot be proven
from the export.  ABI 17.  Local single host, tested scope
only; no stability claim.
