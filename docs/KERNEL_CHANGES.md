# Kernel changes (ABI 1, hardening directive)

Kernel files are frozen by `src/uao/kernel/kernel.lock` (INV-12).
Every change below is a narrowing or a new invariant, never a
widening of authority. Adding a domain pack must not change these
hashes; if it does, the change belongs here with a justification
and an ABI bump.

## ABI 1 (2026-12-19, local)

- `gateway.py`: handlers name-mangled (H2); grant accepted only as a
  proof resolved from the issuing authority ledger (C2); resource
  derived from arguments via `resource_template` (C3); approval
  digest enriched with manifest/handler/policy only (M1); any
  post-send exception is `unknown_outcome` unless the adapter
  asserts `before_send` (H4); reconciliation requires typed
  `Evidence` verified by the kernel (H3); replay verifies the
  recorded result digest (M2); action fingerprint blocks key
  rotation around an open unknown outcome.
- `security.py`: grant proof ledger (`grant_digest`,
  `resolve_grant_proof`); `ApprovalStore` refuses self-asserted
  approver identities unless explicitly simulated (C1/H1);
  `context_pack_id` bound at child-grant issuance; audit append
  lock ordering store -> audit (parallel-orchestration deadlock fix).
- `models.py`: universal operation contract fields
  (`resource_template`, `effect_class`, `outcome_probe`,
  input/output schema, compensation, latency class, evidence type,
  cost model, safety envelope); physical effects require a safety
  envelope.
- `errors.py`: `KnownFailure(before_send=...)`; validation and
  adapter errors assert pre-effect failure explicitly.
- `kernel/principals.py`: signed principal registry;
  `VerifiedPrincipal` cannot be constructed outside verification;
  distinct-human checks compare controllers, not names (H1).
- `kernel/server.py`: Unix-socket kernel boundary with signed IPC
  frames (execute/reconcile/approve/status only); in-process kernel
  requires an explicit warning flag.

## ABI 3 (2026-12-19, local; directive 2 slice Q5-Q6)

Narrowing only; no authority widened:

- `gateway.py`: handler table in a closure behind `MappingProxyType`;
  every register/replace/remove writes an audit event; table
  fingerprint (keys + handler identity) checked before each execute,
  unaudited change refuses execution (R8 detection in-process; the
  boundary itself is the kernel process).
- `registry.py` enters the lock (R17): lifecycle part the kernel
  imports. `promote_to_enabled` is removed from production code
  entirely (now `tests/_support.py` only, simulated-labelled);
  embedded components activate from the signed bootstrap document,
  inbox components only through inbox gates. The `bootstrap:` actor
  prefix and the test-only env bypass mean nothing (R10).
- `kernel/server.py`: builds its own Kernel + hosted profile inside
  the kernel process (no injected executor/callable); execute/
  approve/reconcile/status plus coordinator messages, all signed
  envelopes from enrolled `kernel_client` principals; unsigned/
  unknown/forged refused.
- `kernel/client.py` (new, locked): signed-envelope client; client
  files (orchestrator/service/workers/cluster/cli) import no
  gateway/security/kernel.core, enforced by AST test.
- `kernel/bootstrap.py` (new, locked): owner+approver signed
  bootstrap verification against enrolled principals (distinct
  controllers); unsigned/forged/single/same-controller refused.
  First key generation limit documented in the module: shipped
  document is unsigned because owner keys are the owner's decision;
  fresh-state simulated local init is labelled and audited, and is
  unavailable once real principals exist.

## ABI 5 (2026-12-19, local; directive 3 slice T1/T2/T4/T5)

Narrowing only; no authority widened. The speaker is the signer:

- `kernel/actor_bindings.py` (new, locked): MAC-backed actor
  bindings; an `actor_id` is a reference resolved only when bound
  to the signing principal by an owner (or human self) envelope.
  `requested_by` is computed in the kernel; a disagreeing payload
  value is refused (T2).
- `kernel/principals.py`: first admin carries `{admin, owner}`;
  legacy human admins migrate to owner inside the registry. RPC
  roles are read from the MAC-signed registry record, never from
  the message (T1, table in `kernel_host.RPC_ROLES`).
- `kernel/client.py` / `kernel/server.py`: wrapper principals are
  independent (`runtime:service`, `runtime:worker-<id>`,
  `runtime:cluster-<node>`, `cli:<user>`), each with its own 0600
  key file; no client key is auto-created and no wrapper is
  auto-enrolled on a non-simulated profile (T1/A14). The external
  audit-append message is removed; `audit_note` accepts
  `external.*` only with the signer as actor (T5).
- `security.py`: a `system` principal is never a root-grant issuer;
  only human/user owners issue root grants (T4).
- `models.py`: canonical root-grant fields and their digest;
  `allow_wildcard` is inside the signed digest (T4).
- `kernel/core.py`: kernel owns the actor-binding registry and
  audits binding creation.

## ABI 6 (2026-12-19, local; directive 3 slice T3/T8)

Narrowing only; no authority widened. The context belongs to the
kernel, and independence is counted by enrollment roots:

- `kernel/contexts.py` (new, locked): MAC-backed context registry.
  `context_register` is owner-role only and requires a human/user
  owner envelope over the digest of every context field; packs are
  immutable. `execute`/`action_digest` accept a registered
  `context_id` only -- an inline context is refused -- and the
  grant's `context_pack_id` must match it (T3/A2).
- `kernel/principals.py`: every record carries its
  `enrollment_root`; the deployment mode is a MAC-signed
  `kernel_config` row set at init. Sensitive-role enrollment
  (approver/inspector/tester/operator/admin/owner) requires a
  quorum of k=2 independent admins (founding or quorum-enrolled),
  each signing the same enrollment including roles, unless the
  deployment was declared `single_operator` at init -- then every
  approval carries `approval_independence: "single_operator"` and
  status/inbox/release-check warn in Arabic. No config row means
  quorum, never a silent k=1 (T8/A9).
- `security.py`: approval separation of duties compares enrollment
  roots, not controller names; approvals carry
  `approval_independence` (T8).
- `models.py`: canonical context-pack fields and their digest;
  `kernel/client.py`: owner context-register envelope signing;
  `kernel/server.py`: `context_register` message and init
  single-operator/founding-admin/quorum arguments;
  `kernel/core.py`: kernel owns the context registry and audits
  registration and deployment mode.

## ABI 7 (2026-12-19, local; directive 3 slice T7/T9/T10)

Narrowing only; no authority widened. The kernel door now also
checks where its key lives, which OS user speaks, which fields a
message may carry, and which resource an operation binds:

- `kernel/server.py`: on non-simulated profiles the kernel key
  must live outside the state directory (the default
  `<state>.kernel.key` is refused, A13); `--run-as` is enforced
  against the kernel process euid; the socket can be group-owned
  0660. Linux `SO_PEERCRED` uid is compared with the principal's
  registered `os_uid` after envelope verification; a registered
  uid with peercred unavailable fails closed, and status declares
  the peercred state (T7). `main()` sets the kernel-process
  marker that `build_hosted_system` requires for non-simulated
  profiles (T9/A11).
- `kernel/principals.py`: principal records carry `os_uid`,
  bound by the enrollment envelope payload and the MAC-signed
  row (T7).
- `kernel/client.py`: approve sends exactly the field used;
  kernel-key file plumbing; a typed kernel refusal surfaces
  immediately instead of timing out (T7/T9).
- `kernel/core.py`: `os_uid` passthrough and audit on enroll.
- `gateway.py` / `models.py`: every operation declares a
  `resource_template` including reads, or explicit `"none"`
  (reads only); a caller-sent resource for a `"none"` operation
  is refused and the effective resource binds as `"none"`
  (T10/A12). Legacy read rows without a template load as
  explicit `"none"`; legacy write rows without one refuse.
- Dispatch tables per profile (`DISPATCH_TABLES` in
  `kernel_host.py`, outside the lock) refuse unknown fields on
  every message; the dict `approver` branch exists only in
  simulated tables (T9/A10). Declared trust model (option b):
  `kernel_fully_trusted_hmac` in status — HMAC means the kernel
  holds every principal secret and can sign as any human; no
  public-key verifier is activated.

## ABI 8 (2026-12-19, local; directive 4 slice U3)

Narrowing only; no authority widened. Task state is kernel-owned:
the runtime wrapper can no longer write orchestration rows, and a
succeeded task exists only with a matching succeeded attempt in
the kernel ledger.

- `kernel/server.py`: transport whitelist gains
  `orchestration_load`/`plan_save`/`task_transition`/
  `attempt_result`; profile dispatch tables in `kernel_host.py`
  (outside the lock) decide which profiles may use them, and
  `records_load`/`record_save` are absent from non-simulated
  tables (simulated only, labelled).
- `kernel/client.py`: `KernelRecordStore` raw record load/save is
  replaced by `KernelOrchestrationStore` (kernel-owned plan/task
  state through the messages above; the old name aliases the new
  interface).
- Outside the lock, same slice: `kernel_host.py` validates
  task transitions against the attempt ledger / human-task /
  approval objects and writes result mirrors from the ledger;
  `storage.py` MAC-signs `orchestration_plans`,
  `orchestration_tasks`, `attempts`, and `human_tasks` (pre-U3
  unsigned rows fail closed, never silently signed);
  `orchestrator.py` re-reads succeeded results from the ledger
  by `attempt_id` on resume instead of trusting the stored
  mirror. Model-kind tasks execute only through the kernel
  `execute` message like every other kind (no side path found).

## ABI 9 (2026-12-19, local; directive 4 slices U1+U2)

Narrowing only; no authority widened. A human is represented only
by their own consent, and one identity id has one kind everywhere.

- `kernel/actor_bindings.py`: `is_owner` no longer binds a
  human/user actor -- only `is_self` (the signer is that
  registered active human, same kind) does, refusing literally
  "human actor binding requires the human's own envelope"; an
  unregistered human refuses naming registration. Human bindings
  carry a mandatory `expires_at` (24-hour default cap, adjustable
  only by the human's own signed `human_binding_max_hours`, itself
  capped at 30 days), are revoked only by the human's envelope or
  by revoking their principal, and expired consent refuses
  execution. The owner binds only agent/system/company/team.
  Simulated binding can never represent a human.
- `kernel/identities.py` (new, locked): the kernel identity
  namespace index (MAC rows in the store). Enrollment and actor
  binding check and claim through it; a name existing with another
  kind refuses "identity id already exists with kind <kind>".
  Pre-U2 collisions are observed at kernel construction, marked
  `identity_conflict`, and execution/binding/enrollment under the
  name refuse until resolved with the owner's envelope and the
  concerned human's envelope (losing bindings deleted, losing
  principal revoked). A conflict with no registered human to
  consent stays refused -- a documented STOP, not a downgrade.
- `kernel/principals.py`: enrollment claims the identity namespace
  before adding the principal.
- `kernel/core.py`: shared identity index; human binds audit
  `actor_binding.human_consented` with the human envelope digest;
  principal revocation deletes the principal's actor bindings;
  `revoke_actor_binding` and `resolve_identity_conflict` added.
- `kernel/client.py` / `kernel/server.py`: signing helpers for the
  human cap, binding revocation, and conflict resolution;
  transport whitelist gains `actor_binding_revoke` and
  `identity_conflict_resolve` (profile dispatch tables and the
  inner envelopes decide authority, as before).
- Outside the lock, same slices: `storage.py` MAC-signs the
  `identities` table (additive on schema v4) and reports
  `identity_conflicts` in summary; `kernel_host.py` dispatch
  fields/roles for the two new messages, any registered human may
  transport consent acts, `status.identity_conflicts`;
  `cli.py` `actor bind` (human self-bind + signed cap),
  `actor revoke`, `actor resolve-conflict`.

## ABI 10 (2026-12-19, local; directive 4 slice U6)

Narrowing only; no authority widened. The carrier is not the
speaker: speaking as an actor requires a short-lived actor session
proved from above.

- `kernel/client.py`: signing/MAC helpers for actor sessions
  (`actor_session_fields`, `sign_actor_session_envelope`,
  `actor_session_mac`, `with_actor_session`, `open_actor_session`,
  `close_actor_session`). Signing side only; the kernel verifies
  the proof against its registry and bound grant/context.
- `kernel/server.py`: transport whitelist gains
  `actor_session_open` and `actor_session_close` (profile dispatch
  tables and the inner proof decide authority, as before).
- Outside the lock, same slice: `kernel_host.py` owns the session
  registry (key shown once, stored only wrapped under an ephemeral
  kernel wrapping key with a record MAC, in kernel memory only),
  opens sessions only by the human's own envelope, the owner's
  plan envelope, a parent session narrowed to a descendant grant,
  or a labelled simulated proof that exists only in simulated
  dispatch tables, and gates `execute`/`approval_request`/
  `action_digest` speaking as an actor on session match + request
  MAC before any attempt is recorded; `orchestrator.py` opens one
  session per task attempt (owner/human opener, labelled simulated
  opener on simulated kernels) and closes it explicitly;
  demo/cluster/benchmark client paths use labelled simulated
  sessions.

## ABI 11 (2026-12-19, local; directive 4 slices U5+U4)

Narrowing/labelling only; no authority widened except the
founding-window `admin_join` ritual, which closes once the
founding quorum is complete.

- `kernel/principals.py`: independence grades
  (`simulated | single_operator | quorum_declared |
  quorum_os_separated`, never a bare quorum label) derived from
  founding provenance (`founding_via`, `os_uid_source`);
  same-command founding admins are `quorum_declared` with the
  Arabic warning. `join_founding_admin` records the joiner
  `os_uid` from SO_PEERCRED only. Wrapper (`runtime:*`/`cli:*`)
  enrollment on a non-simulated kernel requires a registered
  `os_uid` or a declared envelope-bound `no_peercred`
  exception; `wrappers_without_peercred()` names the latter
  and legacy wrappers alike.
- `kernel/client.py`: `principal_key_file` resolves under
  `UAO_WRAPPER_KEY_DIR` or an explicit `wrapper_key_dir`, and
  by default outside the state directory on non-simulated
  profiles; connect/launch refuse a wrapper key inside the
  state directory before spawning (no orphan process).
- `kernel/server.py`: transport whitelist gains `admin_join`
  (outer envelope verified against the key being enrolled,
  peer uid from SO_PEERCRED passed to dispatch, never from the
  payload); non-simulated serving refuses a launching wrapper
  key inside the state directory; the first founder's uid is
  proven (`init_process`) only when the init process itself
  ran as the asserted uid.
- `kernel/core.py`: enrollment/join audit events carry the
  grade and peercred facts; `join_founding_admin` audited as
  `principal.founding_admin_joined`.
- `security.py`: approval records carry the actual grade at
  approval time; SoD root checks apply to both quorum grades.
- Outside the lock, same slices: `kernel_host.py` dispatch
  `admin_join` + `status.wrappers_without_peercred`, `cli.py`
  `principal enroll --no-peercred` and `uao admin join`
  (no `--by`), `storage.py` summary grades/wrappers and legacy
  approval-label mapping to `quorum_declared`, `ops.py` gate
  `sod_independence`/`wrapper_peercred` yellow checks,
  `inbox.py` grade at gate time, `release.py` actual
  acceptance-state grade. Mutations `wrapper-os-uid-optional`
  (D8), `wrapper-key-in-state-dir` (D9),
  `independence-label-collapse` (D6), and `join-peercred-off`
  (D7) added (51 to 55); the D9 refusal is double-layered
  (client + server), so its mutation targets wrapper-key
  resolution into the state directory, which D9 kills at its
  resolution assertion.

## ABI 13 (2026-12-19, local; directive 6 Q0-Q8)

Narrowing/labelling only; no authority widened. ABI 12 was the
round-5 dispatch (`session_binding_digest` and the plan-approval
messages); round 6 adds one dispatch message and narrows the
rest, so the ABI rises and the lock hashes below are refreshed
in the same change (10 of 17 locked files changed):

- `kernel_host.py` dispatch (outside the lock, named here
  because it is the ABI surface): new message
  `plan_approval_revoke` `{plan_approval_id, envelope}` (Q6,
  owner envelope only, carrier is not authority); a
  plan-bound session/grant refuses off-plan `execute` before
  any attempt (Q1/X2); `status` carries the computed
  `trust_model`, `hmac_only_purposes=["admin_join"]` (declared
  STOP, Q3), `authority_fields_unattacked=0` (Q5/Q6) and
  `plan_approvals_revoked` (Q6/Q8).
- `security.py`: `DelegationGrant.plan_bound` inside
  `grant_digest` and the MAC grant record, inherited by every
  child grant and never droppable (Q1); approval records keep
  the actual independence grade.
- `gateway.py` / `models.py`: execute budget cost is derived
  in the kernel from its catalog (a disagreeing carrier value
  refuses), a capability task with no catalog spec refuses
  when a catalog exists, plan-approval fields carry the
  declared `long_approval` flag inside the signed digest
  (Q5/Q6 narrowing found by the generated attacks).
- `kernel/authority_table.py`: every `compared` field carries
  `when`/`otherwise`; authority-message fields carry a
  `mutate` recipe generating a kernel attack each, plus one
  condition-dropping attack per conditional `when` (Q5/X4).
  `AUTHORITY_FIELDS_UNATTACKED` is empty.
- `kernel/ed25519_verify.py`: SSHSIG version must be 1 and the
  reserved field empty; small-order public keys (8*A =
  identity) and non-canonical x=0/sign-bit-1 encodings refuse
  at parse/registration (Q7/X6).
- `kernel/principals.py` / `kernel/core.py` /
  `kernel/bootstrap.py`: enroll envelopes bind `roles`,
  `key_alg` and `public_key` on the wire (Q5); human key
  algorithms are counted from effective humans for the
  computed `trust_model` (Q4/X3); Ed25519 humans sign SSHSIG
  through `uao.human_signer`, backend from the registered
  `key_alg` never the file type (Q3).
- `kernel/server.py` / `kernel/client.py`: transport carries
  `plan_approval_revoke`; an Ed25519 human speaks SSHSIG on
  the RPC transport and raw HMAC bytes for an Ed25519
  principal refuse explicitly (Q3).
- Outside the lock, same round: `audit.py` external
  verification starts from authority effects (chain
  recomputed, every authority event/row demands backing,
  owner Ed25519 anchor, HMAC named never ok) (Q2/X1/X7);
  `human_signer.py` is the one human signing layer (Q3);
  `trust_model.py` computes the model (Q4); mutations rise
  71 to 90 with the section-4 set plus a generated-attack
  killer for the X2 mutation (Q8).

## ABI 14 (2026-12-19, local; round-7 self-audit)

Narrowing only; no authority widened. A self-audit of 0.9.0
(not an owner directive; docs/HARDENING_DIRECTIVE_7.md)
reproduced approval-document mixing, execution after
document expiry, unsigned-row trust in the external
verifier, compensation before execution, replay burning
the approval budget, and unaudited child-grant issuance.
One locked file changed (`security.py`); the ABI rises for
the grant-record field and the new audit event, and the
lock hashes are refreshed in the same change:

- `security.py`: `DelegationGrant.plan_approval_bound`
  inside `grant_digest` and the MAC grant record, inherited
  by every child grant and never droppable -- execution is
  measured on the exact document that issued the
  session/grant, never the latest document for the plan.
- `kernel_host.py` dispatch (outside the lock, named here
  because it is the ABI surface): a plan-approval session
  never outlives its document (expiry caps the session and
  kills execute/derivation/child issuance like revocation);
  compensation requires a prior succeeded/unknown execute
  attempt and refuses repetition; replay of a recorded
  attempt is not charged to the approval budget again;
  `grant_issue_child` appends a `grant.child_issued` chain
  event naming the child and its exact terms.
- Outside the lock, same round: `audit.py` external
  verification trusts no unsigned row or flag (superseded
  only for identity kinds with a chain-proven rotation,
  founding only by chain event, child grants need their
  issuance event and must narrow the parent, approval
  grant/context rows match the signed template, duplicate
  identity rows fail, live HMAC humans are named in
  `hmac_humans`); mutations rise by the round-7 set.
  Child grants issued before this round have no issuance
  event and verify as unbacked by name -- declared, not
  retro-backed.

## ABI 15 (2026-12-19, local; directive 7, I-USE)

Merged with the round-7 self-audit above (same tree, same
release): the auditor's directive and the self-audit
F13-F24 ship together or not at all.

- New kernel message `identity_rotate_attest`: the rotated
  human signs, with the NEW Ed25519 key, the exact list of
  HMAC artifact digests the rotation supersedes (P4).
  Superseded is temporal and attested, never inferred.
- `security.py`: `DelegationGrant.parent_terms_digest`
  inside `grant_digest`; every child names the parent terms
  it was issued under (P3/G2).
- `gateway.py`: attempts stamp grant/session/budget_cost;
  the intent event carries the I-USE chain (operation,
  grant, actor_session_ref, plan/task, cost, approval
  terms, attempt_terms_digest).
- `kernel/core.py` + `kernel/server.py` +
  `kernel/authority_table.py`: rotation computes and names
  `superseded_artifacts`; attestation recorded as an
  artifact and a `principal.rotation_attested` event.
- `kernel/ed25519_verify.py` is now a re-export; the
  verifier lives at `uao.ed25519_verify` so the external
  verifier imports nothing from `uao.kernel` (rule 4).
- Outside the lock: `uao.verify_use` (independent, copied
  matcher/digests, AST-pinned imports) re-forces the
  gateway decision over the export; `audit.py` exports
  actor_session/attempt/operation_manifest/bootstrap/plan
  rows and demands signed manifests (inbox approver or
  bootstrap Ed25519 over component manifest digests).

## ABI 16 (2026-12-20, local; self-audit of 0.10.0)

ABI 15 shipped in 0.10.0 (commit
`ed1c1498967305d7cf683571bd34239b93f0941c`).  A generative
self-attack on that release found the external verifier
counting no single-use authority and judging session/grant
descent backwards (docs/SELF_AUDIT_010.md).  This ABI is
the fix, in 0.10.1.

- `gateway.py`: `action_digest` preimage carries
  `arguments_digest` instead of the raw arguments, and the
  intent/denied/approval_required events carry an explicit
  `action_binding` (tenant/deployment, context digest,
  component version, manifest digest, operation definition,
  handler identity, policy version) plus `context_id` and
  `task_phase`, so the external verifier recomputes the
  human-signed digest from the export alone.  Approvals
  minted against the pre-16 preimage fail closed at consume
  time (digest mismatch), never silently.
- `models.py`: signed operation-manifest terms extended
  (`approval_mode`, `manifest_side_effect`,
  `resource_patterns`, `data_classes`, `reversible`,
  `idempotency_required`, `outcome_probe`); bootstrap
  manifest digests regenerated
  (`scripts/gen-bootstrap-manifests.py`), the shipped
  document remains deliberately unsigned.
- `kernel_host.py` (outside the lock): session-opened event
  names the parent as `parent_actor_session_ref`; the plain
  `parent_session_id` field was redacted by the audit log,
  hiding the derivation chain from the verifier.
- Outside the lock: `uao.verify_use` counts single-use
  authority (approval, idempotency scope, task success),
  judges session descent in the kernel's direction, and
  demands bidirectional attempt/outcome correspondence and
  a full chain for every executable event; `audit.py`
  demands bidirectional row/event correspondence for every
  row kind, exact-duplicate event rejection, full
  actor_binding agreement, plan-definition recomputation
  against the signed document, session TTL/document caps,
  and an allowlist for `external.*`.  Pre-16 intents
  (no `action_binding`/`context_id`) verify unbacked by
  name -- declared, not retro-backed.

## ABI 17 (2026-12-20, local; generative attack on verify_use)

- `models.py`: `resource_pattern_is_narrower` direction fixed
  (`notes` is not narrower than `notes/*`); the verifier's copy
  in `verify_use.py` (outside the lock) fixed identically and
  both brute-forced against matching semantics.  Child-grant
  issuance terms, context/envelope binding and signed
  compensation/arguments landed outside the lock in the same
  release (0.10.3); this section records the lock change the
  release omitted to document here.

## ABI 18 (2026-12-21, local; weak-key normalisation)

- `canonical.py`: one shared `weak_key_marker` for the service
  identity check and the cluster placeholder check, matching
  weak/placeholder words after normalisation (case, separators,
  letter runs, phrase repetition, repeated short unit).
  `CHANGE_ME_CHANGE_ME_..._1234` evaded the literal lists
  (auditor LOW on 0.10.4).  No message shape changes; the bump
  is the lock's rule for any frozen-file change.

## ABI 19 (2026-12-21, local; weak-key leet/dictionary class)

- `canonical.py`: `weak_key_marker` folds common leetspeak
  substitutions before matching, adds common dictionary
  passwords to the one shared list, and refuses a unit
  repeated 3+ times with a short digit/symbol suffix
  (auditor N-02 on 0.10.5: ch4nge-m3, Pa55word,
  secretsecretsecret1, adminadminadmin1234, hunter2 repeated
  with suffix all passed).  Short markers match in leet form
  only when repeated or anchored, so folding digits to
  letters does not become a blanket refusal of random keys.
  No message shape changes; the bump is the lock's rule for
  any frozen-file change.

## ABI 20 (2026-12-22, local; weak-key structural patterns)

- `canonical.py`: `weak_key_marker` gains structural pattern
  detectors below the word list (auditor N-03 on 0.10.6:
  `qazwsxedcrfv-1234`, `1q2w3e4r5t6y7u8i`,
  `root-root-root-root-1`, `abcabcabcabcabcabcabc9` all
  passed): keyboard walks over QWERTY geometry (rows,
  columns, diagonals, column wraps, either reading order)
  and ascending/descending sequences (step 1 or 2, with
  digit/letter wrap) when they dominate the key, a repeated
  unit of any length covering at least 3/4 of the key with a
  short suffix, and short dictionary words (`root`, `user`)
  only when repeated or anchored.  `xxxx` leaves the word
  list: placeholder x's are refused only when they dominate
  the key, after the bare substring refused 16 of the
  auditor's 400,000 random keys.  Measured false-refusal
  rate on 100,000 deterministic random keys (hex and
  base64url): 4 long keys (0.004%, dictionary substrings,
  x-caused 0) and 46 sixteen-char prefixes (0.046%).
  No message shape changes; the bump is the lock's rule for
  any frozen-file change.

## ABI 21 (2026-12-22, local; weak-key twice-repeated/phrase/doubled/symbol-walk)

- `canonical.py`: `weak_key_marker` closes the class the
  auditor's N-04 on 0.10.7 named (`hello-world-hello-world-1`,
  `1234abcd1234abcd`, `aabbccddeeffgghhii`,
  `asdfghjkl;'-asdfghjkl` all passed): a long unit (6+ chars)
  repeated only twice, with a short suffix or separators, is
  refused; a separated phrase repeated with digits changing
  inside its tokens (`zebra1-mango-zebra2-mango`) is refused;
  doubled-character ascending/descending sequences
  (`aabbccddeeffgghhii`, `112233445566`) are refused; keyboard
  walks run through the symbol keys with shifted symbols
  folded (`;'`, `:"`, `[]`); greeting/phrase words (`hello`,
  `world`, and kin) join the one shared list, while `coffee`
  stays out (`c0ffee` occurs in random hex keys) and
  letter-run folding is limited to markers whose collapsed
  form stays 5+ letters (`hello`->`heio` alone refused ~10 of
  100,000 random long keys).  The false-refusal rate is now
  measured and published per key class (100,000 deterministic
  random keys each), not as one generalised number: long
  43-64 chars 8 (0.008%), 24 chars 15 (0.015%), 20 lowercase
  15 (0.015%), short 16 chars 47 (0.047%), x-caused 0 in
  every class.  Pattern detection plus a denylist, not an
  entropy proof.  No message shape changes; the bump is the
  lock's rule for any frozen-file change.

## ABI 22 (2026-12-22, local; weak-key doubled-letter walk/sequence)

- `canonical.py`: `weak_key_marker` folds each repeated-letter
  run to one letter before the keyboard-walk and sequence
  detectors, closing the auditor's N-05 on 0.10.8
  (`qqwweerrttyyuuii`, a walk with every letter doubled, passed
  because each repeat breaks the walk's steps).  The doubling
  must be systematic -- 6+ distinct keys/values, at least 2/3
  of runs doubled, covering at least 3/5 of the key (10+
  distinct: half) -- because naive collapsing raised the
  measured false-refusal rate on 12-char alphanumeric keys
  from 91 to 166 per 100,000, while the systematic condition
  keeps it at 91.  Tightening the walk threshold for keys of
  12 chars or fewer to a 9-key walk was measured and rejected:
  it cuts that class to 19 per 100,000 (0.019%) but opens the
  8-key walk plus suffix (`asdfghjk1234`).  The false-refusal
  table now carries an explicit definition per class and adds
  hex-32 (3 per 100,000, 0.003%), digits-16 (1, 0.001%), and
  alphanumeric-12 base-62 (91 per 100,000, 0.091%, all
  keyboard-walk; the auditor measured 227 of 200,000 = 0.11%
  on that class, which the previous table's "short" definition
  -- 16-char hex/base64url prefixes -- did not cover).
  Pattern detection plus a denylist, not an entropy proof.
  No message shape changes; the bump is the lock's rule for
  any frozen-file change.

## ABI 23 (2026-12-22, local; weak-key numpad/interleaved/diagonal-doubled/reversed/row-segments)

- `canonical.py`: `weak_key_marker` closes the class a
  proactive attack on 0.10.9 named (numpad traversals
  `7894561230` / `741852963` / `147258369`, the interleaved
  walk `q1w2e3r4t5y6u7` whose reverse was caught, the
  diagonal-doubled `zzaaxxsswwddeeff`, and the reversed
  dictionary word `nimdanimda` all passed): canonical
  numpad reading orders (rows/columns/snake/perimeter/
  diagonals, through the wide 0 key, systematically
  doubled digits) dominating the key -- not any-adjacency
  on the 3x3 block, which refuses ~2.9% of random
  16-digit keys measured; two or three patterned streams
  interleaved, each dominating itself (4/5 coverage, or
  a 7+ run at 3/5); diagonal streams systematically
  doubled with both parity streams patterning; and
  dictionary words spelled backwards, repeated/anchored
  and in leet form, short words repeated or anchored
  only; and keyboard row segments, forward or reversed,
  separated or concatenated (audit N-06 on 0.10.9:
  `mnbvcxz-lkjhgfdsa-poiuy` passed), partitioning 12+
  characters and at least 4/5 of the key as one
  dominating walk, which added no false refusals on
  the measured sample.  Broadening the plain walk step to the physical
  stagger diagonal was measured and rejected (alnum12
  false refusals 91 -> 313 per 100,000), as was a
  split-half concatenated-pattern detector (short16
  47 -> 143); the broad step lives only inside the
  interleaved detector.  False-refusal rate per key
  class on 100,000 deterministic random keys each:
  long 43-64 chars 15 (0.015%), 24 chars 24 (0.024%),
  hex32 4 (0.004%), 20 lowercase 20 (0.020%), short16
  82 (0.082%), digits16 5 (0.005%), alnum12 111
  (0.111%), x-caused 0 in every class.  Pattern
  detection plus a denylist, not an entropy proof.  No
  message shape changes; the bump is the lock's rule
  for any frozen-file change.

## ABI 24 (2026-12-22, local; weak-key composite/offset/counter/unicode/alternate-layout)

- `canonical.py`: `weak_key_marker` closes the class a
  proactive attack on 0.10.10 named (200 forms: 158
  refused, 42 passing, many inside the declared limit;
  the structural doors were a short walk plus a digit
  sequence `qwert12345` / `asdfg12345` while
  `qwerty1234` was refused by the word list, reversed
  alphabet segments `dcba-hgfe-lkji`, the offset weave
  `2q3w4e5r6t` while `1q2w3e...` was refused, numpad
  diagonals `159357456`, a unit with an incrementing
  counter `abc1abc2abc3`, dictionary words in
  Cyrillic-lookalike / full-width letters, and QWERTZ /
  Dvorak row walks): Unicode folding before matching
  (NFKC, combining marks dropped, Cyrillic/Greek
  homoglyphs to Latin); patterned segments concatenated
  dominating the key (9+ characters and at least 9/10
  of the key; QWERTY walk / sequence / alternate-layout
  row segments of 4+, or a numpad-line / sequence
  triple beside a 6+ segment or two more segments) --
  3+ segments at 4/5 coverage were measured and
  rejected (alnum12 1,080 and short16 660 per 100,000);
  QWERTZ/AZERTY/Dvorak rows as row walks at the walk's
  dominance thresholds, systematically doubled included
  -- full alternate-layout geometry was measured and
  rejected (alt-geometry walk alone: alnum12 205 per
  100,000 against 111 for every 0.10.10 detector), so
  rows only; offset weaves of two 5-long streams in
  canonical forms only (both fully patterned, or a
  digit stream woven with a letter stream -- any two
  5-runs at 4/5 coverage refused 97 of 100,000
  alnum12); and a unit repeated with an incrementing
  or decrementing digit/letter counter; very short row
  segments with one 2-key row pair beside longer
  segments dominating the key (`yuiop-hjkl-nm-1234`,
  audit N-07 INFO on 0.10.10); and short dictionary
  words (6 letters or fewer, root/user included) only
  at a word boundary -- repeated, anchored, beside
  digits/symbols or another dictionary word, never
  inside a longer legitimate word (`dragonfly-2026-
  marmalade` was refused for the dragon inside
  dragonfly; `guesthouse` / `loginpage` / `rootbeer`
  pass, `dragon123` / `helloworld` are refused), while
  longer markers (7+) still match as substrings
  anywhere.  Two isolation
  forms keep m179/m182 killed after the new detectors
  covered their killer forms.  False-refusal rate per
  key class on 100,000 deterministic random keys each:
  long 43-64 chars 15 (0.015%), 24 chars 24 (0.024%),
  hex32 4 (0.004%), 20 lowercase 20 (0.020%), short16
  90 (0.090%), digits16 5 (0.005%), alnum12 135
  (0.135%), x-caused 0 in every class; the increase
  over 0.10.10 is long 10 -> 15, 24 chars 21 -> 24,
  short16 82 -> 90 and alnum12 111 -> 135 only.  Pattern detection plus a denylist,
  not an entropy proof; a word outside the list stays
  outside the claim.  No message shape changes; the
  bump is the lock's rule for any frozen-file change.

## ABI 25 (2026-12-22, local; audit fixes on 0.10.11, release 0.10.12)

- Locked files changed: `canonical.py` (role/company
  dictionary words and digit-run sequence detection in
  `weak_key_marker`), `gateway.py` (unknown-outcome block
  at resource+operation level), `kernel/core.py` and
  `kernel/principals.py` (simulated/non-simulated state
  classification pinned by MAC and derived from file
  content; simulated profiles refuse a non-simulated
  state before any write).  Declared contract changes:
  signature audience mandatory, v1 signatures refused,
  `deployment_mode=multi_admin`.  Entry added in
  0.10.13; it was missing from this file in 0.10.12.

## ABI 26 (2026-12-23, local; re-audit fixes on 0.10.12, release 0.10.13)

- Locked files changed: `canonical.py` (`human_phrase_key`
  dominance detector: identity/cluster keys must be
  generated, not human phrases -- one exempting feature
  no longer exempts the whole phrase) and `gateway.py`
  (silent-exception justification comments, audit N-06;
  no behaviour change there).  Declared contract changes:
  server-configured/derived signature audience with
  mandatory Host and wildcard/unspecified audiences
  refused, human-phrase identity/cluster keys refused,
  and a non-simulated state without a nonces anchor
  requires a signed migration.  No message shape
  changes beyond those declared; the bump is the lock's
  rule for any frozen-file change.

## ABI 27 (2026-12-23, local; evening attack fixes folded into 0.10.13)

- Locked files changed: `canonical.py` (`human_phrase_key`
  folds case and separator choice -- all-caps, underscore,
  alternating-case concatenation, double leet, digit
  separators, vowel-dropped skeletons, half-phrase/half-pad
  no longer exempt a composed identity/cluster key).
  Declared contract changes outside the lock: migration
  consent resolves the signer through the MAC-verified
  registry row (active admin/owner) on both SSHSIG and HMAC
  paths and binds the exact signed-rows manifest digest;
  derived loopback audience stays inside one address family
  ([::1] does not accept 127.0.0.1/localhost signatures).
  The bump is the lock's rule for any frozen-file change.

## ABI 28 (2026-12-26, local; round-6 audit fix on 0.10.16, release 0.10.17)

- Locked files changed: `kernel/principals.py` (a nonce-insert
  failure that is not a duplicate row is named a storage
  fault/tamper, not "signed envelope replay detected" -- S-01's
  misleading message).  Declared contract changes outside the
  lock: generated columns in the short `AS (expr)` form are
  refused foreign schema, structure comparison uses
  `table_xinfo` with the hidden flag, and the vault path names
  nonce storage faults the same way.  No message shape changes;
  the bump is the lock's rule for any frozen-file change.

## ABI 29 (2026-12-27, local; independent audit fix on 0.10.21, release 0.10.22)

- Locked files changed: `gateway.py` (registered handlers are
  wrapped at registration; a direct call outside gateway
  dispatch -- including through the name-mangled handler
  table -- is refused before any effect and audited as
  `tool_call.direct_handler_call_refused`, with a per-
  operation context token set around dispatch only, probe
  paths included --
  M-01).  Declared scope: the guarantee is a process boundary
  in separate-kernel mode; in-process the wrapper is
  refusal/detection, not a boundary against same-process
  code.  No message shape changes; the bump is the lock's
  rule for any frozen-file change.

## ABI 30 (2026-12-27, local; audit round 3 on 0.10.23, release 0.10.24)

- Locked files changed: `gateway.py`, `registry.py`,
  `security.py`, `kernel/core.py`, `kernel/principals.py`,
  `kernel/actor_bindings.py`, `kernel/bootstrap.py`,
  `kernel/contexts.py`, `kernel/identities.py`,
  `kernel/server.py` -- the SQLiteStore reference each
  component holds is now private (`_store`) everywhere, so no
  public attribute path from a system object reaches the raw
  writable store (P-02: `s.gateway.store.save_demo_note(...)`
  wrote with no audit event after `s.store`/`s.state_store`
  were closed one at a time).  No message shape changes; the
  bump is the lock's rule for any frozen-file change.
