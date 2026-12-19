# Kernel changes (ABI 1, hardening directive)

Kernel files are frozen by `src/uao/kernel/kernel.lock` (INV-12).
Every change below is a narrowing or a new invariant, never a
widening of authority. Adding a domain pack must not change these
hashes; if it does, the change belongs here with a justification
and an ABI bump.

## ABI 1 (2026-12-19, local, unpushed)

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

## ABI 3 (2026-12-19, local, unpushed; directive 2 slice Q5-Q6)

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

## ABI 5 (2026-12-19, local, unpushed; directive 3 slice T1/T2/T4/T5)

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

## ABI 6 (2026-12-19, local, unpushed; directive 3 slice T3/T8)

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

## ABI 7 (2026-12-19, local, unpushed; directive 3 slice T7/T9/T10)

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
