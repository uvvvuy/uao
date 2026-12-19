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
