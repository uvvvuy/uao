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
