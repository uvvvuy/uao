"""External audit verification that sees absence (round 6, Q2/X1).

Round 5's verifier checked only the human artifacts present in
the export: delete the plan-approval row and it reported
``ok: true`` with zero checked; fabricate a ``grant.issued``
event and it still reported ``ok: true``.  A verifier that
cannot see absence gives false assurance, worse than none.

Q2 inverts it.  ``export_audit`` exports the whole evidence
surface as JSONL, read raw from SQLite (no kernel key, no MAC
trust): every audit event with its chain digests and
``occurred_at``, every principal row (id/kind/key_alg/
public_key/roles/status/trust -- never wrapped key material),
every plan-approval document, every authority artifact (the
signed human envelope the kernel recorded behind each act:
enrollments, actor bindings, contexts, root grants, sessions
opened by envelope, write-request approvals, reconciliations,
revocations), and the live authority rows themselves (grants,
contexts, bindings, approvals, reconciliation cases).

``verify_external`` then, without the kernel or its key:

1. recomputes the audit chain with the canonical
   ``security.AuditLog`` definition (sequence, previous_digest
   from the genesis digest, event_digest over
   sequence/event_type/actor/subject/payload/previous_digest/
   occurred_at); any gap, fabrication or tamper is
   "audit chain broken at sequence N";
2. walks the authority events (``AUTHORITY_EVENT_BACKING``)
   and demands a backing for each: an Ed25519 artifact from an
   allowed signer binding that act, a valid plan-approval
   document, or a grant already backed that way.  No backing
   is a named failure, "unbacked authority event ...";
3. names every live HMAC human artifact
   (``hmac_backed_human_artifacts``): the kernel could have
   minted it, so it is never silently ok.  ``ok`` is true
   only with an intact chain, zero unbacked and zero HMAC.
   ``--allow-hmac-humans`` yields
   ``ok_with_declared_hmac: true``, never ``ok: true``;
4. checks owner anchors (``uao audit anchor sign``, SSHSIG
   namespace ``uao-audit-anchor``): an export whose head is
   behind the last anchor, or whose chain does not contain
   the anchored head, fails.  HMAC anchors exist only as the
   declared ``anchor_alg: hmac_local`` option and are named
   as such, never counted as an owner anchor.

Superseded-by-rotation decision (F6 pins exactly one HMAC
artifact for a write approval by a still-HMAC approver, F7
pins zero after both humans rotate): an enrollment or
actor-binding envelope signed HMAC by a human who has since
rotated to Ed25519 is a historical identity-establishing act
superseded by that rotation.  It is exported as a superseded
marker (signer, kind, subject, envelope digest -- no envelope,
no algorithm string), counted in
``superseded_hmac_artifacts``, and backs its event as
superseded: not Ed25519-backed, not live HMAC, not unbacked.
Authority-exercising artifacts (plan approval, root grant,
context, session, write approval, reconciliation) are never
superseded this way: exercised under HMAC, they stay named
HMAC until the act itself is gone.  The founding admin has no
enrollment envelope; rotated to Ed25519 they are superseded,
still HMAC they count as one HMAC-backed human artifact.

Round 7 (self-audit F16-F24): no unsigned export row or flag
is trusted.  A ``superseded_by_rotation`` marker counts only
for identity-establishing kinds whose signer is a principal
row now Ed25519 *and* whose rotation event in the chain
names that exact key.  A founding principal is backed by a
founding event in the chain, never by self-asserted
``founding_via``/``enrollment_root`` fields.  A child grant
needs its ``grant.child_issued`` chain event, must narrow
its parent in every dimension, and its row must match the
event; an approval grant/context row must match the signed
document's template; duplicate identity rows fail instead of
last-row-wins.  The report names live HMAC humans in
``hmac_humans``.  Child grants issued before round 7 have no
issuance event and verify as unbacked, by name -- they cannot
be retro-audited, and the verifier does not pretend otherwise.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .canonical import canonical_json, digest
from .errors import UAOError
from .ed25519_verify import (
    SignatureError, parse_ssh_public_key, validate_public_key,
    verify_sshsig)
from .models import (
    component_manifest_digest, context_pack_fields,
    grant_terms_digest,
    context_pack_fields_digest, operation_manifest_fields,
    plan_approval_fields, plan_approval_fields_digest,
    resource_pattern_is_narrower, root_grant_fields,
    root_grant_fields_digest)
from .verify_use import verify_use

GENESIS_DIGEST = "sha256:" + "0" * 64
ANCHOR_NAMESPACE = "uao-audit-anchor"

# Q2.4: authority event type -> backing kind demanded.  The
# directive names actor.bound / reconciliation.resolved; the
# kernel's actual event names are actor_binding.* /
# tool_call.reconciled, so both spellings carry a row.  A test
# scans every audit.append literal in src and fails if an
# event type is in neither this table nor
# NON_AUTHORITY_EVENT_TYPES: a new authority event without a
# backing row cannot slip in silently.
AUTHORITY_EVENT_BACKING: dict[str, str] = {
    "grant.issued": "plan_approval_document_or_grant_issue_root_artifact",
    "grant.child_issued": "child_grant_row_narrowing_backed_parent",
    "grant.wildcard_issued": "same_grant_backing",
    "grant.issued_simulated": "simulated_unbacked",
    "context.registered": "plan_approval_document_or_context_register_artifact",
    "context.registered_simulated": "simulated_unbacked",
    "actor.bound": "actor_binding_artifact",
    "actor_binding.created": "actor_binding_artifact",
    "actor_binding.human_consented": "actor_binding_artifact",
    "actor_binding.simulated_created": "simulated_unbacked",
    "actor_binding.revoked": "actor_binding_revoke_artifact",
    "actor_session.opened": "plan_approval_document_or_session_artifact_or_parent_session",
    "actor_session.opened_simulated": "simulated_unbacked",
    "tool_call.intent_recorded": "i_use_chain_grant_session_manifest_approval",
    "reconciliation.resolved": "reconciliation_artifact_or_probe_evidence",
    "tool_call.reconciled": "reconciliation_artifact_or_probe_evidence",
    "principal.enrolled": "principal_enrollment_artifact",
    "principal.enrolled_first_admin": "founding_principal_row",
    "principal.enrolled_simulated_wrapper": "simulated_unbacked",
    "principal.founding_admin_joined": "founding_admin_join_artifact",
    "principal.rotated_to_ed25519": "principal_row_ed25519_public_key",
    "principal.rotation_attested": "rotation_attestation_artifact",
    "principal.revoked": "principal_revoke_artifact",
    "plan_approval.registered": "plan_approval_document",
    "plan_approval.revoked": "plan_approval_revoke_artifact",
    "identity_conflict.resolved": "identity_conflict_resolve_artifact",
    "bootstrap.simulated_local_init": "simulated_unbacked",
}

# Event types that exercise no authority by themselves (reads,
# outcomes, refusals, handler registration, external notes).
# Classifying one here is a deliberate, reviewed act; the scan
# test fails on any unclassified type.
NON_AUTHORITY_EVENT_TYPES = frozenset({
    "actor_session.closed",
    "external.owner_key_delegation",
    "orchestration.plan_saved",
    "orchestration.task_transition",
    "plan_approval.budget_refused",
    "plan_approval.refused_expired",
    "plan_approval.session_bound_refused",
    "state.migrated_sign_existing",
    "tool_call.approval_required",
    "tool_call.denied",
    "tool_call.failed",
    "tool_call.handler_registered",
    "tool_call.handler_removed",
    "tool_call.handler_replaced",
    "tool_call.handler_table_tampered",
    "tool_call.recovered_unknown_outcome",
    "tool_call.replay_denied",
    "tool_call.replayed",
    "tool_call.succeeded",
    "tool_call.unknown_outcome",
})

# Artifact kinds whose HMAC envelope is superseded when the
# signer rotates to Ed25519 (identity-establishing acts only;
# see module docstring for the F6/F7 decision).
_SUPERSEDABLE_KINDS = frozenset({
    "principal_enrollment", "actor_binding", "founding_admin_join",
})

# Artifact kind -> envelope purpose the kernel verified.
_ARTIFACT_PURPOSES = {
    "principal_enrollment": "principal_enroll",
    "founding_admin_join": "admin_join",
    "context_register": "context_register",
    "actor_binding": "actor_bind",
    "actor_binding_revoke": "actor_binding_revoke",
    "grant_issue_root": "grant_issue_root",
    "actor_session": "actor_session_open",
    "approval": "approval",
    "approval_rejection": "approval",
    "reconciliation": "reconcile",
    "principal_revoke": "principal_revoke",
    "identity_conflict_resolve": "identity_conflict_resolve",
    "plan_approval_revoke": "plan_approval_revoke",
    "rotation_attestation": "identity_rotate_attest",
}


def _raw_rows(state_path: str) -> dict[str, list[dict[str, Any]]]:
    """Every export table read raw; missing table = empty.

    No kernel key and no MAC verification: the export is
    evidence for an external verifier, and a row deleted or
    forged in SQLite must show up as absence/forgery there,
    not be laundered or hidden by the exporter.
    """
    path = Path(state_path).expanduser()
    if not path.is_file():
        raise UAOError(f"state store does not exist: {path}")
    uri = f"file:{quote(str(path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        out: dict[str, list[dict[str, Any]]] = {}
        for table in ("audit_events", "principals", "plan_approvals",
                      "authority_artifacts", "grants", "grant_state",
                      "context_packs", "actor_bindings", "approvals",
                      "reconciliation_cases", "attempts",
                      "components", "orchestration_plans"):
            if table not in tables:
                out[table] = []
                continue
            out[table] = [dict(row) for row in conn.execute(
                f"SELECT * FROM {table}")]
        return out
    finally:
        conn.close()


def _payload(row: dict[str, Any]) -> dict[str, Any]:
    try:
        data = json.loads(str(row.get("payload_json") or ""))
    except ValueError:
        return {"_corrupt_payload_json": True, "id": row.get("id")}
    return data if isinstance(data, dict) else {
        "_corrupt_payload_json": True, "id": row.get("id")}


def export_audit(state_path: str, out_path: str) -> dict[str, Any]:
    raw = _raw_rows(state_path)
    principals = [_payload(row) for row in raw["principals"]]
    principal_by_id = {str(p.get("id")): p for p in principals}
    rows: list[dict[str, Any]] = []
    events = sorted(raw["audit_events"],
                    key=lambda r: int(r.get("sequence") or 0))
    for row in events:
        event = _payload(row)
        rows.append({
            "row": "audit_event",
            "sequence": event.get("sequence", row.get("sequence")),
            "event_type": event.get("event_type"),
            "actor": event.get("actor"),
            "subject": event.get("subject"),
            "payload": event.get("payload"),
            "event_digest": event.get("event_digest",
                                      row.get("event_digest")),
            "previous_digest": event.get("previous_digest"),
            "occurred_at": event.get("occurred_at"),
        })
    for principal in principals:
        rows.append({
            "row": "principal",
            "id": principal.get("id"),
            "kind": principal.get("kind"),
            "key_alg": principal.get("key_alg"),
            "public_key": principal.get("public_key") or "",
            "roles": principal.get("roles") or [],
            "status": principal.get("status"),
            "trust": principal.get("trust"),
            "enrollment_root": principal.get("enrollment_root") or [],
            "founding_via": principal.get("founding_via") or "",
        })
    for row in raw["plan_approvals"]:
        record = _payload(row)
        rows.append({
            "row": "plan_approval",
            "plan_approval_id": record.get("id", row.get("id")),
            "plan_id": record.get("plan_id"),
            "context_id": record.get("context_id"),
            "grant_id": record.get("grant_id"),
            "status": record.get("status", "active"),
            "document": record.get("document"),
        })
    for row in raw["authority_artifacts"]:
        record = _payload(row)
        envelope = record.get("envelope")
        signer = principal_by_id.get(str(record.get("signer_id")))
        superseded = (
            record.get("kind") in _SUPERSEDABLE_KINDS
            and isinstance(envelope, dict)
            and envelope.get("algorithm") == "HMAC-SHA256"
            and signer is not None
            and signer.get("key_alg") == "ed25519-sshsig")
        if superseded:
            rows.append({
                "row": "authority_artifact",
                "kind": record.get("kind"),
                "subject_id": record.get("subject_id"),
                "purpose": record.get("purpose"),
                "signer_id": record.get("signer_id"),
                "superseded_by_rotation": True,
                "envelope_digest": digest(envelope),
            })
        else:
            rows.append({
                "row": "authority_artifact",
                "kind": record.get("kind"),
                "subject_id": record.get("subject_id"),
                "purpose": record.get("purpose"),
                "signer_id": record.get("signer_id"),
                "algorithm": record.get("algorithm"),
                "envelope": envelope,
            })
    grant_status = {str(r.get("grant_id")): r.get("status")
                    for r in raw["grant_state"]}
    for row in raw["grants"]:
        record = _payload(row)
        rows.append({"row": "grant", **record,
                     "status": grant_status.get(str(record.get("id")))})
    for row in raw["context_packs"]:
        rows.append({"row": "context", **_payload(row)})
    for row in raw["actor_bindings"]:
        rows.append({"row": "actor_binding", **_payload(row)})
    for row in raw["approvals"]:
        rows.append({"row": "approval", **_payload(row)})
    for row in raw["reconciliation_cases"]:
        rows.append({"row": "reconciliation_case", **_payload(row)})
    # Directive 7 P1: the use chain is exported too -- sessions
    # (derived from the chain events), attempts, operation
    # manifests with their backing, the signed bootstrap
    # document beside the state, and plan definitions.  A
    # verifier that cannot see use cannot judge it (G3).
    closed_sessions = {}
    for row in rows:
        if row.get("row") == "audit_event" and row.get(
                "event_type") == "actor_session.closed":
            closed_sessions[str(row.get("subject"))] = row.get(
                "sequence")
    for row in list(rows):
        if row.get("row") != "audit_event" or row.get(
                "event_type") not in (
                "actor_session.opened",
                "actor_session.opened_simulated"):
            continue
        payload = row.get("payload") \
            if isinstance(row.get("payload"), dict) else {}
        rows.append({
            "row": "actor_session",
            "id": row.get("subject"),
            "actor_id": row.get("actor"),
            "grant_id": payload.get("grant_id"),
            "context_id": payload.get("context_id"),
            "plan_id": payload.get("plan_id") or "",
            "plan_approval_id":
                payload.get("plan_approval_id") or "",
            "parent_session_id":
                payload.get("parent_session_id") or "",
            "proof_type": payload.get("proof_type") or "",
            "issued_via": payload.get("issued_via") or "",
            "expires_at": payload.get("expires_at"),
            "opened_sequence": row.get("sequence"),
            "closed_sequence": closed_sessions.get(
                str(row.get("subject"))),
        })
    for row in raw["attempts"]:
        record = _payload(row)
        rows.append({"row": "attempt", **record})
    def _inbox_backing(record):
        for event in record.get("lifecycle_events") or []:
            if not isinstance(event, dict):
                continue
            if event.get("stage") != "approve":
                continue
            try:
                envelope = json.loads(
                    str(event.get("envelope_json") or ""))
            except ValueError:
                continue
            return {"envelope": envelope,
                    "manifest": record.get("manifest"),
                    "manifest_digest":
                        record.get("manifest_digest")}
        return None
    for row in raw["components"]:
        record = _payload(row)
        operations = record.get("operations") or []
        manifest_rows = []
        for operation in operations:
            if not isinstance(operation, dict):
                continue
            cost_model = operation.get("cost_model") or {}
            try:
                cost = max(1, int(float(
                    cost_model.get("cost_units", 1)) + 0.999999))
            except (TypeError, ValueError):
                cost = 1
            manifest_rows.append({
                "component_id": record.get("id"),
                "operation_id": operation.get("id"),
                "version": record.get("version"),
                "effect_class": operation.get("effect_class"),
                "side_effect": operation.get("side_effect"),
                "approval_required": bool(
                    operation.get("approval_required")),
                "dual_control": bool(
                    operation.get("dual_approval_required")),
                "required_scopes": sorted(
                    operation.get("required_scopes") or ()),
                "resource_template":
                    operation.get("resource_template") or "",
                "cost_units": cost,
            })
        component_digest = component_manifest_digest(
            str(record.get("id")), str(record.get("version")),
            manifest_rows)
        backing = _inbox_backing(record)
        for manifest_row in manifest_rows:
            rows.append({
                "row": "operation_manifest", **manifest_row,
                "component_manifest_digest": component_digest,
                "backing": ({"kind": "inbox_approval", **backing}
                            if backing else
                            {"kind": "bootstrap"}),
            })
    bootstrap_path = Path(str(state_path) + ".bootstrap.json")
    if bootstrap_path.is_file():
        try:
            document = json.loads(bootstrap_path.read_text(
                encoding="utf-8"))
        except ValueError:
            document = {"_corrupt_bootstrap_json": True}
        rows.append({"row": "bootstrap_document",
                     "document": document})
    for row in raw["orchestration_plans"]:
        record = _payload(row)
        rows.append({"row": "plan", **record})
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True)
                + "\n" for row in rows),
        encoding="utf-8")
    return {"rows": len(rows), "out": str(out),
            "chain_events": len(events)}


def load_allowed_signers(path: str) -> dict[str, bytes]:
    """``principal_id ssh-ed25519 AAAA...`` per line."""
    signers: dict[str, bytes] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        principal_id, _, rest = line.partition(" ")
        signers[principal_id] = parse_ssh_public_key(rest)
    if not signers:
        raise UAOError("allowed-signers file has no signers")
    return signers


def _verify_envelope(envelope: Any, *, purpose: str,
                     signers: dict[str, bytes]) -> str:
    if not isinstance(envelope, dict):
        raise UAOError("human artifact has no envelope")
    if envelope.get("algorithm") != "ed25519-sshsig":
        raise UAOError(
            "human artifact is not Ed25519-signed "
            f"(algorithm={envelope.get('algorithm')!r}); a kernel "
            "key alone cannot mint a human approval")
    signer_id = str(envelope.get("signer_id") or "")
    public_key = signers.get(signer_id)
    if public_key is None:
        raise UAOError(
            f"signer {signer_id!r} is not in allowed-signers")
    if envelope.get("purpose") != purpose:
        raise UAOError(
            f"envelope purpose {envelope.get('purpose')!r} != "
            f"{purpose!r}")
    payload = envelope.get("payload")
    if not isinstance(payload, dict) or \
            digest(payload) != envelope.get("payload_digest"):
        raise UAOError("envelope payload digest mismatch")
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    try:
        verify_sshsig(
            public_key, namespace=f"uao-{purpose}",
            message=canonical_json(unsigned).encode("utf-8"),
            armored=str(envelope.get("signature") or ""))
    except SignatureError as exc:
        raise UAOError(str(exc)) from exc
    return signer_id


def _chain_head(state_path: str) -> tuple[int, str]:
    raw = _raw_rows(state_path)
    events = sorted(raw["audit_events"],
                    key=lambda r: int(r.get("sequence") or 0))
    if not events:
        raise UAOError(
            "refusing to anchor an empty audit chain; an empty "
            "chain proves nothing")
    head = _payload(events[-1]).get("event_digest") \
        or events[-1].get("event_digest")
    return len(events), str(head)


def sign_anchor(state_path: str, *, signer_id: str, key_file: str,
                out_path: str,
                anchor_alg: str = "ed25519-sshsig") -> dict[str, Any]:
    """Owner anchor over the chain head + event count (Q2.3/Q7).

    Default: Ed25519/SSHSIG in namespace ``uao-audit-anchor``,
    signed by OpenSSH in the owner's process (uao contains no
    Ed25519 signer and never reads the private key).  The HMAC
    form exists only as the declared ``hmac_local`` option and
    is labelled ``anchor_alg: hmac_local`` in the file.
    """
    count, head = _chain_head(state_path)
    created_at = datetime.now(timezone.utc).isoformat()
    payload = {"head_digest": head, "event_count": count,
               "namespace": ANCHOR_NAMESPACE}
    if anchor_alg == "hmac_local":
        from .audit_anchor import load_hmac_key
        material = load_hmac_key(key_file=key_file)
        anchor: dict[str, Any] = {
            "kind": "uao-audit-anchor",
            "anchor_alg": "hmac_local",
            "algorithm": "HMAC-SHA256",
            "namespace": ANCHOR_NAMESPACE,
            "signer_id": signer_id,
            "head_digest": head,
            "event_count": count,
            "created_at": created_at,
            "note": "declared local HMAC anchor; not an owner "
                    "Ed25519 anchor",
        }
        anchor["signature"] = hmac.new(
            material, canonical_json(payload).encode("utf-8"),
            hashlib.sha256).hexdigest()
    elif anchor_alg == "ed25519-sshsig":
        # Q3: through human_signer, backend from the signer's
        # registered key_alg in this state (mismatch refuses).
        from .human_signer import registered_key_alg, sign
        from .models import Identity
        envelope = sign(
            "audit-anchor", payload,
            signer=Identity(id=signer_id, kind="human"),
            key_file=key_file,
            registered_alg=registered_key_alg(state_path, signer_id),
            declared_alg="ed25519-sshsig",
            ttl_seconds=31 * 24 * 3600)
        anchor = {
            "kind": "uao-audit-anchor",
            "anchor_alg": "ed25519-sshsig",
            "algorithm": "ed25519-sshsig",
            "namespace": ANCHOR_NAMESPACE,
            "signer_id": signer_id,
            "head_digest": head,
            "event_count": count,
            "created_at": created_at,
            "envelope": envelope,
        }
    else:
        raise UAOError(
            f"unknown anchor_alg {anchor_alg!r}; use "
            "ed25519-sshsig or the declared hmac_local option")
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(anchor, ensure_ascii=False,
                              indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    return {"out": str(out), "anchor_alg": anchor["anchor_alg"],
            "namespace": ANCHOR_NAMESPACE, "signer_id": signer_id,
            "head_digest": head, "event_count": count}


def _verify_anchor(anchor: dict[str, Any], *,
                   signers: dict[str, bytes],
                   events: list[dict[str, Any]],
                   allow_hmac: bool) -> tuple[str, str]:
    """(status, detail): ok | hmac_declared | failure."""
    # Legacy AnchorStore HMAC anchors carry audit.event_count /
    # audit.head_digest and algorithm HMAC-SHA256; they are the
    # declared hmac_local form, named as such here.
    audit_section = anchor.get("audit")
    if isinstance(audit_section, dict):
        count = audit_section.get("event_count")
        head = audit_section.get("head_digest")
        alg = str(anchor.get("anchor_alg") or "hmac_local")
    else:
        count = anchor.get("event_count")
        head = anchor.get("head_digest")
        alg = str(anchor.get("anchor_alg")
                  or anchor.get("algorithm") or "")
    if not isinstance(count, int) or isinstance(count, bool) \
            or count < 0 or not isinstance(head, str):
        return "failure", "anchor has no valid event_count/head_digest"
    if len(events) < count or (
            count > 0
            and events[count - 1].get("event_digest") != head):
        return "failure", (
            "export head is behind owner anchor: anchor pins "
            f"{count} event(s) head {head}, export has "
            f"{len(events)} event(s) and does not contain the "
            "anchored head in its chain")
    if alg == "hmac_local" or anchor.get("algorithm") == "HMAC-SHA256":
        detail = ("anchor_alg: hmac_local (declared local HMAC "
                  "anchor; not an owner Ed25519 anchor, signature "
                  "not externally verifiable)")
        return ("hmac_declared" if allow_hmac else "failure"), detail
    if alg != "ed25519-sshsig":
        return "failure", f"anchor anchor_alg {alg!r} is not ed25519-sshsig"
    if anchor.get("namespace") != ANCHOR_NAMESPACE:
        return "failure", (
            f"anchor namespace {anchor.get('namespace')!r} != "
            f"{ANCHOR_NAMESPACE!r}")
    envelope = anchor.get("envelope")
    try:
        signer = _verify_envelope(
            envelope, purpose="audit-anchor", signers=signers)
    except UAOError as exc:
        return "failure", f"anchor envelope invalid: {exc}"
    payload = envelope.get("payload") or {}
    if payload.get("head_digest") != head \
            or payload.get("event_count") != count \
            or payload.get("namespace") != ANCHOR_NAMESPACE:
        return "failure", "anchor envelope does not bind head/count/namespace"
    if anchor.get("signer_id") not in (None, signer):
        return "failure", "anchor signer_id does not match envelope signer"
    return "ok", f"owner anchor by {signer} at {count} event(s)"


def _parse_dt(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _str_list(value: Any) -> list[str] | None:
    if not isinstance(value, (list, tuple)) or any(
            not isinstance(item, str) for item in value):
        return None
    return list(value)


def _context_row_digest(row: dict[str, Any]) -> str | None:
    """Recomputed context digest from the row's own fields."""
    try:
        fields = context_pack_fields(
            context_id=str(row.get("id", "")),
            goal=row.get("goal", ""),
            allowed_operations=row.get("allowed_operations", ()),
            allowed_resources=row.get("allowed_resources", ("*",)),
            policy_profile=str(row.get("policy_profile", "read_only")),
            risk_level=str(row.get("risk_level", "low")),
            tenant_id=str(row.get("tenant_id", "tenant-local")),
            deployment_id=str(
                row.get("deployment_id", "deployment-local")),
            version=str(row.get("version", "1")),
            expires_at=row.get("expires_at"),
            success_criteria=row.get("success_criteria", ()))
    except Exception:  # noqa: BLE001 - malformed row, named by caller
        return None
    return context_pack_fields_digest(fields)


def _patterns_narrower(child: list[str], parent: list[str]) -> bool:
    if not child or not parent:
        return False
    return all(
        any(resource_pattern_is_narrower(pattern, parent_pattern)
            for parent_pattern in parent)
        for pattern in child)


def _child_grant_violations(child: dict[str, Any],
                            parent: dict[str, Any]) -> list[str]:
    """Every way a child grant row exceeds its parent (F18).

    Mirrors DelegationAuthority.issue_child: operations,
    resources, scopes, call/budget caps, expiry, depth,
    context and plan/document binding may only narrow.
    """
    violations: list[str] = []
    child_ops = _str_list(child.get("operations"))
    parent_ops = _str_list(parent.get("operations"))
    if child_ops is None or parent_ops is None or not child_ops:
        violations.append("operations malformed")
    elif "*" in child_ops and "*" not in parent_ops:
        violations.append("operations widen to *")
    elif "*" not in parent_ops and not set(child_ops) <= set(parent_ops):
        violations.append("operations not a subset of parent")
    child_res = _str_list(child.get("resources"))
    parent_res = _str_list(parent.get("resources"))
    if child_res is None or parent_res is None or \
            not _patterns_narrower(child_res or [], parent_res or []):
        violations.append("resources not narrower than parent")
    child_scopes = _str_list(child.get("scopes")) or []
    parent_scopes = _str_list(parent.get("scopes")) or []
    if "*" in child_scopes and "*" not in parent_scopes:
        violations.append("scopes widen to *")
    elif "*" not in parent_scopes and \
            not set(child_scopes) <= set(parent_scopes):
        violations.append("scopes not a subset of parent")
    for field in ("max_calls", "budget_units"):
        child_value, parent_value = child.get(field), parent.get(field)
        if not isinstance(child_value, int) \
                or isinstance(child_value, bool) \
                or not isinstance(parent_value, int) \
                or child_value < 1 or child_value > parent_value:
            violations.append(f"{field} exceeds parent")
    child_expiry = _parse_dt(child.get("expires_at"))
    parent_expiry = _parse_dt(parent.get("expires_at"))
    if child_expiry is None or parent_expiry is None \
            or child_expiry > parent_expiry:
        violations.append("expires_at outlives parent")
    child_depth, parent_depth = (
        child.get("depth_remaining"), parent.get("depth_remaining"))
    if not isinstance(child_depth, int) \
            or not isinstance(parent_depth, int) \
            or child_depth < 0 or child_depth >= parent_depth:
        violations.append("depth_remaining does not narrow")
    if str(child.get("context_pack_id") or "") != str(
            parent.get("context_pack_id") or ""):
        violations.append("context_pack_id differs from parent")
    if str(child.get("plan_bound") or "") != str(
            parent.get("plan_bound") or ""):
        violations.append("plan_bound differs from parent")
    if str(child.get("plan_approval_bound") or "") != str(
            parent.get("plan_approval_bound") or ""):
        violations.append("plan_approval_bound differs from parent")
    if str(child.get("issuer") or "") != str(
            parent.get("subject") or ""):
        violations.append("issuer is not the parent subject")
    # Directive 7 P3: the child names the parent terms it was
    # issued under; rewriting the parent row is visible.
    recorded = str(child.get("parent_terms_digest") or "")
    if recorded and recorded != grant_terms_digest(parent):
        violations.append(
            "parent_terms_digest does not match the exported "
            "parent grant terms")
    return ["child grant exceeds parent: " + violation
            if not violation.startswith("parent_terms_digest")
            else violation for violation in violations]


def _approval_grant_violations(
        grant: dict[str, Any], approval_row: dict[str, Any],
        ) -> list[str]:
    """Approval grant row vs the signed grant_template (F24)."""
    document = approval_row.get("document") or {}
    template = document.get("grant_template") or {}
    violations: list[str] = []
    if grant.get("parent_grant_id"):
        violations.append("approval grant has a parent")
    if str(grant.get("issuer") or "") != str(
            document.get("owner_id") or ""):
        violations.append("issuer is not the document owner")
    if str(grant.get("subject") or "") != str(
            template.get("subject") or ""):
        violations.append("subject differs from grant_template")
    if sorted(_str_list(grant.get("operations")) or []) != sorted(
            _str_list(template.get("operations")) or []):
        violations.append("operations differ from grant_template")
    if (_str_list(grant.get("resources")) or []) != (
            _str_list(template.get("resources")) or []):
        violations.append("resources differ from grant_template")
    if sorted(_str_list(grant.get("scopes")) or []) != sorted(
            _str_list(template.get("scopes")) or []):
        violations.append("scopes differ from grant_template")
    for field in ("max_calls", "budget_units", "depth_remaining"):
        if grant.get(field) != template.get(field):
            violations.append(f"{field} differs from grant_template")
    if str(grant.get("context_pack_id") or "") != str(
            document.get("context_id") or ""):
        violations.append("context_pack_id differs from document")
    plan_bound = str(grant.get("plan_bound") or "")
    if plan_bound and plan_bound != str(document.get("plan_id") or ""):
        violations.append("plan_bound differs from document plan_id")
    approval_bound = str(grant.get("plan_approval_bound") or "")
    if approval_bound and approval_bound != str(
            approval_row.get("plan_approval_id") or ""):
        violations.append(
            "plan_approval_bound differs from the document id")
    issued = _parse_dt(grant.get("issued_at"))
    expires = _parse_dt(grant.get("expires_at"))
    ttl = template.get("ttl_seconds")
    if issued is None or expires is None \
            or not isinstance(ttl, int) \
            or abs((expires - issued).total_seconds() - ttl) > 2:
        violations.append(
            "expires_at is not issued_at + template ttl_seconds")
    return violations


def _approval_context_violations(
        context: dict[str, Any], approval_row: dict[str, Any],
        ) -> list[str]:
    """Approval context row vs the signed document (F19)."""
    document = approval_row.get("document") or {}
    template = document.get("grant_template") or {}
    violations: list[str] = []
    if sorted(_str_list(context.get("allowed_operations")) or []) \
            != sorted(_str_list(template.get("operations")) or []):
        violations.append(
            "allowed_operations differ from the signed "
            "grant_template")
    if (_str_list(context.get("allowed_resources")) or []) != (
            _str_list(template.get("resources")) or []):
        violations.append(
            "allowed_resources differ from the signed "
            "grant_template")
    if str(context.get("created_by") or "") != str(
            document.get("owner_id") or ""):
        violations.append("created_by is not the document owner")
    return violations


def verify_external(allowed_signers_path: str, export_path: str,
                    *, anchor_paths: Any = (),
                    allow_hmac_humans: bool = False) -> dict[str, Any]:
    signers = load_allowed_signers(allowed_signers_path)
    failures: list[str] = []
    hmac_named: list[str] = []
    events: list[dict[str, Any]] = []
    principals: dict[str, dict[str, Any]] = {}
    plan_approvals: dict[str, dict[str, Any]] = {}
    artifacts: list[dict[str, Any]] = []
    grants: dict[str, dict[str, Any]] = {}
    contexts: dict[str, dict[str, Any]] = {}
    bindings: dict[str, dict[str, Any]] = {}
    approvals: dict[str, dict[str, Any]] = {}
    cases: dict[str, dict[str, Any]] = {}
    sessions: dict[str, dict[str, Any]] = {}
    attempts: dict[str, dict[str, Any]] = {}
    plans: dict[str, dict[str, Any]] = {}
    manifest_rows: list[dict[str, Any]] = []
    bootstrap_documents: list[dict[str, Any]] = []
    checked = 0
    for line_number, line in enumerate(
            Path(export_path).read_text(
                encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            failures.append(f"line {line_number}: not JSON")
            continue
        if not isinstance(row, dict):
            failures.append(f"line {line_number}: row is not an object")
            continue
        kind = row.get("row")
        # Round 7 (F20): identity rows are unique.  A duplicate
        # id is a named failure, never silent last-row-wins --
        # the second row is exactly how a forged row would
        # overwrite an honest one in an unsigned export.
        identity_tables = {
            "principal": (principals, "id"),
            "plan_approval": (plan_approvals, "plan_approval_id"),
            "grant": (grants, "id"),
            "context": (contexts, "id"),
            "actor_binding": (bindings, "id"),
            "approval": (approvals, "id"),
            "reconciliation_case": (cases, "id"),
            "actor_session": (sessions, "id"),
            "attempt": (attempts, "id"),
            "plan": (plans, "id"),
        }
        if kind == "audit_event":
            events.append(row)
        elif kind in identity_tables:
            table, id_field = identity_tables[kind]
            row_id = row.get(id_field)
            if not isinstance(row_id, str) or not row_id:
                failures.append(
                    f"line {line_number}: {kind} row has no "
                    f"{id_field}; identity rows must name "
                    "themselves")
            elif row_id in table:
                failures.append(
                    f"duplicate {kind} row {row_id} at line "
                    f"{line_number}: export identity rows are "
                    "unique, last-row-wins is not verification")
            else:
                table[row_id] = row
        elif kind == "authority_artifact":
            artifacts.append(row)
        elif kind == "operation_manifest":
            manifest_rows.append(row)
        elif kind == "bootstrap_document":
            bootstrap_documents.append(row)
        elif kind == "human_envelope":
            # Pre-Q2 row shape: still verified, never a dead
            # branch, and counted as an artifact of its purpose.
            artifacts.append({
                "kind": str(row.get("purpose") or "human_envelope"),
                "subject_id": str(row.get("subject_id") or ""),
                "purpose": row.get("purpose"),
                "envelope": row.get("envelope")})
        else:
            failures.append(
                f"line {line_number}: unknown export row {kind!r}; "
                "unclassified rows are never skipped silently")

    # -- 1. chain, canonical AuditLog definition -------------------
    chain_ok = True
    previous = GENESIS_DIGEST
    for expected, event in enumerate(events, start=1):
        sequence = event.get("sequence")
        recomputed = digest({
            "sequence": sequence,
            "event_type": event.get("event_type"),
            "actor": event.get("actor"),
            "subject": event.get("subject"),
            "payload": event.get("payload"),
            "previous_digest": event.get("previous_digest"),
            "occurred_at": event.get("occurred_at"),
        })
        if sequence != expected \
                or event.get("previous_digest") != previous \
                or event.get("event_digest") != recomputed:
            chain_ok = False
            failures.append(
                f"audit chain broken at sequence {sequence}: "
                f"expected sequence {expected}, previous_digest "
                "and event_digest recomputed by the canonical "
                "AuditLog definition do not match")
            break
        previous = str(event.get("event_digest"))

    # -- 2. plan-approval documents --------------------------------
    valid_approvals: dict[str, dict[str, Any]] = {}
    hmac_count = 0
    for approval_id, row in sorted(plan_approvals.items()):
        checked += 1
        document = row.get("document")
        envelope = document.get("envelope") \
            if isinstance(document, dict) else None
        if isinstance(envelope, dict) \
                and envelope.get("algorithm") == "HMAC-SHA256":
            hmac_count += 1
            hmac_named.append(
                f"plan_approval {approval_id}: HMAC human artifact")
        try:
            if not isinstance(document, dict):
                raise UAOError("approval row has no document")
            fields = plan_approval_fields(
                plan_id=document["plan_id"],
                plan_definition_digest_value=document[
                    "plan_definition_digest"],
                actors=document["actors"],
                context_id=document["context_id"],
                grant_template=document["grant_template"],
                expires_at=document["expires_at"],
                max_sessions=document["max_sessions"],
                max_calls=document["max_calls"],
                budget_units=document["budget_units"],
                long_approval=document.get("long_approval", False))
            expected_digest = plan_approval_fields_digest(fields)
            if document.get("plan_approval_digest") != expected_digest:
                raise UAOError(
                    "plan_approval_digest does not match the "
                    "document fields")
            signer = _verify_envelope(
                envelope, purpose="plan_approve", signers=signers)
            if (envelope.get("payload") or {}).get(
                    "plan_approval_digest") != expected_digest:
                raise UAOError(
                    "signed payload does not bind this document")
            if document.get("owner_id") not in (None, signer):
                raise UAOError("document owner does not match signer")
            # Round 7 (F24): the unsigned row around the signed
            # document must agree with it -- id derived from
            # the envelope, plan/context from the fields, and
            # status consistent with the revocation events in
            # the chain.
            expected_id = "plan-approval-" + digest(envelope)[:16]
            if approval_id != expected_id:
                raise UAOError(
                    f"plan_approval_id {approval_id!r} is not "
                    f"derived from its envelope ({expected_id!r})")
            if row.get("plan_id") != document.get("plan_id") \
                    or row.get("context_id") != document.get(
                        "context_id"):
                raise UAOError(
                    "approval row plan_id/context_id do not "
                    "match the signed document")
            status = str(row.get("status") or "active")
            revoked_in_chain = any(
                event.get("event_type") == "plan_approval.revoked"
                and str(event.get("subject") or "") == approval_id
                for event in events)
            if status not in ("active", "revoked"):
                raise UAOError(
                    f"approval row status {status!r} is unknown")
            if status == "revoked" and not revoked_in_chain:
                raise UAOError(
                    "approval row claims revoked with no "
                    "plan_approval.revoked event in the chain")
            if status == "active" and revoked_in_chain:
                raise UAOError(
                    "approval row claims active but the chain "
                    "revoked it")
            valid_approvals[approval_id] = row
        except Exception as exc:  # noqa: BLE001 - report row
            failures.append(f"plan_approval {approval_id}: {exc}")

    # -- 3. authority artifacts ------------------------------------
    # (kind, subject_id) -> list of statuses:
    # ed25519 | hmac | superseded | invalid
    artifact_status: dict[tuple[str, str], list[str]] = {}
    superseded_count = 0
    # Round 7 (F16): rotation is proven by the chain, not by
    # a flag -- principal.rotated_to_ed25519 naming the exact
    # public key the principal row now carries.
    rotated_keys: dict[str, str] = {}
    rotation_sequences: dict[str, int] = {}
    for event in events:
        if event.get("event_type") == "principal.rotated_to_ed25519":
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            rotated_keys[str(event.get("subject") or "")] = str(
                payload.get("public_key") or "")
            rotation_sequences[str(event.get("subject") or "")] = \
                int(event.get("sequence") or 0)
    # P4: superseded only when the new key attested the exact
    # envelope digest in a signed rotation list.  Verify those
    # attestations first, whoever's row order the export used.
    attested_superseded: dict[str, set[str]] = {}
    for artifact in artifacts:
        if artifact.get("kind") != "rotation_attestation":
            continue
        envelope = artifact.get("envelope")
        try:
            signer = _verify_envelope(
                envelope, purpose="identity_rotate_attest",
                signers=signers)
            listed = (envelope.get("payload") or {}).get(
                "superseded_artifacts")
            if not isinstance(listed, list):
                raise UAOError("attestation lists no artifacts")
            attested_superseded.setdefault(signer, set()).update(
                str(item) for item in listed)
        except Exception:  # noqa: BLE001 - judged in main loop
            pass  # the artifact loop below names this failure
    seen_artifacts: set[tuple[str, str, str, str]] = set()
    for artifact in artifacts:
        checked += 1
        kind = str(artifact.get("kind") or "")
        subject_id = str(artifact.get("subject_id") or "")
        key = (kind, subject_id)
        envelope = artifact.get("envelope")
        artifact_identity = (
            kind, subject_id,
            str(artifact.get("signer_id") or ""),
            str(artifact.get("envelope_digest")
                or (digest(envelope)
                    if isinstance(envelope, dict) else "")))
        if artifact_identity in seen_artifacts:
            failures.append(
                f"duplicate authority artifact {kind} "
                f"{subject_id}: identical artifact rows are "
                "not verification")
            artifact_status.setdefault(key, []).append("invalid")
            continue
        seen_artifacts.add(artifact_identity)
        if artifact.get("superseded_by_rotation") is True:
            signer_id = str(artifact.get("signer_id") or "")
            signer_row = principals.get(signer_id) or {}
            subject_event_types = {
                "principal_enrollment": {"principal.enrolled"},
                "actor_binding": {
                    "actor.bound", "actor_binding.created",
                    "actor_binding.human_consented"},
                "founding_admin_join": {
                    "principal.founding_admin_joined"},
            }.get(kind, set())
            subject_sequences = [
                int(event.get("sequence") or 0)
                for event in events
                if event.get("event_type") in subject_event_types
                and (str(event.get("subject") or "") == subject_id
                     or f"{event.get('subject')}|"
                     f"{(event.get('payload') or {}).get('bound_runtime_principal')}"
                     == subject_id)
                if isinstance(event.get("payload"), dict)]
            # P4 temporal rule: the act must precede the
            # rotation, and its digest must be in the list the
            # new key signed.  An HMAC act after rotation is
            # live HMAC/unbacked, never superseded (G4).
            rotation_sequence = rotation_sequences.get(signer_id)
            proven = (
                kind in _SUPERSEDABLE_KINDS
                and bool(subject_sequences)
                and rotation_sequence is not None
                and min(subject_sequences) < rotation_sequence
                and str(artifact.get("envelope_digest") or "")
                in attested_superseded.get(signer_id, set())
                and not isinstance(envelope, dict)
                and signer_row.get("key_alg") == "ed25519-sshsig"
                and bool(signer_row.get("public_key"))
                and rotated_keys.get(signer_id)
                == signer_row.get("public_key"))
            if proven:
                superseded_count += 1
                artifact_status.setdefault(key, []).append(
                    "superseded")
            else:
                failures.append(
                    f"authority artifact {kind} {subject_id}: "
                    "superseded_by_rotation not proven (only "
                    "identity-establishing kinds whose signer "
                    "rotated to Ed25519 in the chain are "
                    f"superseded; kind={kind!r} "
                    f"signer={signer_id!r})")
                artifact_status.setdefault(key, []).append(
                    "invalid")
            continue
        if not isinstance(envelope, dict):
            failures.append(
                f"authority artifact {kind} {subject_id}: "
                "no envelope and no superseded marker")
            artifact_status.setdefault(key, []).append("invalid")
            continue
        if artifact.get("signer_id") and str(
                artifact.get("signer_id")) != str(
                envelope.get("signer_id") or ""):
            failures.append(
                f"authority artifact {kind} {subject_id}: "
                "signer_id does not match the envelope signer")
            artifact_status.setdefault(key, []).append("invalid")
            continue
        algorithm = envelope.get("algorithm")
        if algorithm == "HMAC-SHA256":
            hmac_count += 1
            hmac_named.append(
                f"{kind} {subject_id} by "
                f"{envelope.get('signer_id')}: HMAC human artifact")
            artifact_status.setdefault(key, []).append("hmac")
            continue
        purpose = _ARTIFACT_PURPOSES.get(
            kind, str(artifact.get("purpose") or ""))
        try:
            _verify_envelope(envelope, purpose=purpose,
                             signers=signers)
            _check_artifact_linkage(
                kind, subject_id, envelope, principals=principals,
                grants=grants, contexts=contexts, bindings=bindings,
                approvals=approvals, cases=cases)
            artifact_status.setdefault(key, []).append("ed25519")
        except Exception as exc:  # noqa: BLE001 - report artifact
            failures.append(
                f"authority artifact {kind} {subject_id}: {exc}")
            artifact_status.setdefault(key, []).append("invalid")

    def combine(statuses: list[str]) -> str:
        if not statuses or "invalid" in statuses:
            return "unbacked"
        if "hmac" in statuses:
            return "hmac"
        if "ed25519" in statuses:
            return "ed25519"
        return "superseded"

    def artifact_backing(kind: str, subject_id: str) -> str:
        return combine(artifact_status.get((kind, subject_id), []))

    def plan_backing(issued_via: str) -> tuple[str, str]:
        approval_id = issued_via.split(":", 1)[1] \
            if ":" in issued_via else ""
        if approval_id in valid_approvals:
            return "ed25519", ""
        return "unbacked", (
            f"issued_via plan_approval:{approval_id} not found")

    # Grant backing, recursive through parents.  Round 7
    # (F18/F23/F24): a backed parent alone no longer backs a
    # child row -- the child needs its grant.child_issued
    # chain event matching its row, and must narrow the
    # parent in every dimension.  A root grant row must match
    # its signed root-grant fields or the approval document's
    # grant_template exactly.
    child_issued_events: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.get("event_type") == "grant.child_issued":
            subject = str(event.get("subject") or "")
            if subject in child_issued_events:
                failures.append(
                    f"duplicate grant.child_issued event for "
                    f"{subject}: one issuance, one event")
            else:
                child_issued_events[subject] = event
    grant_memo: dict[str, str] = {}
    grant_reasons: dict[str, str] = {}

    def grant_backing(grant_id: str, seen: frozenset = frozenset()) -> str:
        if grant_id in grant_memo:
            return grant_memo[grant_id]
        if grant_id in seen:
            return "unbacked"
        grant = grants.get(grant_id)
        if grant is None:
            grant_reasons[grant_id] = f"grant row {grant_id} not found"
            return "unbacked"
        if str(grant.get("status") or "active") not in (
                "active", "revoked", "exhausted"):
            grant_reasons[grant_id] = (
                f"grant row status {grant.get('status')!r} unknown")
            grant_memo[grant_id] = "unbacked"
            return "unbacked"
        parent_id = grant.get("parent_grant_id")
        if parent_id:
            parent = grants.get(str(parent_id))
            if parent is None:
                grant_reasons[grant_id] = (
                    f"parent grant row {parent_id} not found")
                grant_memo[grant_id] = "unbacked"
                return "unbacked"
            violations = _child_grant_violations(grant, parent)
            event = child_issued_events.get(grant_id)
            if event is None:
                violations.append(
                    "no grant.child_issued event in the chain "
                    "for this child grant row")
            else:
                payload = event.get("payload") \
                    if isinstance(event.get("payload"), dict) else {}
                for field in ("parent_grant_id", "subject",
                              "issuer", "max_calls",
                              "budget_units", "context_pack_id"):
                    if payload.get(field) != grant.get(field):
                        violations.append(
                            f"grant.child_issued event {field} "
                            "does not match the grant row")
                for field in ("operations", "resources", "scopes"):
                    if sorted(_str_list(payload.get(field)) or []) \
                            != sorted(
                                _str_list(grant.get(field)) or []):
                        violations.append(
                            f"grant.child_issued event {field} "
                            "does not match the grant row")
                if _parse_dt(payload.get("expires_at")) != _parse_dt(
                        grant.get("expires_at")):
                    violations.append(
                        "grant.child_issued event expires_at "
                        "does not match the grant row")
                for field in ("plan_bound", "plan_approval_bound"):
                    if str(payload.get(field) or "") != str(
                            grant.get(field) or ""):
                        violations.append(
                            f"grant.child_issued event {field} "
                            "does not match the grant row")
            if violations:
                grant_reasons[grant_id] = "; ".join(violations)
                grant_memo[grant_id] = "unbacked"
                return "unbacked"
            status = grant_backing(
                str(parent_id), seen | {grant_id})
            if status == "unbacked":
                grant_reasons[grant_id] = (
                    f"parent grant {parent_id} is unbacked: "
                    + grant_reasons.get(str(parent_id), ""))
            grant_memo[grant_id] = status
            return status
        if artifact_status.get(("grant_issue_root", grant_id)):
            status = artifact_backing("grant_issue_root", grant_id)
            if status in ("ed25519", "hmac"):
                # The row must be the grant the envelope signed:
                # recompute the signed fields digest from the row.
                envelope = next(
                    (a.get("envelope") for a in artifacts
                     if a.get("kind") == "grant_issue_root"
                     and str(a.get("subject_id")) == grant_id
                     and isinstance(a.get("envelope"), dict)), None)
                signed_digest = ((envelope or {}).get("payload")
                                 or {}).get("grant_fields_digest")
                issued = _parse_dt(grant.get("issued_at"))
                expires = _parse_dt(grant.get("expires_at"))
                try:
                    ttl = round((expires - issued).total_seconds()) \
                        if issued and expires else -1
                    fields = root_grant_fields(
                        subject=str(grant.get("subject") or ""),
                        operations=grant.get("operations") or (),
                        resources=grant.get("resources") or (),
                        scopes=grant.get("scopes") or (),
                        ttl_seconds=ttl,
                        max_calls=grant.get("max_calls"),
                        depth_remaining=grant.get("depth_remaining"),
                        context_pack_id=str(
                            grant.get("context_pack_id") or ""),
                        budget_units=grant.get("budget_units"),
                        allow_wildcard=(
                            "*" in (_str_list(
                                grant.get("operations")) or [])
                            or "*" in (_str_list(
                                grant.get("resources")) or [])))
                    row_digest = root_grant_fields_digest(fields)
                except Exception:  # noqa: BLE001 - malformed row
                    row_digest = None
                if signed_digest is not None \
                        and row_digest != signed_digest:
                    grant_reasons[grant_id] = (
                        "grant row does not match the signed "
                        "grant_issue_root fields digest")
                    status = "unbacked"
            grant_memo[grant_id] = status
            return status
        status = "unbacked"
        grant_reasons[grant_id] = (
            "no grant_issue_root artifact, plan approval, or "
            "backed parent grant")
        for approval_id, row in valid_approvals.items():
            if str(row.get("grant_id")) == grant_id:
                violations = _approval_grant_violations(grant, row)
                if violations:
                    grant_reasons[grant_id] = (
                        f"approval grant row vs document "
                        f"{approval_id}: " + "; ".join(violations))
                else:
                    status = "ed25519"
                break
        grant_memo[grant_id] = status
        return status

    # -- 4. authority events demand backing ------------------------
    backed_ed25519 = 0
    superseded_events = 0
    probe_backed = 0
    use_checked = 0
    unbacked = 0
    session_status: dict[str, str] = {}
    session_payloads: dict[str, dict[str, Any]] = {}

    def record(status: str, event: dict[str, Any],
               reason: str = "") -> str:
        nonlocal backed_ed25519, superseded_events, probe_backed
        nonlocal unbacked, use_checked
        if status == "ed25519":
            backed_ed25519 += 1
        elif status == "superseded":
            superseded_events += 1
        elif status == "probe":
            probe_backed += 1
        elif status == "use":
            use_checked += 1  # judged by verify_use (I-USE)
        elif status == "hmac":
            pass  # counted per artifact above, named there
        else:
            unbacked += 1
            failures.append(
                f"unbacked authority event "
                f"{event.get('event_type')} sequence "
                f"{event.get('sequence')} subject "
                f"{event.get('subject')}"
                + (f": {reason}" if reason else ""))
        return status

    for event in events:
        event_type = str(event.get("event_type") or "")
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        subject = str(event.get("subject") or "")
        issued_via = str(payload.get("issued_via") or "")
        if event_type not in AUTHORITY_EVENT_BACKING:
            if event_type not in NON_AUTHORITY_EVENT_TYPES \
                    and not event_type.startswith("external."):
                record("unbacked", event,
                       "event type has no backing row in "
                       "AUTHORITY_EVENT_BACKING")
            continue
        backing_kind = AUTHORITY_EVENT_BACKING[event_type]
        if backing_kind == "simulated_unbacked":
            record("unbacked", event,
                   "simulated authority is not human-backed")
        elif event_type == "grant.child_issued":
            # Round 7 (F23): the issuance event demands the
            # child row, narrowing a backed parent, matching
            # the event terms (grant_backing checks all three).
            if subject not in grants:
                record("unbacked", event,
                       f"child grant row {subject} not found; "
                       "the delegation event has no grant row")
            else:
                status = grant_backing(subject)
                record(status, event,
                       grant_reasons.get(subject, ""))
        elif event_type in ("grant.issued", "grant.wildcard_issued"):
            if issued_via.startswith("plan_approval:"):
                status, reason = plan_backing(issued_via)
                if status != "unbacked" and subject not in grants:
                    status, reason = "unbacked", \
                        f"grant row {subject} not found"
                elif status != "unbacked":
                    # The row must be the document's grant,
                    # matching its signed template (F24), and
                    # the event terms must match the row.
                    grant = grants[subject]
                    approval_row = valid_approvals.get(
                        issued_via.split(":", 1)[1]) or {}
                    if str(approval_row.get("grant_id")) != subject:
                        status, reason = "unbacked", (
                            "grant.issued subject is not the "
                            "approval document's grant")
                    elif grant_backing(subject) == "unbacked":
                        status, reason = "unbacked", \
                            grant_reasons.get(subject, "")
                    elif payload.get("subject") not in (
                            None, grant.get("subject")) or sorted(
                            _str_list(payload.get("operations"))
                            or []) != sorted(
                            _str_list(grant.get("operations"))
                            or []):
                        status, reason = "unbacked", (
                            "grant.issued event terms do not "
                            "match the grant row")
                record(status, event, reason)
            elif subject in grants:
                status = grant_backing(subject)
                record(status, event,
                       grant_reasons.get(subject, ""))
            else:
                record(artifact_backing("grant_issue_root", subject),
                       event, f"grant row {subject} not found and "
                       "no grant_issue_root artifact")
        elif event_type == "context.registered":
            if issued_via.startswith("plan_approval:"):
                status, reason = plan_backing(issued_via)
                if status != "unbacked" and subject not in contexts:
                    status, reason = "unbacked", \
                        f"context row {subject} not found"
                elif status != "unbacked":
                    # Round 7 (F19): the context row must match
                    # the signed template and its own digest.
                    context = contexts[subject]
                    approval_row = valid_approvals.get(
                        issued_via.split(":", 1)[1]) or {}
                    violations = _approval_context_violations(
                        context, approval_row)
                    if _context_row_digest(context) != context.get(
                            "context_digest"):
                        violations.append(
                            "context_digest does not match the "
                            "context row fields")
                    if payload.get("context_digest") not in (
                            None, context.get("context_digest")):
                        violations.append(
                            "context.registered event digest does "
                            "not match the context row")
                    if violations:
                        status, reason = "unbacked", \
                            "; ".join(violations)
                record(status, event, reason)
            else:
                status = artifact_backing(
                    "context_register", subject)
                if status != "unbacked" and subject in contexts \
                        and _context_row_digest(
                            contexts[subject]) != contexts[
                                subject].get("context_digest"):
                    status = "unbacked"
                    record(status, event,
                           "context_digest does not match the "
                           "context row fields")
                else:
                    record(status, event,
                           "no context_register artifact")
        elif event_type in ("actor.bound", "actor_binding.created",
                            "actor_binding.human_consented"):
            binding_id = (
                f"{subject}|{payload.get('bound_runtime_principal')}")
            record(artifact_backing("actor_binding", binding_id),
                   event, f"no actor_binding artifact for {binding_id}")
        elif event_type == "actor_binding.revoked":
            binding_id = (
                f"{subject}|{payload.get('bound_runtime_principal')}")
            record(artifact_backing(
                "actor_binding_revoke", binding_id), event,
                f"no actor_binding_revoke artifact for {binding_id}")
        elif event_type == "actor_session.opened":
            proof_type = str(payload.get("proof_type") or "")
            if issued_via.startswith("plan_approval:") \
                    or proof_type == "plan_approval":
                via = issued_via if issued_via.startswith(
                    "plan_approval:") else (
                        "plan_approval:"
                        + str(payload.get("plan_approval_id") or ""))
                status, reason = plan_backing(via)
                if status != "unbacked":
                    # The session must be one the document
                    # covers: its actor, its context, and a
                    # grant descending from the document's grant.
                    approval_row = valid_approvals.get(
                        via.split(":", 1)[1]) or {}
                    document = approval_row.get("document") or {}
                    covered_actors = {
                        str(item.get("actor_id"))
                        for item in document.get("actors") or []
                        if isinstance(item, dict)}
                    grant_id = str(payload.get("grant_id") or "")
                    seen_grants: set[str] = set()
                    descends = False
                    current = grant_id
                    while current and current not in seen_grants:
                        if current == str(
                                approval_row.get("grant_id")):
                            descends = True
                            break
                        seen_grants.add(current)
                        current = str((grants.get(current) or {})
                                      .get("parent_grant_id") or "")
                    if str(event.get("actor") or "") \
                            not in covered_actors \
                            or payload.get("context_id") != \
                            document.get("context_id") \
                            or not descends:
                        status, reason = "unbacked", (
                            "actor session is not covered by "
                            f"{via} (actor/context/grant)")
            elif proof_type == "parent_session":
                parent_id = str(payload.get("parent_session_id") or "")
                status = session_status.get(parent_id, "unbacked")
                reason = f"parent session {parent_id} not backed"
                if status == "unbacked":
                    # A derived session on a backed grant is
                    # backed by that grant (directive Q2.4).
                    grant_status_value = grant_backing(
                        str(payload.get("grant_id") or ""))
                    if grant_status_value != "unbacked":
                        status, reason = grant_status_value, ""
            else:
                status = artifact_backing("actor_session", subject)
                reason = "no actor_session artifact"
            session_status[subject] = record(status, event, reason)
            session_payloads[subject] = payload
        elif event_type == "tool_call.intent_recorded":
            # Directive 7 (G3): no silent continue.  Whether
            # this intent needed an approval is decided by the
            # signed manifest in verify_use below; here an
            # approval that is present must still back it.
            approval_id = payload.get("approval_id")
            if not approval_id:
                record("use", event)
            else:
                approval_id = str(approval_id)
                approval = approvals.get(approval_id)
                if approval is None:
                    record("unbacked", event,
                           f"approval row {approval_id} not found")
                elif approval.get("action_digest") != \
                        payload.get("action_digest"):
                    record("unbacked", event,
                           f"approval {approval_id} action_digest "
                           "does not match the intent")
                else:
                    record(artifact_backing("approval", approval_id),
                           event,
                           f"no approval artifact for {approval_id}")
        elif event_type in ("tool_call.reconciled",
                            "reconciliation.resolved"):
            case_id = str(payload.get("reconciliation_case_id")
                          or payload.get("case_id") or "")
            evidence_kind = str(payload.get("evidence_kind") or "")
            if evidence_kind in ("probe", "external_receipt"):
                record("probe", event)
            else:
                record(artifact_backing("reconciliation", case_id),
                       event, f"no reconciliation artifact for {case_id}")
        elif event_type == "principal.enrolled":
            if subject not in principals:
                record("unbacked", event,
                       f"principal row {subject} not found")
            else:
                record(artifact_backing(
                    "principal_enrollment", subject), event,
                    f"no principal_enrollment artifact for {subject}")
        elif event_type == "principal.enrolled_first_admin":
            principal = principals.get(subject)
            if principal is None:
                record("unbacked", event,
                       f"founding principal row {subject} not found")
            elif principal.get("trust") in ("simulated",
                                            "simulated_legacy"):
                record("unbacked", event,
                       "simulated founding principal")
            elif principal.get("key_alg") == "ed25519-sshsig" \
                    and rotated_keys.get(subject) == principal.get(
                        "public_key"):
                record("superseded", event)
            elif principal.get("key_alg") == "ed25519-sshsig" \
                    and signers.get(subject) is not None \
                    and signers[subject].hex() == principal.get(
                        "public_key"):
                record("ed25519", event)
            elif principal.get("key_alg") == "ed25519-sshsig":
                record("unbacked", event,
                       "founding principal claims Ed25519 with "
                       "no rotation event naming its key and no "
                       "matching allowed-signer key")
            else:
                hmac_count += 1
                hmac_named.append(
                    f"founding principal {subject}: HMAC human "
                    "artifact (no enrollment envelope)")
                record("hmac", event)
        elif event_type == "principal.founding_admin_joined":
            # P4: founding is a window that closes.  A second
            # join, or one after any grant was issued, is not
            # founding -- it is unbacked authority.
            prior_joins = [
                e for e in events
                if e.get("event_type")
                == "principal.founding_admin_joined"
                and int(e.get("sequence") or 0)
                < int(event.get("sequence") or 0)]
            prior_grants = [
                e for e in events
                if e.get("event_type") in (
                    "grant.issued", "grant.child_issued",
                    "grant.wildcard_issued")
                and int(e.get("sequence") or 0)
                < int(event.get("sequence") or 0)]
            if prior_joins or prior_grants:
                record("unbacked", event,
                       "founding_admin_join after the founding "
                       "window (second join or after a grant "
                       "was issued)")
            else:
                record(artifact_backing(
                    "founding_admin_join", subject), event,
                    "no founding_admin_join artifact")
        elif event_type == "principal.rotated_to_ed25519":
            principal = principals.get(subject)
            if principal is not None \
                    and principal.get("key_alg") == "ed25519-sshsig" \
                    and principal.get("public_key") == \
                    payload.get("public_key"):
                record("superseded", event)
            else:
                record("unbacked", event,
                       "principal row does not carry the rotated "
                       "Ed25519 public key")
        elif event_type == "principal.rotation_attested":
            record(artifact_backing(
                "rotation_attestation", subject), event,
                "no rotation_attestation artifact")
        elif event_type == "principal.revoked":
            record(artifact_backing("principal_revoke", subject),
                   event, "no principal_revoke artifact")
        elif event_type == "plan_approval.registered":
            if subject in valid_approvals:
                record("ed25519", event)
            else:
                record("unbacked", event,
                       f"issued_via plan_approval:{subject} not found")
        elif event_type == "plan_approval.revoked":
            record(artifact_backing("plan_approval_revoke", subject),
                   event, "no plan_approval_revoke artifact")
        elif event_type == "identity_conflict.resolved":
            record(artifact_backing(
                "identity_conflict_resolve", subject), event,
                "no identity_conflict_resolve artifact")
        else:  # table row without a handler: fail, never skip
            record("unbacked", event,
                   f"backing kind {backing_kind} not implemented")

    # -- 5. live authority rows demand backing too -----------------
    for grant_id in sorted(grants):
        if grant_backing(grant_id) == "unbacked":
            unbacked += 1
            failures.append(
                f"unbacked authority grant row {grant_id}: "
                + grant_reasons.get(
                    grant_id,
                    "no grant_issue_root artifact, plan "
                    "approval, or backed parent grant"))
    for context_id, row in sorted(contexts.items()):
        # Round 7 (F19): a context row is backed only if its
        # digest recomputes from its fields and it matches
        # the signed terms that registered it (artifact
        # envelope digest, or approval grant_template).
        violations: list[str] = []
        if _context_row_digest(row) != row.get("context_digest"):
            violations.append(
                "context_digest does not match the context "
                "row fields")
        approval_rows = [
            r for r in valid_approvals.values()
            if str(r.get("context_id")) == context_id]
        for approval_row in approval_rows:
            violations.extend(_approval_context_violations(
                row, approval_row))
        if artifact_status.get(("context_register", context_id)):
            if artifact_backing(
                    "context_register", context_id) == "unbacked":
                violations.append(
                    "context_register artifact is invalid")
        elif not approval_rows:
            violations.append(
                "no context_register artifact or plan approval")
        if violations:
            unbacked += 1
            failures.append(
                f"unbacked authority context row {context_id}: "
                + "; ".join(sorted(set(violations))))
    binding_events = {
        f"{event.get('subject')}|"
        f"{(event.get('payload') or {}).get('bound_runtime_principal')}"
        for event in events
        if event.get("event_type") in (
            "actor.bound", "actor_binding.created",
            "actor_binding.human_consented")
        and isinstance(event.get("payload"), dict)}
    for binding_id in sorted(bindings):
        if artifact_backing("actor_binding", binding_id) \
                == "unbacked" or binding_id not in binding_events:
            unbacked += 1
            failures.append(
                f"unbacked authority actor_binding row {binding_id}: "
                "no valid actor_binding artifact and binding "
                "event in the chain")
    for approval_id, row in sorted(approvals.items()):
        status = str(row.get("status") or "")
        if status in ("approved", "consumed") and not \
                artifact_status.get(("approval", approval_id)):
            unbacked += 1
            failures.append(
                f"unbacked authority approval row {approval_id} "
                f"({status}): no approval artifact")
        if status == "rejected" and not \
                artifact_status.get(("approval_rejection", approval_id)):
            unbacked += 1
            failures.append(
                f"unbacked authority approval row {approval_id} "
                "(rejected): no approval_rejection artifact")
    for case_id, row in sorted(cases.items()):
        if str(row.get("status") or "").startswith("resolved"):
            refs = " ".join(str(r) for r in row.get("evidence_refs") or ())
            if artifact_status.get(("reconciliation", case_id)):
                continue
            if "probe:" in refs or "external_receipt:" in refs:
                continue
            unbacked += 1
            failures.append(
                f"unbacked authority reconciliation row {case_id}: "
                "no reconciliation artifact or probe evidence")
    founding_subjects = {
        str(event.get("subject") or "") for event in events
        if event.get("event_type")
        == "principal.enrolled_first_admin"}
    revoked_subjects = {
        str(event.get("subject") or "") for event in events
        if event.get("event_type") == "principal.revoked"}
    enrollment_events = {
        str(event.get("subject") or ""): (
            event.get("payload")
            if isinstance(event.get("payload"), dict) else {})
        for event in events
        if event.get("event_type") in (
            "principal.enrolled",
            "principal.enrolled_first_admin",
            "principal.founding_admin_joined")}
    for principal_id, row in sorted(principals.items()):
        # Round 7 (F17): founding is proven by the founding
        # event in the chain, never by self-asserted
        # founding_via/enrollment_root fields in the row.
        backed = (
            principal_id in founding_subjects
            or artifact_backing(
                "principal_enrollment", principal_id) != "unbacked"
            or artifact_backing(
                "founding_admin_join", principal_id) != "unbacked")
        if not backed:
            unbacked += 1
            claim = (
                " (row claims founding via "
                f"{row.get('founding_via')!r} with no founding "
                "event in the chain)"
                if row.get("founding_via") else "")
            failures.append(
                f"unbacked authority principal row {principal_id}: "
                "no principal_enrollment/founding_admin_join "
                f"artifact and no founding event{claim}")
        roots = _str_list(row.get("enrollment_root")) or []
        if any(root not in principals for root in roots) or (
                roots and principal_id not in founding_subjects
                and not any(root in founding_subjects
                            for root in roots)):
            unbacked += 1
            failures.append(
                f"unbacked authority principal row {principal_id}: "
                f"enrollment_root {roots} does not terminate "
                "at a founding principal in the chain")
        event_payload = enrollment_events.get(principal_id)
        if event_payload:
            if event_payload.get("kind") not in (
                    None, row.get("kind")) or sorted(
                    _str_list(event_payload.get("roles")) or []) \
                    != sorted(_str_list(row.get("roles")) or []):
                failures.append(
                    f"principal {principal_id}: row kind/roles "
                    "do not match its enrollment event")
        status = str(row.get("status") or "active")
        if status == "revoked" and principal_id not in revoked_subjects:
            failures.append(
                f"principal {principal_id}: row claims revoked "
                "with no principal.revoked event in the chain")
        if status == "active" and principal_id in revoked_subjects:
            failures.append(
                f"principal {principal_id}: row claims active "
                "but the chain revoked it")
        if str(row.get("trust") or "").startswith("simulated"):
            unbacked += 1
            failures.append(
                f"unbacked authority principal row {principal_id}: "
                "simulated principal is not human-backed")
        if row.get("key_alg") == "ed25519-sshsig":
            try:
                validate_public_key(
                    bytes.fromhex(str(row.get("public_key") or "")))
            except (SignatureError, ValueError) as exc:
                failures.append(
                    f"principal {principal_id}: {exc}")
            if principal_id in signers and signers[
                    principal_id].hex() != row.get("public_key"):
                failures.append(
                    f"principal {principal_id}: public_key does "
                    "not match allowed-signers for this id")

    # H8: new export rows have exact schemas.  A deleted or
    # widened field is a named failure, never a shrug: the
    # generated field attacks must all verify ok:false.
    _ROW_SCHEMAS = {
        "actor_session": {
            "row", "id", "actor_id", "grant_id", "context_id",
            "plan_id", "plan_approval_id", "parent_session_id",
            "proof_type", "issued_via", "expires_at",
            "opened_sequence", "closed_sequence"},
        "attempt": {
            "row", "id", "actor", "operation_key", "resource",
            "action_digest", "idempotency_key", "status",
            "result", "error", "policy_decision_id",
            "approval_id", "action_fingerprint", "plan_id",
            "task_id", "task_phase", "arguments_digest",
            "grant_id", "session_id", "budget_cost",
            "created_at", "updated_at"},
        "operation_manifest": {
            "row", "component_id", "operation_id", "version",
            "effect_class", "side_effect", "approval_required",
            "dual_control", "required_scopes",
            "resource_template", "cost_units",
            "component_manifest_digest", "backing"},
        "approval": {
            "row", "id", "action_digest", "requested_by",
            "summary", "expires_at", "approver", "approvers",
            "required_approvals", "approval_independence",
            "status", "created_at", "consumed_at"},
    }
    for kind, table in (("actor_session", sessions),
                        ("attempt", attempts),
                        ("approval", approvals)):
        for row_id, row in sorted(table.items()):
            if set(row) != _ROW_SCHEMAS[kind]:
                failures.append(
                    f"{kind} row {row_id}: fields "
                    f"{sorted(set(row) ^ _ROW_SCHEMAS[kind])} "
                    "do not match the export schema")
                unbacked += 1
    for row in manifest_rows:
        if set(row) != _ROW_SCHEMAS["operation_manifest"]:
            failures.append(
                "operation_manifest row "
                f"{row.get('component_id')}:"
                f"{row.get('operation_id')}: fields do not "
                "match the export schema")
            unbacked += 1
        backing = row.get("backing")
        if not isinstance(backing, dict) or backing.get(
                "kind") not in ("bootstrap", "inbox_approval") \
                or (backing.get("kind") == "bootstrap"
                    and set(backing) != {"kind"}):
            failures.append(
                "operation_manifest row "
                f"{row.get('component_id')}:"
                f"{row.get('operation_id')}: backing shape "
                "invalid (manifest signature backing)")
            unbacked += 1
    for approval_id, row in sorted(approvals.items()):
        problems = []
        if row.get("status") not in (
                "pending", "approved", "consumed", "rejected"):
            problems.append("status unknown")
        if not isinstance(row.get("required_approvals"), int) \
                or isinstance(row.get("required_approvals"), bool) \
                or not 1 <= row["required_approvals"] <= 10:
            problems.append("required_approvals invalid")
        if row.get("approval_independence") not in (
                "simulated", "single_operator",
                "quorum_declared", "quorum_os_separated"):
            problems.append("approval_independence unknown")
        created = _parse_dt(row.get("created_at"))
        expires = _parse_dt(row.get("expires_at"))
        if created is None or expires is None or expires <= created:
            problems.append("created_at/expires_at invalid")
        if row.get("status") == "consumed" and _parse_dt(
                row.get("consumed_at")) is None:
            problems.append("consumed without consumed_at")
        if row.get("status") != "consumed" and row.get(
                "consumed_at") is not None:
            problems.append("consumed_at without consumed status")
        approvers = _str_list(row.get("approvers"))
        if approvers is None:
            problems.append("approvers malformed")
        elif row.get("status") in ("approved", "consumed"):
            named = set(approvers) | (
                {str(row["approver"])} if row.get("approver")
                else set())
            if len(named) < int(row.get("required_approvals") or 1):
                problems.append(
                    "approvers fewer than required_approvals")
            if row.get("requested_by") in named:
                problems.append("requester among approvers")
            signers_of = {
                str(a.get("envelope", {}).get("signer_id"))
                for a in artifacts
                if a.get("kind") == "approval"
                and str(a.get("subject_id")) == approval_id
                and isinstance(a.get("envelope"), dict)}
            if signers_of and not named <= signers_of:
                problems.append(
                    "approvers do not match approval artifact "
                    "signers")
            for a in artifacts:
                if a.get("kind") != "approval" or str(
                        a.get("subject_id")) != approval_id:
                    continue
                payload = (a.get("envelope") or {}).get(
                    "payload") or {}
                for field in ("summary", "requested_by",
                              "required_approvals"):
                    if field in payload and payload[field] != \
                            row.get(field):
                        problems.append(
                            f"{field} does not match the "
                            "signed approval envelope")
                if "expires_at" in payload and _parse_dt(
                        payload["expires_at"]) != expires:
                    problems.append(
                        "expires_at does not match the signed "
                        "approval envelope")
        if problems:
            failures.append(
                f"unbacked authority approval row {approval_id}: "
                + "; ".join(sorted(set(problems))))
            unbacked += 1

    # -- 5b. operation manifests + I-USE (directive 7) -----------
    # A manifest is backed only by a signature the kernel
    # cannot mint: the inbox approver's Ed25519 envelope over
    # the manifest digest, or an Ed25519 bootstrap signature
    # over a payload naming this component's manifest digest.
    # Otherwise the kernel could write approval_required:
    # false and walk out of G3 (H3).
    manifests: dict[str, dict[str, Any]] = {}
    manifest_backing: dict[str, str] = {}
    by_component: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in manifest_rows:
        key = (str(row.get("component_id") or ""),
               str(row.get("version") or ""))
        by_component.setdefault(key, []).append(row)
        operation_key = f"{key[0]}:{row.get('operation_id')}"
        if operation_key in manifests:
            failures.append(
                f"duplicate operation_manifest row "
                f"{operation_key}: identity rows are unique")
            unbacked += 1
        manifests[operation_key] = row
    bootstrap_manifests: dict[str, str] = {}
    bootstrap_signers: set[str] = set()
    for doc_row in bootstrap_documents:
        document = doc_row.get("document")
        if not isinstance(document, dict):
            failures.append("bootstrap_document row malformed")
            continue
        payload = document.get("payload") or {}
        expected = digest({"bootstrap_payload": payload})
        for envelope in document.get("signatures") or []:
            if not isinstance(envelope, dict):
                continue
            if envelope.get("algorithm") == "HMAC-SHA256":
                hmac_count += 1
                hmac_named.append(
                    "bootstrap signature by "
                    f"{envelope.get('signer_id')}: HMAC human "
                    "artifact")
                continue
            signer_id = str(envelope.get("signer_id") or "")
            public_key = signers.get(signer_id)
            if public_key is None or envelope.get(
                    "purpose") != "bootstrap":
                failures.append(
                    "bootstrap signature signer/purpose invalid")
                continue
            unsigned = {k: v for k, v in envelope.items()
                        if k != "signature"}
            try:
                verify_sshsig(
                    public_key, namespace="uao-bootstrap",
                    message=canonical_json(unsigned).encode(
                        "utf-8"),
                    armored=str(envelope.get("signature") or ""))
            except SignatureError as exc:
                failures.append(
                    f"bootstrap signature invalid: {exc}")
                continue
            signer = signer_id
            if envelope.get("payload_digest") != expected:
                failures.append(
                    "bootstrap signature payload_digest does "
                    "not match the document payload")
                continue
            bootstrap_signers.add(signer)
            for component_id, manifest_digest in (
                    payload.get("manifests") or {}).items():
                bootstrap_manifests[str(component_id)] = str(
                    manifest_digest)
    _SIDE_EFFECT_MAP = {
        "read_only": "read_only", "reversible_write":
        "reversible_write", "external_write": "external_write",
        "destructive": "destructive", "financial": "financial",
        "compensable": "reversible_write",
    }
    for (component_id, version), rows_for in sorted(
            by_component.items()):
        recomputed = component_manifest_digest(
            component_id, version, rows_for)
        status = "unbacked"
        reason = ("manifest signature absent: no Ed25519 "
                  "inbox approval or bootstrap signature "
                  "covers this component manifest")
        digest_mismatch = any(
            row.get("component_manifest_digest") != recomputed
            for row in rows_for)
        if digest_mismatch:
            reason = ("component_manifest_digest does not "
                      "recompute from the manifest rows "
                      "(manifest signature mismatch)")
        backing = (rows_for[0].get("backing")
                   if rows_for else None) or {}
        if backing.get("kind") == "inbox_approval":
            envelope = backing.get("envelope")
            manifest = backing.get("manifest")
            try:
                _verify_envelope(
                    envelope, purpose="inbox_approve",
                    signers=signers)
                env_payload = envelope.get("payload") or {}
                if env_payload.get("component_id") != component_id \
                        or str(env_payload.get("version")) != version \
                        or env_payload.get("manifest_digest") != \
                        backing.get("manifest_digest"):
                    raise UAOError(
                        "inbox approval envelope binds another "
                        "component/manifest")
                if not isinstance(manifest, dict) or digest(
                        manifest) != backing.get("manifest_digest"):
                    raise UAOError(
                        "inbox manifest digest does not "
                        "recompute (manifest signature mismatch)")
                manifest_ops = {
                    str(op.get("operation_id")): op
                    for op in manifest.get("operations") or []
                    if isinstance(op, dict)}
                for row in rows_for:
                    op = manifest_ops.get(
                        str(row.get("operation_id")))
                    if op is None:
                        raise UAOError(
                            "manifest row operation not in the "
                            "signed inbox manifest")
                    approval = str(op.get("approval") or "none")
                    if bool(row.get("approval_required")) != (
                            approval in ("human_required",
                                         "dual_human_required")) \
                            or bool(row.get("dual_control")) != (
                                approval == "dual_human_required"
                                or str(op.get("side_effect"))
                                in ("destructive", "financial")):
                        raise UAOError(
                            "manifest row approval terms do not "
                            "match the signed inbox manifest "
                            "(manifest signature mismatch)")
                status = ("unbacked" if digest_mismatch
                          else "ed25519")
            except Exception as exc:  # noqa: BLE001
                reason = f"inbox manifest backing invalid: {exc}"
        elif bootstrap_manifests.get(component_id) == recomputed \
                and bootstrap_signers and not digest_mismatch:
            status = "ed25519"
        elif component_id in bootstrap_manifests:
            reason = ("bootstrap manifest digest does not match "
                      "the exported manifest rows (manifest "
                      "signature mismatch)")
        for row in rows_for:
            operation_key = f"{component_id}:{row.get('operation_id')}"
            manifest_backing[operation_key] = status
        if status == "unbacked" and any(
                (event.get("payload") or {}).get("operation")
                in {f"{component_id}:{r.get('operation_id')}"
                    for r in rows_for}
                for event in events
                if event.get("event_type")
                == "tool_call.intent_recorded"
                and isinstance(event.get("payload"), dict)):
            # Only a used manifest's absence is unbacked use;
            # verify_use names it per intent, and the exact
            # backing reason is named here.  Unused embedded
            # components without a signed bootstrap are named
            # in the report, not silently ok.
            failures.append(
                f"unbacked operation_manifest {component_id}: "
                f"{reason}")
            unbacked += 1
    manifest_unbacked_components = sorted(
        component_id
        for (component_id, _version), rows_for in by_component.items()
        if any(manifest_backing.get(
            f"{component_id}:{r.get('operation_id')}") == "unbacked"
            for r in rows_for))
    # Session backing from the chain pass; a session row with
    # no opened event is forged by construction.
    session_backing = {}
    for session_id, row in sessions.items():
        status = session_status.get(session_id, "unbacked")
        opened = [e for e in events
                  if e.get("event_type") in (
                      "actor_session.opened",
                      "actor_session.opened_simulated")
                  and str(e.get("subject")) == session_id]
        if not opened:
            status = "unbacked"
            failures.append(
                f"unbacked actor_session row {session_id}: no "
                "actor_session.opened event in the chain "
                "(forged session)")
            unbacked += 1
        else:
            payload = opened[0].get("payload") or {}
            closed = [e for e in events
                      if e.get("event_type")
                      == "actor_session.closed"
                      and str(e.get("subject")) == session_id]
            for field, expected in (
                    ("actor_id", opened[0].get("actor")),
                    ("grant_id", payload.get("grant_id")),
                    ("context_id", payload.get("context_id")),
                    ("plan_id", payload.get("plan_id") or ""),
                    ("plan_approval_id",
                     payload.get("plan_approval_id") or ""),
                    ("parent_session_id",
                     payload.get("parent_session_id") or ""),
                    ("proof_type", payload.get("proof_type") or ""),
                    ("issued_via", payload.get("issued_via") or ""),
                    ("expires_at", payload.get("expires_at")),
                    ("opened_sequence", opened[0].get("sequence")),
                    ("closed_sequence",
                     closed[0].get("sequence") if closed
                     else None)):
                if str(row.get(field) or "") != str(expected or ""):
                    status = "unbacked"
                    failures.append(
                        f"unbacked actor_session row "
                        f"{session_id}: {field} does not match "
                        "its opened event")
                    unbacked += 1
        session_backing[session_id] = status
    grant_backing_map = {grant_id: grant_backing(grant_id)
                         for grant_id in grants}
    approval_backing_map = {
        approval_id: artifact_backing("approval", approval_id)
        for approval_id in approvals}
    use_failures, use_unbacked, use_stats = verify_use(
        events=events, grants=grants,
        grant_backing=grant_backing_map, sessions=sessions,
        session_backing=session_backing, attempts=attempts,
        approvals=approvals,
        approval_backing=approval_backing_map,
        manifests=manifests, manifest_backing=manifest_backing,
        plans=plans, plan_approvals=valid_approvals)
    failures.extend(use_failures)
    unbacked += use_unbacked

    # -- 6. anchors --------------------------------------------------
    anchor_reports: list[dict[str, Any]] = []
    anchors_ok = True
    for anchor_path in anchor_paths or ():
        try:
            anchor = json.loads(Path(anchor_path).read_text(
                encoding="utf-8"))
        except (OSError, ValueError) as exc:
            anchors_ok = False
            failures.append(f"anchor {anchor_path}: unreadable: {exc}")
            continue
        status, detail = _verify_anchor(
            anchor, signers=signers, events=events,
            allow_hmac=allow_hmac_humans)
        anchor_reports.append({
            "path": str(anchor_path), "status": status,
            "detail": detail,
            "anchor_alg": anchor.get("anchor_alg") or (
                "hmac_local" if isinstance(anchor.get("audit"), dict)
                else anchor.get("algorithm"))})
        if status == "hmac_declared":
            hmac_count += 1
            hmac_named.append(f"anchor {anchor_path}: {detail}")
        elif status != "ok":
            anchors_ok = False
            failures.append(f"anchor {anchor_path}: {detail}")

    hard_ok = chain_ok and unbacked == 0 and not failures \
        and anchors_ok
    ok = hard_ok and hmac_count == 0
    return {
        "ok": ok,
        "ok_with_declared_hmac": bool(
            allow_hmac_humans and hard_ok),
        "chain_events": len(events),
        "chain_ok": chain_ok,
        "backed_ed25519": backed_ed25519,
        "hmac_backed_human_artifacts": hmac_count,
        "hmac_artifacts": hmac_named,
        # Round 7: live HMAC humans are named, not just their
        # artifacts -- a still-HMAC human is a standing fact
        # about this deployment even on an otherwise ok export.
        "hmac_humans": sorted(
            principal_id
            for principal_id, row in principals.items()
            if row.get("kind") in ("human", "user")
            and row.get("key_alg") != "ed25519-sshsig"
            and str(row.get("status") or "active") == "active"),
        "unbacked": unbacked,
        "superseded_hmac_artifacts": superseded_count,
        "superseded_events": superseded_events,
        "probe_backed": probe_backed,
        "checked_human_artifacts": checked,
        "use_chain": use_stats,
        "use_checked_intents": use_checked,
        "manifest_unbacked_components":
            manifest_unbacked_components,
        "anchors": anchor_reports,
        "failures": failures,
        "signers": sorted(signers),
    }


def _check_artifact_linkage(kind: str, subject_id: str,
                            envelope: dict[str, Any], *,
                            principals: dict, grants: dict,
                            contexts: dict, bindings: dict,
                            approvals: dict, cases: dict) -> None:
    """An Ed25519 artifact must bind the act it backs.

    Only fields the envelope actually carries are compared
    (older in-process envelopes may omit optional bindings);
    the subject linkage itself is always checked where the
    payload names it.
    """
    payload = envelope.get("payload") or {}
    if kind == "principal_enrollment":
        if payload.get("principal_id") not in (None, subject_id):
            raise UAOError("enrollment envelope binds another principal")
        principal = principals.get(subject_id)
        if principal is not None:
            for field in ("kind", "key_alg", "public_key"):
                if field in payload and payload[field] not in (
                        None, "", principal.get(field)):
                    raise UAOError(
                        f"enrollment envelope {field} does not "
                        "match the principal row")
            if "roles" in payload and sorted(
                    str(r) for r in payload.get("roles") or ()) != \
                    sorted(str(r) for r in principal.get("roles") or ()):
                raise UAOError(
                    "enrollment envelope roles do not match the "
                    "principal row")
    elif kind == "actor_binding":
        actor_id, _, runtime = subject_id.partition("|")
        if payload.get("actor_id") not in (None, actor_id) or \
                payload.get("bound_runtime_principal") not in (
                    None, runtime):
            raise UAOError("actor_bind envelope binds another binding")
    elif kind == "context_register":
        context = contexts.get(subject_id)
        if context is not None and payload.get("context_digest") \
                not in (None, context.get("context_digest")):
            raise UAOError(
                "context_register envelope digest does not match "
                "the context row")
    elif kind == "grant_issue_root":
        grant = grants.get(subject_id)
        if grant is not None and envelope.get("signer_id") != \
                grant.get("issuer"):
            raise UAOError(
                "grant_issue_root signer is not the grant issuer")
    elif kind == "actor_session":
        for field in ("actor_id", "context_id", "grant_id"):
            if field not in payload:
                raise UAOError(
                    f"actor_session envelope does not bind {field}")
    elif kind in ("approval", "approval_rejection"):
        if payload.get("approval_id") not in (None, subject_id):
            raise UAOError("approval envelope binds another approval")
        approval = approvals.get(subject_id)
        if approval is not None and payload.get("action_digest") \
                not in (None, approval.get("action_digest")):
            raise UAOError(
                "approval envelope action_digest does not match "
                "the approval row")
    elif kind == "plan_approval_revoke":
        if payload.get("plan_approval_id") not in (None, subject_id):
            raise UAOError(
                "plan_approval_revoke envelope binds another "
                "approval document")
    elif kind == "reconciliation":
        if payload.get("case_id") not in (None, subject_id):
            raise UAOError("reconcile envelope binds another case")
        case = cases.get(subject_id)
        if case is not None and payload.get("resolution") and \
                str(case.get("status")) != \
                f"resolved_{payload['resolution']}":
            raise UAOError(
                "reconcile envelope resolution does not match "
                "the case row")
