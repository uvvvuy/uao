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
from .kernel.ed25519_verify import (
    SignatureError, parse_ssh_public_key, validate_public_key,
    verify_sshsig)
from .models import plan_approval_fields, plan_approval_fields_digest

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
    "tool_call.intent_recorded": "approval_artifact_when_approval_id_present",
    "reconciliation.resolved": "reconciliation_artifact_or_probe_evidence",
    "tool_call.reconciled": "reconciliation_artifact_or_probe_evidence",
    "principal.enrolled": "principal_enrollment_artifact",
    "principal.enrolled_first_admin": "founding_principal_row",
    "principal.enrolled_simulated_wrapper": "simulated_unbacked",
    "principal.founding_admin_joined": "founding_admin_join_artifact",
    "principal.rotated_to_ed25519": "principal_row_ed25519_public_key",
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
                      "reconciliation_cases"):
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
        if kind == "audit_event":
            events.append(row)
        elif kind == "principal":
            principals[str(row.get("id"))] = row
        elif kind == "plan_approval":
            plan_approvals[str(row.get("plan_approval_id"))] = row
        elif kind == "authority_artifact":
            artifacts.append(row)
        elif kind == "human_envelope":
            # Pre-Q2 row shape: still verified, never a dead
            # branch, and counted as an artifact of its purpose.
            artifacts.append({
                "kind": str(row.get("purpose") or "human_envelope"),
                "subject_id": str(row.get("subject_id") or ""),
                "purpose": row.get("purpose"),
                "envelope": row.get("envelope")})
        elif kind == "grant":
            grants[str(row.get("id"))] = row
        elif kind == "context":
            contexts[str(row.get("id"))] = row
        elif kind == "actor_binding":
            bindings[str(row.get("id"))] = row
        elif kind == "approval":
            approvals[str(row.get("id"))] = row
        elif kind == "reconciliation_case":
            cases[str(row.get("id"))] = row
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
            valid_approvals[approval_id] = row
        except Exception as exc:  # noqa: BLE001 - report row
            failures.append(f"plan_approval {approval_id}: {exc}")

    # -- 3. authority artifacts ------------------------------------
    # (kind, subject_id) -> list of statuses:
    # ed25519 | hmac | superseded | invalid
    artifact_status: dict[tuple[str, str], list[str]] = {}
    superseded_count = 0
    for artifact in artifacts:
        checked += 1
        kind = str(artifact.get("kind") or "")
        subject_id = str(artifact.get("subject_id") or "")
        key = (kind, subject_id)
        if artifact.get("superseded_by_rotation") is True:
            superseded_count += 1
            artifact_status.setdefault(key, []).append("superseded")
            continue
        envelope = artifact.get("envelope")
        if not isinstance(envelope, dict):
            failures.append(
                f"authority artifact {kind} {subject_id}: "
                "no envelope and no superseded marker")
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

    # Grant backing, recursive through parents (child grants
    # carry no envelope of their own; a backed parent backs
    # them, an unbacked parent backs nothing).
    grant_memo: dict[str, str] = {}

    def grant_backing(grant_id: str, seen: frozenset = frozenset()) -> str:
        if grant_id in grant_memo:
            return grant_memo[grant_id]
        if grant_id in seen:
            return "unbacked"
        grant = grants.get(grant_id)
        if grant is None:
            return "unbacked"
        parent = grant.get("parent_grant_id")
        if parent:
            status = grant_backing(str(parent), seen | {grant_id})
        elif artifact_status.get(("grant_issue_root", grant_id)):
            status = artifact_backing("grant_issue_root", grant_id)
        else:
            status = "unbacked"
            for approval_id, row in valid_approvals.items():
                if str(row.get("grant_id")) == grant_id:
                    status = "ed25519"
                    break
        grant_memo[grant_id] = status
        return status

    # -- 4. authority events demand backing ------------------------
    backed_ed25519 = 0
    superseded_events = 0
    probe_backed = 0
    unbacked = 0
    session_status: dict[str, str] = {}

    def record(status: str, event: dict[str, Any],
               reason: str = "") -> str:
        nonlocal backed_ed25519, superseded_events, probe_backed
        nonlocal unbacked
        if status == "ed25519":
            backed_ed25519 += 1
        elif status == "superseded":
            superseded_events += 1
        elif status == "probe":
            probe_backed += 1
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
        elif event_type in ("grant.issued", "grant.wildcard_issued"):
            if issued_via.startswith("plan_approval:"):
                status, reason = plan_backing(issued_via)
                if status != "unbacked" and subject not in grants:
                    status, reason = "unbacked", \
                        f"grant row {subject} not found"
                record(status, event, reason)
            elif subject in grants:
                record(grant_backing(subject), event,
                       "no grant_issue_root artifact or backed "
                       "parent grant")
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
                record(status, event, reason)
            else:
                record(artifact_backing("context_register", subject),
                       event, "no context_register artifact")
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
        elif event_type == "tool_call.intent_recorded":
            approval_id = payload.get("approval_id")
            if not approval_id:
                continue
            approval_id = str(approval_id)
            approval = approvals.get(approval_id)
            if approval is None:
                record("unbacked", event,
                       f"approval row {approval_id} not found")
            elif approval.get("action_digest") != \
                    payload.get("action_digest"):
                record("unbacked", event,
                       f"approval {approval_id} action_digest does "
                       "not match the intent")
            else:
                record(artifact_backing("approval", approval_id),
                       event, f"no approval artifact for {approval_id}")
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
            elif principal.get("key_alg") == "ed25519-sshsig":
                record("superseded", event)
            else:
                hmac_count += 1
                hmac_named.append(
                    f"founding principal {subject}: HMAC human "
                    "artifact (no enrollment envelope)")
                record("hmac", event)
        elif event_type == "principal.founding_admin_joined":
            record(artifact_backing("founding_admin_join", subject),
                   event, "no founding_admin_join artifact")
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
                f"unbacked authority grant row {grant_id}: no "
                "grant_issue_root artifact, plan approval, or "
                "backed parent grant")
    for context_id, row in sorted(contexts.items()):
        if artifact_status.get(("context_register", context_id)):
            continue
        if any(str(r.get("context_id")) == context_id
               for r in valid_approvals.values()):
            continue
        unbacked += 1
        failures.append(
            f"unbacked authority context row {context_id}: no "
            "context_register artifact or plan approval")
    for binding_id in sorted(bindings):
        if not artifact_status.get(("actor_binding", binding_id)):
            unbacked += 1
            failures.append(
                f"unbacked authority actor_binding row {binding_id}: "
                "no actor_binding artifact")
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
    for principal_id, row in sorted(principals.items()):
        founding = bool(row.get("founding_via")) and \
            principal_id in (row.get("enrollment_root") or [])
        if not founding and not artifact_status.get(
                ("principal_enrollment", principal_id)) \
                and not artifact_status.get(
                    ("founding_admin_join", principal_id)):
            unbacked += 1
            failures.append(
                f"unbacked authority principal row {principal_id}: "
                "no principal_enrollment artifact or founding row")
        if row.get("key_alg") == "ed25519-sshsig":
            try:
                validate_public_key(
                    bytes.fromhex(str(row.get("public_key") or "")))
            except (SignatureError, ValueError) as exc:
                failures.append(
                    f"principal {principal_id}: {exc}")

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
        "unbacked": unbacked,
        "superseded_hmac_artifacts": superseded_count,
        "superseded_events": superseded_events,
        "probe_backed": probe_backed,
        "checked_human_artifacts": checked,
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
