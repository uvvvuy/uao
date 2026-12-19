"""External audit verification (round 5, P7/E13).

``uao audit export`` writes audit events plus every plan
approval document row as JSONL.  ``uao audit verify-external``
checks each human artifact in that export against an
allowed-signers file, without the kernel and without the kernel
key: a plan approval row whose envelope is not a valid
Ed25519/SSHSIG signature by an allowed signer over the exact
document digest fails, even if its row MAC was forged with the
kernel key.  Rows are never skipped silently: an approval row
without a verifiable human signature is a failure, not a pass.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canonical import canonical_json, digest
from .errors import UAOError
from .kernel.ed25519_verify import (
    SignatureError, parse_ssh_public_key, verify_sshsig)
from .models import plan_approval_fields, plan_approval_fields_digest


def export_audit(state_path: str, out_path: str) -> dict[str, Any]:
    from .storage import SQLiteStore

    rows: list[dict[str, Any]] = []
    with SQLiteStore(state_path, read_only=True) as store:
        for event in store.load_audit_events():
            rows.append({
                "row": "audit_event",
                "sequence": event.sequence,
                "event_type": event.event_type,
                "actor": event.actor,
                "subject": event.subject,
                "payload": event.payload,
                "event_digest": event.event_digest,
                "previous_digest": event.previous_digest,
            })
        try:
            approvals = store.load_records("plan_approvals")
        except Exception:
            approvals = []
        for record in approvals:
            rows.append({
                "row": "plan_approval",
                "plan_approval_id": record.get("id"),
                "document": record.get("document"),
            })
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True)
                + "\n" for row in rows),
        encoding="utf-8")
    return {"rows": len(rows), "out": str(out)}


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


def verify_external(allowed_signers_path: str,
                    export_path: str) -> dict[str, Any]:
    signers = load_allowed_signers(allowed_signers_path)
    checked = 0
    failures: list[str] = []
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
        if row.get("row") == "plan_approval":
            checked += 1
            try:
                document = row.get("document")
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
                    budget_units=document["budget_units"])
                expected = plan_approval_fields_digest(fields)
                if document.get("plan_approval_digest") != expected:
                    raise UAOError(
                        "plan_approval_digest does not match the "
                        "document fields")
                signer = _verify_envelope(
                    document.get("envelope"),
                    purpose="plan_approve", signers=signers)
                payload = document["envelope"]["payload"]
                if payload.get("plan_approval_digest") != expected:
                    raise UAOError(
                        "signed payload does not bind this document")
                if document.get("owner_id") not in (None, signer):
                    raise UAOError(
                        "document owner does not match signer")
            except Exception as exc:  # noqa: BLE001 - report row
                failures.append(
                    f"line {line_number} plan_approval "
                    f"{row.get('plan_approval_id')}: {exc}")
        elif row.get("row") == "human_envelope":
            checked += 1
            try:
                _verify_envelope(
                    row.get("envelope"),
                    purpose=str(row.get("purpose") or ""),
                    signers=signers)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"line {line_number}: {exc}")
    return {
        "ok": not failures,
        "checked_human_artifacts": checked,
        "failures": failures,
        "signers": sorted(signers),
    }
