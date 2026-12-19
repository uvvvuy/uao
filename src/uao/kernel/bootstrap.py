"""Signed bootstrap for embedded components (Q6/R10).

Embedded (demo/reference) components are activated only from
``src/uao/data/bootstrap.signed.json``: a payload listing component
ids, signed by an enrolled owner *and* a distinct enrolled approver
(different controllers).  The kernel verifies both HMAC signatures
against its own principal registry at startup; an unsigned, forged,
single-signed, or same-controller document is refused.  A
``bootstrap:`` actor-name prefix means nothing anywhere.

Honest limit on first key generation: shipping a production
signature requires the owner's real keys, which are the owner's
decision and do not exist in this repository.  The shipped document
is therefore unsigned.  On a brand-new state with no enrolled
principals, the kernel performs a *labelled simulated local init*:
it enrolls ``bootstrap-owner``/``bootstrap-approver`` with locally
generated keys (distinct controllers), signs the payload in memory,
verifies it through the same code path, and records
``bootstrap.simulated_local_init`` in the audit log.  That proves the
mechanism; it is not owner trust.  Once any real principal is
enrolled, simulated init is no longer available: activation then
requires the document signed by the enrolled owner+approver (see
``uao bootstrap sign``), and unsigned/forged documents are refused.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

from ..canonical import canonical_json, digest
from ..errors import IdentityError, RegistryError
from ..models import Identity, LifecycleState

BOOTSTRAP_PATH = Path(__file__).resolve().parent.parent / "data" / "bootstrap.signed.json"
BOOTSTRAP_OWNER = "bootstrap-owner"
BOOTSTRAP_APPROVER = "bootstrap-approver"
_CHAIN = [
    LifecycleState.DISCOVERED, LifecycleState.QUARANTINED,
    LifecycleState.INSPECTED, LifecycleState.TESTED,
    LifecycleState.APPROVED, LifecycleState.ENABLED,
]


def load_bootstrap_document(path: str | Path | None = None) -> dict[str, Any]:
    doc_path = Path(path) if path is not None else BOOTSTRAP_PATH
    try:
        document = json.loads(doc_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise IdentityError(f"bootstrap document unreadable: {exc}") from None
    if not isinstance(document, dict) or not isinstance(
            document.get("payload"), dict):
        raise IdentityError("bootstrap document is malformed")
    return document


def bootstrap_payload_digest(payload: dict[str, Any]) -> str:
    return digest({"bootstrap_payload": payload})


def sign_bootstrap_payload(payload: dict[str, Any], *, signer_id: str,
                           signer_kind: str, key_bytes: bytes,
                           role: str) -> dict[str, Any]:
    """Produce one bootstrap signature envelope (signing side only)."""
    envelope: dict[str, Any] = {
        "kind": "uao-bootstrap-signature",
        "algorithm": "HMAC-SHA256",
        "signer_id": signer_id,
        "signer_kind": signer_kind,
        "role": role,
        "purpose": "bootstrap",
        "payload_digest": bootstrap_payload_digest(payload),
    }
    envelope["signature"] = hmac.new(
        bytes(key_bytes), canonical_json(envelope).encode("utf-8"),
        hashlib.sha256).hexdigest()
    return envelope


def verify_bootstrap_document(document: dict[str, Any],
                              principals: Any) -> frozenset[str]:
    """Verify owner+approver signatures against the kernel registry.

    Returns the verified component id set.  Raises IdentityError for
    unsigned/forged/single/same-controller documents.
    """
    payload = document.get("payload") or {}
    components = payload.get("components")
    if not isinstance(components, list) or not components or not all(
            isinstance(item, str) and item for item in components):
        raise IdentityError("bootstrap payload lists no components")
    signatures = document.get("signatures")
    if not isinstance(signatures, list) or len(signatures) < 2:
        raise IdentityError(
            "bootstrap document is unsigned: owner+approver signatures "
            "from enrolled principals are required")
    expected_digest = bootstrap_payload_digest(payload)
    by_role: dict[str, Any] = {}
    for envelope in signatures:
        if not isinstance(envelope, dict):
            raise IdentityError("bootstrap signature is malformed")
        role = str(envelope.get("role", ""))
        if role not in {"owner", "approver"} or role in by_role:
            raise IdentityError(f"bootstrap signature role invalid: {role!r}")
        signer_id = str(envelope.get("signer_id", ""))
        record = principals.get(signer_id)
        if record is None or record.status != "active":
            raise IdentityError(
                f"bootstrap signer is not an enrolled principal: {signer_id}")
        if record.kind not in {"human", "user"}:
            raise IdentityError("bootstrap signer must be a human principal")
        if envelope.get("signer_kind") != record.kind:
            raise IdentityError("bootstrap signer kind does not match registry")
        if envelope.get("purpose") != "bootstrap":
            raise IdentityError("bootstrap signature purpose mismatch")
        if envelope.get("payload_digest") != expected_digest:
            raise IdentityError("bootstrap signature does not bind the payload")
        signed = {key: value for key, value in envelope.items()
                  if key != "signature"}
        key_bytes = principals.keyring.export_key_bytes(signer_id)
        expected = hmac.new(
            key_bytes, canonical_json(signed).encode("utf-8"),
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(envelope.get("signature", ""))):
            raise IdentityError("bootstrap signature is forged or invalid")
        by_role[role] = record
    if set(by_role) != {"owner", "approver"}:
        raise IdentityError("bootstrap requires owner and approver signatures")
    owner, approver = by_role["owner"], by_role["approver"]
    if owner.id == approver.id or owner.controller == approver.controller:
        raise IdentityError(
            "bootstrap owner and approver must be distinct principals "
            "under different controllers")
    return frozenset(components)


def ensure_bootstrap(kernel: Any, *,
                     document: dict[str, Any] | None = None,
                     ) -> tuple[frozenset[str], str]:
    """Verify the bootstrap document for this kernel.

    Returns (component_ids, mode) where mode is "signed" (real
    enrolled owner+approver) or "simulated_local_init" (brand-new
    state, locally generated labelled bootstrap principals; see the
    module docstring for the honest limit).
    """
    if document is not None:
        doc = document
    else:
        # Owner-signed document beside the state wins over the shipped
        # unsigned one; UAO_BOOTSTRAP_FILE overrides both.
        candidates = []
        if os.environ.get("UAO_BOOTSTRAP_FILE"):
            candidates.append(Path(os.environ["UAO_BOOTSTRAP_FILE"]))
        store = getattr(kernel, "store", None)
        if store is not None and getattr(store, "path", None) is not None:
            candidates.append(Path(str(store.path) + ".bootstrap.json"))
        doc = load_bootstrap_document(
            next((c for c in candidates if c.exists()), None))
    principals = kernel.principals
    try:
        return verify_bootstrap_document(doc, principals), "signed"
    except IdentityError:
        owner = principals.get(BOOTSTRAP_OWNER)
        approver = principals.get(BOOTSTRAP_APPROVER)
        if (owner is not None and approver is not None
                and owner.controller == "simulated-bootstrap-owner"
                and approver.controller == "simulated-bootstrap-approver"):
            # Reopen of a simulated-local-init state: re-sign with the
            # enrolled simulated keys and verify through the same path.
            payload = doc["payload"]
            signed_doc = {"payload": payload, "signatures": [
                sign_bootstrap_payload(
                    payload, signer_id=BOOTSTRAP_OWNER, signer_kind="human",
                    key_bytes=principals.keyring.export_key_bytes(BOOTSTRAP_OWNER),
                    role="owner"),
                sign_bootstrap_payload(
                    payload, signer_id=BOOTSTRAP_APPROVER, signer_kind="human",
                    key_bytes=principals.keyring.export_key_bytes(BOOTSTRAP_APPROVER),
                    role="approver")]}
            return (verify_bootstrap_document(signed_doc, principals),
                    "simulated_local_init")
        if principals.records:
            raise
    # Brand-new state only: labelled simulated local init.
    owner_key = secrets.token_bytes(32)
    approver_key = secrets.token_bytes(32)
    kernel.enroll_first_admin(
        BOOTSTRAP_OWNER, kind="human",
        controller="simulated-bootstrap-owner", key_bytes=owner_key)
    envelope = _enroll_envelope(owner_key, BOOTSTRAP_APPROVER, approver_key)
    kernel.enroll_principal(
        envelope=envelope, principal_id=BOOTSTRAP_APPROVER, kind="human",
        controller="simulated-bootstrap-approver",
        key_bytes=approver_key, roles=frozenset({"approver"}))
    payload = doc["payload"]
    signed_doc = {
        "payload": payload,
        "signatures": [
            sign_bootstrap_payload(
                payload, signer_id=BOOTSTRAP_OWNER, signer_kind="human",
                key_bytes=owner_key, role="owner"),
            sign_bootstrap_payload(
                payload, signer_id=BOOTSTRAP_APPROVER, signer_kind="human",
                key_bytes=approver_key, role="approver"),
        ],
    }
    components = verify_bootstrap_document(signed_doc, principals)
    kernel.audit.append(
        "bootstrap.simulated_local_init", actor=BOOTSTRAP_OWNER,
        subject="bootstrap",
        payload={
            "components": sorted(components),
            "note": "locally generated bootstrap keys on a brand-new "
                    "state; mechanism proof, not owner trust. Enroll a "
                    "real owner+approver and sign bootstrap.signed.json "
                    "to replace this.",
        })
    return components, "simulated_local_init"


def _enroll_envelope(admin_key: bytes, principal_id: str,
                     key_bytes: bytes) -> dict[str, Any]:
    from ..vault import IdentityKeyring
    from .principals import key_fingerprint
    keyring = IdentityKeyring()
    admin = Identity(id=BOOTSTRAP_OWNER, kind="human")
    keyring.load_signing_key(admin, admin_key)
    return keyring.sign(
        signer=admin, purpose="principal_enroll",
        payload={
            "principal_id": principal_id, "kind": "human",
            "controller": "simulated-bootstrap-approver",
            "key_fingerprint": key_fingerprint(key_bytes),
        })


def activate_components(registry: Any, component_id: str, *, actor: str,
                        version: str | None = None,
                        reason: str = "verified bootstrap activation") -> Any:
    """Walk a non-inbox component through every lifecycle gate.

    The caller must already have established authority (verified
    signed bootstrap, or an explicitly simulated system).  Inbox
    components are refused here: they pass the governed inbox gates.
    """
    component = registry.get(component_id, version)
    if component is None:
        raise RegistryError(f"unknown component: {component_id}")
    if component.manifest:
        raise RegistryError(
            "inbox components may only transition through the governed "
            "inbox gates (inspect/test/approve/enable)")
    if component.state not in _CHAIN:
        raise RegistryError(
            f"cannot activate component from {component.state.value}")
    for target in _CHAIN[_CHAIN.index(component.state) + 1:]:
        registry.transition(
            component_id, target, actor=actor, reason=reason,
            version=component.version)
    return registry.get(component_id, component.version)
