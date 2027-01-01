"""KernelClient: the only path from client processes to the kernel (Q5).

The client signs every request envelope with its own enrolled key;
the kernel process verifies against its principal registry and alone
holds handlers, secrets, adapters, and authority tables.  The client
never passes a callable and never imports gateway/security/kernel
core -- enforced by an AST test over every client file.

T1: there is no single "kernel client" principal.  Every wrapper is
its own enrolled principal with an RPC role read from the kernel's
MAC-signed registry: ``runtime:service``, ``runtime:worker-<id>``,
``runtime:cluster-<node>``, ``cli:<user>``, and the simulated
``runtime:demo`` / ``runtime:reference``.  On a non-simulated
profile a missing wrapper key file is never auto-created and the
wrapper is never auto-enrolled: an admin enrolls it first
(``uao principal enroll --id runtime:service --kind system
--roles runtime --key-file <0600 file> --by <admin> --by-key
<admin key file>``).  Simulated profiles keep the labelled
auto-enrollment of their wrapper principal.

Wrapper key custody (round 4, U5): on a non-simulated profile a
wrapper key file never lives inside the state directory.
``principal_key_file`` resolves under ``UAO_WRAPPER_KEY_DIR``
(or an explicit ``wrapper_key_dir`` option); with neither set it
defaults to a ``wrapper-keys`` directory beside the state
directory, never inside it.  ``connect_or_launch_kernel`` (and
the connect/launch paths under it) refuse to start when the
resolved wrapper key file is inside the state directory, naming
the wrapper key and the state directory, before any kernel
process is spawned -- no orphan process, no silent fallback.
Simulated profiles keep their labelled in-state wrapper key.

In-process use (tests/reference) is a separate, explicitly simulated
arrangement (kernel_host.InProcessKernelClient); production entry
points launch or connect to a kernel subprocess unless
UAO_IN_PROCESS_KERNEL=1 is set for development, which prints a
warning and fails release-check.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import warnings
from pathlib import Path
from typing import Any

from ..errors import (
    ApprovalError, AuthorizationError, BudgetExceeded, IdentityError,
    LifecycleError, NoOwnerEnrolled, OrchestrationError, PolicyDenied,
    RegistryError,
    StorageError, UAOError, UnknownOutcomeBlocked, UnknownOutcomeError,
    ValidationError,
)
from ..canonical import digest as _canonical_digest, strict_json_loads
from ..models import (
    Identity, context_pack_fields, context_pack_fields_digest,
    root_grant_fields, root_grant_fields_digest)
from ..human_signer import (
    ED25519_ALG, HMAC_ALG, is_ssh_key_file, registered_key_alg)
from ..human_signer import sign as _human_sign
from ..vault import key_file_bytes

_MAX_FRAME = 4_194_304
# T1: default wrapper principal per profile.  Callers that are a
# distinct wrapper (worker, cluster node, CLI user, owner) pass
# their own principal_id; nobody speaks as a generic kernel client.
PROFILE_PRINCIPALS = {
    "demo": "runtime:demo",
    "universal-reference": "runtime:reference",
    "universal-service": "runtime:service",
    "bare": "cli:local",
}
SIMULATED_PROFILES = frozenset({"demo", "universal-reference"})
_ERROR_TYPES: dict[str, type[Exception]] = {
    cls.__name__: cls for cls in (
        ApprovalError, AuthorizationError, BudgetExceeded, IdentityError,
        LifecycleError, NoOwnerEnrolled, OrchestrationError, PolicyDenied,
        RegistryError,
        StorageError, UnknownOutcomeBlocked, UnknownOutcomeError,
        ValidationError, UAOError)
}


def in_process_kernel_requested() -> bool:
    """UAO_IN_PROCESS_KERNEL=1: development/test only, always warned."""
    if os.environ.get("UAO_IN_PROCESS_KERNEL") == "1":
        warnings.warn(
            "UAO in-process kernel: handlers share the caller process; "
            "this is a development/test mode, not a security boundary, "
            "and release-check refuses it",
            stacklevel=2)
        return True
    return False


class KernelClient:
    """Signed-envelope client for a kernel process over a Unix socket."""

    kernel_mode = "process"
    simulated = False

    def __init__(self, *, socket_path: str | Path, principal_id: str,
                 principal_kind: str = "system",
                 key_bytes: bytes | None = None,
                 ssh_key_file: str | Path | None = None) -> None:
        # Q3: transport signing goes through human_signer like
        # every human envelope.  A wrapper principal signs HMAC
        # with its enrolled key bytes; a human principal
        # registered Ed25519 signs each kernel_<message>
        # envelope SSHSIG with their SSH key file, so a rotated
        # owner/approver can actually speak to the kernel --
        # the kernel holds only their public key and verifies.
        if (key_bytes is None) == (ssh_key_file is None):
            raise IdentityError(
                "kernel client requires exactly one of key_bytes "
                "(HMAC wrapper) or ssh_key_file (Ed25519 human)")
        self.socket_path = str(socket_path)
        self.principal_id = principal_id
        self._identity = Identity(id=principal_id, kind=principal_kind)
        self._key_bytes = bytes(key_bytes) if key_bytes else None
        self._ssh_key_file = (
            str(ssh_key_file) if ssh_key_file else None)

    # -- transport ------------------------------------------------------
    def call(self, message: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self._ssh_key_file is not None:
            envelope = _human_sign(
                f"kernel_{message}",
                {**payload, "message": message},
                signer=self._identity,
                key_file=self._ssh_key_file,
                registered_alg=ED25519_ALG)
        else:
            envelope = _human_sign(
                f"kernel_{message}",
                {**payload, "message": message},
                signer=self._identity, key_bytes=self._key_bytes,
                declared_alg=HMAC_ALG)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(120)
            sock.connect(self.socket_path)
            sock.sendall((json.dumps(envelope) + "\n").encode("utf-8"))
            raw = b""
            while not raw.endswith(b"\n") and len(raw) <= _MAX_FRAME:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
        if len(raw) > _MAX_FRAME:
            raise IdentityError("kernel reply frame too large")
        reply = strict_json_loads(raw.decode("utf-8") or "{}")
        if not reply.get("ok"):
            error_type = str(reply.get("error_type", ""))
            message_text = str(reply.get("error", "kernel refused"))
            exc_type = _ERROR_TYPES.get(error_type, IdentityError)
            raise exc_type(message_text)
        return reply.get("result") or {}

    # -- kernel messages --------------------------------------------------
    def status(self) -> dict[str, Any]:
        return self.call("status", {})

    def execute(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("execute", payload)

    def approve(self, approval_id: str, *, envelope: dict[str, Any] | None = None,
                approver: dict[str, Any] | None = None) -> dict[str, Any]:
        # T9: dispatch tables are exact-field; send only the field
        # actually used.  "approver" exists only in simulated
        # profile tables (A10), so never send it as null.
        payload: dict[str, Any] = {"approval_id": approval_id}
        if envelope is not None:
            payload["envelope"] = envelope
        if approver is not None:
            payload["approver"] = approver
        return self.call("approve", payload)

    def reject(self, approval_id: str, *, envelope: dict[str, Any]) -> dict[str, Any]:
        return self.call("reject", {
            "approval_id": approval_id, "envelope": envelope})

    def reconcile(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("reconcile", {"case_id": case_id, **payload})


def sign_root_grant_envelope(
    *, issuer: Identity, issuer_key_bytes: bytes,
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Owner envelope over the digest of every root-grant field (T4).

    Signing side only: the issuer's own key produces the envelope;
    the kernel verifies it against its registry and recomputes the
    digest from the message fields, so any changed term refuses.
    """
    canonical = root_grant_fields(**fields)
    return _human_sign(
        "grant_issue_root",
        {"grant_fields_digest": root_grant_fields_digest(canonical)},
        signer=issuer, key_bytes=issuer_key_bytes,
        declared_alg=HMAC_ALG)


def sign_actor_bind_envelope(
    *, signer: Identity, signer_key_bytes: bytes,
    actor_id: str, kind: str, bound_runtime_principal: str,
    org_id: str = "", tenant_id: str = "tenant-local",
    deployment_id: str = "deployment-local",
    expires_at: str | None = None,
    human_binding_max_hours: float | None = None,
) -> dict[str, Any]:
    """Owner/self envelope binding an actor to a runtime principal.

    T2/U1: machine actors are bound by the owner; a human/user
    actor only by their own envelope, with a mandatory capped
    ``expires_at`` (``human_binding_max_hours`` is the human's own
    signed adjustment of the 24-hour default cap).
    """
    from .actor_bindings import actor_bind_payload

    return _human_sign(
        "actor_bind",
        actor_bind_payload(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            org_id=org_id, tenant_id=tenant_id,
            deployment_id=deployment_id, expires_at=expires_at,
            human_binding_max_hours=human_binding_max_hours),
        signer=signer, key_bytes=signer_key_bytes,
        declared_alg=HMAC_ALG)


def sign_actor_binding_revoke_envelope(
    *, signer: Identity, signer_key_bytes: bytes,
    actor_id: str, bound_runtime_principal: str,
) -> dict[str, Any]:
    """Revocation envelope (U1: human bindings by the human alone)."""
    from .actor_bindings import actor_binding_revoke_payload

    return _human_sign(
        "actor_binding_revoke",
        actor_binding_revoke_payload(
            actor_id=actor_id,
            bound_runtime_principal=bound_runtime_principal),
        signer=signer, key_bytes=signer_key_bytes,
        declared_alg=HMAC_ALG)


def sign_identity_conflict_resolve_envelope(
    *, signer: Identity, signer_key_bytes: bytes,
    identity_id: str, kind: str,
) -> dict[str, Any]:
    """Owner/human envelope resolving an identity_conflict (U2)."""
    return _human_sign(
        "identity_conflict_resolve",
        {"identity_id": identity_id, "kind": kind},
        signer=signer, key_bytes=signer_key_bytes,
        declared_alg=HMAC_ALG)


def sign_context_register_envelope(
    *, owner: Identity, owner_key_bytes: bytes,
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Owner envelope over the digest of every context field (T3).

    Signing side only: the owner's own key produces the envelope;
    the kernel verifies it against its registry and recomputes the
    digest, so any changed context term refuses.
    """
    canonical = context_pack_fields(
        context_id=str(fields.get("id", "")),
        goal=fields.get("goal", ""),
        allowed_operations=fields.get("allowed_operations", ()),
        allowed_resources=fields.get("allowed_resources", ("*",)),
        policy_profile=str(fields.get("policy_profile", "read_only")),
        risk_level=str(fields.get("risk_level", "low")),
        tenant_id=str(fields.get("tenant_id", "tenant-local")),
        deployment_id=str(fields.get("deployment_id", "deployment-local")),
        version=str(fields.get("version", "1")),
        expires_at=fields.get("expires_at"),
        success_criteria=fields.get("success_criteria", ()))
    return _human_sign(
        "context_register",
        {"context_digest": context_pack_fields_digest(canonical)},
        signer=owner, key_bytes=owner_key_bytes,
        declared_alg=HMAC_ALG)


def _plan_approval_ttl(fields: dict[str, Any]) -> int:
    """Envelope lives as long as the document it signs (P1/P7).

    A plan approval is signed once, outside the machine, and
    carried in later; a 300s envelope would make a 7-day document
    unregistrable after five minutes.  The envelope expiry is the
    document expiry, capped at 31 days, and replay is bounded by
    the document idempotency + nonce consumption.
    """
    from datetime import datetime, timezone

    expires = datetime.fromisoformat(
        str(fields["expires_at"]).replace("Z", "+00:00"))
    seconds = int((expires - datetime.now(timezone.utc)
                   ).total_seconds())
    return max(60, min(seconds, 31 * 24 * 3600))


def sign_plan_approval_envelope(
    *, owner: Identity, owner_key_bytes: bytes,
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Owner envelope over a plan approval document (P1).

    Signing side only, in the owner's own process: the document
    then travels without the key, and the kernel measures every
    act against it.
    """
    from ..models import plan_approval_fields_digest

    return _human_sign(
        "plan_approve",
        {"plan_approval_digest":
         plan_approval_fields_digest(fields)},
        signer=owner, key_bytes=owner_key_bytes,
        declared_alg=HMAC_ALG,
        ttl_seconds=_plan_approval_ttl(fields))


def sign_envelope_sshsig(
    *, signer: Identity, ssh_key_file: str, purpose: str,
    payload: dict[str, Any], ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Human envelope signed by OpenSSH in the human's process (P7).

    Delegates to human_signer (Q3, the one signing layer):
    ``ssh-keygen -Y sign -n uao-<purpose>`` signs the canonical
    unsigned envelope; uao itself contains no Ed25519 signing
    code and never reads the private key bytes.
    """
    return _human_sign(
        purpose, payload, signer=signer, key_file=ssh_key_file,
        declared_alg=ED25519_ALG, ttl_seconds=ttl_seconds)


def sign_plan_approval_envelope_sshsig(
    *, owner: Identity, ssh_key_file: str,
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Plan approval signed Ed25519/SSHSIG (P7 before P1)."""
    from ..models import plan_approval_fields_digest

    return sign_envelope_sshsig(
        signer=owner, ssh_key_file=ssh_key_file,
        purpose="plan_approve",
        ttl_seconds=_plan_approval_ttl(fields),
        payload={"plan_approval_digest":
                 plan_approval_fields_digest(fields)})


def actor_session_fields(
    *, actor_id: str, bound_runtime_principal: str,
    context_id: str, grant_id: str,
) -> dict[str, Any]:
    """The five U6 session fields; the binding digest binds four."""
    return {
        "actor_id": actor_id,
        "bound_runtime_principal": bound_runtime_principal,
        "context_id": context_id,
        "grant_id": grant_id,
        "session_binding_digest": _canonical_digest({
            "actor_id": actor_id,
            "bound_runtime_principal": bound_runtime_principal,
            "context_id": context_id,
            "grant_id": grant_id})}


def sign_actor_session_envelope(
    *, signer: Identity, signer_key_bytes: bytes,
    actor_id: str, bound_runtime_principal: str,
    context_id: str, grant_id: str,
) -> dict[str, Any]:
    """Proof envelope opening an actor session (U6).

    Signing side only: for a human actor the signer is that human;
    for a machine actor the signer is the human owner proving the
    plan.  The runtime wrapper transports this envelope and cannot
    produce it from its own key.
    """
    return _human_sign(
        "actor_session_open",
        actor_session_fields(
            actor_id=actor_id,
            bound_runtime_principal=bound_runtime_principal,
            context_id=context_id, grant_id=grant_id),
        signer=signer, key_bytes=signer_key_bytes,
        declared_alg=HMAC_ALG)


def actor_session_mac(session_key_hex: str,
                      payload: dict[str, Any]) -> str:
    """Request MAC: HMAC-SHA256 hex over digest(payload w/o mac)."""
    import hashlib
    import hmac as _hmac

    body = {name: value for name, value in payload.items()
            if name not in {"session_mac", "message"}}
    return _hmac.new(
        bytes.fromhex(session_key_hex),
        _canonical_digest(body).encode("utf-8"),
        hashlib.sha256).hexdigest()


def with_actor_session(payload: dict[str, Any],
                       session: dict[str, Any]) -> dict[str, Any]:
    """Copy of payload carrying session_id + session_mac (U6)."""
    signed = {**payload, "session_id": session["session_id"]}
    signed["session_mac"] = actor_session_mac(
        str(session["session_key"]), signed)
    return signed


def open_actor_session(
    client: Any, *, actor_id: str, bound_runtime_principal: str,
    context_id: str, grant_id: str,
    signer: Identity | None = None,
    signer_key_bytes: bytes | None = None,
    simulated: bool = False,
    parent_session: dict[str, Any] | None = None,
    plan_approval_id: str | None = None,
) -> dict[str, Any]:
    """Open an actor session through a runtime client (U6/P2).

    Exactly one proof: a signer envelope (human self / owner), a
    parent session narrowed to a descendant grant, a registered
    plan approval document (plan_approval_id; no owner key in
    this process), or -- only on a simulated kernel, labelled --
    simulated=True.
    """
    fields = actor_session_fields(
        actor_id=actor_id,
        bound_runtime_principal=bound_runtime_principal,
        context_id=context_id, grant_id=grant_id)
    if plan_approval_id:
        return client.call("actor_session_open", {
            **fields, "plan_approval_id": plan_approval_id})
    if simulated:
        return client.call("actor_session_open", {
            **fields, "simulated_proof": True})
    if parent_session is not None:
        derivation = {
            **fields,
            "parent_session_id": parent_session["session_id"]}
        return client.call("actor_session_open", {
            **derivation,
            "parent_session_mac": actor_session_mac(
                str(parent_session["session_key"]), derivation)})
    if signer is None or signer_key_bytes is None:
        raise IdentityError(
            "actor session requires an envelope proof signer "
            "(the human themselves or the human owner)")
    envelope = sign_actor_session_envelope(
        signer=signer, signer_key_bytes=signer_key_bytes,
        actor_id=actor_id,
        bound_runtime_principal=bound_runtime_principal,
        context_id=context_id, grant_id=grant_id)
    return client.call("actor_session_open", {
        **fields, "envelope": envelope})


def close_actor_session(client: Any,
                        session: dict[str, Any]) -> dict[str, Any]:
    """Explicitly close a session by its key (U6)."""
    return client.call("actor_session_close", with_actor_session(
        {"session_id": session["session_id"]}, session))


class KernelOrchestrationStore:
    """Kernel-owned plan/task state through signed messages (U3).

    The client never writes orchestration rows: plans go through
    ``plan_save``, task states through ``task_transition`` (the
    kernel validates attempt evidence before a succeeded state
    exists), and resume loads MAC-verified records through
    ``orchestration_load``.  Raw ``records_load``/``record_save``
    do not exist on non-simulated profiles.
    """

    kernel_owned = True

    def __init__(self, client: KernelClient) -> None:
        self.client = client

    def load_orchestration(self) -> tuple[list[dict[str, Any]],
                                          list[dict[str, Any]]]:
        payload = self.client.call("orchestration_load", {})
        return list(payload.get("plans", [])), list(payload.get("tasks", []))

    def save_plan(self, record: dict[str, Any]) -> dict[str, Any]:
        return self.client.call("plan_save", {"record": record})["plan"]

    def save_task_transition(
            self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.client.call("task_transition", payload)["task"]


# Backwards-compatible name; the interface is the kernel-owned one
# above (raw record load/save is gone on non-simulated profiles).
KernelRecordStore = KernelOrchestrationStore


def principal_key_file(state_path: str | Path, principal_id: str, *,
                       wrapper_key_dir: str | Path | None = None,
                       simulated: bool = False) -> Path:
    """Default 0600 key file for one wrapper principal (T1/U5).

    Resolution order: explicit ``wrapper_key_dir`` option, then
    ``UAO_WRAPPER_KEY_DIR``, then -- non-simulated -- a
    ``wrapper-keys`` directory beside (never inside) the state
    directory.  Simulated profiles keep the labelled legacy
    ``<state>.<principal>.key`` beside the state file.  The file
    name carries the state directory/stem so several states can
    share one wrapper key directory without colliding.
    """
    slug = "".join(
        ch if ch.isalnum() or ch in "._-" else "-"
        for ch in principal_id)
    state = Path(state_path).expanduser()
    key_dir = wrapper_key_dir or os.environ.get("UAO_WRAPPER_KEY_DIR")
    if key_dir:
        return Path(key_dir).expanduser() / (
            f"{state.parent.name}-{state.stem}.{slug}.key")
    if simulated:
        return Path(str(state_path) + f".{slug}.key")
    return state.parent.parent / "wrapper-keys" / (
        f"{state.parent.name}-{state.stem}.{slug}.key")


def _is_wrapper_principal(principal_id: str) -> bool:
    return str(principal_id).startswith(("runtime:", "cli:"))


def assert_wrapper_key_outside_state_dir(
        state_path: str | Path, principal_id: str,
        key_path: str | Path, *, simulated: bool = False) -> None:
    """U5/D9: refuse a wrapper key inside the state directory.

    Checked before connecting or spawning, so a refused start
    leaves no orphan kernel process.  Human principals' own key
    files are theirs to place; only wrapper (runtime:*/cli:*)
    keys are guarded here.
    """
    if simulated or not _is_wrapper_principal(principal_id):
        return
    state_dir = Path(state_path).expanduser().resolve().parent
    resolved = Path(key_path).expanduser().resolve()
    if resolved.parent == state_dir or state_dir in resolved.parents:
        raise IdentityError(
            f"wrapper key {resolved} for {principal_id!r} is "
            f"inside the state directory {state_dir}; on a "
            "non-simulated profile the wrapper key must live "
            "outside the state directory (set UAO_WRAPPER_KEY_DIR "
            "or pass an explicit key file outside the state "
            "directory, 0600) (U5/D9)")


def _enroll_instructions(principal_id: str, key_path: Path) -> str:
    return (
        f"wrapper principal {principal_id!r} has no enrolled key file "
        f"at {key_path}; enroll it first with an admin envelope: "
        f"'uao principal enroll --id {principal_id} --kind system "
        f"--controller <controller> --roles runtime "
        f"--key-file {key_path} --by <admin> --by-key <admin key "
        "file>' (generate the key file yourself, 0600, >=32 bytes). "
        "No client key is auto-created and no wrapper is "
        "auto-enrolled on a non-simulated profile")


def _load_client_key(
    state_path: str | Path, principal_id: str, *,
    key_file: str | Path | None = None, simulated: bool = False,
    wrapper_key_dir: str | Path | None = None,
) -> tuple[bytes, Path]:
    """Load a wrapper key; create it only on simulated profiles (T1/A14)."""
    key_path = Path(key_file) if key_file is not None else \
        principal_key_file(state_path, principal_id,
                           wrapper_key_dir=wrapper_key_dir,
                           simulated=simulated)
    assert_wrapper_key_outside_state_dir(
        state_path, principal_id, key_path, simulated=simulated)
    if key_path.exists():
        if key_path.is_symlink():
            raise IdentityError(
                f"refusing symlinked wrapper key file: {key_path}")
        if key_path.stat().st_mode & 0o077:
            raise IdentityError(
                f"wrapper key file {key_path} must have 0600 permissions")
        key = key_file_bytes(key_path.read_bytes())
        if len(key) < 32:
            raise IdentityError(
                f"wrapper key file {key_path} must contain >= 32 bytes")
        return key, key_path
    if not simulated:
        raise IdentityError(_enroll_instructions(principal_id, key_path))
    # Simulated profile only (demo/reference, labelled): the wrapper
    # key is generated locally and the kernel auto-enrolls the
    # wrapper principal as a simulated principal.
    key_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        key = os.urandom(32)
        os.write(fd, key)
    finally:
        os.close(fd)
    return key, key_path



def _resolve_client_signing(
    state_path: str | Path, principal_id: str, *,
    key_file: str | Path | None = None,
    key_bytes: bytes | None = None, simulated: bool = False,
    wrapper_key_dir: str | Path | None = None,
) -> tuple[bytes | None, str | None, Path]:
    """Transport backend from the registered key_alg (Q3).

    Returns (hmac_key_bytes, ssh_key_file, key_path), exactly
    one of the first two set.  A human registered
    ed25519-sshsig speaks SSHSIG with their SSH key file; an
    HMAC principal speaks HMAC.  A key file that does not
    match the registered algorithm refuses explicitly --
    the backend is never silently chosen from the file type
    when a registry record exists.  With no record (fresh or
    simulated state) the file type is the only signal and the
    kernel remains the authority that refuses an unenrolled
    signer.
    """
    key_path = Path(key_file) if key_file is not None else \
        principal_key_file(state_path, principal_id,
                           wrapper_key_dir=wrapper_key_dir,
                           simulated=simulated)
    assert_wrapper_key_outside_state_dir(
        state_path, principal_id, key_path, simulated=simulated)
    registered = None if simulated else registered_key_alg(
        state_path, principal_id)
    if key_bytes is not None:
        if registered == ED25519_ALG:
            raise IdentityError(
                f"key material mismatch: principal "
                f"{principal_id!r} is registered {ED25519_ALG} "
                "but raw HMAC key bytes were supplied; pass the "
                "human's SSH key file instead")
        return bytes(key_bytes), None, key_path
    if registered == ED25519_ALG:
        if not key_path.exists():
            raise IdentityError(
                f"principal {principal_id!r} is registered "
                f"{ED25519_ALG} but SSH key file {key_path} does "
                "not exist; pass --key-file <ssh private key>")
        if key_path.is_symlink() or \
                (key_path.stat().st_mode & 0o077):
            raise IdentityError(
                f"SSH key file {key_path} must be 0600, "
                "not a symlink")
        if not is_ssh_key_file(key_path):
            raise IdentityError(
                f"key file type mismatch: principal "
                f"{principal_id!r} is registered {ED25519_ALG} "
                f"but key file {key_path} is a raw HMAC key; "
                "the signing backend comes from the registered "
                "key_alg, not the file type")
        return None, str(key_path), key_path
    if registered == HMAC_ALG and key_path.exists() \
            and is_ssh_key_file(key_path):
        raise IdentityError(
            f"key file type mismatch: principal "
            f"{principal_id!r} is registered {HMAC_ALG} but "
            f"key file {key_path} is an SSH private key; the "
            "signing backend comes from the registered "
            "key_alg, not the file type -- rotate first "
            "(uao identity rotate) or pass the HMAC key file")
    if registered is None and not simulated \
            and key_path.exists() and is_ssh_key_file(key_path):
        # Unenrolled signer with an SSH key: speak SSHSIG and
        # let the kernel refuse the unknown principal by name.
        return None, str(key_path), key_path
    loaded, key_path = _load_client_key(
        state_path, principal_id, key_file=key_file,
        simulated=simulated, wrapper_key_dir=wrapper_key_dir)
    return loaded, None, key_path


class KernelProcess:
    """A launched kernel subprocess (owned) or a connection to one."""

    def __init__(self, client: KernelClient,
                 process: subprocess.Popen | None = None,
                 socket_path: str = "") -> None:
        self.client = client
        self.process = process
        self.socket_path = socket_path or client.socket_path
        self.kernel_mode = "process"

    def close(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
            if self.process.stdout is not None:
                self.process.stdout.close()
            self.process = None

    def __enter__(self) -> "KernelProcess":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def kernel_socket_path(state_path: str | Path) -> Path:
    return Path(str(state_path) + ".kernel.sock")


def connect_kernel(
    state_path: str | Path, *, principal_id: str | None = None,
    principal_kind: str = "system",
    key_file: str | Path | None = None,
    key_bytes: bytes | None = None,
    simulated: bool = False,
    wrapper_key_dir: str | Path | None = None,
) -> KernelClient | None:
    """Connect to an already-running kernel for this state, if any.

    A missing wrapper key file on a non-simulated profile raises
    with enrollment instructions instead of auto-creating one
    (T1/A14); ``None`` means only "no kernel socket is live".
    """
    principal_id = principal_id or "cli:local"
    # U5: refuse before touching the socket when the wrapper key
    # would be read from inside the state directory.
    assert_wrapper_key_outside_state_dir(
        state_path, principal_id,
        Path(key_file) if key_file is not None else principal_key_file(
            state_path, principal_id,
            wrapper_key_dir=wrapper_key_dir, simulated=simulated),
        simulated=simulated)
    socket_path = kernel_socket_path(state_path)
    if not socket_path.exists():
        return None
    resolved_bytes, ssh_key_file, _path = _resolve_client_signing(
        state_path, principal_id, key_file=key_file,
        key_bytes=key_bytes, simulated=simulated,
        wrapper_key_dir=wrapper_key_dir)
    client = KernelClient(
        socket_path=socket_path, principal_id=principal_id,
        principal_kind=principal_kind, key_bytes=resolved_bytes,
        ssh_key_file=ssh_key_file)
    try:
        client.status()
    except IdentityError as exc:
        if "peercred" in str(exc):
            raise
        return None
    except Exception:
        return None
    return client


def launch_kernel(
    state_path: str | Path, *, profile: str,
    timeout_seconds: float = 60.0,
    principal_id: str | None = None,
    principal_kind: str = "system",
    key_file: str | Path | None = None,
    key_bytes: bytes | None = None,
    kernel_key_file: str | Path | None = None,
    wrapper_key_dir: str | Path | None = None,
) -> KernelProcess:
    """Launch a kernel subprocess for ``profile`` and wait until ready.

    The launching wrapper speaks as its own enrolled principal
    (T1); on a non-simulated profile its key file must already
    exist and the principal must already be enrolled by an admin.
    """
    state = Path(state_path).expanduser()
    state.parent.mkdir(parents=True, exist_ok=True)
    socket_path = kernel_socket_path(state)
    principal_id = principal_id or PROFILE_PRINCIPALS.get(
        profile, "cli:local")
    simulated = profile in SIMULATED_PROFILES
    key_path = Path(key_file) if key_file is not None else \
        principal_key_file(state, principal_id,
                           wrapper_key_dir=wrapper_key_dir,
                           simulated=simulated)
    # U5/D9: refuse before spawning; a refused start leaves no
    # orphan kernel process behind.
    assert_wrapper_key_outside_state_dir(
        state, principal_id, key_path, simulated=simulated)
    resolved_bytes: bytes | None = None
    ssh_key_file: str | None = None
    resolved = False
    if simulated or key_bytes is not None or key_path.exists():
        # Resolve the transport backend from the registered
        # key_alg before spawning (Q3): a mismatch refuses
        # here, with no orphan kernel.  A missing key file on
        # a fresh state defers to the kernel below so its
        # NoOwnerEnrolled / enroll instructions surface first.
        resolved_bytes, ssh_key_file, key_path = \
            _resolve_client_signing(
                state, principal_id, key_file=key_file,
                key_bytes=key_bytes, simulated=simulated,
                wrapper_key_dir=wrapper_key_dir)
        resolved = True
    env = dict(os.environ)
    env.pop("UAO_IN_PROCESS_KERNEL", None)
    if kernel_key_file is not None:
        # T7: explicit kernel key custody outside the state dir.
        env["UAO_KERNEL_KEY_FILE"] = str(kernel_key_file)
    src = Path(__file__).resolve().parents[2]
    env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    process = subprocess.Popen(
        [sys.executable, "-m", "uao.kernel.server",
         "--state", str(state), "--profile", profile,
         "--socket", str(socket_path),
         "--client-id", principal_id,
         "--client-kind", principal_kind,
         "--client-key-file", str(key_path)]
        + (["--kernel-key-file", str(kernel_key_file)]
           if kernel_key_file is not None else []),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
        text=True)
    if not resolved:
        # Load after spawn: a fresh state must report the kernel's
        # NoOwnerEnrolled, and a missing wrapper key the kernel's
        # enroll instructions -- whichever the kernel hits first.
        try:
            resolved_bytes, ssh_key_file, key_path = \
                _resolve_client_signing(
                    state, principal_id, key_file=key_file,
                    key_bytes=key_bytes, simulated=simulated,
                    wrapper_key_dir=wrapper_key_dir)
        except IdentityError:
            try:
                output, _ = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                raise
            raise IdentityError(
                f"kernel process exited ({process.returncode}): "
                f"{(output or '')[-2000:]}") from None
    client = KernelClient(
        socket_path=socket_path, principal_id=principal_id,
        principal_kind=principal_kind, key_bytes=resolved_bytes,
        ssh_key_file=ssh_key_file)
    deadline = time.time() + timeout_seconds
    last_error: Exception | None = None
    while time.time() < deadline:
        if process.poll() is not None:
            output = ""
            if process.stdout is not None:
                output = process.stdout.read() or ""
            raise IdentityError(
                f"kernel process exited ({process.returncode}): "
                f"{output[-2000:]}")
        try:
            status = client.status()
            if status.get("profile") == profile:
                return KernelProcess(client, process, str(socket_path))
            last_error = IdentityError(
                f"kernel profile mismatch: {status.get('profile')!r}")
        except UAOError as exc:
            # A typed refusal from the live kernel (peercred uid
            # mismatch, unknown field, role denied) will not heal
            # by waiting; surface it now instead of timing out.
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
            if process.stdout is not None:
                process.stdout.close()
            raise IdentityError(
                f"kernel refused the launching principal: {exc}"
            ) from exc
        except Exception as exc:  # not ready yet (socket absent)
            last_error = exc
        time.sleep(0.05)
    process.terminate()
    raise IdentityError(f"kernel process did not become ready: {last_error}")


def connect_or_launch_kernel(
    state_path: str | Path, *, profile: str,
    principal_id: str | None = None,
    principal_kind: str = "system",
    key_file: str | Path | None = None,
    key_bytes: bytes | None = None,
    kernel_key_file: str | Path | None = None,
    wrapper_key_dir: str | Path | None = None,
) -> KernelProcess:
    principal_id = principal_id or PROFILE_PRINCIPALS.get(
        profile, "cli:local")
    # U5/D9 first, before connect or launch: a wrapper key inside
    # the state directory refuses startup naming both, and no
    # kernel process is spawned.
    assert_wrapper_key_outside_state_dir(
        state_path, principal_id,
        Path(key_file) if key_file is not None else principal_key_file(
            state_path, principal_id,
            wrapper_key_dir=wrapper_key_dir,
            simulated=profile in SIMULATED_PROFILES),
        simulated=profile in SIMULATED_PROFILES)
    existing = connect_kernel(
        state_path, principal_id=principal_id,
        principal_kind=principal_kind, key_file=key_file,
        key_bytes=key_bytes, simulated=profile in SIMULATED_PROFILES,
        wrapper_key_dir=wrapper_key_dir)
    if existing is not None:
        status = existing.status()
        if status.get("profile") == profile:
            return KernelProcess(existing, None, existing.socket_path)
        raise IdentityError(
            f"a kernel with profile {status.get('profile')!r} already "
            f"owns this state; refusing to start {profile!r} beside it")
    return launch_kernel(
        state_path, profile=profile, principal_id=principal_id,
        principal_kind=principal_kind, key_file=key_file,
        key_bytes=key_bytes, kernel_key_file=kernel_key_file,
        wrapper_key_dir=wrapper_key_dir)
