"""Kernel process boundary (Q5/R8): signed IPC over a Unix socket.

The server builds its own Kernel and hosted profile system inside
this process (handlers/adapters/secrets loaded kernel-side from the
verified signed bootstrap set and ENABLED components).  No executor
or callable is injected from outside.  Every request is a signed
envelope from an enrolled wrapper principal (runtime:service,
runtime:worker-<id>, runtime:cluster-<node>, cli:<user>, owner,
approver, observer); the kernel dispatch authorises each message
by the signer's RPC role from its MAC-signed registry (T1).
Unsigned, unknown, wrongly-signed, or wrong-role requests are
refused.  External callers cannot append kernel audit events (T5).

T7 (key custody): a non-simulated profile refuses to serve when
the kernel key sits inside the state directory (the default
``<state>.kernel.key`` is refused, A13); the key must live outside
it, ideally owned by a dedicated OS user (``serve-kernel
--run-as``, docs/DEPLOYMENT_KERNEL.md).  On Linux the peer uid
from SO_PEERCRED is compared with the signing principal's
registered ``os_uid`` as a second layer over HMAC; where
SO_PEERCRED is unavailable, status declares it and a principal
with a registered uid is refused rather than pretended-checked.

Round 4: U5 refuses to serve a non-simulated profile whose
launching wrapper key file sits inside the state directory.
U4 ``admin_join`` is the one message an unenrolled principal may
send: the second founder's own ritual, self-signed with the key
being enrolled, accepted only while the founding quorum is
incomplete, with the joiner ``os_uid`` recorded from SO_PEERCRED
here -- never from the payload.  The first founder's uid counts
as proven only when the kernel init process itself ran as the
asserted ``--init-os-uid``.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path
from typing import Any

from ..canonical import strict_json_loads
from ..errors import (
    IdentityError, NoOwnerEnrolled, StorageError, ValidationError)
from ..vault import key_file_bytes
from .client import KernelClient, in_process_kernel_requested

_MESSAGES = {
    "execute", "approve", "reject", "reconcile", "status",
    "approval_request", "approvals", "action_digest", "has_attempt",
    "grant_issue_root", "grant_issue_child", "grant_status",
    "audit_note", "catalog", "outcome_record", "human_tasks",
    "records_load", "record_save", "demo_info", "universal_info",
    "orchestration_load", "plan_save", "task_transition",
    "attempt_result", "actor_session_open", "actor_session_close",
    "inbox_scan", "inbox_stage", "inbox_status", "enroll",
    "principal_revoke", "actor_bind", "actor_binding_revoke",
    "identity_conflict_resolve", "context_register", "admin_join",
    "plan_approval_register", "plan_approval_revoke",
    "identity_rotate", "identity_rotate_attest",
}
_MAX_FRAME = 4_194_304

__all__ = ["KernelServer", "KernelClient", "in_process_kernel_requested",
           "main", "peercred_available", "check_peercred"]


def peercred_available() -> bool:
    """SO_PEERCRED exists on Linux Unix sockets; nowhere else here."""
    return sys.platform.startswith("linux") and hasattr(
        socket, "SO_PEERCRED")


def _peer_uid(connection: socket.socket) -> int | None:
    """Peer process uid via SO_PEERCRED (Linux ucred: pid, uid, gid)."""
    if not peercred_available():
        return None
    try:
        raw = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED,
            struct.calcsize("iII"))
        _pid, uid, _gid = struct.unpack("iII", raw)
        return int(uid)
    except OSError:
        return None


def check_peercred(record: Any, peer_uid: int | None) -> None:
    """T7 second layer: peer uid must equal the registered os_uid.

    No registered uid: the HMAC envelope alone speaks (status
    declares the peercred state).  Registered uid but no peer
    credential available: refuse -- never pretend it was checked.
    """
    registered = getattr(record, "os_uid", None)
    if registered is None:
        return
    if peer_uid is None:
        raise IdentityError(
            f"peercred unavailable: principal {record.id!r} has a "
            f"registered os_uid {registered} but SO_PEERCRED is "
            "not available on this platform/transport; refusing "
            "rather than pretending the uid was checked")
    if peer_uid != registered:
        raise IdentityError(
            f"peercred uid mismatch: principal {record.id!r} is "
            f"registered for os_uid {registered} but the socket "
            f"peer runs as uid {peer_uid} (SO_PEERCRED)")


def assert_kernel_key_outside_state_dir(host: Any) -> None:
    """T7/A13: non-simulated kernel key outside the state directory."""
    store = host._store or getattr(host.kernel, "_store", None)
    if store is None:
        return
    key_file = getattr(store, "kernel_key_file", None)
    if key_file is None:
        return  # explicit key bytes: custody is the operator's act
    state_dir = Path(store.path).expanduser().resolve().parent
    key_path = Path(key_file).expanduser().resolve()
    if key_path.parent == state_dir or state_dir in key_path.parents:
        raise IdentityError(
            f"kernel key {key_path} is inside the state directory "
            f"{state_dir}; on a non-simulated profile the kernel "
            "key must live outside the state directory (the "
            "default <state>.kernel.key is refused). Move the key "
            "file outside the state directory, owned 0600 by the "
            "kernel OS user, and point UAO_KERNEL_KEY_FILE or "
            "--kernel-key-file at it (docs/DEPLOYMENT_KERNEL.md)")


def assert_wrapper_key_outside_state_dir(
        host: Any, principal_id: str | None,
        key_file: str | Path | None) -> None:
    """U5/D9: non-simulated wrapper key outside the state directory.

    The client refuses before spawning; the server refuses again
    so a directly launched kernel (serve-kernel) cannot serve
    with a wrapper key inside the state directory either.
    """
    if not principal_id or key_file is None:
        return
    if not str(principal_id).startswith(("runtime:", "cli:")):
        return
    store = host._store or getattr(host.kernel, "_store", None)
    if store is None:
        return
    state_dir = Path(store.path).expanduser().resolve().parent
    key_path = Path(key_file).expanduser().resolve()
    if key_path.parent == state_dir or state_dir in key_path.parents:
        raise IdentityError(
            f"wrapper key {key_path} for {principal_id!r} is "
            f"inside the state directory {state_dir}; on a "
            "non-simulated profile the wrapper key must live "
            "outside the state directory (UAO_WRAPPER_KEY_DIR or "
            "an explicit key file outside the state directory) "
            "(U5/D9)")


def assert_run_as(run_as: str | None) -> None:
    """serve-kernel --run-as: this process must be that OS user."""
    if not run_as:
        return
    import pwd
    try:
        expected = pwd.getpwnam(run_as).pw_uid
    except KeyError:
        raise IdentityError(
            f"--run-as user {run_as!r} does not exist on this host"
        ) from None
    if os.geteuid() != expected:
        raise IdentityError(
            f"kernel must run as OS user {run_as!r} (uid "
            f"{expected}) but this process runs as euid "
            f"{os.geteuid()}; start it as that user (systemd "
            "User=, sudo -u, or su) so only it can read the "
            "kernel key and state (docs/DEPLOYMENT_KERNEL.md)")


class KernelServer:
    """Serves an internally-built Kernel behind signed envelopes."""

    def __init__(self, *, socket_path: str | Path,
                 state_path: str | Path | None = None,
                 profile: str = "bare",
                 client_principal_id: str | None = None,
                 client_principal_kind: str = "system",
                 client_key_bytes: bytes | None = None,
                 client_key_file: str | Path | None = None,
                 kernel_key_file: str | Path | None = None,
                 run_as: str | None = None,
                 socket_group: str | None = None) -> None:
        # Composition root is kernel-side (kernel_host); imported here
        # so kernel core modules stay free of outer-layer imports.
        from ..kernel_host import build_hosted_system, enroll_wrapper_principal
        assert_run_as(run_as)
        self.socket_path = Path(socket_path)
        self._close_done = threading.Event()
        self.profile = profile
        self.socket_group = socket_group
        self.host = build_hosted_system(
            state_path, profile=profile,
            kernel_key_file=kernel_key_file)
        self.host.peercred_available = peercred_available()
        self.kernel = self.host.kernel
        if (profile in {"bare", "universal-service"}
                and not self.kernel.simulated
                and not self.kernel.principals.has_real_owner()):
            # T6: serving a non-simulated profile with no enrolled
            # owner fails closed.  'uao init' builds bare directly
            # (no server) to create that owner.
            self.host.close()
            raise NoOwnerEnrolled(
                "NoOwnerEnrolled: no enrolled owner on a "
                "non-simulated profile; run 'uao init' with a key "
                "you generated, enroll an approver, and sign "
                "bootstrap with 'uao bootstrap sign --key-file'")
        if profile in {"bare", "universal-service"} \
                and not self.kernel.simulated:
            # T7/A13, after the owner check so a fresh state still
            # reports NoOwnerEnrolled first.
            try:
                assert_kernel_key_outside_state_dir(self.host)
                assert_wrapper_key_outside_state_dir(
                    self.host, client_principal_id, client_key_file)
            except IdentityError:
                self.host.close()
                raise
        client_ssh_public_key_hex: str | None = None
        if client_key_bytes is None and client_key_file is not None:
            # T1/A14: never auto-create a wrapper key; the owner
            # check above runs first so a fresh state reports
            # NoOwnerEnrolled, not a missing wrapper key.
            key_path = Path(client_key_file)
            if not key_path.is_file():
                self.host.close()
                raise IdentityError(
                    f"wrapper principal {client_principal_id!r} key "
                    f"file missing: {key_path}; enroll the wrapper "
                    "with an admin envelope first (no auto-created "
                    "client key on a non-simulated profile)")
            if key_path.is_symlink() or (key_path.stat().st_mode & 0o077):
                self.host.close()
                raise IdentityError(
                    "wrapper key file must be 0600, not a symlink")
            # Q3: a rotated human launches with their SSH key
            # file; the kernel derives only the public key (via
            # OpenSSH) and matches it against the registry --
            # it never reads the private bytes as HMAC material.
            from ..human_signer import is_ssh_key_file, ssh_public_key
            if is_ssh_key_file(key_path):
                try:
                    client_ssh_public_key_hex = ssh_public_key(
                        key_path).hex()
                except IdentityError:
                    self.host.close()
                    raise
            else:
                client_key_bytes = key_file_bytes(
                    key_path.read_bytes())
        if client_principal_id is not None and (
                client_key_bytes is not None
                or client_ssh_public_key_hex is not None):
            # T1: verify the enrolled principal; auto-enrollment
            # is simulated-profile only, inside
            # enroll_wrapper_principal.
            enroll_wrapper_principal(
                self.host, principal_id=client_principal_id,
                principal_kind=client_principal_kind,
                key_bytes=client_key_bytes,
                ssh_public_key_hex=client_ssh_public_key_hex)
        self._server: socketserver.UnixStreamServer | None = None
        self._thread: threading.Thread | None = None

    def handle(self, envelope: dict[str, Any], *,
               peer_uid: int | None = None) -> dict[str, Any]:
        if not isinstance(envelope, dict):
            raise IdentityError("kernel request envelope is malformed")
        payload_peek = envelope.get("payload") or {}
        message = payload_peek.get("message")
        if message not in _MESSAGES:
            raise ValidationError(f"unknown kernel message: {message!r}")
        if message == "admin_join":
            # U4: the joiner is not enrolled yet; the outer
            # envelope is verified against the very key being
            # enrolled (proof of possession), and the joiner
            # os_uid is the SO_PEERCRED peer uid recorded here,
            # never a payload claim.  Dispatch enforces the
            # founding-window conditions.
            payload = self._verify_join_envelope(envelope)
            from ..kernel_host import dispatch
            result = dispatch(
                self.host, str(payload.get("principal_id", "")),
                message, payload, peer_uid=peer_uid)
            return {"ok": True, "result": result}
        principal, payload = self.kernel.principals.verify(
            envelope, purpose=f"kernel_{message}")
        # T7: SO_PEERCRED uid vs the signer's registered os_uid.
        check_peercred(principal, peer_uid)
        # T1: dispatch checks the signer's RPC role for this
        # message against RPC_ROLES; transport alone is no role.
        from ..kernel_host import dispatch
        result = dispatch(self.host, principal.id, message, payload)
        return {"ok": True, "result": result}

    def _verify_join_envelope(
            self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Verify an unenrolled joiner's outer envelope (U4).

        The payload carries ``key_hex`` (the key being enrolled,
        as enrollment messages do); the envelope signature must
        verify under that key and the signer must be the joining
        principal.  Authority to join is decided in dispatch /
        the principal registry (founding window, peercred uid),
        not by this signature alone.
        """
        from ..models import Identity
        from ..vault import IdentityKeyring
        payload_peek = envelope.get("payload") or {}
        principal_id = str(payload_peek.get("principal_id", ""))
        kind = str(payload_peek.get("kind", "human"))
        if envelope.get("signer_id") != principal_id \
                or envelope.get("signer_kind") != kind:
            raise IdentityError(
                "admin join envelope signer must be the joining "
                "founder themselves")
        try:
            key_bytes = bytes.fromhex(
                str(payload_peek.get("key_hex", "")))
        except ValueError:
            raise IdentityError(
                "admin join key_hex is malformed") from None
        if len(key_bytes) < 32:
            raise IdentityError(
                "admin join key must be at least 32 bytes")
        keyring = IdentityKeyring()
        identity = Identity(id=principal_id, kind=kind)
        keyring.load_signing_key(identity, key_bytes)
        return keyring.verify(
            envelope, purpose="kernel_admin_join",
            consume_nonce=False)

    def serve_forever(self, *, block: bool = False) -> None:
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:  # noqa: N802 - socketserver API
                raw = self.rfile.readline(_MAX_FRAME + 1)
                if len(raw) > _MAX_FRAME:
                    self.wfile.write(
                        b'{"ok": false, "error_type": "ValidationError",'
                        b' "error": "frame too large"}\n')
                    return
                try:
                    envelope = strict_json_loads(raw.decode("utf-8"))
                    reply = outer.handle(
                        envelope,
                        peer_uid=_peer_uid(self.connection))
                except Exception as exc:  # fail closed, typed error only
                    reply = {"ok": False,
                             "error_type": type(exc).__name__,
                             "error": f"{type(exc).__name__}: {exc}"}
                self.wfile.write(
                    (json.dumps(reply, default=str) + "\n").encode("utf-8"))

        if self.socket_path.exists():
            self.socket_path.unlink()
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self._server = socketserver.UnixStreamServer(
            str(self.socket_path), Handler)
        if self.socket_group:
            # Deployment: wrappers reach the socket through group
            # membership; the kernel user alone owns key + state.
            import grp
            os.chown(self.socket_path, -1,
                     grp.getgrnam(self.socket_group).gr_gid)
            os.chmod(self.socket_path, 0o660)
        else:
            os.chmod(self.socket_path, 0o600)
        if block:
            try:
                self._server.serve_forever()
            finally:
                self.close()
        else:
            self._thread = threading.Thread(
                target=self._server.serve_forever, daemon=True)
            self._thread.start()

    def close(self) -> None:
        if getattr(self, "_closed", False):
            return
        self._closed = True
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self.socket_path.exists():
            self.socket_path.unlink()
        try:
            self.host.close()
        finally:
            self._close_done.set()


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="uao-kernel")
    parser.add_argument("--state", required=True)
    parser.add_argument("--profile", default="bare")
    parser.add_argument("--socket", required=True)
    parser.add_argument("--client-id", default="cli:local")
    parser.add_argument("--client-kind", default="system")
    parser.add_argument("--client-key-file", required=False)
    parser.add_argument("--kernel-key-file",
                        help="kernel key file outside the state "
                             "directory (T7, non-simulated)")
    parser.add_argument("--run-as",
                        help="OS user this kernel process must run "
                             "as (T7 deployment)")
    parser.add_argument("--socket-group",
                        help="group granted socket access (0660)")
    parser.add_argument("--init-os-uid", type=int,
                        help="registered OS uid for the first admin")
    parser.add_argument("--init-admin", help="enroll first admin and exit")
    parser.add_argument("--init-controller")
    parser.add_argument("--init-key-file")
    parser.add_argument("--init-kind", default="human")
    parser.add_argument("--init-single-operator", action="store_true",
                        help="declare single_operator deployment (T8)")
    parser.add_argument("--init-quorum-k", type=int, default=2)
    parser.add_argument("--init-founding-admin",
                        help="second founding admin id (quorum init)")
    parser.add_argument("--init-founding-controller")
    parser.add_argument("--init-founding-key-file")
    parser.add_argument("--init-founding-kind", default="human")
    args = parser.parse_args(argv)
    # T9/A11: this process is the kernel process; only server
    # startup sets the marker build_hosted_system requires for
    # non-simulated profiles.
    from ..kernel_host import mark_kernel_process
    mark_kernel_process()
    if args.init_admin:
        # First-admin creation is a kernel-side bootstrap act; the CLI
        # client never builds a Kernel in its own process.
        from ..kernel_host import build_hosted_system
        from ..kernel.principals import key_fingerprint
        key_bytes = key_file_bytes(
            Path(args.init_key_file).read_bytes())
        host = build_hosted_system(
            args.state, profile="bare",
            kernel_key_file=args.kernel_key_file)
        try:
            founding = []
            if args.init_founding_admin:
                founding.append({
                    "id": args.init_founding_admin,
                    "kind": args.init_founding_kind,
                    "controller": args.init_founding_controller,
                    "key_bytes": key_file_bytes(Path(
                        args.init_founding_key_file).read_bytes())})
            # U4: the first founder's uid is OS-proven only when
            # this init process itself runs as the asserted uid;
            # any other asserted uid is declared, unproven.
            os_uid_source = (
                "init_process"
                if args.init_os_uid is not None
                and args.init_os_uid == os.getuid() else "")
            record = host.kernel.enroll_first_admin(
                args.init_admin, kind=args.init_kind,
                controller=args.init_controller, key_bytes=key_bytes,
                single_operator=args.init_single_operator,
                quorum_k=args.init_quorum_k,
                founding_admins=founding, os_uid=args.init_os_uid,
                os_uid_source=os_uid_source)
            print(json.dumps({
                "valid": True, "admin": record.id,
                "controller": record.controller,
                "deployment_mode":
                    host.kernel.principals.deployment_mode,
                "quorum_k": host.kernel.principals.quorum_k,
                "approval_independence":
                    host.kernel.principals.approval_independence(),
                "sod_warning_ar":
                    host.kernel.principals.sod_warning_ar(),
                "founding_admins": [item["id"] for item in founding],
                "independent_admins": sum(
                    1 for item in
                    host.kernel.principals.records.values()
                    if host.kernel.principals.is_independent_admin(item)),
                "quorum_ready": (
                    host.kernel.principals.deployment_mode
                    == "single_operator" or sum(
                        1 for item in
                        host.kernel.principals.records.values()
                        if host.kernel.principals.is_independent_admin(
                            item))
                    >= host.kernel.principals.quorum_k),
                "key_fingerprint": key_fingerprint(key_bytes)[:24],
                "kernel_key_fingerprint":
                    host._store.kernel_key_fingerprint if host._store else None,
                "kernel_mode": "process",
            }), flush=True)
        finally:
            host.close()
        return 0
    try:
        server = KernelServer(
            socket_path=args.socket, state_path=args.state,
            profile=args.profile, client_principal_id=args.client_id,
            client_principal_kind=args.client_kind,
            client_key_file=args.client_key_file,
            kernel_key_file=args.kernel_key_file,
            run_as=args.run_as, socket_group=args.socket_group)
    except (NoOwnerEnrolled, IdentityError, StorageError) as exc:
        # Explicit fail-closed startup error, no traceback noise.
        import sys as _sys
        print(json.dumps({
            "valid": False, "error_type": type(exc).__name__,
            "error": str(exc)}), file=_sys.stderr, flush=True)
        return 1
    print(json.dumps({"kernel_ready": True, "profile": args.profile,
                      "kernel_mode": "process"}), flush=True)
    # SIGTERM must flush the audit anchor (store close), or a later
    # tail-truncation would go undetected (M3).
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(
        target=server.close, daemon=True).start())
    # Parent-death watchdog: PR_SET_PDEATHSIG fires on the creating
    # *thread* death (HTTP handler threads launch kernels), so poll
    # the parent pid instead; a kernel must not outlive its launcher
    # (cluster workers may exit via os._exit, skipping atexit).
    _parent_pid = os.getppid()
    def _watch_parent() -> None:
        import time as _time
        while not server._close_done.is_set():
            if os.getppid() != _parent_pid:
                server.close()
                return
            _time.sleep(0.5)
    threading.Thread(target=_watch_parent, daemon=True).start()
    try:
        server.serve_forever(block=True)
    except KeyboardInterrupt:
        server.close()
    # The SIGTERM closer runs on a thread; do not exit (and skip the
    # audit-anchor flush) before it finishes.
    server._close_done.wait(timeout=30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
