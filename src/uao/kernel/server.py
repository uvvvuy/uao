"""Kernel process boundary (Q5/R8): signed IPC over a Unix socket.

The server builds its own Kernel and hosted profile system inside
this process (handlers/adapters/secrets loaded kernel-side from the
verified signed bootstrap set and ENABLED components).  No executor
or callable is injected from outside.  Every request is a signed
envelope from an enrolled principal with the kernel_client (or
admin) role; unsigned, unknown, or wrongly-signed requests are
refused.  Messages: execute, approve, reconcile, status, plus the
coordinator messages the orchestrator/service/workers need
(approvals, grants, catalog, inbox, records) -- all signed, all
dispatched inside the kernel.
"""

from __future__ import annotations

import json
import os
import signal
import socketserver
import threading
from pathlib import Path
from typing import Any

from ..errors import IdentityError, ValidationError
from .client import KernelClient, in_process_kernel_requested

_MESSAGES = {
    "execute", "approve", "reject", "reconcile", "status",
    "approval_request", "approvals", "action_digest", "has_attempt",
    "grant_issue_root", "grant_issue_child", "grant_status",
    "audit_append", "catalog", "outcome_record", "human_tasks",
    "records_load", "record_save", "demo_info", "universal_info",
    "inbox_scan", "inbox_stage", "inbox_status", "enroll",
}
_MAX_FRAME = 4_194_304

__all__ = ["KernelServer", "KernelClient", "in_process_kernel_requested",
           "main"]


class KernelServer:
    """Serves an internally-built Kernel behind signed envelopes."""

    def __init__(self, *, socket_path: str | Path,
                 state_path: str | Path | None = None,
                 profile: str = "bare",
                 client_principal_id: str | None = None,
                 client_key_bytes: bytes | None = None) -> None:
        # Composition root is kernel-side (kernel_host); imported here
        # so kernel core modules stay free of outer-layer imports.
        from ..kernel_host import build_hosted_system, enroll_kernel_client
        self.socket_path = Path(socket_path)
        self._close_done = threading.Event()
        self.profile = profile
        self.host = build_hosted_system(state_path, profile=profile)
        self.kernel = self.host.kernel
        if client_principal_id is not None and client_key_bytes is not None:
            enroll_kernel_client(
                self.host, principal_id=client_principal_id,
                key_bytes=client_key_bytes)
        self._server: socketserver.UnixStreamServer | None = None
        self._thread: threading.Thread | None = None

    def handle(self, envelope: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(envelope, dict):
            raise IdentityError("kernel request envelope is malformed")
        payload_peek = envelope.get("payload") or {}
        message = payload_peek.get("message")
        if message not in _MESSAGES:
            raise ValidationError(f"unknown kernel message: {message!r}")
        principal, payload = self.kernel.principals.verify(
            envelope, purpose=f"kernel_{message}")
        if not ({"kernel_client", "admin"} & set(principal.roles)):
            raise IdentityError(
                f"principal {principal.id} lacks the kernel_client role")
        from ..kernel_host import dispatch
        result = dispatch(self.host, principal.id, message, payload)
        return {"ok": True, "result": result}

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
                    envelope = json.loads(raw.decode("utf-8"))
                    reply = outer.handle(envelope)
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
    parser.add_argument("--client-id", default="uao.kernel-client")
    parser.add_argument("--client-key-file", required=False)
    parser.add_argument("--init-admin", help="enroll first admin and exit")
    parser.add_argument("--init-controller")
    parser.add_argument("--init-key-file")
    parser.add_argument("--init-kind", default="human")
    args = parser.parse_args(argv)
    if args.init_admin:
        # First-admin creation is a kernel-side bootstrap act; the CLI
        # client never builds a Kernel in its own process.
        from ..kernel_host import build_hosted_system
        from ..kernel.principals import key_fingerprint
        key_bytes = Path(args.init_key_file).read_bytes().rstrip(b"\r\n")
        host = build_hosted_system(args.state, profile="bare")
        try:
            record = host.kernel.enroll_first_admin(
                args.init_admin, kind=args.init_kind,
                controller=args.init_controller, key_bytes=key_bytes)
            print(json.dumps({
                "valid": True, "admin": record.id,
                "controller": record.controller,
                "key_fingerprint": key_fingerprint(key_bytes)[:24],
                "kernel_key_fingerprint":
                    host.store.kernel_key_fingerprint if host.store else None,
                "kernel_mode": "process",
            }), flush=True)
        finally:
            host.close()
        return 0
    key_path = Path(args.client_key_file)
    if key_path.is_symlink() or (key_path.stat().st_mode & 0o077):
        raise IdentityError("kernel client key file must be 0600, not a symlink")
    server = KernelServer(
        socket_path=args.socket, state_path=args.state,
        profile=args.profile, client_principal_id=args.client_id,
        client_key_bytes=key_path.read_bytes())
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
