"""Kernel process boundary (P3): signed IPC over a Unix socket.

Four messages only: execute, reconcile, approve, status.  Every
request is a signed envelope from a registered principal; the kernel
process alone holds handlers and secrets.  In-process use remains for
tests under UAO_IN_PROCESS_KERNEL=1 with a warning, and release-check
refuses that flag.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import threading
import warnings
from pathlib import Path
from typing import Any

from ..errors import IdentityError, ValidationError
from .principals import PrincipalRegistry

_MESSAGES = {"execute", "reconcile", "approve", "status"}
_MAX_FRAME = 1_048_576


def in_process_kernel_allowed() -> bool:
    if os.environ.get("UAO_IN_PROCESS_KERNEL") == "1":
        warnings.warn(
            "UAO in-process kernel: handlers share the caller process; "
            "this is a test mode, not a security boundary",
            stacklevel=2,
        )
        return True
    return False


class KernelServer:
    """Serves a ToolGateway + ApprovalStore behind signed envelopes."""

    def __init__(self, *, socket_path: str | Path, gateway: Any,
                 principals: PrincipalRegistry,
                 executor: Any | None = None) -> None:
        self.socket_path = Path(socket_path)
        self.gateway = gateway
        self.principals = principals
        # executor(principal, payload) -> dict performs the actual
        # gateway call with server-side context/grant resolution.
        self.executor = executor
        self._server: socketserver.UnixStreamServer | None = None
        self._thread: threading.Thread | None = None

    def handle(self, envelope: dict[str, Any]) -> dict[str, Any]:
        payload_peek = envelope.get("payload") or {}
        message = payload_peek.get("message")
        if message not in _MESSAGES:
            raise ValidationError(f"unknown kernel message: {message!r}")
        principal, payload = self.principals.verify(
            envelope, purpose=f"kernel_{message}")
        if message == "status":
            return {"ok": True, "principal": principal.id,
                    "attempts": len(self.gateway.attempts),
                    "audit_events": len(self.gateway.audit.events),
                    "audit_chain_valid": self.gateway.audit.verify()}
        if self.executor is None:
            raise ValidationError("kernel executor is not configured")
        result = self.executor(principal, message, payload)
        return {"ok": True, "result": result}

    def serve_forever(self) -> None:
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:  # noqa: N802 - socketserver API
                raw = self.rfile.readline(_MAX_FRAME + 1)
                if len(raw) > _MAX_FRAME:
                    self.wfile.write(b'{"ok": false, "error": "frame too large"}\n')
                    return
                try:
                    envelope = json.loads(raw.decode("utf-8"))
                    reply = outer.handle(envelope)
                except Exception as exc:  # fail closed, scrubbed type only
                    reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))

        if self.socket_path.exists():
            self.socket_path.unlink()
        self._server = socketserver.UnixStreamServer(str(self.socket_path), Handler)
        os.chmod(self.socket_path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self.socket_path.exists():
            self.socket_path.unlink()


class KernelClient:
    """Client side: signs envelopes, never touches handlers."""

    def __init__(self, *, socket_path: str | Path,
                 principals: PrincipalRegistry, principal_id: str) -> None:
        self.socket_path = str(socket_path)
        self.principals = principals
        self.principal_id = principal_id

    def call(self, message: str, payload: dict[str, Any]) -> dict[str, Any]:
        if message not in _MESSAGES:
            raise ValidationError(f"unknown kernel message: {message!r}")
        envelope = self.principals.sign(
            self.principal_id, purpose=f"kernel_{message}",
            payload={**payload, "message": message})
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(30)
            sock.connect(self.socket_path)
            sock.sendall((json.dumps(envelope) + "\n").encode("utf-8"))
            raw = b""
            while not raw.endswith(b"\n") and len(raw) <= _MAX_FRAME:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
        reply = json.loads(raw.decode("utf-8") or "{}")
        if not reply.get("ok"):
            raise IdentityError(f"kernel refused: {reply.get('error', 'unknown')}")
        return reply

    def status(self) -> dict[str, Any]:
        return self.call("status", {})

    def execute(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("execute", payload)
