"""KernelClient: the only path from client processes to the kernel (Q5).

The client signs every request envelope with its own enrolled key;
the kernel process verifies against its principal registry and alone
holds handlers, secrets, adapters, and authority tables.  The client
never passes a callable and never imports gateway/security/kernel
core -- enforced by an AST test over every client file.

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
    LifecycleError, OrchestrationError, PolicyDenied, RegistryError,
    StorageError, UAOError, UnknownOutcomeBlocked, UnknownOutcomeError,
    ValidationError,
)
from ..models import Identity
from ..vault import IdentityKeyring

_MAX_FRAME = 4_194_304
CLIENT_PRINCIPAL_ID = "uao.kernel-client"
_ERROR_TYPES: dict[str, type[Exception]] = {
    cls.__name__: cls for cls in (
        ApprovalError, AuthorizationError, BudgetExceeded, IdentityError,
        LifecycleError, OrchestrationError, PolicyDenied, RegistryError,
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

    def __init__(self, *, socket_path: str | Path, principal_id: str,
                 principal_kind: str = "system",
                 key_bytes: bytes) -> None:
        self.socket_path = str(socket_path)
        self.principal_id = principal_id
        self._identity = Identity(id=principal_id, kind=principal_kind)
        self._keyring = IdentityKeyring()
        self._keyring.load_signing_key(self._identity, key_bytes)

    # -- transport ------------------------------------------------------
    def call(self, message: str, payload: dict[str, Any]) -> dict[str, Any]:
        envelope = self._keyring.sign(
            signer=self._identity, purpose=f"kernel_{message}",
            payload={**payload, "message": message})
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
        reply = json.loads(raw.decode("utf-8") or "{}")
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
        return self.call("approve", {
            "approval_id": approval_id, "envelope": envelope,
            "approver": approver})

    def reject(self, approval_id: str, *, envelope: dict[str, Any]) -> dict[str, Any]:
        return self.call("reject", {
            "approval_id": approval_id, "envelope": envelope})

    def reconcile(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("reconcile", {"case_id": case_id, **payload})


class KernelRecordStore:
    """Plan/task record persistence through the kernel (signed client).

    The kernel DB holds orchestration records; the client process
    never opens the state file directly while a kernel owns it.
    """

    def __init__(self, client: KernelClient) -> None:
        self.client = client

    def load_records(self, table: str) -> list[dict[str, Any]]:
        return self.client.call("records_load", {"table": table})["records"]

    def save_record(self, table: str, record: dict[str, Any]) -> None:
        self.client.call("record_save", {"table": table, "record": record})


def _client_key_file(state_path: str | Path) -> Path:
    return Path(str(state_path) + ".kernel-client.key")


def _load_or_create_client_key(state_path: str | Path) -> bytes:
    key_path = _client_key_file(state_path)
    if key_path.exists():
        if key_path.is_symlink():
            raise IdentityError("refusing symlinked kernel client key file")
        return key_path.read_bytes()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        key = os.urandom(32)
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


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


def connect_kernel(state_path: str | Path) -> KernelClient | None:
    """Connect to an already-running kernel for this state, if any."""
    socket_path = kernel_socket_path(state_path)
    if not socket_path.exists():
        return None
    key = _load_or_create_client_key(state_path)
    client = KernelClient(
        socket_path=socket_path, principal_id=CLIENT_PRINCIPAL_ID,
        key_bytes=key)
    try:
        client.status()
    except Exception:
        return None
    return client


def launch_kernel(state_path: str | Path, *, profile: str,
                  timeout_seconds: float = 60.0) -> KernelProcess:
    """Launch a kernel subprocess for ``profile`` and wait until ready."""
    state = Path(state_path).expanduser()
    state.parent.mkdir(parents=True, exist_ok=True)
    socket_path = kernel_socket_path(state)
    key = _load_or_create_client_key(state)
    env = dict(os.environ)
    env.pop("UAO_IN_PROCESS_KERNEL", None)
    src = Path(__file__).resolve().parents[2]
    env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    process = subprocess.Popen(
        [sys.executable, "-m", "uao.kernel.server",
         "--state", str(state), "--profile", profile,
         "--socket", str(socket_path),
         "--client-id", CLIENT_PRINCIPAL_ID,
         "--client-key-file", str(_client_key_file(state))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
        text=True)
    client = KernelClient(
        socket_path=socket_path, principal_id=CLIENT_PRINCIPAL_ID,
        key_bytes=key)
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
        except Exception as exc:  # not ready yet
            last_error = exc
        time.sleep(0.05)
    process.terminate()
    raise IdentityError(f"kernel process did not become ready: {last_error}")


def connect_or_launch_kernel(state_path: str | Path, *,
                             profile: str) -> KernelProcess:
    existing = connect_kernel(state_path)
    if existing is not None:
        status = existing.status()
        if status.get("profile") == profile:
            return KernelProcess(existing, None, existing.socket_path)
        raise IdentityError(
            f"a kernel with profile {status.get('profile')!r} already "
            f"owns this state; refusing to start {profile!r} beside it")
    return launch_kernel(state_path, profile=profile)
