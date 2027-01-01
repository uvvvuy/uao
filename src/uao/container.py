"""Optional container adapter (docker/podman), restricted by default.

The runtime is *discovered*, never assumed: when neither docker nor
podman exists on the host, execution is refused explicitly with
:class:`ContainerUnavailable` instead of silently falling back to a
bare subprocess.  When a runtime exists, the container runs with no
network by default, a read-only root filesystem, all capabilities
dropped, ``no-new-privileges``, CPU/memory/pids limits, a tmpfs
``/tmp``, and only explicitly allowlisted host directories mounted
(read-only unless a mount is explicitly marked writable).

This is a local isolation layer, not a claim of microVM-grade
isolation for hostile code, and it is never required by the test
suite: command construction and refusal paths are tested without a
runtime.
"""

from __future__ import annotations

import json
import math
import os
import re
import selectors
import shutil
import signal
import subprocess
import tempfile
import uuid
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .adapters import Adapter, AdapterSpec
from .canonical import scrub_text, scrub_value, strict_json_loads
from .errors import AdapterError, ValidationError

_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._\-/:@]{0,255}$")
_DIGEST_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._\-/:]{0,200}@sha256:[0-9a-f]{64}$")
_USER_RE = re.compile(r"^([1-9][0-9]{0,9})(?::([1-9][0-9]{0,9}))?$")
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")


class ContainerUnavailable(AdapterError):
    """No docker/podman runtime on this host; execution refused."""


class ContainerError(AdapterError):
    """Container policy violation or runtime failure (scrubbed)."""


@dataclass(frozen=True)
class ContainerMount:
    host_path: str
    container_path: str
    read_only: bool = True


@dataclass(frozen=True)
class ContainerPolicy:
    """Hard limits for one container execution."""

    network: str = "none"  # none | bridge (bridge needs explicit opt-in)
    memory_mb: int = 256
    cpus: float = 1.0
    pids_limit: int = 128
    timeout_seconds: float = 30.0
    max_output_bytes: int = 1_000_000
    mounts: tuple[ContainerMount, ...] = ()
    allowed_mount_roots: tuple[str, ...] = ()
    env_allowlist: frozenset[str] = frozenset()
    user: str = "65534:65534"  # nobody:nogroup
    allowed_images: frozenset[str] = frozenset()
    allowed_argv_prefixes: tuple[tuple[str, ...], ...] = ()

    def validate(self) -> None:
        if self.network not in {"none", "bridge"}:
            raise ValidationError("container network must be 'none' or 'bridge'")
        if not 16 <= self.memory_mb <= 65536:
            raise ValidationError("container memory_mb out of range")
        if not math.isfinite(self.cpus) or not 0.05 <= self.cpus <= 64:
            raise ValidationError("container cpus out of range")
        if not 1 <= self.pids_limit <= 8192:
            raise ValidationError("container pids_limit out of range")
        if not math.isfinite(self.timeout_seconds) or not 0.1 <= self.timeout_seconds <= 3600:
            raise ValidationError("container timeout out of range")
        if not 1024 <= self.max_output_bytes <= 64_000_000:
            raise ValidationError("container output cap out of range")
        for name in self.env_allowlist:
            if not _ENV_NAME_RE.match(name):
                raise ValidationError(f"invalid env name in allowlist: {name!r}")
        if not _USER_RE.match(self.user or ""):
            raise ValidationError("container user must be a non-root numeric uid[:gid]")
        for image in self.allowed_images:
            if not _IMAGE_RE.match(image) or ".." in image:
                raise ValidationError(f"invalid allowlisted image: {image!r}")
        for prefix in self.allowed_argv_prefixes:
            if not prefix or any(not isinstance(a, str) or not a or "\x00" in a for a in prefix):
                raise ValidationError("invalid allowed argv prefix")
        roots = []
        for root_value in self.allowed_mount_roots:
            if any(c in str(root_value) for c in ",=\n\r\x00"):
                raise ValidationError("mount root contains mount-option separators")
            roots.append(Path(root_value).expanduser().resolve())
        for mount in self.mounts:
            host = Path(mount.host_path).expanduser()
            if not host.is_absolute():
                raise ValidationError("container mount host_path must be absolute")
            resolved = host.resolve()
            if not any(resolved == root or root in resolved.parents for root in roots):
                raise ValidationError(
                    f"container mount {mount.host_path!r} is outside the "
                    "allowlisted mount roots"
                )
            if any(c in mount.host_path for c in ",=\n\r\x00") or any(c in str(resolved) for c in ",=\n\r\x00"):
                raise ValidationError("mount host path contains mount-option separators (comma injection)")
            target = mount.container_path
            if any(c in target for c in ",=\n\r\x00") or not target.startswith("/") or ".." in Path(target).parts or "." in Path(target).parts:
                raise ValidationError("container mount target must be a clean absolute path")
            if target in {"/", "/etc", "/proc", "/sys", "/dev"}:
                raise ValidationError(f"refusing to mount over {target}")


@dataclass
class ContainerRuntime:
    """A discovered docker/podman binary plus its restricted runner."""

    binary: str | None = None  # explicit path/name; None = discover
    policy: ContainerPolicy = field(default_factory=ContainerPolicy)

    def discover(self) -> str | None:
        if self.binary:
            found = shutil.which(self.binary)
            return found
        for name in ("docker", "podman"):
            found = shutil.which(name)
            if found:
                return found
        return None

    def available(self) -> bool:
        return self.discover() is not None

    def status(self) -> dict[str, Any]:
        found = self.discover()
        return {
            "available": found is not None,
            "runtime": Path(found).name if found else None,
            "network_default": self.policy.network,
            "message_ar": (
                "بيئة حاويات متاحة محليًا وتعمل مقيدة بلا شبكة افتراضيًا"
                if found
                else "لا توجد بيئة حاويات (docker/podman) على هذا المضيف؛ "
                "التنفيذ بالحاوية مرفوض صراحة ولا بديل صامت"
            ),
        }

    def build_command(
        self,
        image: str,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        runtime: str | None = None,
        container_name: str | None = None,
        cidfile: str | None = None,
    ) -> list[str]:
        """Pure command construction (testable without a runtime)."""
        self.policy.validate()
        if not _IMAGE_RE.match(image or "") or ".." in image:
            raise ValidationError(f"invalid container image reference: {image!r}")
        if image not in self.policy.allowed_images and not _DIGEST_IMAGE_RE.match(image):
            raise ValidationError("container image must be digest-pinned or exactly allowlisted")
        if not argv or len(argv) > 256 or any(not isinstance(a, str) or "\x00" in a or len(a) > 100_000 for a in argv):
            raise ValidationError("container argv must be bounded non-empty strings without NUL")
        if self.policy.allowed_argv_prefixes and not any(
            tuple(argv[:len(prefix)]) == prefix
            for prefix in self.policy.allowed_argv_prefixes
        ):
            raise ValidationError("container argv is not allowlisted")
        if container_name is not None and not re.fullmatch(r"uao-[0-9a-f]{16,64}", container_name):
            raise ValidationError("invalid container name")
        binary = runtime or self.discover() or "docker"
        policy = self.policy
        command = [
            binary, "run", "--rm", "-i", "--pull=never",
            "--network", policy.network,
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--memory", f"{policy.memory_mb}m",
            "--memory-swap", f"{policy.memory_mb}m",
            "--cpus", str(policy.cpus),
            "--pids-limit", str(policy.pids_limit),
            "--user", policy.user,
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--workdir", "/tmp",
        ]
        if container_name:
            command += ["--name", container_name]
        if cidfile:
            command += ["--cidfile", cidfile]
        for mount in policy.mounts:
            mode = "ro" if mount.read_only else "rw"
            command += [
                "--mount",
                f"type=bind,src={Path(mount.host_path).expanduser().resolve()},"
                f"dst={mount.container_path},readonly={str(mount.read_only).lower()}",
            ]
            _ = mode
        for name, value in sorted((env or {}).items()):
            if name not in policy.env_allowlist:
                raise ValidationError(
                    f"env var {name!r} is not in the container env allowlist"
                )
            if not isinstance(value, str) or len(value) > 100_000 or "\x00" in value or "\n" in value or "\r" in value:
                raise ValidationError("container env values must be single-line")
            command += ["--env", f"{name}={value}"]
        command.append(image)
        command.extend(argv)
        return command

    def _kill_container(self, binary: str, name: str, cidfile: str) -> None:
        target = name
        try:
            cid = Path(cidfile).read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[0-9a-f]{12,64}", cid):
                target = cid
        except OSError:  # silent-ok: non-blocking retry; loop re-attempts
            pass
        try:
            subprocess.run(
                [binary, "kill", target], capture_output=True, timeout=10,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
        except (OSError, subprocess.TimeoutExpired):  # silent-ok: process already dead
            pass

    def run(
        self, image: str, argv: list[str], *,
        stdin_json: dict[str, Any] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Run one restricted container; refuse explicitly if absent.

        Output is capped while streaming (never buffered unbounded first),
        stdin is interleaved, and timeout/cap kills the container itself
        by name/cidfile as well as the runtime client process group.
        """
        binary = self.discover()
        if binary is None:
            raise ContainerUnavailable(
                "no container runtime (docker/podman) on this host; "
                "container execution refused, no silent fallback"
            )
        payload = (
            json.dumps(stdin_json, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if stdin_json is not None else b""
        )
        if len(payload) > 1_000_000:
            raise ContainerError("container stdin exceeded cap")
        name = f"uao-{uuid.uuid4().hex}"
        started = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="uao-container-") as tmp:
            cidfile = str(Path(tmp) / "cid")
            command = self.build_command(
                image, argv, env=env, runtime=binary,
                container_name=name, cidfile=cidfile,
            )
            try:
                proc = subprocess.Popen(
                    command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                    start_new_session=True,
                )
            except OSError as exc:
                raise ContainerError(
                    f"container runtime failed to start: {scrub_text(str(exc))}"
                ) from None
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            deadline = time.monotonic() + self.policy.timeout_seconds
            stdout, stderr = bytearray(), bytearray()
            selector = selectors.DefaultSelector()
            for stream, label in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            pending = memoryview(payload)
            if pending:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                proc.stdin.close()
            failure: str | None = None
            try:
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        failure = f"container timed out after {self.policy.timeout_seconds}s"
                        break
                    for key, _mask in selector.select(timeout=min(remaining, 0.05)):
                        stream = key.fileobj
                        if key.data == "stdin":
                            try:
                                written = os.write(stream.fileno(), pending[:65536])
                                pending = pending[written:]
                            except (BlockingIOError, InterruptedError):  # silent-ok: non-blocking retry; loop re-attempts
                                continue
                            except (BrokenPipeError, OSError):
                                pending = memoryview(b"")
                            if not pending:
                                selector.unregister(stream); stream.close()
                            continue
                        try:
                            chunk = os.read(stream.fileno(), 65536)
                        except (BlockingIOError, InterruptedError):  # silent-ok: non-blocking retry; loop re-attempts
                            continue
                        if not chunk:
                            selector.unregister(stream); continue
                        target = stdout if key.data == "stdout" else stderr
                        target.extend(chunk)
                        if len(target) > self.policy.max_output_bytes:
                            failure = "container output exceeded the configured cap"
                            break
                    if failure:
                        break
            finally:
                selector.close()
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try: stream.close()
                    except OSError: pass  # silent-ok: best-effort cleanup of an already-dead resource
            if failure is None and proc.poll() is None:
                try:
                    proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    failure = f"container timed out after {self.policy.timeout_seconds}s"
            if failure is not None:
                self._kill_container(binary, name, cidfile)
                try: os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    try: proc.kill()
                    except ProcessLookupError: pass  # silent-ok: process already dead
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: pass  # silent-ok: still running after grace; kill follows
                raise ContainerError(failure)
            returncode = int(proc.returncode or 0)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        result: dict[str, Any] = {
            "exit_code": returncode, "elapsed_ms": elapsed_ms,
            "runtime": Path(binary).name, "network": self.policy.network,
        }
        text = bytes(stdout).decode("utf-8", errors="replace").strip()
        try:
            parsed = strict_json_loads(text) if text else {}
            result["output"] = parsed if isinstance(parsed, dict) else {"value": parsed}
        except json.JSONDecodeError:
            result["output"] = {"text": scrub_text(text)}
        if returncode != 0:
            result["error"] = scrub_text(
                bytes(stderr).decode("utf-8", errors="replace").strip()[:2000]
            )
            raise ContainerError(f"container exited {returncode}: {result['error']}")
        return scrub_value(result)

class ContainerAdapter(Adapter):
    """Gateway-facing adapter: fixed image and argv prefix.

    Arguments may append bounded arguments after the operator-fixed prefix
    and supply stdin; they cannot choose image, executable, or env.
    """

    def __init__(
        self, spec: AdapterSpec, image: str, *,
        runtime: ContainerRuntime | None = None,
        fixed_argv_prefix: tuple[str, ...] = (),
        fixed_env: dict[str, str] | None = None,
    ) -> None:
        if not _IMAGE_RE.match(image or ""):
            raise ValidationError(f"invalid container image reference: {image!r}")
        self.spec = spec
        self.image = image
        self.runtime = runtime or ContainerRuntime()
        if image not in self.runtime.policy.allowed_images and not _DIGEST_IMAGE_RE.match(image):
            raise ValidationError("container image must be digest-pinned or exactly allowlisted")
        if not fixed_argv_prefix:
            raise ValidationError("container adapter requires a fixed argv prefix allowlist")
        self.fixed_argv_prefix = tuple(fixed_argv_prefix)
        self.fixed_env = dict(fixed_env or {})
        # Validate the complete fixed shape now, without needing a runtime.
        self.runtime.build_command(
            image, list(self.fixed_argv_prefix), env=self.fixed_env,
            runtime=self.runtime.discover() or "docker",
        )

    def health(self) -> dict[str, Any]:
        status = self.runtime.status()
        return {"healthy": status["available"], "detail": status["message_ar"]}

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if "image" in arguments or "env" in arguments or "executable" in arguments:
            raise AdapterError("container image/env/executable override refused")
        argv = arguments.get("argv", [])
        if not isinstance(argv, list) or len(argv) > 128 or not all(
            isinstance(a, str) and "\x00" not in a and len(a) <= 100_000 for a in argv
        ):
            raise AdapterError("container adapter argv must be bounded list[str]")
        stdin = arguments.get("stdin")
        if stdin is not None and not isinstance(stdin, dict):
            raise AdapterError("container stdin must be an object")
        return self.runtime.run(
            self.image, [*self.fixed_argv_prefix, *argv],
            stdin_json=stdin, env=dict(self.fixed_env),
        )
