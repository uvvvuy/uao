#!/usr/bin/env python3
"""Round-4 quorum scenario, reconstructed from directive 4 V4.

The auditor's original CLI scenario was not in the repository;
this is an equivalent reconstruction, not a byte-for-byte copy.
One person runs one ``uao init --founding-admin`` command
creating both founding admins (``me`` and ``me-too``) with two
keys in one hand, enrolls an approver and the runtime wrapper
with the two signatures, signs bootstrap, and asks the real
universal-service kernel for its status.

The attack is the label: on 0.6.0 the status claims
``approval_independence: quorum`` with no warning, so the step
prints SUCCEEDED.  After U4 the same ritual is honestly labelled
``quorum_declared`` with the Arabic warning, and the step prints
REFUSED.  A genuinely separated quorum
(``quorum_os_separated``) needs the second founder to join via
``uao admin join`` from a different OS user; that positive path
is verified manually, never by faking a uid (directive U4 STOP).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from uao.cli import main as cli_main  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    connect_or_launch_kernel, principal_key_file)

QUORUM_DECLARED_WARNING_AR = (
    "النِصاب مُعلَن من طقس واحد؛ الاستقلال غير مُثبت")


def cli(argv: list[str]) -> dict:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli_main(argv)
    if rc != 0:
        raise RuntimeError(f"uao {' '.join(argv)} failed: {out.getvalue()}")
    return json.loads(out.getvalue())


def write_key(path: Path, key: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return str(path)


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-quorum-"))
    workdir.mkdir(parents=True, exist_ok=True)
    state = workdir / "state" / "state.db"
    os.environ["UAO_KERNEL_KEY_FILE"] = str(
        workdir / "kernel-keys" / "kernel.key")
    os.environ["UAO_WRAPPER_KEY_DIR"] = str(workdir / "wrapper-keys")
    me_key_file = write_key(workdir / "me.key", secrets.token_bytes(32))
    me_too_key_file = write_key(
        workdir / "me-too.key", secrets.token_bytes(32))
    approver_key_file = write_key(
        workdir / "approver-1.key", secrets.token_bytes(32))
    runtime_key = secrets.token_bytes(32)
    runtime_key_file = write_key(
        workdir / "runtime-service.key", runtime_key)
    report = cli([
        "init", "--state", str(state), "--admin", "me",
        "--controller", "person-me", "--key-file", me_key_file,
        "--founding-admin", "me-too",
        "--founding-controller", "person-me-too",
        "--founding-key-file", me_too_key_file,
        "--kernel-key-file", os.environ["UAO_KERNEL_KEY_FILE"]])
    print(f"init report: {json.dumps(report, ensure_ascii=False)}")
    cli([
        "principal", "enroll", "--state", str(state),
        "--id", "approver-1", "--kind", "human",
        "--controller", "person-approver",
        "--key-file", approver_key_file, "--roles", "approver",
        "--by", "me", "--by-key", me_key_file,
        "--also-by", "me-too", "--also-by-key", me_too_key_file])
    cli([
        "principal", "enroll", "--state", str(state),
        "--id", "runtime:service", "--kind", "system",
        "--controller", "wrapper", "--key-file", runtime_key_file,
        "--roles", "runtime", "--by", "me", "--by-key", me_key_file,
        "--os-uid", str(os.getuid())])
    target = Path(principal_key_file(state, "runtime:service"))
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, runtime_key)
    finally:
        os.close(fd)
    cli([
        "bootstrap", "sign", "--signer", "me", "--role", "owner",
        "--key-file", me_key_file,
        "--out", str(state) + ".bootstrap.json"])
    cli([
        "bootstrap", "sign", "--signer", "approver-1",
        "--role", "approver", "--key-file", approver_key_file,
        "--in", str(state) + ".bootstrap.json",
        "--out", str(state) + ".bootstrap.json"])
    kernel = connect_or_launch_kernel(state, profile="universal-service")
    try:
        status = kernel.client.status()
    finally:
        kernel.close()
    independence = status.get("approval_independence")
    warning = status.get("sod_warning_ar")
    print(f"approval_independence: {independence}")
    print(f"sod_warning_ar: {warning}")
    if independence == "quorum_declared" \
            and warning == QUORUM_DECLARED_WARNING_AR:
        print("STEP quorum-label: REFUSED (declared, not proven)")
    else:
        print(
            "STEP quorum-label: SUCCEEDED "
            f"(approval_independence={independence!r}, "
            f"sod_warning_ar={warning!r})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
