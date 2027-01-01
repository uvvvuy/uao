"""Local operations: backup/restore, health metrics, alerts, gate report."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import digest, redact, strict_json_loads
from .errors import StorageError, ValidationError
from .models import utcnow
from .storage import (
    SCHEMA_VERSION, SQLiteStore, _foreign_schema_objects_conn)


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def _kernel_key_for(path: Path) -> bytes | None:
    """Sibling kernel key bytes, when present (backup/restore carry it)."""
    key_path = Path(str(path) + ".kernel.key")
    if key_path.is_file() and not key_path.is_symlink():
        key = key_path.read_bytes().strip()
        return key if len(key) >= 32 else None
    return None


def _verify_db_file(path: Path, kernel_key: bytes | None = None) -> dict[str, Any]:
    with SQLiteStore(path, read_only=True, kernel_key=kernel_key) as store:
        summary = store.summary()
    if not summary["audit_chain_valid"]:
        raise StorageError("audit chain verification failed")
    return summary


def _refuse_symlink(path: Path, what: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise StorageError(f"refusing symlinked {what}: {path}")


def _write_atomic_0600(path: Path, content: bytes) -> None:
    _refuse_symlink(path, "output")
    tmp = path.with_name(path.name + f".tmp-{uuid.uuid4().hex}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(content)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def backup_state(state_path: str | Path, backup_path: str | Path) -> dict[str, Any]:
    """Consistent SQLite backup + manifest with digest and audit check."""
    source = Path(state_path).expanduser()
    target = Path(backup_path).expanduser()
    _refuse_symlink(source, "state store")
    _refuse_symlink(target, "backup target")
    if not source.is_file():
        raise StorageError(f"state store does not exist: {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + f".tmp-{uuid.uuid4().hex}")
    src = sqlite3.connect(f"file:{source.resolve()}?mode=ro", uri=True)
    dst = sqlite3.connect(str(tmp))
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode = DELETE")
        dst.commit()
    except sqlite3.Error as exc:
        tmp.unlink(missing_ok=True)
        raise StorageError(f"backup failed: {exc}") from exc
    finally:
        dst.close()
        src.close()
    os.chmod(tmp, 0o600)
    kernel_key = _kernel_key_for(source)
    summary = _verify_db_file(tmp, kernel_key)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    if kernel_key is not None:
        # Authority rows are MACed with the kernel key; a backup
        # without it cannot be restored into a working store.  It
        # travels as a separate 0600 file, never inside the manifest.
        _write_atomic_0600(
            target.with_name(target.name + ".kernel.key"), kernel_key)
    manifest = {
        "kind": "uao-state-backup",
        "created_at": utcnow().isoformat(),
        "source": str(source),
        "backup": str(target),
        "sha256": _sha256_file(target),
        "bytes": target.stat().st_size,
        "schema_version": summary["schema_version"],
        "audit_events": summary["audit_events"],
        "audit_chain_valid": summary["audit_chain_valid"],
        "components": summary["components"],
        "attempts": summary["attempts"],
        "note_ar": "نسخة محلية متسقة مع بصمة؛ احفظها خارج الجهاز لاستعادة حقيقية",
    }
    manifest_path = target.with_name(target.name + ".manifest.json")
    _write_atomic_0600(
        manifest_path,
        (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return {**manifest, "manifest_path": str(manifest_path)}


def restore_state(
    backup_path: str | Path,
    target_path: str | Path,
    *,
    overwrite: bool = False,
    allow_unverified: bool = False,
) -> dict[str, Any]:
    """Verify digest/audit first; never overwrite silently.

    Without a manifest there is no digest to verify against: restore is
    refused unless the caller explicitly passes ``allow_unverified``,
    and the result then says so instead of claiming verification.
    """
    backup = Path(backup_path).expanduser()
    target = Path(target_path).expanduser()
    _refuse_symlink(backup, "backup")
    _refuse_symlink(target, "restore target")
    if not backup.is_file():
        raise StorageError(f"backup does not exist: {backup}")
    manifest_path = backup.with_name(backup.name + ".manifest.json")
    _refuse_symlink(manifest_path, "backup manifest")
    expected_digest = None
    digest_verified = False
    if manifest_path.is_file():
        try:
            manifest = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StorageError(f"backup manifest is malformed: {exc}") from exc
        if not isinstance(manifest, dict) or manifest.get("kind") != "uao-state-backup":
            raise StorageError("backup manifest kind is not uao-state-backup")
        expected_digest = manifest.get("sha256")
        if not isinstance(expected_digest, str) or not expected_digest.startswith("sha256:"):
            raise StorageError("backup manifest has no valid sha256")
    elif not allow_unverified:
        raise StorageError(
            "backup manifest missing; digest cannot be verified "
            "(pass allow_unverified=True only for a trusted local copy)"
        )
    actual_digest = _sha256_file(backup)
    if expected_digest:
        if expected_digest != actual_digest:
            raise StorageError("backup digest mismatch; refusing restore")
        digest_verified = True
    kernel_key = _kernel_key_for(backup)
    summary = _verify_db_file(backup, kernel_key)
    if target.exists() and not overwrite:
        raise StorageError(
            "restore target exists; pass overwrite=True only after stopping writers"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + f".restore-{uuid.uuid4().hex}")
    shutil.copyfile(backup, tmp)
    os.chmod(tmp, 0o600)
    _verify_db_file(tmp, kernel_key)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    if kernel_key is not None:
        _write_atomic_0600(
            target.with_name(target.name + ".kernel.key"), kernel_key)
    # Stale WAL/journal sidecars must not resurrect old state.
    for suffix in ("-wal", "-shm", "-journal"):
        Path(str(target) + suffix).unlink(missing_ok=True)
    return {
        "restored_to": str(target),
        "sha256": actual_digest,
        "schema_version": summary["schema_version"],
        "audit_events": summary["audit_events"],
        "audit_chain_valid": True,
        "digest_verified": digest_verified,
        "message_ar": (
            "تمت الاستعادة بعد التحقق من البصمة وسلسلة التدقيق"
            if digest_verified else
            "تمت الاستعادة دون بيان بصمة (allow_unverified)؛ تحقق من سلسلة التدقيق فقط"
        ),
    }


def health_report(
    state_path: str | Path | None = None,
    *,
    catalog: Any | None = None,
    gateway: Any | None = None,
) -> dict[str, Any]:
    """Metrics + local alerts from durable state and live objects."""
    summary: dict[str, Any] = {}
    if state_path is not None:
        try:
            with SQLiteStore(state_path, read_only=True) as store:
                summary = store.summary()
        except StorageError as exc:
            # A view shadowing a table (or a dropped table) makes
            # the store unopenable even read-only; health must
            # still name it red instead of crashing.
            foreign: list[dict[str, str]] = []
            try:
                _conn = sqlite3.connect(
                    f"file:{Path(state_path).expanduser().resolve()}"
                    "?mode=ro", uri=True)
                try:
                    foreign = _foreign_schema_objects_conn(_conn)
                finally:
                    _conn.close()
            except sqlite3.Error:  # silent-ok: unreadable state already named by the StorageError below
                foreign = []
            summary = {
                "schema_version": SCHEMA_VERSION,
                "audit_events": 0,
                "audit_chain_valid": False,
                "authority_mac_verified": False,
                "authority_mac_error": str(exc),
                "foreign_schema_objects": foreign,
                "state_unreadable": True,
            }
    alerts: list[dict[str, str]] = []
    if summary and summary.get("authority_mac_verified") is False:
        alerts.append({
            "level": "critical", "code": "authority_mac_invalid",
            "message_ar": (
                "صفوف سلطة مُتلاعب بها أو غير موقّعة (MAC): "
                + str(summary.get("authority_mac_error") or "")
                + "؛ الحالة ليست سليمة ولو بدت سلسلة التدقيق سليمة")})
    elif summary and summary.get("authority_mac_verified") is None:
        alerts.append({
            "level": "warning", "code": "authority_mac_unverified",
            "message_ar": (
                "لم يُتحقق من MAC صفوف السلطة في هذه القراءة "
                "(مفتاح النواة غير متاح)؛ السلامة غير مثبتة")})
    _tampered = summary.get("unsigned_authority_rows") or {}
    if summary and _tampered.get("total_rows"):
        _named_t = "; ".join(
            f"{table}: count={info.get('count')} "
            f"ids={info.get('ids')}"
            for table, info in sorted(
                (_tampered.get("tables") or {}).items()))
        alerts.append({
            "level": "critical",
            "code": "unsigned_authority_tamper",
            "message_ar": (
                "صفوف سلطة فارغة الختم MAC في جداول موقعة "
                "تاريخيًا أو بلا مصدر قديم مثبت: عبث لا صفوف "
                "قديمة، والترحيل لن يوقّعها أبدًا: "
                + _named_t
                + "؛ استعد الحالة من نسخة احتياطية متحققة "
                  "وحقّق في كاتب قاعدة البيانات")})
    _unsigned = summary.get("unsigned_legacy_rows") or {}
    if summary and _unsigned.get("total_rows"):
        _named = "; ".join(
            f"{table}: count={info.get('count')} "
            f"ids={info.get('ids')}"
            + (" (truncated)" if info.get("ids_truncated") else "")
            for table, info in sorted(
                (_unsigned.get("tables") or {}).items()))
        alerts.append({
            "level": "critical", "code": "unsigned_legacy_rows",
            "message_ar": (
                "صفوف قديمة غير موقعة MAC من جداول كانت غير "
                "موقعة قبل 0.10.12 وبمصدر مثبت، ستوقّعها "
                "موافقة الترحيل إن وافقت، وهي مسماة هنا: "
                + _named
                + f"؛ signed_rows_digest="
                  f"{_unsigned.get('signed_rows_digest')}؛ "
                  "شغّل migrate --sign-existing دون "
                  "--expect-digest لعرض محتوى كل صف وبصمته "
                  "دون توقيع، ثم مرّر البصمة صراحة")})
    if summary and summary.get("audit_verification") == \
            "chain_only_no_anchor":
        alerts.append({
            "level": "warning", "code": "audit_anchor_absent",
            "message_ar": (
                "لا مرساة تدقيق لهذه الحالة: سلسلة التجزئة وحدها "
                "لا تكشف حذف ذيل الأحداث؛ احفظ مرساة ومفتاحها "
                "خارج الجهاز")})
    if summary and not summary.get("audit_chain_valid", True):
        alerts.append({"level": "critical", "code": "audit_chain_invalid",
                       "message_ar": "سلسلة التدقيق غير سليمة؛ أوقف الكتابة وحقق"})
    # H-01: simulated artefacts inside a non-simulated state are
    # a red alert, never silent health (plan-demo contamination
    # was invisible to health/gate on 0.10.11).
    if summary and summary.get("simulated_contamination"):
        alerts.append({
            "level": "critical", "code": "simulated_contamination",
            "message_ar": (
                "تلوث محاكاة في حالة غير محاكاة: "
                f"{summary.get('simulated_event_count')} حدثًا موسومًا "
                f"محاكاة {summary.get('simulated_event_types')} وأغلفة "
                f"محاكاة {summary.get('simulated_wrapper_principals')}؛ "
                "نُفّذت أعمال بموافقة محاكاة لا ظرف بشري، حقق قبل "
                "أي كتابة جديدة")})
    if summary and summary.get("state_classification_pin_mac_invalid"):
        alerts.append({
            "level": "critical",
            "code": "state_classification_pin_invalid",
            "message_ar": "تصنيف الحالة المثبّت غير صالح MAC؛ التصنيف غير موثوق"})
    if summary and summary.get("signed_nonces_anchor_mismatch"):
        alerts.append({
            "level": "critical", "code": "signed_nonces_anchor_mismatch",
            "message_ar": (
                "مرساة عدّ signed_nonces لا تطابق الصفوف: حُذفت "
                "nonces أو أُدرجت خارج النواة؛ حماية إعادة "
                "الاستخدام غير موثوقة")})
    _foreign = summary.get("foreign_schema_objects") or []
    if summary and _foreign:
        alerts.append({
            "level": "critical",
            "code": "foreign_schema_objects",
            "message_ar": (
                "كائنات مخطط SQLite غريبة لا ينشئها UAO "
                "(trigger/view/جدول أو فهرس غير متوقع): "
                + ", ".join(
                    f"{item.get('type')}:{item.get('name')}"
                    for item in _foreign)
                + "؛ الفتح الكتابي والترحيل مرفوضان قبل أي "
                  "توقيع، فمشغّل مزروع قد يحذف صفوف سلطة "
                  "داخل معاملة التوقيع؛ استعد من نسخة "
                  "احتياطية متحققة وحقّق في كاتب قاعدة البيانات")})
    if summary and summary.get("principals_anchor_mismatch"):
        alerts.append({
            "level": "critical",
            "code": "principals_anchor_mismatch",
            "message_ar": (
                "مرساة principals لا تطابق الصفوف: حُذف "
                "principal أو أُدرج خارج النواة؛ سجل الهويات "
                "غير موثوق")})
    if summary and summary.get(
            "principals_anchor_absent_with_history"):
        alerts.append({
            "level": "critical",
            "code": "principals_anchor_absent",
            "message_ar": (
                "مرساة principals غائبة رغم تاريخ غير محاكى: "
                "حذف principals مع مرساتها أو حالة سابقة "
                "للمرساة؛ الفتح الكتابي لن يؤسسها بصمت، "
                "افحص معرّفات principals المرشحة في بيان "
                "الترحيل ووافق ببصمتها صراحة أو استعد من "
                "نسخة احتياطية متحققة")})
    if summary and summary.get(
            "signed_nonces_anchor_absent_with_history"):
        alerts.append({
            "level": "critical",
            "code": "signed_nonces_anchor_absent",
            "message_ar": (
                "مرساة signed_nonces غائبة رغم وجود تاريخ أظرف "
                "سلطة: حُذف سجل الـnonces مع مرساته أو الحالة "
                "سابقة للمرساة؛ حماية إعادة الاستخدام غير "
                "موثوقة؛ الترحيل لن يعيد تأسيس المرساة على "
                "العدد الحاضر وحده، فاستعد الحالة أو مرساتها "
                "من نسخة احتياطية متحققة")})
    open_cases = int(summary.get("reconciliation_cases", 0))
    if open_cases:
        alerts.append({"level": "warning", "code": "reconciliation_cases",
                       "message_ar": f"توجد {open_cases} حالة مصالحة تحتاج دليلًا"})
    waiting_human = int(summary.get("human_tasks_by_status", {}).get("assigned", 0))
    if waiting_human:
        alerts.append({"level": "info", "code": "human_tasks_waiting",
                       "message_ar": f"{waiting_human} مهمة بشرية بانتظار قبول/إكمال"})
    health_records: list[dict[str, Any]] = []
    if catalog is not None:
        for entry in catalog.health.values():
            health_records.append(entry.to_record())
            total = entry.successes + entry.failures
            if total >= 5 and entry.observed_quality < 0.5:
                alerts.append({
                    "level": "warning",
                    "code": "capability_unhealthy",
                    "message_ar": f"قدرة {entry.id} نجاحها {entry.observed_quality:.0%}",
                })
    attempts = {}
    if gateway is not None:
        for attempt in gateway.attempts.values():
            attempts[attempt.status] = attempts.get(attempt.status, 0) + 1
    return {
        "kind": "uao-health",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": summary.get("schema_version", SCHEMA_VERSION),
        "state": summary,
        "attempts_by_status_live": attempts,
        "capability_health": health_records,
        "alerts": alerts,
        "healthy": not any(a["level"] == "critical" for a in alerts),
        "message_ar": "صحة محلية فقط؛ لا مراقبة موزعة ولا تنبيه خارجي بعد",
    }


def gate_report(
    *,
    state_path: str | Path | None = None,
    test_count: int | None = None,
    benchmark: dict[str, Any] | None = None,
    scale: dict[str, Any] | None = None,
    acceptance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Machine-readable independent-style gate report with honest scope.

    It aggregates evidence supplied by test/benchmark/scale/acceptance
    runs.  It does not invent production proof: distributed load,
    provider cost, and external audit anchoring remain explicit gaps.
    """
    health = health_report(state_path)
    checks: list[dict[str, Any]] = []

    def add(name: str, passed: bool | None, detail: str) -> None:
        checks.append(
            {
                "name": name,
                "status": "pass" if passed else ("fail" if passed is False else "not_run"),
                "detail": detail,
            }
        )

    state = health["state"]
    classification = state.get("state_classification")
    audit_events = int(state.get("audit_events") or 0)
    # M-05: a check over zero items is not_applicable, never a
    # vacuous pass (human_key_algs={} was green on 0.10.11).
    if not state_path:
        add("audit_chain", None, "no state supplied")
    elif audit_events == 0:
        checks.append({
            "name": "audit_chain", "status": "not_applicable",
            "detail": "audit_events=0; an empty chain proves nothing"})
    else:
        add("audit_chain", bool(state.get("audit_chain_valid", True)),
            f"SQLite audit hash chain over {audit_events} events")
    # H-01: simulated artefacts in a non-simulated state fail the
    # gate outright; on a labelled simulated state the check is
    # not_applicable, not a pass about production.
    if not state_path:
        checks.append({
            "name": "simulated_contamination", "status": "not_run",
            "detail": "no state supplied"})
    elif state.get("simulated_contamination"):
        checks.append({
            "name": "simulated_contamination", "status": "fail",
            "color": "red",
            "detail": (
                "simulated events/wrappers inside a non-simulated "
                f"state: events={state.get('simulated_event_count')} "
                f"types={state.get('simulated_event_types')} "
                f"wrappers={state.get('simulated_wrapper_principals')}")})
    elif classification == "simulated":
        checks.append({
            "name": "simulated_contamination",
            "status": "not_applicable",
            "detail": "labelled simulated state; this check is "
                      "about non-simulated states"})
    elif classification == "non_simulated":
        checks.append({
            "name": "simulated_contamination", "status": "pass",
            "detail": "no simulated events or wrappers in this "
                      "non-simulated state"})
    else:
        checks.append({
            "name": "simulated_contamination", "status": "fail",
            "color": "red",
            "detail": f"state classification unknown: {classification!r}"})
    # M-02: explicit allowlist, fail-closed.  Only
    # quorum_os_separated and a labelled simulated state pass;
    # single_operator/quorum_declared warn; every other value --
    # None, bogus, the bare quorum label, simulated on a
    # non-simulated state -- fails.  (On 0.10.11 any unexpected
    # value passed and the detail printed deployment_mode=quorum,
    # the bare label the docs ban from outputs.)
    deployment_mode = state.get("deployment_mode")
    independence = state.get("approval_independence")
    if not state_path:
        checks.append({
            "name": "sod_independence", "status": "not_run",
            "detail": "no state supplied"})
    elif independence == "quorum_os_separated":
        checks.append({
            "name": "sod_independence", "status": "pass",
            "detail": "approval_independence=quorum_os_separated; "
                      f"deployment_mode={deployment_mode}; founding "
                      "OS uids proven distinct"})
    elif independence == "simulated" and classification == "simulated":
        checks.append({
            "name": "sod_independence", "status": "pass",
            "detail": "approval_independence=simulated on a "
                      "labelled simulated state; proves nothing "
                      "about a real installation"})
    elif independence == "single_operator":
        checks.append({
            "name": "sod_independence", "status": "warn",
            "color": "yellow",
            "detail": "single_operator: هذا التثبيت يديره شخص واحد؛ "
                      "فصل الواجبات غير محقق"})
    elif independence == "quorum_declared":
        checks.append({
            "name": "sod_independence", "status": "warn",
            "color": "yellow",
            "detail": "quorum_declared: النِصاب مُعلَن من طقس "
                      "واحد؛ الاستقلال غير مُثبت"})
    else:
        checks.append({
            "name": "sod_independence", "status": "fail",
            "color": "red",
            "detail": f"approval_independence={independence!r} is "
                      "not an allowlisted grade "
                      f"(classification={classification!r}); "
                      "failing closed"})
    # U5 + H-01 + M-05: a simulated wrapper in a non-simulated
    # state fails (it was pass after H-01 contamination); zero
    # enrolled wrappers is not_applicable, not pass.
    wrappers_without = state.get("wrappers_without_peercred") or []
    enrolled_wrappers = state.get("enrolled_wrapper_principals") or []
    simulated_wrappers = state.get("simulated_wrapper_principals") or []
    if not state_path:
        checks.append({
            "name": "wrapper_peercred", "status": "not_run",
            "detail": "no state supplied"})
    elif simulated_wrappers and classification != "simulated":
        checks.append({
            "name": "wrapper_peercred", "status": "fail",
            "color": "red",
            "detail": "simulated wrapper principal(s) in a "
                      "non-simulated state: "
                      + ", ".join(str(i) for i in simulated_wrappers)})
    elif wrappers_without:
        checks.append({
            "name": "wrapper_peercred", "status": "warn",
            "color": "yellow",
            "detail": "wrappers_without_peercred (no-peercred, "
                      "SO_PEERCRED layer absent): "
                      + ", ".join(str(item)
                                  for item in wrappers_without)})
    elif not enrolled_wrappers:
        checks.append({
            "name": "wrapper_peercred", "status": "not_applicable",
            "detail": "no enrolled wrapper principals; peercred "
                      "proves nothing on an empty set"
                      + (" (simulated wrappers only)"
                         if simulated_wrappers else "")})
    else:
        checks.append({
            "name": "wrapper_peercred", "status": "pass",
            "detail": f"{len(enrolled_wrappers)} enrolled wrapper "
                      "principal(s), every one with a registered "
                      "os_uid for SO_PEERCRED"})
    # Round 5 P4: declared owner-key custody in an automated
    # process is a named yellow check, never a silent pass.
    owner_key_in_process = bool(state.get("owner_key_in_process"))
    if not state_path:
        checks.append({
            "name": "owner_key_delegation", "status": "not_run",
            "detail": "no state supplied"})
    elif owner_key_in_process:
        checks.append({
            "name": "owner_key_delegation", "status": "warn",
            "color": "yellow",
            "detail": "owner_key_in_process=true: مفتاح المالك "
                      "داخل عملية آلية؛ كل ما تصدره هذه العملية "
                      "يعادل توقيع المالك"})
    elif audit_events == 0:
        checks.append({
            "name": "owner_key_delegation",
            "status": "not_applicable",
            "detail": "audit_events=0; no delegation declaration "
                      "could have been recorded yet"})
    else:
        checks.append({
            "name": "owner_key_delegation", "status": "pass",
            "detail": "owner_key_in_process=false; automated "
                      "processes run from signed plan approval "
                      "documents, not the owner's key"})
    # Q4 + M-05: trust_model computed from effective humans;
    # green only when every effective human is Ed25519, yellow
    # for mixed/all-HMAC, not_applicable at zero humans (a
    # simulated/fresh state proves no human path).
    from .trust_model import compute_trust_model
    human_key_algs = state.get("human_key_algs") or {}
    trust = compute_trust_model(human_key_algs)
    legacy_hmac = trust["hmac_humans"]
    total_humans = legacy_hmac + trust["ed25519_humans"]
    if not state_path:
        checks.append({
            "name": "human_key_algs", "status": "not_run",
            "detail": "no state supplied"})
    elif total_humans == 0:
        checks.append({
            "name": "human_key_algs", "status": "not_applicable",
            "detail": f"human_key_algs={human_key_algs} "
                      f"trust_model={trust['trust_model']}: لا إنسان "
                      "فعّال؛ مسار الموافقة البشرية غير مثبت هنا"})
    elif legacy_hmac:
        checks.append({
            "name": "human_key_algs", "status": "warn",
            "color": "yellow",
            "detail": f"human_key_algs={human_key_algs} "
                      f"trust_model={trust['trust_model']} "
                      f"hmac_humans={legacy_hmac}: بشر على HMAC؛ "
                      "النواة تستطيع التوقيع باسمهم حتى "
                      "uao identity rotate إلى Ed25519"})
    else:
        checks.append({
            "name": "human_key_algs", "status": "pass",
            "color": "green",
            "detail": f"human_key_algs={human_key_algs} "
                      f"trust_model={trust['trust_model']}"})
    valid_count = (
        isinstance(test_count, int) and not isinstance(test_count, bool)
        and 0 < test_count <= 100000
    )
    add("unit_tests", valid_count if test_count is not None else None,
        f"tests={test_count}")
    if benchmark is not None:
        totals = benchmark.get("totals", {}) if isinstance(benchmark, dict) else {}
        tasks = totals.get("tasks", totals.get("task_runs")); successes = totals.get("successes")
        failures = totals.get("failures")
        ok = (
            isinstance(tasks, int) and tasks > 0
            and successes == tasks and failures == 0
            and (benchmark.get("audit_chain_valid") is True or totals.get("audit_chain_valid") is True)
            and benchmark.get("ok", True) is True
        )
        add("benchmark", ok, f"{successes}/{tasks} reference tasks")
    else:
        add("benchmark", None, "not supplied")
    if scale is not None:
        total = scale.get("tasks_total", scale.get("tasks")) if isinstance(scale, dict) else None
        succeeded = scale.get("tasks_succeeded") if isinstance(scale, dict) else None
        injected = scale.get("tasks_failed_injected", scale.get("injected_failures", 0)) if isinstance(scale, dict) else None
        registered = scale.get("registered", scale.get("registered_components")) if isinstance(scale, dict) else None
        ok = (
            isinstance(scale, dict)
            and scale.get("audit_chain_valid") is True
            and isinstance(registered, int) and registered > 0
            and isinstance(total, int) and total > 0
            and isinstance(succeeded, int) and isinstance(injected, int)
            and succeeded + injected == total
        )
        add("scale_local", ok,
            f"registered={registered} tasks={succeeded}/{total}")
    else:
        add("scale_local", None, "not supplied")
    if acceptance is not None:
        ok = (
            isinstance(acceptance, dict)
            and acceptance.get("final_status") == "succeeded"
            and acceptance.get("audit_chain_valid") is True
        )
        add("acceptance", ok,
            f"final={acceptance.get('final_status') if isinstance(acceptance, dict) else None}")
    else:
        add("acceptance", None, "not supplied")
    report = {
        "kind": "uao-gate-report",
        "generated_at": utcnow().isoformat(),
        "scope": "local-single-host",
        "checks": checks,
        "health": health,
        "evidence_digests": {
            "benchmark": digest(redact(benchmark)) if benchmark else None,
            "scale": digest(redact(scale)) if scale else None,
            "acceptance": digest(redact(acceptance)) if acceptance else None,
        },
        "gaps": [
            "distributed multi-writer consistency and sharding",
            "real provider connectors with live keys, quotas, and monetary cost",
            "container/microVM sandbox for untrusted code",
            "managed KMS/HSM and external identity provider",
            "off-host custody of audit anchors/backups and public transparency log",
            "production load/availability gates 100/500/1000+",
        ],
        "verdict_ar": (
            "بوابة محلية قابلة للقراءة آليًا؛ لا تغلق S0-013 إنتاجيًا "
            "ولا تثبت حجمًا موزعًا"
        ),
    }
    # Yellow (warn) checks are declared limits, not failures:
    # the verdict names them pass_with_warnings instead of
    # hiding them or failing a honestly-labelled installation.
    report["ok"] = all(
        c["status"] in {"pass", "warn", "not_applicable"}
        for c in checks)
    report["sod_independence"] = next(
        (c for c in checks if c["name"] == "sod_independence"), None)
    report["wrapper_peercred"] = next(
        (c for c in checks if c["name"] == "wrapper_peercred"), None)
    report["owner_key_delegation"] = next(
        (c for c in checks
         if c["name"] == "owner_key_delegation"), None)
    report["human_key_algs"] = next(
        (c for c in checks if c["name"] == "human_key_algs"), None)
    # Q4: computed trust facts at gate top level (F8).
    report["trust_model"] = (
        trust["trust_model"] if state_path else None)
    report["trust_model_color"] = (
        trust["trust_model_color"] if state_path else None)
    report["hmac_humans"] = (
        trust["hmac_humans"] if state_path else None)
    report["ed25519_humans"] = (
        trust["ed25519_humans"] if state_path else None)
    from .human_signer import HMAC_ONLY_PURPOSES
    report["hmac_only_purposes"] = list(HMAC_ONLY_PURPOSES)
    report["owner_key_in_process"] = owner_key_in_process
    report["plan_approvals_active"] = health["state"].get(
        "plan_approvals_active") if state_path else None
    report["approval_independence"] = (
        health["state"].get("approval_independence")
        if state_path else None)
    report["wrappers_without_peercred"] = list(wrappers_without)
    report["verdict"] = (
        "pass_with_warnings" if report["ok"] and any(
            c["status"] in {"warn", "not_applicable"} for c in checks)
        else "pass" if report["ok"] else "fail_or_not_run")
    report["state_classification"] = (
        classification if state_path else None)
    report["simulated_contamination"] = bool(
        state.get("simulated_contamination")) if state_path else None
    report["report_digest"] = digest(redact(report))
    return report
