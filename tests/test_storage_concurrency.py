"""M-01: concurrent readers/writers on one SQLiteStore must be exact.

The store shares one sqlite3 connection (check_same_thread=False)
between orchestrator threads.  The pre-0.10.4 ``_execute`` released
the lock after ``execute`` and returned the live cursor, so a second
thread's statement could interleave before ``fetchall`` and corrupt
the first read: empty ``PRAGMA table_info`` column sets (surfacing as
the false "plan_approvals has no MAC column (pre-U3 state)" refusal),
truncated rows, and IndexError.  It failed closed, but it failed
legitimate plans at random (~20% for one acceptance test) and made
release verification non-deterministic.

This stress test drives only the public store interface -- the same
``load_records("plan_approvals")`` path whose PRAGMA read failed --
with many reader and writer threads and a tiny GIL switch interval
so interleavings that used to need luck happen constantly.  On the
old pattern it fails within a second or two (false MAC-column
StorageError / IndexError / missing seed rows); with rows fetched
inside the lock it is exact every run.
"""

import sys
import tempfile
import threading
import unittest
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.storage import SQLiteStore


class _LockCheckingCursor:
    """Cursor proxy recording whether fetch ran under the lock."""

    def __init__(self, cursor, lock, violations):
        self._cursor = cursor
        self._lock = lock
        self._violations = violations

    def fetchall(self):
        # Deterministic (audit N-09): if fetchall runs outside
        # store._lock, another thread can acquire it right now.
        # The old race test killed m159 only when scheduling
        # cooperated (3/6 survivals under load); this check does
        # not depend on timing at all.
        acquired = []

        def probe():
            if self._lock.acquire(blocking=False):
                acquired.append(True)
                self._lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join(timeout=10)
        if acquired:
            self._violations.append("fetchall outside store lock")
        return self._cursor.fetchall()

    @property
    def rowcount(self):
        return self._cursor.rowcount


class _LockCheckingConnection:
    def __init__(self, conn, lock, violations):
        self._conn = conn
        self._lock = lock
        self._violations = violations

    def execute(self, sql, params=()):
        return _LockCheckingCursor(
            self._conn.execute(sql, params), self._lock,
            self._violations)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class StorageConcurrencyTests(unittest.TestCase):
    def test_fetchall_runs_under_store_lock_deterministic(self):
        # N-09 killer for m159-cursor-escapes-lock: rows must be
        # fetched while the store lock is held, proven by lock
        # ownership at fetch time, not by a timing race.
        with tempfile.TemporaryDirectory() as tmp:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(Path(tmp) / "state.db")
            store.save_record(
                "plan_approvals", {"id": "seed-1", "status": "ok"})
            violations: list[str] = []
            real_conn = store._conn
            store._conn = _LockCheckingConnection(
                real_conn, store._lock, violations)
            try:
                rows = store.load_records("plan_approvals")
                self.assertEqual([r["id"] for r in rows], ["seed-1"])
                store.save_record(
                    "signed_nonces", {"id": "n-1", "v": 1})
            finally:
                store._conn = real_conn
                store.close()
            self.assertEqual(violations, [])

    def test_concurrent_read_write_no_cursor_corruption(self):
        errors: list[str] = []
        stop = threading.Event()
        with tempfile.TemporaryDirectory() as tmp:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(Path(tmp) / "state.db")
            seed = {f"seed-{i}" for i in range(20)}
            for seed_id in sorted(seed):
                store.save_record(
                    "plan_approvals",
                    {"id": seed_id, "status": "approved"})

            def fail(message: str) -> None:
                errors.append(message)
                stop.set()

            def reader(number: int) -> None:
                try:
                    for _ in range(150):
                        if stop.is_set():
                            return
                        rows = store.load_records("plan_approvals")
                        ids = {row["id"] for row in rows}
                        if not seed <= ids:
                            fail(f"reader{number}: missing seed rows "
                                 f"{sorted(seed - ids)}")
                            return
                        summary = store.summary()
                        if summary["components"] != 0 \
                                or summary["audit_events"] < 0:
                            fail(f"reader{number}: inconsistent summary "
                                 f"components={summary['components']}")
                            return
                        notes, _counter = store.load_demo_notes()
                        if not all(isinstance(v, str)
                                   for v in notes.values()):
                            fail(f"reader{number}: corrupt demo notes")
                            return
                except BaseException as exc:  # noqa: BLE001 - reported below
                    fail(f"reader{number}: {type(exc).__name__}: {exc}")

            def writer(number: int) -> None:
                try:
                    for i in range(100):
                        if stop.is_set():
                            return
                        store.save_record(
                            "signed_nonces",
                            {"id": f"w{number}-{i}", "v": i})
                        store.save_demo_note(f"note-{number}", str(i), i)
                except BaseException as exc:  # noqa: BLE001 - reported below
                    fail(f"writer{number}: {type(exc).__name__}: {exc}")

            old_interval = sys.getswitchinterval()
            sys.setswitchinterval(1e-6)
            try:
                threads = (
                    [threading.Thread(target=reader, args=(i,))
                     for i in range(6)]
                    + [threading.Thread(target=writer, args=(i,))
                       for i in range(4)])
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=120)
            finally:
                sys.setswitchinterval(old_interval)
            self.assertFalse(
                any(thread.is_alive() for thread in threads),
                "stress threads did not finish (deadlock?)")
            # Final state is exactly the seed set: writers never
            # touched plan_approvals, so nothing may be lost or added.
            final_ids = {row["id"]
                         for row in store.load_records("plan_approvals")}
            store.close()
        self.assertEqual(errors, [])
        self.assertEqual(final_ids, seed)


if __name__ == "__main__":
    unittest.main()
