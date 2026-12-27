"""One identity namespace for the whole kernel (U2).

An identity id has exactly one kind, everywhere: a name that is a
``human`` principal cannot also be an ``agent`` actor, a ``company``
binding, or anything else.  The index is kernel-owned state: rows
are MAC-signed in the store (authority rows, like principals and
actor bindings), and both enrollment (``PrincipalRegistry``) and
actor binding (``ActorBindingRegistry``) check and claim through
the same index instance the kernel hands them.

Migration (pre-U2 states): constructing the index over a store
observes every active principal and every actor binding already
there.  A name found with two kinds is not silently resolved and
does not stop the kernel from starting -- it is marked
``identity_conflict`` in the index (and in ``status``), and every
execution, binding, and enrollment under that name refuses until
the conflict is resolved with the owner's envelope and the
concerned human's envelope (see ``Kernel.resolve_identity_conflict``).
A conflict whose human side has no registered human principal
cannot be resolved that way -- nobody can consent for that human --
so it stays refused, fail-closed, rather than being downgraded.
"""

from __future__ import annotations

import threading
from typing import Any

from ..errors import IdentityError

HUMAN_KINDS = frozenset({"human", "user"})
MACHINE_KINDS = frozenset({"agent", "system", "company", "team"})
IDENTITY_KINDS = HUMAN_KINDS | MACHINE_KINDS

STATUS_ACTIVE = "active"
STATUS_CONFLICT = "identity_conflict"


class IdentityIndex:
    """id -> fixed kind, durable (MAC rows) when store-backed."""

    def __init__(self, store: Any | None = None) -> None:
        self._store = store
        self._lock = threading.RLock()
        self.records: dict[str, dict[str, Any]] = {}
        if store is not None:
            for data in store.load_identities():
                record = {
                    "id": str(data["id"]),
                    "kind": str(data["kind"]),
                    "status": str(data.get("status", STATUS_ACTIVE)),
                    "conflict_kinds": sorted(
                        str(item)
                        for item in data.get("conflict_kinds", ())),
                    "source": str(data.get("source", "")),
                }
                self.records[record["id"]] = record
            self._migrate_from_store()

    # -- migration over pre-U2 state -----------------------------------
    def _migrate_from_store(self) -> None:
        """Observe existing principals/bindings; mark collisions.

        Only *active* principals are observed: a revoked principal
        row is history, and re-observing it would resurrect a
        conflict that resolution already settled by revoking it.
        The identity's kind itself stays claimed forever either way
        (the index row is never deleted), so a revoked name cannot
        be re-enrolled under a different kind.
        """
        assert self._store is not None
        for data, _key in self._store.load_principals():
            if str(data.get("status", "active")) == "active":
                self.observe(
                    str(data["id"]), str(data["kind"]),
                    source="principal")
        for data in self._store.load_actor_bindings():
            self.observe(
                str(data["actor_id"]), str(data["kind"]),
                source="actor_binding")

    def _persist(self, record: dict[str, Any]) -> None:
        if self._store is not None \
                and not getattr(self._store, "read_only", False):
            self._store.save_identity(record)

    # -- queries ---------------------------------------------------------
    def get(self, identity_id: str) -> dict[str, Any] | None:
        record = self.records.get(identity_id)
        return dict(record) if record is not None else None

    def is_conflicted(self, identity_id: str) -> bool:
        record = self.records.get(identity_id)
        return record is not None \
            and record["status"] == STATUS_CONFLICT

    def conflicts(self) -> list[dict[str, Any]]:
        return [
            dict(record) for record in sorted(
                self.records.values(), key=lambda item: item["id"])
            if record["status"] == STATUS_CONFLICT]

    def check(self, identity_id: str, kind: str) -> None:
        """Refuse a kind that collides with the namespace (U2)."""
        record = self.records.get(identity_id)
        if record is not None and record["status"] == STATUS_CONFLICT:
            raise IdentityError(
                f"identity_conflict: identity {identity_id!r} exists "
                f"with conflicting kinds "
                f"{sorted(record['conflict_kinds'])}; execution, "
                "binding, and enrollment under this name are refused "
                "until the conflict is resolved with the owner's "
                "envelope and the concerned human's envelope")
        if record is not None and record["kind"] != kind:
            raise IdentityError(
                f"identity id already exists with kind {record['kind']}")

    def assert_not_conflicted(self, identity_id: str) -> None:
        """Execution gate: a conflicted name speaks for nobody."""
        record = self.records.get(identity_id)
        if record is not None and record["status"] == STATUS_CONFLICT:
            raise IdentityError(
                f"identity_conflict: identity {identity_id!r} exists "
                f"with conflicting kinds "
                f"{sorted(record['conflict_kinds'])}; execution under "
                "this name is refused until the conflict is resolved "
                "with the owner's envelope and the concerned human's "
                "envelope")

    # -- claims ------------------------------------------------------------
    def claim(self, identity_id: str, kind: str, *,
              source: str = "") -> dict[str, Any]:
        """Claim ``identity_id`` for ``kind`` forever, or refuse."""
        with self._lock:
            self.check(identity_id, kind)
            record = self.records.get(identity_id)
            if record is None:
                record = {
                    "id": identity_id, "kind": kind,
                    "status": STATUS_ACTIVE, "conflict_kinds": [],
                    "source": source,
                }
                self._persist(record)
                self.records[identity_id] = record
            return dict(record)

    def observe(self, identity_id: str, kind: str, *,
                source: str = "") -> dict[str, Any]:
        """Migration observation: record, or mark a collision.

        Unlike :meth:`claim` this never raises on a collision --
        pre-U2 state must load so the kernel can report and resolve
        the conflict instead of refusing to start.
        """
        with self._lock:
            record = self.records.get(identity_id)
            if record is None:
                record = {
                    "id": identity_id, "kind": kind,
                    "status": STATUS_ACTIVE, "conflict_kinds": [],
                    "source": source,
                }
                self._persist(record)
                self.records[identity_id] = record
                return dict(record)
            if record["status"] == STATUS_CONFLICT:
                if kind not in record["conflict_kinds"]:
                    record = {
                        **record,
                        "conflict_kinds": sorted(
                            {*record["conflict_kinds"], kind}),
                    }
                    self._persist(record)
                    self.records[identity_id] = record
                return dict(record)
            if record["kind"] != kind:
                record = {
                    **record,
                    "status": STATUS_CONFLICT,
                    "conflict_kinds": sorted({record["kind"], kind}),
                }
                self._persist(record)
                self.records[identity_id] = record
            return dict(record)

    def resolve_conflict(self, identity_id: str,
                         kind: str) -> dict[str, Any]:
        """Settle a conflict on ``kind`` (envelopes checked by caller).

        The caller (kernel) verifies the owner + concerned-human
        envelopes and removes the losing side's bindings/principal
        before calling this; the index only records the outcome.
        """
        with self._lock:
            record = self.records.get(identity_id)
            if record is None \
                    or record["status"] != STATUS_CONFLICT:
                raise IdentityError(
                    f"identity {identity_id!r} has no identity_conflict "
                    "to resolve")
            if kind not in record["conflict_kinds"]:
                raise IdentityError(
                    f"identity_conflict resolution kind {kind!r} is not "
                    f"one of the conflicting kinds "
                    f"{sorted(record['conflict_kinds'])} for "
                    f"{identity_id!r}")
            resolved = {
                **record, "kind": kind, "status": STATUS_ACTIVE,
                "conflict_kinds": [],
            }
            self._persist(resolved)
            self.records[identity_id] = resolved
            return dict(resolved)
