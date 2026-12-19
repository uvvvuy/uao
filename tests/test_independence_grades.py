"""U4/U5 (directive 4): independence grades + wrapper custody.

D6-D9 in tests/adversarial/test_round4.py pin the acceptance
paths through a real kernel process; these tests pin the rest at
kernel-object level: grade derivation (declared vs OS-separated
provenance, never a bare quorum), join refusals (complete
quorum, single_operator, no peercred, asserted uid field),
wrapper enrollment custody (os_uid or declared no_peercred bound
by the envelope), wrapper key resolution outside the state
directory, and approval records carrying the grade at approval
time.  The positive quorum_os_separated path needs a genuinely
different OS user and is verified manually (docs/
DEPLOYMENT_KERNEL.md), never by faking a uid here: the join
tests below use this process's real uid or refuse.
"""

from __future__ import annotations

import os
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import digest  # noqa: E402
from uao.errors import IdentityError  # noqa: E402
from uao.kernel import Kernel  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    assert_wrapper_key_outside_state_dir, principal_key_file)
from uao.kernel.principals import (  # noqa: E402
    QUORUM_DECLARED_WARNING_AR)
from uao.models import Identity  # noqa: E402
from uao.ops import gate_report  # noqa: E402
from uao.storage import SQLiteStore  # noqa: E402
from uao.vault import IdentityKeyring  # noqa: E402


def sign(key: bytes, signer_id: str, kind: str, purpose: str,
         payload: dict) -> dict:
    keyring = IdentityKeyring()
    keyring.load_signing_key(Identity(id=signer_id, kind=kind), key)
    return keyring.sign(
        signer=Identity(id=signer_id, kind=kind), purpose=purpose,
        payload=payload)


class GradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = {
            name: secrets.token_bytes(32) for name in
            ("founder-1", "founder-2", "approver-1",
             "runtime:service")}
        self.kernel = Kernel(simulated=False)

    def init_founder(self, **kwargs) -> None:
        self.kernel.enroll_first_admin(
            "founder-1", controller="person-founder-1",
            key_bytes=self.keys["founder-1"], **kwargs)

    def join_envelope(self, principal_id="founder-2",
                      controller="person-founder-2",
                      key=None) -> dict:
        key = key or self.keys[principal_id]
        return sign(key, principal_id, "human", "admin_join", {
            "principal_id": principal_id, "kind": "human",
            "controller": controller,
            "key_fingerprint": digest({"key": key.hex()})})

    def join(self, peer_uid):
        return self.kernel.join_founding_admin(
            envelope=self.join_envelope(),
            principal_id="founder-2", kind="human",
            controller="person-founder-2",
            key_bytes=self.keys["founder-2"], peer_uid=peer_uid)

    def test_same_command_founding_is_declared_with_warning(self):
        self.init_founder(founding_admins=[{
            "id": "founder-2", "kind": "human",
            "controller": "person-founder-2",
            "key_bytes": self.keys["founder-2"]}])
        principals = self.kernel.principals
        self.assertEqual(
            principals.approval_independence(), "quorum_declared")
        self.assertEqual(
            principals.sod_warning_ar(), QUORUM_DECLARED_WARNING_AR)
        # Joining is closed once the founding quorum is complete.
        with self.assertRaises(IdentityError) as caught:
            self.kernel.join_founding_admin(
                envelope=self.join_envelope("founder-3",
                                            "person-founder-3",
                                            secrets.token_bytes(32)),
                principal_id="founder-3", kind="human",
                controller="person-founder-3",
                key_bytes=secrets.token_bytes(32),
                peer_uid=os.getuid())
        self.assertIn("already complete", str(caught.exception))

    def test_join_same_real_uid_stays_declared(self):
        # First founder proven by the init process uid (this
        # process), joiner peercred uid is the same real uid.
        self.init_founder(os_uid=os.getuid(),
                          os_uid_source="init_process")
        record = self.join(peer_uid=os.getuid())
        self.assertEqual(record.os_uid, os.getuid())
        self.assertEqual(record.os_uid_source, "peercred")
        self.assertEqual(record.founding_via, "admin_join")
        principals = self.kernel.principals
        self.assertEqual(
            principals.approval_independence(), "quorum_declared")
        self.assertEqual(
            principals.sod_warning_ar(), QUORUM_DECLARED_WARNING_AR)

    def test_join_without_peercred_refused(self):
        self.init_founder(os_uid=os.getuid(),
                          os_uid_source="init_process")
        with self.assertRaises(IdentityError) as caught:
            self.join(peer_uid=None)
        self.assertIn("SO_PEERCRED", str(caught.exception))
        self.assertIsNone(
            self.kernel.principals.get("founder-2"))

    def test_join_single_operator_refused(self):
        self.init_founder(single_operator=True)
        self.assertEqual(
            self.kernel.principals.approval_independence(),
            "single_operator")
        with self.assertRaises(IdentityError) as caught:
            self.join(peer_uid=os.getuid())
        self.assertIn("single_operator", str(caught.exception))

    def test_asserted_first_uid_is_not_proven(self):
        # An asserted --os-uid that the init process did not run
        # as is recorded declared; even a peercred join cannot
        # upgrade the grade on an unproven first uid.
        self.init_founder(os_uid=os.getuid() + 4242)
        record = self.kernel.principals.get("founder-1")
        self.assertEqual(record.os_uid_source, "declared")
        self.join(peer_uid=os.getuid())
        self.assertEqual(
            self.kernel.principals.approval_independence(),
            "quorum_declared")

    def test_simulated_grade(self):
        kernel = Kernel(simulated=True)
        self.assertEqual(
            kernel.principals.approval_independence(), "simulated")
        self.assertIsNone(kernel.principals.sod_warning_ar())


class WrapperCustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.owner_key = secrets.token_bytes(32)
        self.wrapper_key = secrets.token_bytes(32)
        self.kernel = Kernel(simulated=False)
        self.kernel.enroll_first_admin(
            "vooo", controller="person-vooo",
            key_bytes=self.owner_key, single_operator=True)

    def enroll_wrapper(self, *, os_uid=None, no_peercred=False,
                       bind_no_peercred=None):
        payload = {
            "principal_id": "runtime:service", "kind": "system",
            "controller": "wrapper",
            "key_fingerprint": digest(
                {"key": self.wrapper_key.hex()}),
            "os_uid": os_uid}
        if bind_no_peercred is not None:
            payload["no_peercred"] = bind_no_peercred
        envelope = sign(
            self.owner_key, "vooo", "human", "principal_enroll",
            payload)
        return self.kernel.enroll_principal(
            envelope=envelope, principal_id="runtime:service",
            kind="system", controller="wrapper",
            key_bytes=self.wrapper_key,
            roles=frozenset({"runtime"}), os_uid=os_uid,
            no_peercred=no_peercred)

    def test_wrapper_without_os_uid_or_declaration_refused(self):
        with self.assertRaises(IdentityError) as caught:
            self.enroll_wrapper()
        message = str(caught.exception)
        self.assertIn("os_uid", message)
        self.assertIn("--no-peercred", message)

    def test_declared_no_peercred_must_be_envelope_bound(self):
        with self.assertRaises(IdentityError) as caught:
            self.enroll_wrapper(no_peercred=True)
        self.assertIn("no_peercred", str(caught.exception))
        record = self.enroll_wrapper(
            no_peercred=True, bind_no_peercred=True)
        self.assertTrue(record.no_peercred)
        self.assertEqual(
            self.kernel.principals.wrappers_without_peercred(),
            ["runtime:service"])

    def test_wrapper_with_os_uid_not_listed(self):
        record = self.enroll_wrapper(os_uid=os.getuid())
        self.assertEqual(record.os_uid, os.getuid())
        self.assertEqual(
            self.kernel.principals.wrappers_without_peercred(), [])

    def test_no_peercred_and_os_uid_contradictory(self):
        with self.assertRaises(IdentityError):
            self.enroll_wrapper(
                os_uid=os.getuid(), no_peercred=True,
                bind_no_peercred=True)


class WrapperKeyFileTests(unittest.TestCase):
    def test_default_resolution_outside_state_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state" / "state.db"
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("UAO_WRAPPER_KEY_DIR", None)
                target = principal_key_file(state, "runtime:service")
            self.assertNotEqual(target.parent, state.parent)
            self.assertNotIn(state.parent, target.parents)
            self.assertEqual(target.parent.name, "wrapper-keys")

    def test_env_and_explicit_option_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state" / "state.db"
            env_dir = Path(tmp) / "env-keys"
            with mock.patch.dict(
                    os.environ,
                    {"UAO_WRAPPER_KEY_DIR": str(env_dir)}):
                self.assertEqual(
                    principal_key_file(
                        state, "runtime:service").parent, env_dir)
            explicit = Path(tmp) / "explicit-keys"
            self.assertEqual(
                principal_key_file(
                    state, "runtime:service",
                    wrapper_key_dir=explicit).parent, explicit)

    def test_inside_state_directory_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state" / "state.db"
            inside = state.parent / "runtime-service.key"
            with self.assertRaises(IdentityError) as caught:
                assert_wrapper_key_outside_state_dir(
                    state, "runtime:service", inside)
            message = str(caught.exception).lower()
            self.assertIn("wrapper key", message)
            self.assertIn("state directory", message)
            # A human's own key placement is not guarded here.
            assert_wrapper_key_outside_state_dir(
                state, "vooo", inside)


class ApprovalGradeTests(unittest.TestCase):
    def test_approval_record_grade_at_approval_time(self):
        kernel = Kernel(simulated=False)
        owner_key, approver_key = (secrets.token_bytes(32),
                                   secrets.token_bytes(32))
        kernel.enroll_first_admin(
            "founder-1", controller="person-founder-1",
            key_bytes=owner_key,
            founding_admins=[{
                "id": "founder-2", "kind": "human",
                "controller": "person-founder-2",
                "key_bytes": secrets.token_bytes(32)}])
        envelope = sign(
            owner_key, "founder-1", "human", "principal_enroll", {
                "principal_id": "approver-1", "kind": "human",
                "controller": "person-approver",
                "key_fingerprint": digest(
                    {"key": approver_key.hex()}),
                "roles": ["approver"], "os_uid": None})
        with self.assertRaises(IdentityError):
            # One founding admin alone cannot enroll an approver
            # in quorum mode; the grade is declared, the rule is
            # still k=2.
            kernel.enroll_principal(
                envelope=envelope, principal_id="approver-1",
                kind="human", controller="person-approver",
                key_bytes=approver_key,
                roles=frozenset({"approver"}))
        approval = kernel.approvals.request(
            action_digest="sha256:" + "a" * 64,
            requested_by="runtime:service", summary="grade")
        self.assertEqual(
            approval.approval_independence, "quorum_declared")


class GateGradeTests(unittest.TestCase):
    def test_gate_yellow_for_declared_and_no_peercred(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state" / "state.db"
            state.parent.mkdir(parents=True)
            kernel_key = root / "kernel-keys" / "kernel.key"
            owner_key = secrets.token_bytes(32)
            wrapper_key = secrets.token_bytes(32)
            store = SQLiteStore(state, kernel_key_file=kernel_key)
            try:
                kernel = Kernel(store)
                kernel.enroll_first_admin(
                    "me", controller="person-me", key_bytes=owner_key,
                    founding_admins=[{
                        "id": "me-too", "kind": "human",
                        "controller": "person-me-too",
                        "key_bytes": secrets.token_bytes(32)}])
                envelope = sign(
                    owner_key, "me", "human", "principal_enroll", {
                        "principal_id": "runtime:extra",
                        "kind": "system", "controller": "wrapper",
                        "key_fingerprint": digest(
                            {"key": wrapper_key.hex()}),
                        "os_uid": None, "no_peercred": True})
                kernel.enroll_principal(
                    envelope=envelope, principal_id="runtime:extra",
                    kind="system", controller="wrapper",
                    key_bytes=wrapper_key,
                    roles=frozenset({"runtime"}), no_peercred=True)
            finally:
                store.close()
            gate = gate_report(state_path=state)
            self.assertEqual(
                gate["approval_independence"], "quorum_declared")
            self.assertEqual(
                gate["wrappers_without_peercred"], ["runtime:extra"])
            sod = gate["sod_independence"]
            self.assertEqual(
                (sod["status"], sod["color"]), ("warn", "yellow"))
            self.assertIn(QUORUM_DECLARED_WARNING_AR, sod["detail"])
            wrapper = gate["wrapper_peercred"]
            self.assertEqual(
                (wrapper["status"], wrapper["color"]),
                ("warn", "yellow"))
            self.assertIn("runtime:extra", wrapper["detail"])


if __name__ == "__main__":
    unittest.main()
