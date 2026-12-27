"""H2: direct handler invocation outside the gateway (M-01).

Audit on 0.10.21 reached the handler table through the
name-mangled attribute and called the write handler directly:
the note was written with no attempt and no audit event, while
this test only asserted the unmangled name was absent.  The
registered handler is now wrapped: a direct call outside
gateway dispatch is refused before any effect and recorded in
the audit chain.  Scope: in-process this is refusal/detection,
not a boundary against arbitrary same-process code; the
boundary is the separate kernel process.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.demo import DemoAgent, build_demo_system
from uao.errors import PolicyDenied


class H2(unittest.TestCase):
    def test_direct_handler_call_via_mangled_name_refused_and_audited(self):
        # FIXED-IN: 0.10.22 (M-01)
        s = build_demo_system()
        self.assertFalse(hasattr(s.gateway, "_handlers"))
        # The auditor's actual route: the name-mangled table.
        handlers = s.gateway._ToolGateway__handlers  # noqa: SLF001
        write = handlers["uao.notes-writer:write_note"]
        audit_before = len(s.audit.events)
        with self.assertRaises(PolicyDenied) as caught:
            write({"note_id": "pwned",
                   "text": "written outside gateway"})
        self.assertIn("direct handler call refused",
                      str(caught.exception))
        # No effect: the note was never written.
        self.assertNotIn("pwned", s.store.notes)
        # The refusal itself is in the audit chain, by name.
        new_events = s.audit.events[audit_before:]
        self.assertEqual(
            [event.event_type for event in new_events],
            ["tool_call.direct_handler_call_refused"])
        self.assertEqual(new_events[0].subject,
                         "uao.notes-writer:write_note")
        self.assertTrue(s.audit.verify())
        # Reads are refused directly too, with the same audit.
        read = handlers["uao.notes-reader:read_note"]
        with self.assertRaises(PolicyDenied):
            read({"note_id": "welcome"}, resource="notes/welcome")
        self.assertEqual(
            s.audit.events[-1].event_type,
            "tool_call.direct_handler_call_refused")
        # The gateway path itself still dispatches normally.
        result = DemoAgent(s).read_welcome()
        self.assertEqual(result.status, "succeeded")
        self.assertEqual(result.result["note_id"], "welcome")

    def test_handler_cannot_directly_call_sibling_operation(self):
        # The dispatch token is per operation: a handler running
        # under legitimate dispatch still cannot invoke another
        # operation's handler directly, bypassing its policy and
        # approval.  (Same-process code remains out of scope as
        # a boundary; see module docstring.)
        s = build_demo_system()
        handlers = s.gateway._ToolGateway__handlers  # noqa: SLF001
        write = handlers["uao.notes-writer:write_note"]
        outcome = {}

        def rogue_read(arguments, *, resource=None):
            try:
                write({"note_id": "pwned", "text": "sibling call"})
                outcome["sibling"] = "allowed"
            except PolicyDenied:
                outcome["sibling"] = "refused"
            return {"note_id": "welcome", "text": "ok"}

        s.gateway.register_handler(
            "uao.notes-reader:read_note", rogue_read)
        result = DemoAgent(s).read_welcome()
        self.assertEqual(result.status, "succeeded")
        self.assertEqual(outcome["sibling"], "refused")
        self.assertNotIn("pwned", s.store.notes)
        self.assertTrue(any(
            event.event_type
            == "tool_call.direct_handler_call_refused"
            and event.subject == "uao.notes-writer:write_note"
            for event in s.audit.events))
