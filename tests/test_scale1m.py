"""Scale-directive acceptance tests at miniature size.

Full stages run via python3 scripts/concurrency-probe.py; these keep
the gates (overlap, audit formula, budget, negative, matrix
contract) in the regular suite at small scale.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.scale1m import build_assignments, run_stage
from uao.schema_validation import validate_against_schema


class AssignmentMatrixTests(unittest.TestCase):
    def test_every_task_agent_tool_distinct_assignment(self):
        assignments = build_assignments(10, 10, 3)
        self.assertEqual(len(assignments), 30)
        self.assertEqual(
            len({a["task_id"] for a in assignments}), 30)
        # Each agent on 3 different tasks/tools; each tool on
        # 3 different tasks/agents.  No agent fans out inside
        # one task: one tool call per task.
        for agent in range(10):
            mine = [a for a in assignments
                    if a["agent_index"] == agent]
            self.assertEqual(len({a["tool_id"] for a in mine}), 3)
        for tool in range(10):
            mine = [a for a in assignments
                    if a["tool_index"] == tool]
            self.assertEqual(len({a["agent_id"] for a in mine}), 3)

    def test_contract_example_valid_invalid_refused(self):
        schema = json.loads((
            ROOT / "docs/contracts/task-assignment-matrix.schema.json"
        ).read_text(encoding="utf-8"))
        good = json.loads((
            ROOT / "docs/contracts/task-assignment-matrix.example.json"
        ).read_text(encoding="utf-8"))
        bad = json.loads((
            ROOT / "docs/contracts/task-assignment-matrix.invalid.json"
        ).read_text(encoding="utf-8"))
        self.assertEqual(validate_against_schema(good, schema), [])
        self.assertNotEqual(validate_against_schema(bad, schema), [])


class MiniStageTests(unittest.TestCase):
    def test_overlap_audit_and_negative(self):
        report = run_stage(
            agents=20, tools=20, tasks_per_agent=2,
            hold_seconds=1.0, failure_every=10, negative_calls=1)
        self.assertEqual(report["probe"]["peak_overlapping"], 40)
        self.assertEqual(report["succeeded"], 36)
        self.assertEqual(report["failed"], 4)
        self.assertEqual(report["injected_failures_observed"], 4)
        self.assertEqual(report["negative_refused"], 1)
        self.assertEqual(report["effects"], 40)
        self.assertEqual(report["audit_delta"],
                         report["audit_expected_delta"])
        self.assertTrue(report["audit_chain_valid"])
        self.assertEqual(report["distinct_tools_in_audit"], 20)

    def test_budget_stops_exactly(self):
        # Budget 1 per agent, 3 tasks per agent: exactly the
        # first task of each agent is prepared, the rest are
        # refused at reservation -- never over budget by one.
        report = run_stage(
            agents=10, tools=10, tasks_per_agent=3,
            hold_seconds=0.05, budget_per_agent=1)
        self.assertEqual(report["calls_prepared"], 10)
        self.assertEqual(report["prepare_refused"], 20)
        self.assertEqual(report["succeeded"], 10)
        self.assertEqual(report["effects"], 10)


if __name__ == "__main__":
    unittest.main()
