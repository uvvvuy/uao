"""P10 unit evidence: independent invocation counter + sink fencing.

No full cluster is started here; these are the handler/sink-level
properties the cluster test's exactly-once check relies on.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from uao.cluster import ClusterError, effect_file_handler, effect_sink_stats


class EffectSinkEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.effect_file = Path(self.tmp.name) / "effects.log"
        self.handler = effect_file_handler(self.effect_file)

    def test_invocations_counted_before_dedupe(self):
        first = self.handler({"idempotency_key": "k1", "fencing_generation": 1})
        second = self.handler({"idempotency_key": "k1", "fencing_generation": 2})
        self.assertTrue(first["result"]["applied"])
        self.assertFalse(second["result"]["applied"])
        self.assertTrue(second["result"]["deduplicated"])
        stats = effect_sink_stats(self.effect_file, key="k1")
        # The check that could not fail before: unique effect is 1, but
        # the repetition is visible as invocations == 2.
        self.assertEqual(stats["unique_effects"], 1)
        self.assertEqual(stats["effect_lines"], 1)
        self.assertEqual(stats["invocations"], 2)
        self.assertTrue((Path(self.tmp.name) / "invocations.log").exists())

    def test_stale_fencing_token_refused_at_sink(self):
        self.handler({"idempotency_key": "k1", "fencing_generation": 5})
        with self.assertRaises(ClusterError) as ctx:
            self.handler({"idempotency_key": "k1", "fencing_generation": 3})
        self.assertEqual(ctx.exception.code, "stale_fencing")
        stats = effect_sink_stats(self.effect_file, key="k1")
        self.assertEqual(stats["unique_effects"], 1)
        self.assertEqual(stats["max_fencing_token"], 5)
        # The refused call is still counted as an invocation.
        self.assertEqual(stats["invocations"], 2)

    def test_newer_token_dedupes_and_other_key_unaffected(self):
        self.handler({"idempotency_key": "k1", "fencing_token": 5})
        again = self.handler({"idempotency_key": "k1", "fencing_token": 7})
        self.assertTrue(again["result"]["deduplicated"])
        other = self.handler({"idempotency_key": "k2", "fencing_token": 1})
        self.assertTrue(other["result"]["applied"])
        stats = effect_sink_stats(self.effect_file)
        self.assertEqual(stats["unique_effects"], 2)
        self.assertEqual(stats["invocations"], 3)

    def test_no_token_still_idempotent_and_counted(self):
        self.handler({"idempotency_key": "k1"})
        self.handler({"idempotency_key": "k1"})
        stats = effect_sink_stats(self.effect_file, key="k1")
        self.assertEqual(stats["unique_effects"], 1)
        self.assertEqual(stats["invocations"], 2)
        self.assertIsNone(stats["max_fencing_token"])


if __name__ == "__main__":
    unittest.main()
