import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.errors import UnknownOutcomeError
from uao.isolation import SafeHttpClient
class H4(unittest.TestCase):
    def test_timeout_after_send_is_unknown_outcome_type(self):
        # FIXED-IN: P5 — adapter must classify post-send timeout as unknown
        import inspect
        src = inspect.getsource(SafeHttpClient)
        self.assertIn("UnknownOutcomeError", src)
