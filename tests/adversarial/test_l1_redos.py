import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.schema_validation import check_schema_document
class L1(unittest.TestCase):
    def test_nested_quantifier_rejected(self):
        # FIXED-IN: P2
        errors = check_schema_document({"type": "string", "pattern": "^(a{1,10}){1,10}$"})
        self.assertTrue(errors)
