"""Directive 7 rule 4: the external verifier is independent.

``uao.verify_use`` and ``uao.audit`` import nothing from
``uao.kernel`` or ``uao.security`` -- a verifier that shares
the kernel's code shares its blind spots.
"""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VerifierImportTests(unittest.TestCase):
    def test_no_kernel_or_security_imports(self):
        for name in ("verify_use.py", "audit.py"):
            tree = ast.parse(
                (ROOT / "src" / "uao" / name).read_text(
                    encoding="utf-8"))
            imported = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported += [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    imported.append(node.module or "")
            bad = [item for item in imported
                   if item.startswith(("kernel", "security",
                                       "uao.kernel",
                                       "uao.security"))]
            self.assertEqual(bad, [], f"{name} imports {bad}")


if __name__ == "__main__":
    unittest.main()
