"""Proactive attack on 0.10.39, confirmed by execution with the
owner's permission: short numeric runs judged whole, JSON-scanner
blind spots, exponent overflow to Infinity, quoted duplicate
YAML keys in list items."""

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import strict_json_loads
from uao.errors import ValidationError
from uao.inbox import parse_simple_yaml
from uao.isolation import _host_is_private


def _json_reader_offenders(tree: ast.AST) -> list[str]:
    """Every bare-JSON-reader form, not just json.loads by name.

    Aliased module imports, from-imports, JSONDecoder, and
    getattr indirection are the same reader wearing another
    spelling; embedded code strings are judged after whitespace
    normalisation so ``json . loads`` cannot slip past.
    """
    offenders: list[str] = []
    module_aliases = {"json", "_json"}
    reader_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json" or alias.name.startswith("json."):
                    module_aliases.add(alias.asname or "json")
        elif isinstance(node, ast.ImportFrom) and node.module and \
                (node.module == "json"
                 or node.module.startswith("json.")):
            for alias in node.names:
                if alias.name in ("loads", "load", "JSONDecoder"):
                    reader_names.add(alias.asname or alias.name)
                    offenders.append(f"{node.lineno}:from-json-import")

    def root_name(node: ast.AST) -> str | None:
        while isinstance(node, ast.Attribute):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    def folded_text(node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(
                node.value, (str, bytes)):
            value = node.value
            return value.decode("utf-8", "ignore") \
                if isinstance(value, bytes) else value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = folded_text(node.left), folded_text(node.right)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.JoinedStr):
            parts = [folded_text(part) for part in node.values]
            if all(part is not None for part in parts):
                return "".join(parts)  # type: ignore[arg-type]
        return None

    folded_children = {
        id(child)
        for node in ast.walk(tree)
        if isinstance(node, (ast.BinOp, ast.JoinedStr))
        for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        text = folded_text(node) if isinstance(
            node, (ast.Constant, ast.BinOp, ast.JoinedStr)) \
            and id(node) not in folded_children else None
        if text is not None:
            squashed = re.sub(r"\s+", "", text)
            if any(form in squashed for form in (
                    "json.loads", "json.load(", "fromjsonimport",
                    "importjsonas", "JSONDecoder", "getattr(json")):
                if not all(guard in text for guard in (
                        "object_pairs_hook", "parse_constant",
                        "parse_float")):
                    offenders.append(f"{node.lineno}:embedded")
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in (
                "loads", "load", "JSONDecoder") and \
                root_name(func.value) in module_aliases:
            offenders.append(f"{node.lineno}:call")
        elif isinstance(func, ast.Attribute) and func.attr in (
                "loads", "load", "JSONDecoder") and \
                isinstance(func.value, ast.Call) and \
                ((isinstance(func.value.func, ast.Name)
                  and func.value.func.id == "__import__")
                 or (isinstance(func.value.func, ast.Attribute)
                     and func.value.func.attr == "import_module")) \
                and func.value.args \
                and isinstance(func.value.args[0], ast.Constant) \
                and func.value.args[0].value == "json":
            offenders.append(f"{node.lineno}:dynamic-import")
        elif isinstance(func, ast.Name) and func.id in reader_names:
            offenders.append(f"{node.lineno}:reader-call")
        elif isinstance(func, ast.Attribute) and func.attr == "decode" \
                and isinstance(func.value, ast.Call):
            inner = func.value.func
            if (isinstance(inner, ast.Attribute)
                    and inner.attr == "JSONDecoder") or \
                    (isinstance(inner, ast.Name)
                     and inner.id in reader_names):
                offenders.append(f"{node.lineno}:decoder-decode")
        elif isinstance(func, ast.Name) and func.id == "getattr" \
                and len(node.args) >= 2 \
                and isinstance(node.args[0], ast.Name) \
                and node.args[0].id in module_aliases \
                and isinstance(node.args[1], ast.Constant) \
                and node.args[1].value in (
                    "loads", "load", "JSONDecoder"):
            offenders.append(f"{node.lineno}:getattr")
    return offenders


class Audit01040(unittest.TestCase):
    def test_short_numeric_run_windows_scanned(self):
        for host in (
                "2027.127.0.1.example.com",
                "2027.127.1.example.com",
                "8.127.0.1.example.com",
                "2027-127-0-1.example.com",
                "2027_10_0_5.example.com",
                "999.192.168.1.example.com",
                "8.10.0.5.example.com",
                "300.172.16.1.example.com"):
            self.assertTrue(_host_is_private(host), host)
        # Explicit date-like exception, and ordinary names stay
        # public: the exception is named, not silent.
        for host in (
                "2027-01-01.example.com",
                "2027-10-01.example.com",
                "2027.01.01.example.com",
                "123.example.com", "8.8.8.8.nip.io",
                "8.8.example.com", "1.2.3.example.com",
                "2027.example.com"):
            self.assertFalse(_host_is_private(host), host)

    def test_scanner_sees_every_reader_spelling(self):
        snippets = [
            "from json import loads\nloads('{}')",
            "from json import loads as parse\nparse('{}')",
            "import json as j\nj.loads('{}')",
            "import json\njson.JSONDecoder().decode('{}')",
            "from json import JSONDecoder\nJSONDecoder().decode('{}')",
            "import json\ngetattr(json, 'loads')('{}')",
            "import json as j\ngetattr(j, 'load')(f)",
            "x = 'from json import loads'",
            "x = 'json . loads(1)'",
            "x = 'import json as j; j.loads(1)'",
            "import json.decoder\njson.decoder.JSONDecoder().decode('{}')",
            "from json.decoder import JSONDecoder\nJSONDecoder().decode('{}')",
            "__import__('json').loads('{}')",
            "import importlib\nimportlib.import_module('json').loads('{}')",
            "x = b'json.loads(1)'",
            "x = 'json.' + 'loads(1)'",
        ]
        for src in snippets:
            self.assertTrue(
                _json_reader_offenders(ast.parse(src)), src)
        # Writing is not reading.
        self.assertEqual(_json_reader_offenders(ast.parse(
            "import json\njson.dumps({})\n"
            "import json as j\nj.dump({}, f)")), [])

    def test_no_bare_json_reader_in_src_or_scripts(self):
        offenders = []
        for base in (ROOT / "src", ROOT / "scripts"):
            for path in sorted(base.rglob("*.py")):
                if path.name == "canonical.py":
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"))
                offenders.extend(
                    f"{path.relative_to(ROOT)}:{item}"
                    for item in _json_reader_offenders(tree))
        self.assertEqual(offenders, [])

    def test_strict_parser_rejects_exponent_overflow(self):
        for text in ('{"a":1e999}', '{"a":-1e999}',
                     '{"a":[1e400]}', '{"a":1E999}'):
            with self.assertRaises(ValueError, msg=text):
                strict_json_loads(text)
        self.assertEqual(strict_json_loads('{"a":1e308}'),
                         {"a": 1e308})
        self.assertEqual(strict_json_loads('{"a":0.5}'), {"a": 0.5})

    def test_yaml_quoted_duplicate_keys_rejected_everywhere(self):
        manifests = [
            'items:\n  - "actor": EVIL\n    actor: real\n',
            "items:\n  - actor: EVIL\n    'actor': real\n",
            'items:\n  - "actor": EVIL\n    "actor": real\n',
            '"actor": EVIL\nactor: real\n',
            "actor: EVIL\n'actor': real\n",
            'items:\n  - name: x\n    "name": y\n',
            'items:\n  - " actor ": EVIL\n    actor: real\n',
            # Flow mappings and merge keys are another reader's
            # mapping this subset does not interpret: refuse,
            # never carry them as opaque text.
            'a: {actor: 1, actor: 2}\n',
            'items:\n  - actor: EVIL\n    <<: real\n',
        ]
        for manifest in manifests:
            with self.assertRaises(ValidationError, msg=manifest):
                parse_simple_yaml(manifest)
        # Quoted keys alone remain readable, colon inside quotes
        # is part of the key.
        parsed = parse_simple_yaml(
            'items:\n  - "actor": real\n    role: x\n')
        self.assertEqual(parsed["items"][0]["actor"], "real")
        parsed = parse_simple_yaml('"a:b": 1\n')
        self.assertEqual(parsed, {"a:b": 1})


if __name__ == "__main__":
    unittest.main()
