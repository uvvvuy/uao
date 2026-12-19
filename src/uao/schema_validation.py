"""Small, dependency-free JSON Schema validator for UAO contracts.

The contracts in ``docs/contracts`` are JSON Schema draft 2020-12 documents.
This module implements the vocabulary those contracts actually use, plus the
common adjacent keywords needed to validate operation input/output schemas:
local ``$ref`` pointers, types, ``const``/``enum``, numeric and string bounds,
patterns and basic formats, arrays, objects, ``allOf``/``anyOf``/``oneOf``/
``not``, and ``if``/``then``/``else``.

It is deliberately fail-closed: an unsupported keyword that could change the
meaning of a schema, a non-local reference, or a malformed schema is reported
as a validation error instead of being silently ignored.  Annotation keywords
(``title``, ``description``, ``examples`` and friends) do not affect validity.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import uuid
from dataclasses import dataclass
from datetime import date, datetime, time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .canonical import canonical_json
from .errors import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_SOURCE_CONTRACTS = PROJECT_ROOT / "docs" / "contracts"
_PACKAGED_CONTRACTS = Path(__file__).resolve().parent / "data" / "contracts"
DEFAULT_CONTRACTS_DIR = (
    _SOURCE_CONTRACTS if _SOURCE_CONTRACTS.is_dir() else _PACKAGED_CONTRACTS
)

_ANNOTATION_KEYWORDS = {
    "$comment",
    "$id",
    "$schema",
    "$vocabulary",
    "default",
    "deprecated",
    "description",
    "examples",
    "readOnly",
    "title",
    "writeOnly",
}
# Keywords whose presence is structural and handled by the object/array logic
# or by reference resolution rather than as a standalone assertion.
_STRUCTURAL_KEYWORDS = {"$defs", "definitions"}
_SUPPORTED_KEYWORDS = _ANNOTATION_KEYWORDS | _STRUCTURAL_KEYWORDS | {
    "$anchor",
    "$dynamicAnchor",
    "$dynamicRef",
    "$ref",
    "additionalItems",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "contains",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "dependentRequired",
    "dependentSchemas",
    "else",
    "enum",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "format",
    "if",
    "items",
    "maxContains",
    "maxItems",
    "maxLength",
    "maxProperties",
    "maximum",
    "minContains",
    "minItems",
    "minLength",
    "minProperties",
    "minimum",
    "multipleOf",
    "not",
    "oneOf",
    "pattern",
    "patternProperties",
    "prefixItems",
    "properties",
    "propertyNames",
    "required",
    "then",
    "type",
    "unevaluatedItems",
    "unevaluatedProperties",
    "uniqueItems",
}
# These are recognised so a schema using them fails closed with a clear
# message; the UAO contracts do not use them.
_UNSUPPORTED_KEYWORDS = {
    "$dynamicAnchor",
    "$dynamicRef",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "unevaluatedItems",
    "unevaluatedProperties",
}

_MAX_DEPTH = 64
_MAX_NODES = 20000
_MAX_PATTERN_LENGTH = 512
_MAX_PATTERN_INPUT = 10000
_KNOWN_FORMATS = {
    "date-time", "date", "time", "uri", "iri", "uri-reference",
    "iri-reference", "uri-template", "hostname", "ipv4", "ipv6",
    "email", "uuid", "regex", "duration", "json-pointer",
}


@dataclass(frozen=True)
class SchemaIssue:
    """One validation failure, addressed by a JSON-path-like location."""

    path: str
    message: str
    keyword: str = ""

    def __str__(self) -> str:
        return f"{self.path}: {self.message}"


def _path_join(path: str, key: str) -> str:
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key, ensure_ascii=False)}]"


def _same_json(left: Any, right: Any) -> bool:
    """JSON equality where ``1`` and ``1.0`` match but ``True`` != ``1``."""

    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_json(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _same_json(a, b) for a, b in zip(left, right)
        )
    return left == right


def _type_matches(instance: Any, expected: str) -> bool:
    if expected == "null":
        return instance is None
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "object":
        return isinstance(instance, dict)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "integer":
        if isinstance(instance, bool):
            return False
        if isinstance(instance, int):
            return True
        return isinstance(instance, float) and instance.is_integer()
    if expected == "number":
        return not isinstance(instance, bool) and isinstance(instance, (int, float))
    return False


def _json_type(instance: Any) -> str:
    if instance is None:
        return "null"
    if isinstance(instance, bool):
        return "boolean"
    if isinstance(instance, dict):
        return "object"
    if isinstance(instance, list):
        return "array"
    if isinstance(instance, str):
        return "string"
    if isinstance(instance, int):
        return "integer"
    if isinstance(instance, float):
        return "integer" if instance.is_integer() else "number"
    return type(instance).__name__


def _valid_format(value: str, fmt: str) -> bool | None:
    """Return True/False for known formats, None for unknown annotations."""

    if fmt == "date-time":
        text = value.strip()
        if "T" not in text and "t" not in text:
            return False
        candidate = text.replace("t", "T").replace("z", "Z")
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return False
        return parsed.tzinfo is not None
    if fmt == "date":
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value))
    if fmt == "time":
        candidate = value.replace("z", "Z")
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            parsed = time.fromisoformat(candidate)
        except ValueError:
            return False
        return parsed.tzinfo is not None
    if fmt in {"uri", "iri", "uri-reference", "iri-reference", "uri-template"}:
        if any(ch.isspace() or ord(ch) < 0x20 for ch in value):
            return False
        try:
            parts = urlsplit(value)
        except ValueError:
            return False
        if fmt in {"uri", "iri"}:
            return bool(parts.scheme) and bool(
                re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", parts.scheme)
            )
        return True
    if fmt == "hostname":
        return bool(
            re.fullmatch(
                r"(?=.{1,253}\.?$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?",
                value,
            )
        )
    if fmt in {"ipv4", "ipv6"}:
        try:
            parsed_ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return parsed_ip.version == (4 if fmt == "ipv4" else 6)
    if fmt == "email":
        return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))
    if fmt == "uuid":
        try:
            uuid.UUID(value)
        except (ValueError, AttributeError, TypeError):
            return False
        return True
    if fmt == "regex":
        try:
            re.compile(value)
        except re.error:
            return False
        return True
    if fmt == "duration":
        return bool(
            re.fullmatch(
                r"P(?:\d+Y)?(?:\d+M)?(?:\d+W)?(?:\d+D)?"
                r"(?:T(?:\d+H)?(?:\d+M)?(?:\d+(?:\.\d+)?S)?)?",
                value,
            )
        ) and value not in {"P", "PT"}
    if fmt == "json-pointer":
        return value == "" or value.startswith("/")
    return None


def _pattern_is_safe(pattern: Any) -> bool:
    """Reject patterns prone to catastrophic backtracking.

    Python ``re`` has no timeout, so nested quantifiers, backreferences
    and lookarounds in untrusted schemas fail closed instead of
    risking ReDoS.  Ordinary anchored patterns used by contracts pass.
    """
    if not isinstance(pattern, str) or len(pattern) > _MAX_PATTERN_LENGTH:
        return False
    if re.search(r"\\[1-9]|\(\?P=", pattern):
        return False
    # Nested unbounded quantifier with no separator, e.g. (a+)+,
    # (.*)*, ([a-z]+)+, (a|aa)+.  Separator-bounded groups such as
    # ([a-z0-9-]+\.)* / (\.[a-z][a-z0-9_]*)+ and bounded repeats
    # {1,7} are allowed (the UAO contracts use them).
    for match in re.finditer(r"\(([^()]*)\)([+*?]|\{\d+(?:,\d*)?\})", pattern):
        inner = match.group(1)
        without_classes = re.sub(r"\[[^\]]*\]", "C", inner)
        # Any inner quantifier (+, *, ?, {m,n}) under an outer quantifier
        # is nested quantification: (a{1,10}){1,10}, (a?){n}, (a+){n}.
        outer = match.group(2)
        if outer != "?" and re.search(r"[+*?]|\{\d+(?:,\d*)?\}", without_classes) and not (
            inner.startswith("\\.") or inner.endswith("\\.")
        ):
            return False
        if "|" in inner:
            alternatives = [a for a in inner.split("|") if a]
            for i, left in enumerate(alternatives):
                for right in alternatives[i + 1:]:
                    if left.startswith(right) or right.startswith(left):
                        return False
    if re.search(r"(?:\.\*){3,}|(?:\.\+){3,}", pattern):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


class _Validator:
    def __init__(self, root_schema: Any) -> None:
        self.root = root_schema
        self.nodes = 0

    def resolve_ref(self, ref: str) -> Any:
        if not isinstance(ref, str) or not ref.startswith("#"):
            raise ValidationError(f"only local $ref values are supported: {ref!r}")
        fragment = unquote(ref[1:])
        if fragment == "":
            return self.root
        if not fragment.startswith("/"):
            # Plain-name fragments address $anchor values; resolve by search.
            found = self._find_anchor(self.root, fragment)
            if found is None:
                raise ValidationError(f"unresolvable local $ref: {ref}")
            return found
        current: Any = self.root
        for raw_part in fragment[1:].split("/"):
            part = raw_part.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and part in current:
                current = current[part]
            elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
                current = current[int(part)]
            else:
                raise ValidationError(f"unresolvable local $ref: {ref}")
        return current

    def _find_anchor(self, node: Any, anchor: str, _depth: int = 0) -> Any | None:
        if _depth > _MAX_DEPTH:
            return None
        if isinstance(node, dict):
            if node.get("$anchor") == anchor:
                return node
            for value in node.values():
                found = self._find_anchor(value, anchor, _depth + 1)
                if found is not None:
                    return found
        elif isinstance(node, list):
            for value in node:
                found = self._find_anchor(value, anchor, _depth + 1)
                if found is not None:
                    return found
        return None

    def _shape_issues(self, schema: dict[str, Any], path: str) -> list[SchemaIssue]:
        """Fail closed on malformed keyword values (never crash)."""
        issues: list[SchemaIssue] = []

        def bad(keyword: str, message: str) -> None:
            issues.append(SchemaIssue(path, message, keyword))

        for keyword in ("minLength", "maxLength", "minItems", "maxItems",
                        "minProperties", "maxProperties", "minContains",
                        "maxContains"):
            if keyword in schema and not _is_nonneg_int(schema[keyword]):
                bad(keyword, f"{keyword} must be a non-negative integer")
        for keyword in ("minimum", "maximum", "exclusiveMinimum",
                        "exclusiveMaximum", "multipleOf"):
            if keyword in schema:
                value = schema[keyword]
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or (isinstance(value, float) and not math.isfinite(value))
                    or (keyword == "multipleOf" and value <= 0)
                ):
                    bad(keyword, f"{keyword} must be a finite number")
        if "pattern" in schema and not _pattern_is_safe(schema["pattern"]):
            bad("pattern", "pattern is invalid or unsafe (ReDoS-prone)")
        if "format" in schema and schema["format"] not in _KNOWN_FORMATS:
            bad("format", f"unknown format {schema['format']!r}; refusing to ignore it")
        if "required" in schema:
            value = schema["required"]
            if (
                not isinstance(value, list)
                or not all(isinstance(v, str) for v in value)
                or len(set(value)) != len(value)
            ):
                bad("required", "required must be an array of unique strings")
        for keyword in ("properties", "patternProperties", "$defs",
                        "definitions", "dependentSchemas"):
            if keyword in schema and not isinstance(schema[keyword], dict):
                bad(keyword, f"{keyword} must be an object")
        if isinstance(schema.get("patternProperties"), dict):
            for pattern in schema["patternProperties"]:
                if not _pattern_is_safe(pattern):
                    bad("patternProperties", "patternProperties pattern is unsafe")
        if "dependentRequired" in schema:
            value = schema["dependentRequired"]
            if not isinstance(value, dict) or not all(
                isinstance(v, list) and all(isinstance(x, str) for x in v)
                for v in value.values()
            ):
                bad("dependentRequired", "dependentRequired must map to string arrays")
        for keyword in ("allOf", "anyOf", "oneOf", "prefixItems"):
            if keyword in schema and (
                not isinstance(schema[keyword], list) or not schema[keyword]
            ):
                bad(keyword, f"{keyword} must be a non-empty array")
        for keyword in ("items", "additionalItems", "additionalProperties",
                        "contains", "not", "if", "then", "else",
                        "propertyNames"):
            if keyword in schema and not isinstance(schema[keyword], (dict, bool)):
                bad(keyword, f"{keyword} must be a schema object or boolean")
        if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
            bad("uniqueItems", "uniqueItems must be a boolean")
        if "enum" in schema and (
            not isinstance(schema["enum"], list) or not schema["enum"]
        ):
            bad("enum", "enum must be a non-empty array")
        return issues

    def validate(
        self, instance: Any, schema: Any, path: str = "$", depth: int = 0
    ) -> list[SchemaIssue]:
        self.nodes += 1
        if self.nodes > _MAX_NODES:
            return [SchemaIssue(path, "schema/instance node budget exceeded", "budget")]
        if depth > _MAX_DEPTH:
            return [SchemaIssue(path, "schema nesting is too deep", "$ref")]
        if schema is True:
            return []
        if schema is False:
            return [SchemaIssue(path, "value is not allowed here", "false")]
        if not isinstance(schema, dict):
            return [SchemaIssue(path, "schema must be an object or boolean", "schema")]

        issues: list[SchemaIssue] = []
        for keyword in schema:
            if keyword in _UNSUPPORTED_KEYWORDS:
                issues.append(
                    SchemaIssue(
                        path,
                        f"unsupported JSON Schema keyword {keyword!r}; refusing to guess",
                        keyword,
                    )
                )
            elif keyword not in _SUPPORTED_KEYWORDS:
                issues.append(
                    SchemaIssue(
                        path,
                        f"unknown JSON Schema keyword {keyword!r}; refusing to ignore it",
                        keyword,
                    )
                )
        issues.extend(self._shape_issues(schema, path))
        if issues:
            return issues

        if "$ref" in schema:
            try:
                target = self.resolve_ref(schema["$ref"])
            except ValidationError as exc:
                return [SchemaIssue(path, str(exc), "$ref")]
            issues.extend(self.validate(instance, target, path, depth + 1))
            # Sibling keywords still apply in draft 2020-12.
            siblings = {k: v for k, v in schema.items() if k != "$ref"}
            if siblings:
                issues.extend(self.validate(instance, siblings, path, depth + 1))
            return issues

        if "const" in schema and not _same_json(instance, schema["const"]):
            issues.append(SchemaIssue(path, "must equal the const value", "const"))
        if "enum" in schema:
            choices = schema["enum"]
            if not isinstance(choices, list) or not choices:
                issues.append(SchemaIssue(path, "enum must be a non-empty array", "enum"))
            elif not any(_same_json(instance, choice) for choice in choices):
                issues.append(
                    SchemaIssue(path, "must be one of the enum values", "enum")
                )

        if "type" in schema:
            expected = schema["type"]
            expected_list = expected if isinstance(expected, list) else [expected]
            if not expected_list or not all(
                isinstance(item, str) for item in expected_list
            ):
                issues.append(SchemaIssue(path, "type must name a JSON type", "type"))
            elif not any(_type_matches(instance, item) for item in expected_list):
                issues.append(
                    SchemaIssue(
                        path,
                        f"expected {' or '.join(expected_list)}, got {_json_type(instance)}",
                        "type",
                    )
                )
                # Further keyword checks would mostly add noise after a
                # fundamental type mismatch.
                return issues

        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            issues.extend(self._validate_number(instance, schema, path))
        if isinstance(instance, str):
            issues.extend(self._validate_string(instance, schema, path))
        if isinstance(instance, list):
            issues.extend(self._validate_array(instance, schema, path, depth))
        if isinstance(instance, dict):
            issues.extend(self._validate_object(instance, schema, path, depth))

        for index, subschema in enumerate(schema.get("allOf", []) or []):
            issues.extend(self.validate(instance, subschema, path, depth + 1))
        if "anyOf" in schema:
            options = schema["anyOf"]
            if not isinstance(options, list) or not options:
                issues.append(SchemaIssue(path, "anyOf must be a non-empty array", "anyOf"))
            elif not any(
                not self.validate(instance, option, path, depth + 1) for option in options
            ):
                issues.append(
                    SchemaIssue(path, "does not match any allowed alternative", "anyOf")
                )
        if "oneOf" in schema:
            options = schema["oneOf"]
            if not isinstance(options, list) or not options:
                issues.append(SchemaIssue(path, "oneOf must be a non-empty array", "oneOf"))
            else:
                matches = sum(
                    1
                    for option in options
                    if not self.validate(instance, option, path, depth + 1)
                )
                if matches != 1:
                    issues.append(
                        SchemaIssue(
                            path,
                            f"must match exactly one alternative; matched {matches}",
                            "oneOf",
                        )
                    )
        if "not" in schema and not self.validate(instance, schema["not"], path, depth + 1):
            issues.append(SchemaIssue(path, "matches a forbidden schema", "not"))
        if "if" in schema:
            condition_matches = not self.validate(
                instance, schema["if"], path, depth + 1
            )
            branch = "then" if condition_matches else "else"
            if branch in schema:
                issues.extend(self.validate(instance, schema[branch], path, depth + 1))
        return issues

    def _validate_number(
        self, instance: int | float, schema: dict[str, Any], path: str
    ) -> list[SchemaIssue]:
        issues: list[SchemaIssue] = []
        if isinstance(instance, float) and not math.isfinite(instance):
            return [SchemaIssue(path, "number must be finite", "type")]
        checks = (
            ("minimum", lambda v, bound: v >= bound, "must be at least"),
            ("maximum", lambda v, bound: v <= bound, "must be at most"),
            ("exclusiveMinimum", lambda v, bound: v > bound, "must be greater than"),
            ("exclusiveMaximum", lambda v, bound: v < bound, "must be less than"),
        )
        for keyword, predicate, wording in checks:
            if keyword in schema:
                bound = schema[keyword]
                if isinstance(bound, bool) or not isinstance(bound, (int, float)):
                    issues.append(
                        SchemaIssue(path, f"{keyword} must be a number", keyword)
                    )
                elif not predicate(instance, bound):
                    issues.append(
                        SchemaIssue(path, f"{wording} {bound}", keyword)
                    )
        if "multipleOf" in schema:
            divisor = schema["multipleOf"]
            if (
                isinstance(divisor, bool)
                or not isinstance(divisor, (int, float))
                or divisor <= 0
            ):
                issues.append(
                    SchemaIssue(path, "multipleOf must be a positive number", "multipleOf")
                )
            else:
                try:
                    quotient = instance / divisor
                except (OverflowError, ZeroDivisionError):
                    quotient = math.inf
                if not math.isfinite(quotient) or not math.isclose(
                    quotient, round(quotient), rel_tol=0, abs_tol=1e-9
                ):
                    issues.append(
                        SchemaIssue(path, f"must be a multiple of {divisor}", "multipleOf")
                    )
        return issues

    def _validate_string(
        self, instance: str, schema: dict[str, Any], path: str
    ) -> list[SchemaIssue]:
        issues: list[SchemaIssue] = []
        if "minLength" in schema and len(instance) < schema["minLength"]:
            issues.append(
                SchemaIssue(
                    path,
                    f"must contain at least {schema['minLength']} characters",
                    "minLength",
                )
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            issues.append(
                SchemaIssue(
                    path,
                    f"must contain at most {schema['maxLength']} characters",
                    "maxLength",
                )
            )
        if "pattern" in schema:
            if len(instance) > _MAX_PATTERN_INPUT:
                issues.append(
                    SchemaIssue(path, "string too long for pattern check", "pattern")
                )
            else:
                try:
                    matched = re.search(schema["pattern"], instance) is not None
                except (re.error, TypeError) as exc:
                    issues.append(
                        SchemaIssue(path, f"invalid pattern: {exc}", "pattern")
                    )
                else:
                    if not matched:
                        issues.append(
                            SchemaIssue(
                                path,
                                f"does not match pattern {schema['pattern']!r}",
                                "pattern",
                            )
                        )
        if "format" in schema:
            valid = _valid_format(instance, str(schema["format"]))
            if valid is False:
                issues.append(
                    SchemaIssue(
                        path,
                        f"is not a valid {schema['format']}",
                        "format",
                    )
                )
        return issues

    def _validate_array(
        self, instance: list[Any], schema: dict[str, Any], path: str, depth: int
    ) -> list[SchemaIssue]:
        issues: list[SchemaIssue] = []
        if "minItems" in schema and len(instance) < schema["minItems"]:
            issues.append(
                SchemaIssue(
                    path, f"must contain at least {schema['minItems']} items", "minItems"
                )
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            issues.append(
                SchemaIssue(
                    path, f"must contain at most {schema['maxItems']} items", "maxItems"
                )
            )
        if schema.get("uniqueItems"):
            seen: list[Any] = []
            for item in instance:
                if any(_same_json(item, prior) for prior in seen):
                    issues.append(
                        SchemaIssue(path, "items must be unique", "uniqueItems")
                    )
                    break
                seen.append(item)

        prefix = schema.get("prefixItems") or []
        if not isinstance(prefix, list):
            issues.append(
                SchemaIssue(path, "prefixItems must be an array", "prefixItems")
            )
            prefix = []
        for index, subschema in enumerate(prefix):
            if index < len(instance):
                issues.extend(
                    self.validate(instance[index], subschema, f"{path}[{index}]", depth + 1)
                )
        if "items" in schema:
            for index in range(len(prefix), len(instance)):
                issues.extend(
                    self.validate(
                        instance[index], schema["items"], f"{path}[{index}]", depth + 1
                    )
                )
        if "additionalItems" in schema and not prefix:
            # Pre-2020-12 spelling; treat it like items for robustness.
            for index, item in enumerate(instance):
                issues.extend(
                    self.validate(
                        item, schema["additionalItems"], f"{path}[{index}]", depth + 1
                    )
                )
        if "contains" in schema:
            matches = sum(
                1
                for item in instance
                if not self.validate(item, schema["contains"], path, depth + 1)
            )
            minimum = schema.get("minContains", 1)
            if matches < minimum:
                issues.append(
                    SchemaIssue(
                        path,
                        f"must contain at least {minimum} matching item(s)",
                        "contains",
                    )
                )
            if "maxContains" in schema and matches > schema["maxContains"]:
                issues.append(
                    SchemaIssue(
                        path,
                        f"must contain at most {schema['maxContains']} matching item(s)",
                        "maxContains",
                    )
                )
        return issues

    def _validate_object(
        self, instance: dict[str, Any], schema: dict[str, Any], path: str, depth: int
    ) -> list[SchemaIssue]:
        issues: list[SchemaIssue] = []
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            issues.append(
                SchemaIssue(
                    path,
                    f"must contain at least {schema['minProperties']} properties",
                    "minProperties",
                )
            )
        if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
            issues.append(
                SchemaIssue(
                    path,
                    f"must contain at most {schema['maxProperties']} properties",
                    "maxProperties",
                )
            )
        for field_name in schema.get("required", []) or []:
            if field_name not in instance:
                issues.append(
                    SchemaIssue(
                        _path_join(path, str(field_name)),
                        "is required",
                        "required",
                    )
                )

        properties = schema.get("properties") or {}
        if not isinstance(properties, dict):
            issues.append(
                SchemaIssue(path, "properties must be an object", "properties")
            )
            properties = {}
        pattern_properties = schema.get("patternProperties") or {}
        compiled_patterns: list[tuple[re.Pattern[str], Any]] = []
        if isinstance(pattern_properties, dict):
            for pattern, subschema in pattern_properties.items():
                if not _pattern_is_safe(pattern):
                    issues.append(
                        SchemaIssue(path, "unsafe patternProperties pattern", "patternProperties")
                    )
                    continue
                compiled_patterns.append((re.compile(pattern), subschema))
        elif pattern_properties:
            issues.append(
                SchemaIssue(path, "patternProperties must be an object", "patternProperties")
            )

        for key, value in instance.items():
            if not isinstance(key, str):
                issues.append(
                    SchemaIssue(path, "object keys must be strings", "type")
                )
                continue
            child_path = _path_join(path, key)
            matched = False
            if key in properties:
                matched = True
                issues.extend(
                    self.validate(value, properties[key], child_path, depth + 1)
                )
            for pattern, subschema in compiled_patterns:
                if pattern.search(key):
                    matched = True
                    issues.extend(self.validate(value, subschema, child_path, depth + 1))
            if not matched and "additionalProperties" in schema:
                additional = schema["additionalProperties"]
                if additional is False:
                    issues.append(
                        SchemaIssue(
                            child_path,
                            "additional property is not allowed",
                            "additionalProperties",
                        )
                    )
                elif isinstance(additional, dict):
                    issues.extend(
                        self.validate(value, additional, child_path, depth + 1)
                    )
            if "propertyNames" in schema:
                issues.extend(
                    self.validate(key, schema["propertyNames"], child_path, depth + 1)
                )

        dependent_required = schema.get("dependentRequired") or {}
        if not isinstance(dependent_required, dict):
            dependent_required = {}
        for field_name, dependencies in dependent_required.items():
            if field_name in instance:
                for dependency in dependencies or []:
                    if dependency not in instance:
                        issues.append(
                            SchemaIssue(
                                _path_join(path, str(dependency)),
                                f"is required when {field_name!r} is present",
                                "dependentRequired",
                            )
                        )
        dependent_schemas = schema.get("dependentSchemas") or {}
        if not isinstance(dependent_schemas, dict):
            dependent_schemas = {}
        for field_name, subschema in dependent_schemas.items():
            if field_name in instance:
                issues.extend(self.validate(instance, subschema, path, depth + 1))
        return issues


def validate_against_schema(instance: Any, schema: Any) -> list[SchemaIssue]:
    """Validate ``instance`` and return every issue found (empty means valid)."""
    try:
        return _Validator(schema).validate(instance, schema)
    except RecursionError:
        return [SchemaIssue("$", "schema/instance nesting is too deep", "budget")]
    except Exception as exc:  # fail closed, never crash on hostile input
        return [SchemaIssue("$", f"schema validation failed closed: {type(exc).__name__}", "schema")]


def schema_errors(instance: Any, schema: Any) -> list[str]:
    return [str(issue) for issue in validate_against_schema(instance, schema)]


def check_schema_document(schema: Any) -> list[str]:
    """Meta-check a schema document itself (used for operation schemas).

    This walks the document and verifies that every subschema is an object or
    boolean, every local reference resolves, patterns compile, and no
    unsupported keyword is present.  It does not execute anything.
    """

    errors: list[str] = []
    validator = _Validator(schema)
    budget = {"nodes": 0}

    def walk(node: Any, path: str, depth: int = 0) -> None:
        budget["nodes"] += 1
        if budget["nodes"] > _MAX_NODES or depth > _MAX_DEPTH:
            errors.append(f"{path}: schema document exceeds depth/node budget")
            return
        if isinstance(node, bool):
            return
        if not isinstance(node, dict):
            errors.append(f"{path}: schema must be an object or boolean")
            return
        for issue in validator._shape_issues(node, path):
            errors.append(str(issue))
        for keyword in node:
            if keyword in _UNSUPPORTED_KEYWORDS:
                errors.append(f"{path}: unsupported JSON Schema keyword {keyword!r}")
            elif keyword not in _SUPPORTED_KEYWORDS:
                errors.append(f"{path}: unknown JSON Schema keyword {keyword!r}")
        if "$ref" in node:
            try:
                validator.resolve_ref(node["$ref"])
            except ValidationError as exc:
                errors.append(f"{path}: {exc}")
        if "pattern" in node and not _pattern_is_safe(node["pattern"]):
            errors.append(f"{path}: invalid or unsafe pattern")
        if "type" in node:
            expected = node["type"]
            values = expected if isinstance(expected, list) else [expected]
            allowed = {"null", "boolean", "object", "array", "string", "integer", "number"}
            if not values or any(value not in allowed for value in values):
                errors.append(f"{path}: invalid type declaration {expected!r}")
        for keyword in ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas"):
            children = node.get(keyword)
            if keyword in node and not isinstance(children, dict):
                errors.append(f"{path}.{keyword}: must be an object")
            if isinstance(children, dict):
                for key, child in children.items():
                    walk(child, _path_join(_path_join(path, keyword), str(key)), depth + 1)
        for keyword in ("items", "additionalProperties", "additionalItems", "contains", "not", "if", "then", "else", "propertyNames"):
            child = node.get(keyword)
            if isinstance(child, (dict, bool)):
                walk(child, _path_join(path, keyword), depth + 1)
        for keyword in ("allOf", "anyOf", "oneOf", "prefixItems"):
            children = node.get(keyword)
            if keyword in node and not isinstance(children, list):
                errors.append(f"{path}.{keyword}: must be an array")
            if isinstance(children, list):
                for index, child in enumerate(children):
                    walk(child, f"{_path_join(path, keyword)}[{index}]", depth + 1)

    try:
        walk(schema, "$schema")
    except RecursionError:
        errors.append("$schema: schema document nesting is too deep")
    return list(dict.fromkeys(errors))


def contract_name_from_path(path: Path) -> str:
    name = path.name
    suffix = ".schema.json"
    return name[: -len(suffix)] if name.endswith(suffix) else path.stem


def load_contract_schemas(
    contracts_dir: str | Path = DEFAULT_CONTRACTS_DIR,
) -> dict[str, dict[str, Any]]:
    """Load every ``*.schema.json`` contract, keyed by contract name."""

    directory = Path(contracts_dir)
    schemas: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.schema.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValidationError(f"cannot load contract schema {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValidationError(f"contract schema {path} is not an object")
        schemas[contract_name_from_path(path)] = data
    if not schemas:
        raise ValidationError(f"no contract schemas found in {directory}")
    return schemas


def validate_contract(
    contract: str,
    instance: Any,
    *,
    contracts_dir: str | Path = DEFAULT_CONTRACTS_DIR,
) -> list[str]:
    """Validate an instance against one named UAO contract."""

    schemas = load_contract_schemas(contracts_dir)
    key = contract.removesuffix(".schema.json").removesuffix(".json")
    if key not in schemas:
        raise ValidationError(
            f"unknown contract {contract!r}; known contracts: {', '.join(sorted(schemas))}"
        )
    return schema_errors(instance, schemas[key])
