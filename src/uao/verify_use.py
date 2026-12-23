"""I-USE: external verification of *use*, not only issuance.

Directive 7.  Round 6's verifier proved authority was issued
from a human backing; it did not prove the effect was used
inside that backing (G3: a forged intent+succeeded pair with
no approval and a nonexistent grant verified ``ok: true``;
G2: a child grant wider than its parent -- closed for the
row by the self-audit, re-forced here on the use chain).

This module is the second kernel on paper: it re-executes
the gateway's decision over the export alone.  It imports
nothing from ``uao.kernel`` or ``uao.security`` (an AST test
pins that); the resource matcher and the canonical digest
are copied here, not imported, with an equivalence test
(H5) against the gateway's matcher.  Every ``continue``
below is justified in a comment and covered by a mutation;
there is no silent skip: an unknown executable event type
is a failure, a missing link is ``unbacked`` by name.

Chain demanded for every recorded effect (I-USE):

    Ed25519 human artifact -> backed root grant -> child
    grants each a subset of the parent -> backed session on
    the last grant -> intent whose operation/resource/scopes
    lie inside the grant -> backed approval matching the
    action digest when the signed manifest requires one ->
    outcome bound to that same intent.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

# -- copied canonical digest (not imported) ---------------------

def _normalise(value: Any, _depth: int = 0) -> Any:
    if _depth > 100:
        raise ValueError("too deep")
    if isinstance(value, dict):
        return {str(k): _normalise(v, _depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise(v, _depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_normalise(v, _depth + 1) for v in value),
                      key=lambda v: json.dumps(v, sort_keys=True))
    return value


def _digest(value: Any) -> str:
    text = json.dumps(_normalise(value), ensure_ascii=False,
                      sort_keys=True, separators=(",", ":"),
                      allow_nan=False)
    return "sha256:" + hashlib.sha256(
        text.encode("utf-8")).hexdigest()


def grant_terms_digest(row: dict[str, Any]) -> str:
    """Copied grant-terms digest (P3 parent_terms_digest)."""
    return _digest({"grant_terms": {
        "id": row.get("id"), "issuer": row.get("issuer"),
        "subject": row.get("subject"),
        "operations": sorted(row.get("operations") or ()),
        "resources": list(row.get("resources") or ()),
        "scopes": sorted(row.get("scopes") or ()),
        "expires_at": row.get("expires_at"),
        "issued_at": row.get("issued_at"),
        "max_calls": row.get("max_calls"),
        "budget_units": row.get("budget_units"),
        "depth_remaining": row.get("depth_remaining"),
        "tenant_id": row.get("tenant_id"),
        "deployment_id": row.get("deployment_id"),
        "context_pack_id": row.get("context_pack_id") or "",
        "parent_grant_id": row.get("parent_grant_id"),
        "plan_bound": row.get("plan_bound") or "",
        "plan_approval_bound":
            row.get("plan_approval_bound") or "",
    }})


def manifest_fields(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "component_id": row.get("component_id"),
        "operation_id": row.get("operation_id", row.get("id")),
        "version": row.get("version") or "",
        "effect_class": row.get("effect_class") or "",
        "side_effect": str(row.get("side_effect") or ""),
        "approval_required": bool(row.get("approval_required")),
        "dual_control": bool(row.get(
            "dual_control", row.get("dual_approval_required"))),
        "required_scopes": sorted(row.get("required_scopes") or ()),
        "resource_template": row.get("resource_template") or "",
        "cost_units": row.get("cost_units", 1),
        "approval_mode": row.get("approval_mode") or "",
        "manifest_side_effect": row.get("manifest_side_effect") or "",
        "resource_patterns": list(row.get("resource_patterns") or ()),
        "data_classes": list(row.get("data_classes") or ()),
        "reversible": bool(row.get("reversible")),
        "idempotency_required": bool(
            row.get("idempotency_required", True)),
        "outcome_probe": row.get("outcome_probe") or "",
    }


def component_manifest_digest(component_id: str, version: str,
                              rows: list[dict[str, Any]]) -> str:
    return _digest({"component_manifest": {
        "component_id": component_id, "version": version,
        "operations": [manifest_fields(row) for row in sorted(
            rows, key=lambda r: str(
                r.get("operation_id", r.get("id"))))]}})


# -- copied resource matcher (not imported; H5 equivalence) -----

def _normalise_resource_path(value: Any, *, pattern: bool = False):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(ord(ch) < 32 for ch in text):
        return None
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = text.replace("\\", "/")
    text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", text)
    absolute = text.startswith("/")
    parts: list[str] = []
    for segment in text.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            if not parts or (pattern and parts[-1] in {"*", "**"}):
                return None
            parts.pop()
            continue
        parts.append(segment)
    if not parts:
        return None
    return ("/" if absolute else "") + "/".join(parts)


def resource_pattern_matches(pattern: Any, resource: Any) -> bool:
    """Copy of models.resource_pattern_matches (segment-bound)."""
    pat = _normalise_resource_path(pattern, pattern=True)
    res = _normalise_resource_path(resource)
    if pat is None or res is None:
        return False
    if pat in {"*", "**"}:
        return True
    if pat.startswith("/") != res.startswith("/"):
        if pat.startswith("/") or res.startswith("/"):
            return False
    pat_parts = [p for p in pat.split("/") if p]
    res_parts = [p for p in res.split("/") if p]
    if len(pat_parts) > 1 and pat_parts[-1] == "*":
        base = pat_parts[:-1]
        return len(res_parts) > len(base) and all(
            fnmatch.fnmatchcase(res_parts[i], base[i])
            for i in range(len(base)))

    def match(pi: int, ri: int) -> bool:
        if pi == len(pat_parts):
            return ri == len(res_parts)
        part = pat_parts[pi]
        if part == "**":
            return any(match(pi + 1, k)
                       for k in range(ri, len(res_parts) + 1))
        if ri >= len(res_parts):
            return False
        return fnmatch.fnmatchcase(res_parts[ri], part) \
            and match(pi + 1, ri + 1)

    return match(0, 0)


def resource_pattern_is_narrower(child: Any, parent: Any) -> bool:
    """Copy of models.resource_pattern_is_narrower."""
    c = _normalise_resource_path(child, pattern=True)
    par = _normalise_resource_path(parent, pattern=True)
    if c is None or par is None:
        return False
    if par in {"*", "**"}:
        return True
    if c in {"*", "**"}:
        return False
    if c == par:
        return True
    c_parts = [p for p in c.split("/") if p]
    p_parts = [p for p in par.split("/") if p]
    if c.startswith("/") != par.startswith("/"):
        return False
    if p_parts and p_parts[-1] in {"*", "**"} and len(p_parts) > 1:
        # 0.10.3: strict /* parent -- the child's shortest
        # matched resource must lie strictly below the base;
        # narrower("notes", "notes/*") was unsoundly True.
        base = p_parts[:-1]
        if "**" in base:
            return False
        child_base = c_parts[:-1] if c_parts and \
            c_parts[-1] in {"*", "**"} else c_parts
        if len(child_base) < len(base):
            return False
        if c_parts and c_parts[-1] == "*" and len(c_parts) > 1:
            child_min = len([p for p in c_parts[:-1]
                             if p != "**"]) + 1
        else:
            child_min = len([p for p in c_parts if p != "**"])
        if p_parts[-1] == "*" and child_min <= len(base):
            return False
        if p_parts[-1] == "**" and child_min < len(base):
            return False
        return all(
            (fnmatch.fnmatchcase(child_base[i], base[i])
             if not any(ch in child_base[i] for ch in "*?[")
             else child_base[i] == base[i])
            for i in range(len(base)))
    if len(c_parts) != len(p_parts):
        return False
    for c_seg, p_seg in zip(c_parts, p_parts):
        if c_seg == "**" and p_seg != "**":
            return False  # ** matches zero/many segments
        if p_seg == "*":
            continue
        if any(ch in c_seg for ch in "*?["):
            if c_seg != p_seg:
                return False
        elif not fnmatch.fnmatchcase(c_seg, p_seg):
            return False
    return True


def _parse_dt(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _str_list(value: Any) -> list[str] | None:
    if not isinstance(value, (list, tuple)) or any(
            not isinstance(item, str) for item in value):
        return None
    return list(value)


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(
        "sha256:") and len(value) == 71 and all(
            c in "0123456789abcdef" for c in value[7:])


def _contains_redacted(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_contains_redacted(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_redacted(v) for v in value)
    return value in ("[redacted]", "[REDACTED]")


# -- copied redaction (not imported; equivalence-tested) -------
# The gateway records intent arguments through canonical.redact;
# the verifier must reproduce that exact shape to compare the
# recorded arguments with the signed plan arguments.  Registered
# secret values are process-local and cannot be reproduced from
# an export; the arguments_digest over the real arguments is
# the binding, this copy only shapes the display comparison.
_SECRET_WORDS = {
    "secret", "password", "passwd", "pwd", "token",
    "credential", "credentials", "authorization", "auth",
    "cookie", "cookies", "session", "bearer", "passphrase",
    "private", "apikey", "accesskey", "secretkey",
    "clientsecret",
}
_SECRET_JOINED = ("apikey", "privatekey", "clientsecret",
                  "accesskey", "secretkey", "sessionid",
                  "cookie")
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(?:authorization|cookie|set-cookie|x-api-key|"
        r"api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|"
        r"session(?:id)?|password|passwd|secret|"
        r"private[-_ ]?key)\s*[:=](?!//)\s*[^\s,;]+"),
    re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
        r"AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
               r"[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
               r"-----END [A-Z ]*PRIVATE KEY-----", re.S),
)


def _is_secret_field_name(key: Any) -> bool:
    text = str(key)
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", text)
    words = [w for w in re.split(r"[^A-Za-z0-9]+",
                                 text.lower()) if w]
    if not words:
        return False
    if words[-1] in {"ref", "refs", "reference", "references"}:
        return False
    if any(word in _SECRET_WORDS for word in words):
        return True
    joined = "".join(words)
    return any(marker in joined for marker in _SECRET_JOINED)


def _redact_copy(value: Any, _depth: int = 0) -> Any:
    if _depth > 100:
        return "[REDACTED:too-deep]"
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]"
                         if _is_secret_field_name(k)
                         else _redact_copy(v, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_copy(v, _depth + 1) for v in value]
    if isinstance(value, str):
        out = value
        for pattern in _SECRET_PATTERNS:
            out = pattern.sub("[REDACTED]", out)
        return out
    return value


def _resolve_signed_refs(value: Any, results: dict,
                         allowed_refs: set) -> Any:
    """Copy of kernel _kernel_resolve_refs over exported results.

    Raises ValueError with a named reason; a reference the
    signed plan may not make, or whose result is not in the
    export as a succeeded execute attempt, never resolves
    silently to a carrier-chosen value.
    """
    if isinstance(value, str) and value.startswith("$"):
        parts = value[1:].split(".")
        ref_task = parts[0]
        if ref_task not in allowed_refs:
            raise ValueError(
                f"template reference {value!r} names task "
                f"{ref_task!r} outside the signed dependencies")
        if ref_task not in results:
            raise ValueError(
                f"template reference {value!r} has no succeeded "
                "execute attempt result in the export")
        current: Any = results[ref_task]
        for part in parts[1:]:
            if not isinstance(current, dict) \
                    or part not in current:
                raise ValueError(
                    f"template reference {value!r} path not "
                    "found in the referenced result")
            current = current[part]
        return current
    if isinstance(value, dict):
        return {k: _resolve_signed_refs(v, results, allowed_refs)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_signed_refs(v, results, allowed_refs)
                for v in value]
    return value


def _operation_definition(manifest: dict) -> dict:
    """Manifest-row form of the gateway operation definition."""
    return {
        "side_effect": manifest.get("side_effect") or "",
        "required_scopes": sorted(
            manifest.get("required_scopes") or ()),
        "approval_required": bool(
            manifest.get("approval_required")),
        "approval_mode": manifest.get("approval_mode") or "",
        "dual_approval_required": bool(
            manifest.get("dual_control")),
        "manifest_side_effect":
            manifest.get("manifest_side_effect") or "",
        "resource_patterns": list(
            manifest.get("resource_patterns") or ()),
        "data_classes": list(manifest.get("data_classes") or ()),
        "reversible": bool(manifest.get("reversible")),
        "idempotency_required": bool(
            manifest.get("idempotency_required", True)),
    }


def _recompute_action_digest(*, actor, operation, resource,
                             idempotency_key, arguments_digest,
                             binding) -> str | None:
    """Recompute the gateway action digest from the export.

    Self-audit 0.10.1: the preimage carries arguments_digest,
    so a forged argument set cannot keep a human-signed
    action_digest by recomputing public digests.
    """
    if not isinstance(binding, dict):
        return None
    component_id, _, operation_id = str(operation).partition(":")
    payload: dict[str, Any] = {
        "actor": actor,
        "tenant_id": binding.get("tenant_id"),
        "deployment_id": binding.get("deployment_id"),
        "context_digest": binding.get("context_digest"),
        "component_id": component_id,
        "component_version": binding.get("component_version"),
        "operation_id": operation_id,
        "resource": resource,
        "arguments_digest": arguments_digest,
        "idempotency_key": idempotency_key,
        "manifest_digest": binding.get("manifest_digest"),
        "operation_definition":
            binding.get("operation_definition"),
        "handler_identity": binding.get("handler_identity"),
        "policy_version": binding.get("policy_version"),
    }
    return _digest(payload)


def _derive_resource(template: Any, arguments: Any) -> str | None:
    """Copy of Operation.derive_resource for plan-task binding."""
    if not isinstance(template, str) or not template.strip():
        return None
    if template.strip() == "none":
        return "none"
    if not isinstance(arguments, dict):
        return None
    out = template
    for match in re.finditer(r"\{([^{}]+)\}", template):
        path = match.group(1).strip()
        value: Any = arguments
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return None
            value = value[part]
        text = str(value).strip()
        if not text or "/" in text or "\\" in text \
                or text in {".", ".."}:
            return None
        out = out.replace(match.group(0), text)
    return _normalise_resource_path(out)


EXECUTABLE_EVENT_TYPES = frozenset({
    "tool_call.intent_recorded", "tool_call.succeeded",
    "tool_call.failed", "tool_call.unknown_outcome",
    "tool_call.replayed", "tool_call.replay_denied",
    "tool_call.denied", "tool_call.approval_required",
    "tool_call.recovered_unknown_outcome",
    "tool_call.reconciled",
    # Known non-effect registrations/refusals: classified,
    # never an effect.  Anything else tool_call.* is unknown
    # executable and fails by name.
    "tool_call.handler_registered", "tool_call.handler_removed",
    "tool_call.handler_replaced",
    "tool_call.handler_table_tampered",
})
OUTCOME_EVENT_TYPES = frozenset({
    "tool_call.succeeded", "tool_call.failed",
    "tool_call.unknown_outcome",
})


def child_grant_violations(child: dict, parent: dict) -> list[str]:
    """Subset chain step, re-forced on paper (P2.2/G2)."""
    violations: list[str] = []
    child_ops = _str_list(child.get("operations"))
    parent_ops = _str_list(parent.get("operations"))
    if child_ops is None or parent_ops is None or not child_ops:
        violations.append("operations malformed")
    elif "*" in child_ops and "*" not in parent_ops:
        violations.append(
            "child grant exceeds parent: operations widen to *")
    elif "*" not in parent_ops and \
            not set(child_ops) <= set(parent_ops):
        violations.append(
            "child grant exceeds parent: operations not a "
            "subset of parent")
    child_res = _str_list(child.get("resources"))
    parent_res = _str_list(parent.get("resources"))
    if child_res is None or parent_res is None or not child_res \
            or not all(any(resource_pattern_is_narrower(p, pp)
                           for pp in parent_res)
                       for p in child_res):
        violations.append(
            "child grant exceeds parent: resources not "
            "narrower than parent")
    child_scopes = _str_list(child.get("scopes")) or []
    parent_scopes = _str_list(parent.get("scopes")) or []
    if "*" in child_scopes and "*" not in parent_scopes:
        violations.append(
            "child grant exceeds parent: scopes widen to *")
    elif "*" not in parent_scopes and \
            not set(child_scopes) <= set(parent_scopes):
        violations.append(
            "child grant exceeds parent: scopes not a subset")
    for field in ("max_calls", "budget_units"):
        cv, pv = child.get(field), parent.get(field)
        if not isinstance(cv, int) or isinstance(cv, bool) \
                or not isinstance(pv, int) or cv < 1 or cv > pv:
            violations.append(
                f"child grant exceeds parent: {field}")
    child_expiry = _parse_dt(child.get("expires_at"))
    parent_expiry = _parse_dt(parent.get("expires_at"))
    if child_expiry is None or parent_expiry is None \
            or child_expiry > parent_expiry:
        violations.append(
            "child grant exceeds parent: expires_at outlives "
            "parent")
    if str(child.get("plan_bound") or "") != str(
            parent.get("plan_bound") or ""):
        violations.append(
            "child grant exceeds parent: plan_bound not "
            "inherited")
    if str(child.get("plan_approval_bound") or "") != str(
            parent.get("plan_approval_bound") or ""):
        violations.append(
            "child grant exceeds parent: plan_approval_bound "
            "not inherited")
    # 0.10.3: inheritance is total, mirroring issue_child --
    # tenant/deployment/context are the parent's, the issuer
    # is the parent subject, depth narrows by exactly one,
    # and issuance happens inside the parent's lifetime.
    for field in ("tenant_id", "deployment_id",
                  "context_pack_id"):
        if str(child.get(field) or "") != str(
                parent.get(field) or ""):
            violations.append(
                f"child grant exceeds parent: {field} not "
                "inherited from parent")
    if str(child.get("issuer") or "") != str(
            parent.get("subject") or ""):
        violations.append(
            "child grant exceeds parent: issuer is not the "
            "parent subject")
    child_depth = child.get("depth_remaining")
    parent_depth = parent.get("depth_remaining")
    if not isinstance(child_depth, int) \
            or isinstance(child_depth, bool) \
            or not isinstance(parent_depth, int) \
            or child_depth != parent_depth - 1 \
            or child_depth < 0:
        violations.append(
            "child grant exceeds parent: depth_remaining "
            "is not parent depth minus one")
    child_issued = _parse_dt(child.get("issued_at"))
    parent_issued = _parse_dt(parent.get("issued_at"))
    if child_issued is None or parent_issued is None \
            or parent_expiry is None \
            or child_issued < parent_issued \
            or child_issued >= parent_expiry \
            or child_expiry is None \
            or child_issued >= child_expiry:
        violations.append(
            "child grant exceeds parent: issued_at outside "
            "the parent lifetime")
    # P3: the parent row itself must be the parent the child
    # was issued under (rewriting the parent is visible).
    # 0.10.3: the digest is mandatory -- deleting it was a
    # silent pass.
    recorded = str(child.get("parent_terms_digest") or "")
    if not recorded:
        violations.append(
            "parent_terms_digest missing: a child grant "
            "without the parent terms it was issued under "
            "is unbacked by name")
    elif recorded != grant_terms_digest(parent):
        violations.append(
            "parent_terms_digest does not match the exported "
            "parent grant terms")
    return violations


def verify_use(*, events, grants, grant_backing, sessions,
               session_backing, attempts, approvals,
               approval_backing, manifests, manifest_backing,
               plans, plan_approvals, contexts=None,
               bindings=None, reconciliation_cases=None):
    """Re-force the gateway decision over the export (I-USE).

    Returns (failures, unbacked_count, stats).  ``*_backing``
    maps id -> ed25519|hmac|superseded|unbacked from the
    issuance verifier; this function adds the use chain.
    """
    failures: list[str] = []
    unbacked = 0
    contexts = contexts or {}
    bindings = bindings or {}
    reconciliation_cases = reconciliation_cases or {}

    def fail(reason: str) -> None:
        nonlocal unbacked
        unbacked += 1
        failures.append(f"unbacked use: {reason}")

    def ancestors(grant_id: str) -> list[str]:
        chain, seen, current = [], set(), grant_id
        while current and current not in seen:
            seen.add(current)
            chain.append(current)
            current = str((grants.get(current) or {}).get(
                "parent_grant_id") or "")
        return chain


    # -- self-audit 0.10.1 pre-pass: timelines the use chain
    # is judged against (handler registrations, session
    # open/close, grant issuance, plan-approval revocation).
    ordered = sorted(
        events, key=lambda e: int(e.get("sequence") or 0))
    handler_events: dict[str, list[dict]] = {}
    session_opened: dict[str, dict] = {}
    session_closed: dict[str, dict] = {}
    grant_issued_seq: dict[str, int] = {}
    grant_issued_event: dict[str, dict] = {}
    context_registered_event: dict[str, dict] = {}
    binding_created_event: dict[str, dict] = {}
    plan_approval_registered_event: dict[str, dict] = {}
    plan_approval_revoked_seq: dict[str, int] = {}
    # 0.10.3 temporal coherence: sequence order and wall
    # time must roughly agree.  One host, one clock: an
    # event stamped more than TIME_TOLERANCE before an
    # earlier-sequence event is a rewritten timeline, not
    # clock skew.  Forward jumps are bounded per intent by
    # the validity windows it claims (grant/session/
    # approval/context expiry) and per attempt by its
    # intent/outcome window below.
    TIME_TOLERANCE = 300.0
    latest_occurred = None
    for event in ordered:
        occurred = _parse_dt(event.get("occurred_at"))
        if occurred is None:
            fail(f"event {event.get('event_type')} sequence "
                 f"{event.get('sequence')}: occurred_at "
                 "missing or unparseable (temporal coherence)")
        elif latest_occurred is not None and (
                latest_occurred - occurred).total_seconds() \
                > TIME_TOLERANCE:
            fail(f"event {event.get('event_type')} sequence "
                 f"{event.get('sequence')}: occurred_at "
                 f"{event.get('occurred_at')} is more than "
                 f"{int(TIME_TOLERANCE)}s before an "
                 "earlier-sequence event (temporal "
                 "coherence: rewritten timeline)")
        elif latest_occurred is None \
                or occurred > latest_occurred:
            latest_occurred = occurred
    for event in ordered:
        etype = str(event.get("event_type") or "")
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        seq = int(event.get("sequence") or 0)
        if etype in ("tool_call.handler_registered",
                     "tool_call.handler_replaced",
                     "tool_call.handler_removed",
                     "tool_call.handler_table_tampered"):
            handler_events.setdefault(
                str(payload.get("operation_key")
                    or event.get("subject") or ""), []).append(event)
        elif etype in ("actor_session.opened",
                       "actor_session.opened_simulated"):
            sid = str(event.get("subject") or "")
            if sid in session_opened:
                fail(f"actor_session {sid}: duplicate "
                     "actor_session.opened event (single-use "
                     "session issuance)")
            session_opened[sid] = event
        elif etype == "actor_session.closed":
            sid = str(event.get("subject") or "")
            if sid in session_closed:
                fail(f"actor_session {sid}: duplicate "
                     "actor_session.closed event")
            session_closed[sid] = event
        elif etype in ("grant.issued", "grant.child_issued"):
            gid = str(event.get("subject") or "")
            if gid in grant_issued_seq:
                fail(f"grant {gid}: duplicate grant issuance "
                     "event (single-use grant issuance)")
            grant_issued_seq[gid] = seq
            grant_issued_event[gid] = event
        elif etype == "context.registered":
            context_registered_event.setdefault(
                str(event.get("subject") or ""), event)
        elif etype in ("actor.bound", "actor_binding.created",
                       "actor_binding.human_consented"):
            binding_created_event[
                f"{event.get('subject')}|"
                f"{payload.get('bound_runtime_principal')}"] \
                = event
        elif etype == "plan_approval.registered":
            plan_approval_registered_event.setdefault(
                str(event.get("subject") or ""), event)
        elif etype == "plan_approval.revoked":
            plan_approval_revoked_seq[
                str(event.get("subject") or "")] = seq
    for sid, event in sorted(session_closed.items()):
        if sid not in session_opened:
            fail(f"actor_session.closed sequence "
                 f"{event.get('sequence')} session {sid}: "
                 "no actor_session.opened event (fake close)")
        elif int(event.get("sequence") or 0) <= int(
                session_opened[sid].get("sequence") or 0):
            fail(f"actor_session {sid}: closed before opened")

    def handler_at(operation: str, sequence: int):
        """(state, handler) from registrations before sequence."""
        state, handler = "none", ""
        for event in handler_events.get(operation, []):
            if int(event.get("sequence") or 0) >= sequence:
                break
            etype = str(event.get("event_type") or "")
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            if etype in ("tool_call.handler_registered",
                         "tool_call.handler_replaced"):
                state, handler = "registered", str(
                    payload.get("handler") or "")
            elif etype == "tool_call.handler_removed":
                state, handler = "removed", ""
            elif etype == "tool_call.handler_table_tampered":
                state, handler = "tampered", ""
        return state, handler

    # Subset chain for every child grant row (G2/P2.2), even
    # one never used: a widened row is unbacked authority.
    for grant_id in sorted(grants):
        grant = grants[grant_id]
        parent_id = grant.get("parent_grant_id")
        if not parent_id:
            continue  # root: issuance backing already judged
        parent = grants.get(str(parent_id))
        if parent is None:
            fail(f"grant {grant_id}: parent grant missing "
                 f"{parent_id}")
            continue
        for violation in child_grant_violations(grant, parent):
            fail(f"grant {grant_id}: {violation}")

    intents: dict[str, dict] = {}
    intent_sequence: dict[str, int] = {}
    outcomes: dict[str, list[dict]] = {}
    calls_used: dict[str, int] = {}
    budget_used: dict[str, int] = {}
    unknown_outcomes: set[str] = set()
    reconciled: set[str] = set()
    approval_uses: dict[str, list[str]] = {}
    idempotency_uses: dict[tuple, str] = {}
    task_history: dict[tuple, list[str]] = {}
    # attempt_id -> arguments_digest proven against signed
    # plan arguments (0.10.3); redacted recorded arguments
    # are acceptable only behind this proof.
    signed_bound: dict[str, str] = {}
    intent_occurred: dict[str, datetime] = {}
    intent_seq_by_attempt: dict[str, int] = {}
    for event in ordered:
        if str(event.get("event_type") or "") == \
                "tool_call.intent_recorded":
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            intent_seq_by_attempt.setdefault(
                str(payload.get("attempt_id")
                    or event.get("subject") or ""),
                int(event.get("sequence") or 0))

    for event in events:
        event_type = str(event.get("event_type") or "")
        if event_type.startswith("tool_call.") and \
                event_type not in EXECUTABLE_EVENT_TYPES:
            fail(f"unknown executable event type {event_type} "
                 f"sequence {event.get('sequence')}")
            continue  # already failed by name; nothing to chain
        if event_type in ("tool_call.unknown_outcome",
                          "tool_call.recovered_unknown_outcome"):
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            unknown_outcomes.add(str(
                payload.get("attempt_id") or event.get("subject")))
        if event_type == "tool_call.reconciled":
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            reconciled.add(str(
                payload.get("attempt_id") or event.get("subject")))

    for event in events:
        if event.get("event_type") != "tool_call.intent_recorded":
            continue  # non-intent: judged in outcome pass below
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        attempt_id = str(payload.get("attempt_id")
                         or event.get("subject") or "")
        sequence = event.get("sequence")
        label = (f"intent sequence {sequence} attempt "
                 f"{attempt_id or '?'}")
        if not attempt_id:
            fail(f"{label}: intent carries no attempt_id")
            continue  # no identity to chain; already failed
        if attempt_id in intents:
            fail(f"{label}: duplicate intent for attempt")
            continue  # first intent stands; duplicate failed
        intents[attempt_id] = event
        intent_sequence[attempt_id] = int(sequence or 0)
        occurred = _parse_dt(event.get("occurred_at"))
        actor = str(event.get("actor") or "")
        operation = str(payload.get("operation")
                        or event.get("subject") or "")
        grant_id = str(payload.get("grant_id") or "")
        session_id = str(payload.get("actor_session_ref")
                         or payload.get("session_id") or "")
        # 1. grant exists and is backed.
        grant = grants.get(grant_id)
        if grant is None:
            fail(f"{label}: grant missing {grant_id!r}")
        elif grant_backing.get(grant_id, "unbacked") == "unbacked":
            fail(f"{label}: grant {grant_id} is unbacked")
        # 2. session exists, backed, on this grant or below it,
        #    live at intent time.
        session = sessions.get(session_id)
        if session is None:
            fail(f"{label}: session missing {session_id!r}")
        else:
            if session_backing.get(session_id, "unbacked") \
                    == "unbacked":
                fail(f"{label}: session {session_id} is "
                     "unbacked (forged session)")
            if str(session.get("actor_id") or "") != actor:
                fail(f"{label}: session actor "
                     f"{session.get('actor_id')!r} != intent "
                     f"actor {actor!r}")
            session_grant = str(session.get("grant_id") or "")
            # Self-audit 0.10.1 (hole 2): the kernel allows a
            # session on an ancestor grant to execute on a
            # descendant (narrowing); a session bound to the
            # narrow child executing on the wide parent is
            # widening and refused.  The old check had the
            # direction inverted.
            if grant_id and session_grant not in ancestors(
                    grant_id):
                fail(f"{label}: session grant {session_grant} "
                     f"is not the intent grant {grant_id} or "
                     "its ancestor (session/grant descent "
                     "direction)")
            opened_seq = session.get("opened_sequence")
            if isinstance(opened_seq, int) and \
                    isinstance(sequence, int) and \
                    opened_seq >= sequence:
                fail(f"{label}: session opened after intent")
            closed_seq = session.get("closed_sequence")
            if isinstance(closed_seq, int) and \
                    isinstance(sequence, int) and \
                    closed_seq < sequence:
                fail(f"{label}: session closed before intent")
            expiry = _parse_dt(session.get("expires_at"))
            if occurred is None or expiry is None \
                    or occurred >= expiry:
                fail(f"{label}: intent outside session validity")
            # 0.10.3: causal time, not only sequence -- an
            # intent stamped before its session opened (or
            # its context/grant/binding/document existed)
            # is a rewritten timeline.
            opened_event = session_opened.get(session_id)
            opened_at = _parse_dt(
                (opened_event or {}).get("occurred_at"))
            if opened_at is not None and (
                    occurred is None or occurred < opened_at):
                fail(f"{label}: intent occurred before "
                     "session opened (temporal coherence)")
            # Context binding: the intent context is the
            # session context, backed, live, covering the
            # operation/resource (self-audit 0.10.1).
            intent_context = str(payload.get("context_id") or "")
            session_context = str(session.get("context_id") or "")
            if not intent_context:
                fail(f"{label}: intent carries no context_id "
                     "(pre-0.10.1 intent is unbacked by name)")
            elif session_context and \
                    intent_context != session_context:
                fail(f"{label}: intent context "
                     f"{intent_context} != session context "
                     f"{session_context}")
            context_row = contexts.get(intent_context)
            if intent_context and context_row is None:
                fail(f"{label}: context {intent_context} "
                     "missing from export")
            elif context_row is not None:
                # Simulated-context trust is judged once, on
                # the context row in audit.py (m121).
                ctx_ops = _str_list(
                    context_row.get("allowed_operations")) or []
                if ctx_ops and "*" not in ctx_ops and \
                        operation not in ctx_ops:
                    fail(f"{label}: operation {operation} "
                         "outside context allowed_operations")
                ctx_res = _str_list(
                    context_row.get("allowed_resources")) or []
                resource_now = str(payload.get("resource") or "")
                if ctx_res and not any(
                        resource_pattern_matches(pat, resource_now)
                        for pat in ctx_res):
                    fail(f"{label}: resource {resource_now!r} "
                         "outside context allowed_resources")
                ctx_expiry = _parse_dt(
                    context_row.get("expires_at"))
                if ctx_expiry is not None and (
                        occurred is None
                        or occurred >= ctx_expiry):
                    fail(f"{label}: intent outside context "
                         "validity")
                # 0.10.3: context tenant/deployment are the
                # grant's (the gateway refuses a mismatch);
                # rewriting the context row + digests to
                # another tenant no longer verifies.
                if grant is not None and (
                        str(context_row.get("tenant_id") or "")
                        != str(grant.get("tenant_id") or "")
                        or str(context_row.get(
                            "deployment_id") or "")
                        != str(grant.get("deployment_id")
                               or "")):
                    fail(f"{label}: context tenant/deployment "
                         "!= grant tenant/deployment")
                registered = context_registered_event.get(
                    intent_context)
                registered_at = _parse_dt(
                    (registered or {}).get("occurred_at"))
                if registered_at is not None and (
                        occurred is None
                        or occurred < registered_at):
                    fail(f"{label}: intent occurred before "
                         "context registered (temporal "
                         "coherence)")
            if grant is not None:
                grant_context = str(
                    grant.get("context_pack_id") or "")
                if grant_context and intent_context and \
                        grant_context != intent_context:
                    fail(f"{label}: grant context "
                         f"{grant_context} != intent context "
                         f"{intent_context}")
                issued_event = grant_issued_event.get(grant_id)
                issued_event_at = _parse_dt(
                    (issued_event or {}).get("occurred_at"))
                if issued_event_at is not None and (
                        occurred is None
                        or occurred < issued_event_at):
                    fail(f"{label}: intent occurred before "
                         "grant issued (temporal coherence)")
            # Actor binding behind the session (0.10.1): the
            # session's bound runtime principal is the binding
            # row for this actor, live at intent time.
            bound_runtime = str(
                session.get("bound_runtime_principal") or "")
            binding_row = None
            for row in bindings.values():
                if str(row.get("actor_id") or "") == actor and \
                        str(row.get(
                            "bound_runtime_principal") or "") \
                        == bound_runtime:
                    binding_row = row
                    break
            if not bound_runtime:
                fail(f"{label}: session carries no "
                     "bound_runtime_principal (pre-0.10.1 "
                     "session row is unbacked by name)")
            elif binding_row is None:
                fail(f"{label}: no actor_binding row for "
                     f"actor {actor} bound to {bound_runtime} "
                     "(actor_binding row missing or forged)")
            else:
                if grant is not None and (
                        str(binding_row.get("tenant_id") or "")
                        != str(grant.get("tenant_id") or "")
                        or str(binding_row.get(
                            "deployment_id") or "")
                        != str(grant.get("deployment_id")
                               or "")):
                    fail(f"{label}: actor_binding tenant/"
                         "deployment != grant tenant/deployment")
                bind_expiry = _parse_dt(
                    binding_row.get("expires_at"))
                if bind_expiry is not None and (
                        occurred is None
                        or occurred >= bind_expiry):
                    fail(f"{label}: intent outside "
                         "actor_binding validity")
                context_row = contexts.get(intent_context)
                if context_row is not None and (
                        str(binding_row.get("tenant_id") or "")
                        != str(context_row.get(
                            "tenant_id") or "")
                        or str(binding_row.get(
                            "deployment_id") or "")
                        != str(context_row.get(
                            "deployment_id") or "")):
                    fail(f"{label}: actor_binding tenant/"
                         "deployment != context tenant/"
                         "deployment")
                binding_event = binding_created_event.get(
                    f"{actor}|{bound_runtime}")
                binding_at = _parse_dt(
                    (binding_event or {}).get("occurred_at"))
                if binding_at is not None and (
                        occurred is None
                        or occurred < binding_at):
                    fail(f"{label}: intent occurred before "
                         "actor_binding created (temporal "
                         "coherence)")
        # 3. operation/resource/scopes inside the grant, and
        #    the grant live at intent time.
        manifest = manifests.get(operation)
        if grant is not None:
            if str(grant.get("subject") or "") != actor:
                fail(f"{label}: grant subject "
                     f"{grant.get('subject')!r} != actor {actor!r}")
            ops = _str_list(grant.get("operations")) or []
            if "*" not in ops and operation not in ops:
                fail(f"{label}: operation {operation} outside "
                     f"grant {grant_id}")
            resource = str(payload.get("resource") or "")
            patterns = _str_list(grant.get("resources")) or []
            if not any(resource_pattern_matches(p, resource)
                       for p in patterns):
                fail(f"{label}: resource {resource!r} outside "
                     f"grant {grant_id} resources")
            if manifest is not None:
                required = set(_str_list(
                    manifest.get("required_scopes")) or [])
                granted = set(_str_list(grant.get("scopes")) or [])
                if "*" not in granted and not required <= granted:
                    fail(f"{label}: required scopes "
                         f"{sorted(required)} outside grant")
            issued = _parse_dt(grant.get("issued_at"))
            expires = _parse_dt(grant.get("expires_at"))
            if occurred is None or issued is None \
                    or expires is None or occurred < issued \
                    or occurred >= expires:
                fail(f"{label}: intent outside grant validity")
            # Every ancestor grant live at intent time; a
            # revoked/exhausted row needs its lifecycle event
            # after the intent, never before it (0.10.1).
            for ancestor_id in ancestors(grant_id):
                ancestor = grants.get(ancestor_id)
                if ancestor is None:
                    fail(f"{label}: ancestor grant "
                         f"{ancestor_id} missing")
                    continue
                a_issued = _parse_dt(ancestor.get("issued_at"))
                a_expires = _parse_dt(ancestor.get("expires_at"))
                if occurred is None or a_issued is None \
                        or a_expires is None \
                        or occurred < a_issued \
                        or occurred >= a_expires:
                    fail(f"{label}: intent outside ancestor "
                         f"grant {ancestor_id} validity")
                issued_seq = grant_issued_seq.get(ancestor_id)
                if issued_seq is not None and isinstance(
                        sequence, int) and issued_seq >= sequence:
                    fail(f"{label}: grant {ancestor_id} "
                         "issued after intent")
                status = str(ancestor.get("status") or "")
                if status == "revoked":
                    bound_doc = str(ancestor.get(
                        "plan_approval_bound") or "")
                    revoked_seq = plan_approval_revoked_seq.get(
                        bound_doc)
                    if revoked_seq is None:
                        fail(f"{label}: grant {ancestor_id} "
                             "is revoked with no "
                             "plan_approval.revoked event "
                             "explaining it (revoked grant "
                             "cannot back use)")
                    elif isinstance(sequence, int) and \
                            revoked_seq < sequence:
                        fail(f"{label}: intent after plan "
                             "approval revocation")
                elif status not in ("active", "exhausted"):
                    fail(f"{label}: grant {ancestor_id} "
                         f"status {status!r} cannot back use")
            # Plan-bound use stays inside the approved plan.
            bound_plan = str(
                (session or {}).get("plan_id")
                or grant.get("plan_bound") or "")
            plan_id = str(payload.get("plan_id") or "")
            task_id = str(payload.get("task_id") or "")
            if bound_plan and plan_id != bound_plan:
                fail(f"{label}: plan-bound session executed "
                     f"outside plan {bound_plan}")
            if plan_id:
                plan = plans.get(plan_id)
                if plan is None:
                    fail(f"{label}: plan {plan_id} not in export")
                else:
                    tasks = {str(t.get("id")): t for t in
                             plan.get("tasks") or []
                             if isinstance(t, dict)}
                    task = tasks.get(task_id)
                    if task is None:
                        fail(f"{label}: task {task_id} not in "
                             f"plan {plan_id}")
                    else:
                        phase = str(payload.get("task_phase")
                                    or "")
                        if phase not in ("execute",
                                         "compensate", "poll"):
                            fail(f"{label}: plan task intent "
                                 f"task_phase {phase!r} unknown")
                        compensation = task.get("compensation") \
                            if isinstance(
                                task.get("compensation"),
                                dict) else None
                        intent_args = payload.get("arguments")
                        attempt_row = attempts.get(attempt_id) \
                            or {}
                        if phase == "poll":
                            # Kernel poll phase: only
                            # check_task, only human_task_id/
                            # assignee arguments.  The pinned
                            # human task id lives in the kernel
                            # task record, not the export, so
                            # shape + digest + derived key are
                            # what the verifier can prove.
                            if not operation.endswith(
                                    ":check_task"):
                                fail(f"{label}: plan task poll "
                                     f"phase operation "
                                     f"{operation} is not "
                                     "check_task")
                            if not isinstance(intent_args, dict) \
                                    or set(intent_args) - {
                                        "human_task_id",
                                        "assignee"} or not str(
                                        intent_args.get(
                                            "human_task_id")
                                        or ""):
                                fail(f"{label}: plan task poll "
                                     "arguments must carry only "
                                     "human_task_id/assignee")
                            elif _contains_redacted(intent_args):
                                fail(f"{label}: plan task poll "
                                     "arguments redacted; "
                                     "arguments_digest cannot "
                                     "recompute (redaction "
                                     "disables comparison)")
                            signed_bound[attempt_id] = \
                                _digest(intent_args) \
                                if isinstance(
                                    intent_args, dict) else ""
                        else:
                            if phase == "compensate":
                                # 0.10.3: no compensation
                                # definition in the signed
                                # plan, no compensate phase --
                                # the kernel refuses it, so
                                # the verifier refuses it.
                                if not compensation:
                                    fail(f"{label}: compensate "
                                         "phase for plan task "
                                         f"{task_id} with no "
                                         "compensation definition "
                                         "in the signed plan")
                                    compensation = {}
                                pinned = ""
                                if compensation.get(
                                        "component_id") and \
                                        compensation.get(
                                            "operation_id"):
                                    pinned = (
                                        f"{compensation['component_id']}"
                                        f":{compensation['operation_id']}")
                                else:
                                    fail(f"{label}: signed "
                                         "compensation definition "
                                         "for plan task "
                                         f"{task_id} pins no "
                                         "component/operation")
                                prior = task_history.get(
                                    (plan_id, task_id,
                                     "execute"), [])
                                prior_statuses = [
                                    str((attempts.get(a) or {})
                                        .get("status") or "")
                                    for a in prior]
                                if not any(s in (
                                        "succeeded",
                                        "unknown_outcome",
                                        "reconciled_succeeded",
                                        "reconciled_failed",
                                        "reconciled")
                                        for s in prior_statuses):
                                    fail(f"{label}: compensation "
                                         "without a prior execute "
                                         "attempt for this plan "
                                         "task (compensate phase "
                                         "needs execute evidence)")
                                definition = compensation
                                task_resource = str(
                                    compensation.get(
                                        "resource",
                                        task.get("resource", "")))
                            else:
                                pinned = ""
                                if task.get("component_id") \
                                        and task.get(
                                            "operation_id"):
                                    pinned = (
                                        f"{task['component_id']}:"
                                        f"{task['operation_id']}")
                                definition = task
                                task_resource = str(
                                    task.get("resource", ""))
                            if pinned and pinned != operation:
                                fail(f"{label}: operation "
                                     f"{operation} != plan task "
                                     f"operation {pinned}")
                            # Signed plan arguments bind the
                            # intent totally (0.10.3): $refs
                            # resolve from succeeded execute
                            # results in the export, redaction
                            # shapes only the recorded copy,
                            # and arguments_digest must equal
                            # the digest of the resolved
                            # signed arguments.  Any shape
                            # that would disable comparison
                            # is a named refusal.
                            task_args = definition.get(
                                "arguments")
                            if task_args is None:
                                task_args = {}
                            depends = [str(d) for d in
                                       task.get("depends_on")
                                       or []]
                            allowed_refs = set(depends) | (
                                {task_id}
                                if phase == "compensate"
                                else set())
                            results = {}
                            result_operations = {}
                            for other_id, other in \
                                    attempts.items():
                                if str(other.get("plan_id")
                                       or "") != plan_id or \
                                        str(other.get(
                                            "task_phase") or "") \
                                        != "execute" or str(
                                            other.get("status")
                                            or "") != "succeeded":
                                    continue
                                other_seq = \
                                    intent_seq_by_attempt.get(
                                        other_id)
                                if other_seq is None or (
                                        isinstance(sequence, int)
                                        and other_seq >= sequence):
                                    continue
                                if isinstance(
                                        other.get("result"),
                                        dict):
                                    results[str(other.get(
                                        "task_id") or "")] = \
                                        other["result"]
                                    result_operations[str(
                                        other.get("task_id")
                                        or "")] = str(other.get(
                                            "operation_key")
                                            or "")
                            resolved = None
                            if not isinstance(task_args, dict):
                                fail(f"{label}: signed plan "
                                     "task arguments are not "
                                     "an object; comparison "
                                     "cannot be disabled")
                            elif not isinstance(
                                    intent_args, dict):
                                fail(f"{label}: intent "
                                     "arguments are not an "
                                     "object; signed plan "
                                     "argument comparison "
                                     "cannot be disabled")
                            else:
                                try:
                                    resolved = \
                                        _resolve_signed_refs(
                                            task_args, results,
                                            allowed_refs)
                                except ValueError as exc:
                                    fail(f"{label}: signed "
                                         f"plan arguments do "
                                         f"not resolve: {exc}")
                            if resolved is not None:
                                # The kernel marks model
                                # results untrusted before
                                # resolution; the export
                                # cannot prove the mark, so
                                # either kernel-plausible
                                # resolution may bind, never
                                # a carrier-chosen third.
                                marked_results = {
                                    tid: {**res,
                                          "_untrusted": True,
                                          "_source_operation":
                                              result_operations.get(
                                                  tid, "")}
                                    for tid, res
                                    in results.items()}
                                candidates = [resolved]
                                try:
                                    marked = \
                                        _resolve_signed_refs(
                                            task_args,
                                            marked_results,
                                            allowed_refs)
                                    if marked != resolved:
                                        candidates.append(marked)
                                except ValueError:  # silent-ok: candidate rejected; verification continues
                                    pass
                                args_digest = str(
                                    attempt_row.get(
                                        "arguments_digest")
                                    or "")
                                bound = [c for c in candidates
                                         if _digest(c)
                                         == args_digest]
                                if not bound:
                                    fail(f"{label}: "
                                         "arguments_digest "
                                         "does not match the "
                                         "resolved signed plan "
                                         "task arguments "
                                         "(signed arguments "
                                         "bind the intent; "
                                         "$ref/redacted/non-dict "
                                         "shapes do not disable "
                                         "comparison)")
                                else:
                                    signed_bound[attempt_id] \
                                        = args_digest
                                    if intent_args != \
                                            _redact_copy(
                                                bound[0]):
                                        fail(f"{label}: intent "
                                             "arguments != "
                                             "signed plan task "
                                             "arguments "
                                             "(redaction-shaped "
                                             "copy)")
                                # Resource: the signed task
                                # resource, or the manifest
                                # template derived over the
                                # resolved signed arguments
                                # (kernel rule).
                                intent_resource = str(
                                    payload.get("resource")
                                    or "")
                                derived = None
                                if manifest is not None:
                                    derived = _derive_resource(
                                        manifest.get(
                                            "resource_template"),
                                        bound[0] if bound
                                        else resolved)
                                if task_resource and \
                                        "{" not in task_resource \
                                        and intent_resource != \
                                        task_resource and \
                                        derived != intent_resource:
                                    fail(f"{label}: resource "
                                         f"{intent_resource!r} "
                                         "!= signed plan task "
                                         f"resource "
                                         f"{task_resource!r}")
                        # Resource derives from the manifest
                        # template over the real arguments:
                        # signed-resolved for plan tasks,
                        # recorded for poll (checked above).
                        if manifest is not None and isinstance(
                                intent_args, dict) and not \
                                _contains_redacted(intent_args):
                            derived = _derive_resource(
                                manifest.get("resource_template"),
                                intent_args)
                            if derived is not None and derived != \
                                    str(payload.get("resource")
                                        or ""):
                                fail(f"{label}: resource "
                                     f"{payload.get('resource')!r} "
                                     "does not derive from "
                                     "arguments via manifest "
                                     "resource_template")
                        # Kernel-derived idempotency key,
                        # attempt_no inside the signed
                        # retries bound (poll exempt: its
                        # attempt_no encodes the poll count).
                        idem = str(attempt_row.get(
                            "idempotency_key") or "")
                        attempt_no = None
                        search = 50000 if phase == "poll" \
                            else 64
                        for n in range(1, search + 1):
                            if idem == "plan-task:" + _digest({
                                    "plan_id": plan_id,
                                    "task_id": task_id,
                                    "task_phase": phase,
                                    "attempt_no": n})[:32]:
                                attempt_no = n
                                break
                        if idem and attempt_no is None:
                            fail(f"{label}: plan task "
                                 "idempotency_key is not "
                                 "kernel-derived for this task")
                        if phase in ("execute", "compensate") \
                                and attempt_no is not None:
                            retries = task.get("retries", 0)
                            if isinstance(retries, bool) or \
                                    not isinstance(retries, int) \
                                    or not 0 <= retries <= 10 \
                                    or attempt_no > retries + 1:
                                fail(f"{label}: plan task "
                                     f"attempt_no {attempt_no} "
                                     "exceeds the signed "
                                     f"retries bound {retries!r}")
                        # One success per task phase: a second
                        # intent after success is reuse, the
                        # kernel replays instead.  Polling a
                        # human task succeeds repeatedly by
                        # design and is exempt.
                        if phase != "poll":
                            history_key = (plan_id, task_id,
                                           phase)
                            for prior_id in task_history.get(
                                    history_key, []):
                                prior_status = str(
                                    (attempts.get(prior_id)
                                     or {}).get("status")
                                    or "")
                                if prior_status in (
                                        "succeeded",
                                        "reconciled_succeeded",
                                        "reconciled"):
                                    fail(f"{label}: plan task "
                                         f"{task_id} phase "
                                         f"{phase} already "
                                         "succeeded in attempt "
                                         f"{prior_id} (single-use "
                                         "task success)")
                                if prior_status == \
                                        "unknown_outcome":
                                    fail(f"{label}: plan task "
                                         f"{task_id} phase "
                                         f"{phase} retried over "
                                         "an open unknown_outcome")
                            task_history.setdefault(
                                history_key, []).append(
                                    attempt_id)
                    approval_id = str(
                        (session or {}).get("plan_approval_id")
                        or grant.get("plan_approval_bound") or "")
                    if approval_id:
                        document = (plan_approvals.get(approval_id)
                                    or {}).get("document") or {}
                        if document.get("plan_id") != plan_id:
                            fail(f"{label}: plan approval "
                                 f"{approval_id} covers another "
                                 "plan")
            # Consumption: calls + budget from the manifest
            # cost, never from the event (P2.8).
            for ancestor in ancestors(grant_id):
                calls_used[ancestor] = \
                    calls_used.get(ancestor, 0) + 1
                cost = 1
                if manifest is not None:
                    try:
                        cost = max(1, int(float(
                            manifest.get("cost_units", 1))
                            + 0.999999))
                    except (TypeError, ValueError):
                        cost = 1
                budget_used[ancestor] = \
                    budget_used.get(ancestor, 0) + cost
        # 4. manifest exists, backed; action binding
        # recomputes; approval as it demands, consumed once.
        attempt_for_idem = attempts.get(attempt_id) or {}
        idem_key = str(attempt_for_idem.get(
            "idempotency_key") or "")
        if not idem_key:
            fail(f"{label}: attempt carries no idempotency_key")
        else:
            scope = (actor, operation, idem_key)
            if scope in idempotency_uses:
                fail(f"{label}: idempotency_key reused for a "
                     f"second attempt {attempt_id} (first "
                     f"{idempotency_uses[scope]}); single-use "
                     "idempotency scope")
            else:
                idempotency_uses[scope] = attempt_id
        binding = payload.get("action_binding")
        arguments_digest = str(attempt_for_idem.get(
            "arguments_digest") or "")
        intent_args = payload.get("arguments")
        # 0.10.3: no shape disables argument comparison.
        # Non-dict arguments, or redacted recorded arguments
        # without a signed-plan proof of the real digest,
        # are named refusals -- never a silent pass.
        if not isinstance(intent_args, dict):
            fail(f"{label}: intent arguments are not an "
                 "object; argument comparison cannot be "
                 "disabled")
        elif _contains_redacted(intent_args):
            if signed_bound.get(attempt_id) != \
                    arguments_digest:
                fail(f"{label}: intent arguments redacted "
                     "with no signed plan proof of "
                     "arguments_digest (redaction disables "
                     "comparison)")
        elif arguments_digest != _digest(intent_args):
            fail(f"{label}: arguments_digest does not "
                 "recompute from intent arguments")
        if not _is_digest(arguments_digest):
            fail(f"{label}: arguments_digest malformed")
        recomputed = _recompute_action_digest(
            actor=actor, operation=operation,
            resource=str(payload.get("resource") or ""),
            idempotency_key=idem_key,
            arguments_digest=arguments_digest,
            binding=binding)
        if recomputed is None:
            fail(f"{label}: intent carries no action_binding "
                 "(pre-0.10.1 intent is unbacked by name; "
                 "action_digest does not recompute)")
        elif recomputed != payload.get("action_digest"):
            fail(f"{label}: action_digest does not recompute "
                 "from the intent action_binding/arguments "
                 "(forged arguments cannot keep the signed "
                 "action_digest)")
        if isinstance(binding, dict):
            context_row = contexts.get(str(payload.get(
                "context_id") or ""))
            if context_row is not None:
                # ContextPack.context_digest shape, recomputed
                # from the exported row (the row's own
                # context_digest field is the signed-fields
                # wrapper digest, a different preimage).
                recomputed_context = _digest({
                    "id": context_row.get("id"),
                    "goal": context_row.get("goal"),
                    "allowed_operations": sorted(
                        context_row.get("allowed_operations")
                        or ()),
                    "allowed_resources": list(
                        context_row.get("allowed_resources")
                        or ()),
                    "policy_profile":
                        context_row.get("policy_profile"),
                    "risk_level": context_row.get("risk_level"),
                    "tenant_id": context_row.get("tenant_id"),
                    "deployment_id":
                        context_row.get("deployment_id"),
                    "version": context_row.get("version"),
                    "expires_at": context_row.get("expires_at"),
                    "success_criteria": list(
                        context_row.get("success_criteria")
                        or ()),
                })
                if str(binding.get("context_digest") or "") != \
                        recomputed_context:
                    fail(f"{label}: action_binding "
                         "context_digest does not recompute "
                         "from context row")
                if str(binding.get("tenant_id") or "") != str(
                        context_row.get("tenant_id") or "") or \
                        str(binding.get("deployment_id") or "") \
                        != str(context_row.get(
                            "deployment_id") or ""):
                    fail(f"{label}: action_binding tenant/"
                         "deployment != context row")
            if grant is not None and (
                    str(binding.get("tenant_id") or "")
                    != str(grant.get("tenant_id") or "")
                    or str(binding.get("deployment_id") or "")
                    != str(grant.get("deployment_id") or "")):
                fail(f"{label}: action_binding tenant/"
                     "deployment != grant tenant/deployment")
            state, handler = handler_at(
                operation, int(sequence or 0))
            if state == "removed":
                fail(f"{label}: handler for {operation} was "
                     "removed before intent")
            elif state == "tampered":
                fail(f"{label}: handler table tampered for "
                     f"{operation} before intent")
            elif state == "registered" and handler and str(
                    binding.get("handler_identity") or "") \
                    != handler:
                fail(f"{label}: handler_identity "
                     f"{binding.get('handler_identity')!r} != "
                     f"registered handler {handler!r}")
            elif state == "none":
                fail(f"{label}: no handler_registered event "
                     f"for {operation} before intent")
        fingerprint = _digest({
            "actor": actor,
            "component": operation.partition(":")[0],
            "operation": operation.partition(":")[2],
            "resource": str(payload.get("resource") or ""),
            "arguments_digest": arguments_digest})
        if attempt_for_idem and str(attempt_for_idem.get(
                "action_fingerprint") or "") != fingerprint:
            fail(f"{label}: action_fingerprint does not "
                 "recompute from intent")
        if manifest is None:
            fail(f"{label}: operation manifest missing for "
                 f"{operation} (manifest signature absent)")
        else:
            if manifest_backing.get(operation, "unbacked") \
                    == "unbacked":
                fail(f"{label}: operation manifest for "
                     f"{operation} is unbacked (manifest "
                     "signature invalid or absent)")
            if isinstance(binding, dict):
                if str(binding.get("component_version") or "") \
                        != str(manifest.get("version") or ""):
                    fail(f"{label}: action_binding "
                         "component_version != manifest version")
                if binding.get("operation_definition") != \
                        _operation_definition(manifest):
                    fail(f"{label}: action_binding "
                         "operation_definition != signed "
                         "manifest terms")
            approval_id = str(payload.get("approval_id") or "")
            if approval_id:
                approval_uses.setdefault(
                    approval_id, []).append(attempt_id)
            if manifest.get("approval_required") \
                    and not approval_id:
                fail(f"{label}: approval required by "
                     f"manifest for {operation} but intent "
                     "carries no approval_id")
            elif approval_id:
                approval = approvals.get(approval_id)
                if approval is None:
                    fail(f"{label}: approval row "
                         f"{approval_id} missing")
                else:
                    if approval.get("action_digest") != \
                            payload.get("action_digest"):
                        fail(f"{label}: approval "
                             f"{approval_id} action_digest "
                             "does not match intent")
                    status = str(approval.get("status") or "")
                    if status != "consumed":
                        fail(f"{label}: approval "
                             f"{approval_id} status {status!r} "
                             "is not consumed; an approved but "
                             "unconsumed (or pending/rejected/"
                             "revoked) approval cannot back "
                             "use (single-use approval)")
                    if str(approval.get("requested_by") or "") \
                            != actor:
                        fail(f"{label}: approval "
                             f"{approval_id} requested_by "
                             f"{approval.get('requested_by')!r} "
                             f"!= intent actor {actor!r}")
                    approvers = [str(a) for a in
                                 approval.get("approvers") or ()]
                    if approval.get("approver") and str(
                            approval["approver"]) not in approvers:
                        approvers.append(str(
                            approval["approver"]))
                    if len(approvers) != len(set(approvers)):
                        fail(f"{label}: approval "
                             f"{approval_id} approvers not "
                             "distinct")
                    if actor in approvers:
                        fail(f"{label}: approval "
                             f"{approval_id} self-approved by "
                             "requester (separation of duties)")
                    required = approval.get("required_approvals")
                    if not isinstance(required, int) or \
                            isinstance(required, bool) or \
                            required < 1 or \
                            len(set(approvers)) < required:
                        fail(f"{label}: approval "
                             f"{approval_id} approvers "
                             f"{approvers} below "
                             f"required_approvals {required!r}")
                    if manifest.get("dual_control") and \
                            len(set(approvers)) < 2:
                        fail(f"{label}: dual_control "
                             "requires two approvers")
                    expiry = _parse_dt(approval.get("expires_at"))
                    consumed = _parse_dt(
                        approval.get("consumed_at"))
                    created = _parse_dt(approval.get("created_at"))
                    if expiry is None or occurred is None or \
                            occurred >= expiry:
                        fail(f"{label}: intent outside "
                             f"approval {approval_id} validity "
                             "(approval expiry)")
                    if consumed is None or expiry is None or \
                            consumed >= expiry or (
                                occurred is not None
                                and consumed > occurred):
                        fail(f"{label}: approval "
                             f"{approval_id} consumed_at "
                             f"{approval.get('consumed_at')!r} "
                             "inconsistent with intent/validity")
                    if created is not None and \
                            consumed is not None and \
                            consumed < created:
                        fail(f"{label}: approval "
                             f"{approval_id} consumed before "
                             "created")
                    if approval_backing.get(
                            approval_id, "unbacked") \
                            == "unbacked":
                        fail(f"{label}: approval "
                             f"{approval_id} is unbacked")
        # Attempt row must agree with the intent.
        attempt = attempts.get(attempt_id)
        if attempt is None:
            fail(f"{label}: attempt row missing")
        else:
            for field, expected in (
                    ("actor", actor), ("operation_key", operation),
                    ("grant_id", grant_id),
                    ("session_id", session_id),
                    ("resource", payload.get("resource")),
                    ("plan_id", payload.get("plan_id") or ""),
                    ("task_id", payload.get("task_id") or ""),
                    ("task_phase",
                     payload.get("task_phase") or ""),
                    ("approval_id",
                     payload.get("approval_id")),
                    ("policy_decision_id",
                     payload.get("policy_decision_id")),
                    ("action_digest",
                     payload.get("action_digest"))):
                if str(attempt.get(field) or "") != str(
                        expected or ""):
                    fail(f"{label}: attempt row {field} "
                         f"{attempt.get(field)!r} != intent "
                         f"{expected!r}")
            terms = {field: attempt.get(field) for field in (
                "id", "actor", "operation_key", "resource",
                "action_digest", "idempotency_key",
                "policy_decision_id", "approval_id",
                "action_fingerprint", "plan_id", "task_id",
                "task_phase", "arguments_digest", "grant_id",
                "session_id", "budget_cost", "created_at")}
            _created = _parse_dt(terms.get("created_at"))
            terms["created_at"] = (
                _created.astimezone(timezone.utc).isoformat()
                if _created else terms.get("created_at"))
            if payload.get("attempt_terms_digest") != _digest(
                    {"attempt_terms": terms}):
                fail(f"{label}: attempt row terms do not match "
                     "the intent attempt_terms_digest")
            if manifest is not None:
                try:
                    expected_cost = max(1, int(float(
                        manifest.get("cost_units", 1)) + 0.999999))
                except (TypeError, ValueError):
                    expected_cost = 1
                if attempt.get("budget_cost") != expected_cost:
                    fail(f"{label}: attempt budget_cost != "
                         "manifest cost")
            created = _parse_dt(attempt.get("created_at"))
            updated = _parse_dt(attempt.get("updated_at"))
            if created is None or updated is None \
                    or updated < created:
                fail(f"{label}: attempt timestamps invalid")
            # 0.10.3: the attempt row is created by the same
            # gateway act that records the intent, on the
            # same clock; a created_at far from the intent
            # (e.g. year 2999) is a rewritten timeline.
            if created is not None and occurred is not None \
                    and abs((created - occurred)
                            .total_seconds()) > TIME_TOLERANCE:
                fail(f"{label}: attempt created_at "
                     f"{attempt.get('created_at')} outside "
                     "the intent time window (temporal "
                     "coherence)")
            if occurred is not None:
                intent_occurred[attempt_id] = occurred

    # -- approval single-use, both directions (hole 1) ------
    for approval_id, uses in sorted(approval_uses.items()):
        if len(uses) > 1:
            fail(f"approval {approval_id}: single-use approval "
                 f"reused by {len(uses)} intents {uses}; one "
                 "consumed approval backs exactly one intent")
    for approval_id in sorted(approvals):
        approval = approvals[approval_id]
        if str(approval.get("status") or "") == "consumed" \
                and approval_id not in approval_uses:
            fail(f"approval {approval_id}: consumed approval "
                 "with no intent in the chain (single-use "
                 "approval consumption unexplained)")

    # Outcomes bind to a prior intent of the same attempt,
    # exactly once, in both directions (0.10.1).
    for event in ordered:
        event_type = str(event.get("event_type") or "")
        if event_type not in OUTCOME_EVENT_TYPES:
            continue  # other events judged in their passes
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        attempt_id = str(payload.get("attempt_id")
                         or event.get("subject") or "")
        if attempt_id not in intents:
            fail(f"outcome {event_type} sequence "
                 f"{event.get('sequence')} attempt {attempt_id}: "
                 "success/outcome without prior intent")
            continue  # no intent to bind; already failed
        if int(event.get("sequence") or 0) <= \
                intent_sequence.get(attempt_id, 0):
            fail(f"outcome {event_type} attempt {attempt_id} "
                 "precedes its intent")
        intent = intents[attempt_id]
        intent_payload = intent.get("payload") \
            if isinstance(intent.get("payload"), dict) else {}
        if str(event.get("actor") or "") != str(
                intent.get("actor") or ""):
            fail(f"outcome {event_type} attempt {attempt_id}: "
                 "actor != intent actor")
        if str(event.get("subject") or "") != str(
                intent_payload.get("operation") or ""):
            fail(f"outcome {event_type} attempt {attempt_id}: "
                 "subject != intent operation")
        outcome_at = _parse_dt(event.get("occurred_at"))
        intent_at = intent_occurred.get(attempt_id)
        if outcome_at is not None and intent_at is not None \
                and outcome_at < intent_at:
            fail(f"outcome {event_type} attempt {attempt_id}: "
                 "occurred before its intent (temporal "
                 "coherence)")
        attempt_updated = _parse_dt(
            (attempts.get(attempt_id) or {}).get("updated_at"))
        if outcome_at is not None \
                and attempt_updated is not None and (
                    attempt_updated - outcome_at
                ).total_seconds() > TIME_TOLERANCE:
            fail(f"outcome {event_type} attempt {attempt_id}: "
                 "attempt updated_at after the outcome "
                 "window (temporal coherence)")
        outcomes.setdefault(attempt_id, []).append(event)
        attempt = attempts.get(attempt_id) or {}
        if event_type == "tool_call.succeeded":
            if attempt.get("status") not in (
                    "succeeded", "reconciled",
                    "reconciled_succeeded"):
                fail(f"outcome succeeded attempt {attempt_id}: "
                     f"attempt row status "
                     f"{attempt.get('status')!r}")
            if payload.get("result_digest") != _digest(
                    attempt.get("result")):
                fail(f"outcome succeeded attempt {attempt_id}: "
                     "result_digest does not match attempt row "
                     "result")
            if attempt.get("error") is not None and \
                    attempt.get("status") == "succeeded":
                fail(f"outcome succeeded attempt {attempt_id}: "
                     "attempt row carries an error")
        if event_type == "tool_call.failed":
            if attempt.get("status") not in (
                    "failed", "reconciled_failed") or \
                    attempt.get("error") != payload.get("error"):
                fail(f"outcome failed attempt {attempt_id}: "
                     "attempt row status/error mismatch")
        if event_type == "tool_call.unknown_outcome":
            if attempt.get("status") not in (
                    "unknown_outcome", "reconciled_succeeded",
                    "reconciled_failed", "reconciled"):
                fail(f"outcome unknown_outcome attempt "
                     f"{attempt_id}: attempt row status "
                     f"{attempt.get('status')!r}")
    # Bidirectional attempt/outcome correspondence.
    reconciled_events: dict[str, list[dict]] = {}
    for event in ordered:
        if str(event.get("event_type") or "") == \
                "tool_call.reconciled":
            payload = event.get("payload") \
                if isinstance(event.get("payload"), dict) else {}
            reconciled_events.setdefault(
                str(payload.get("attempt_id") or ""),
                []).append(event)
    for attempt_id in sorted(attempts):
        attempt = attempts[attempt_id]
        status = str(attempt.get("status") or "")
        kinds = [str(r.get("event_type"))
                 for r in outcomes.get(attempt_id, [])]
        if attempt_id not in intents:
            fail(f"attempt row {attempt_id} status {status} "
                 "has no intent in the chain")
            continue  # no intent; outcome kinds already judged
        # Crash recovery (F7): an attempt that succeeded, was
        # rewound to running by a crash, recovered as unknown
        # and reconciled carries the succeeded event plus
        # recovered/reconciled events, no unknown_outcome
        # event.  Both shapes are exact; anything else fails.
        expected = {
            "succeeded": [["tool_call.succeeded"]],
            "failed": [["tool_call.failed"]],
            "unknown_outcome": [["tool_call.unknown_outcome"]],
            "reconciled_succeeded": [
                ["tool_call.unknown_outcome"],
                ["tool_call.succeeded"]],
            "reconciled_failed": [["tool_call.unknown_outcome"]],
            "reconciled": [
                ["tool_call.unknown_outcome"],
                ["tool_call.succeeded"]],
        }.get(status)
        if expected is None:
            fail(f"attempt row {attempt_id} status {status!r}: "
                 "incomplete or unknown attempt status is not "
                 "backed evidence (running/prepared attempt "
                 "has no outcome event)")
        elif sorted(kinds) not in [sorted(e) for e in expected]:
            fail(f"attempt row {attempt_id} status {status}: "
                 f"outcome events {kinds} != expected "
                 f"{expected} (deleted or duplicated outcome "
                 "event)")
        if status in ("reconciled_succeeded",
                      "reconciled_failed", "reconciled"):
            if len(reconciled_events.get(attempt_id, [])) != 1:
                fail(f"attempt row {attempt_id} status "
                     f"{status}: needs exactly one "
                     "tool_call.reconciled event")
        elif reconciled_events.get(attempt_id):
            fail(f"attempt row {attempt_id} status {status}: "
                 "reconciled event without reconciled status")
    for attempt_id, rows in outcomes.items():
        kinds = [str(r.get("event_type")) for r in rows]
        if len(kinds) != len(set(kinds)):
            fail(f"attempt {attempt_id}: duplicate outcome "
                 f"events {kinds}")
        if "tool_call.unknown_outcome" in kinds and \
                "tool_call.succeeded" in kinds and \
                attempt_id not in reconciled:
            fail(f"attempt {attempt_id}: unknown_outcome "
                 "became succeeded without "
                 "reconciliation.resolved evidence")

    # -- every other executable event needs its chain -------
    for event in ordered:
        event_type = str(event.get("event_type") or "")
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        seq = int(event.get("sequence") or 0)
        if event_type == "tool_call.replayed":
            attempt_id = str(payload.get("attempt_id") or "")
            attempt = attempts.get(attempt_id)
            if attempt is None or attempt_id not in intents:
                fail(f"tool_call.replayed sequence {seq} "
                     f"attempt {attempt_id}: no such intent/"
                     "attempt (fake replayed event)")
                continue
            if str(attempt.get("status") or "") not in (
                    "succeeded", "reconciled_succeeded",
                    "reconciled"):
                fail(f"tool_call.replayed attempt "
                     f"{attempt_id}: attempt did not succeed")
            if str(payload.get("action_digest") or "") != str(
                    attempt.get("action_digest") or ""):
                fail(f"tool_call.replayed attempt "
                     f"{attempt_id}: action_digest != attempt "
                     "action_digest (fake replayed event)")
            if str(event.get("actor") or "") != str(
                    attempt.get("actor") or "") or str(
                    event.get("subject") or "") != str(
                    attempt.get("operation_key") or ""):
                fail(f"tool_call.replayed attempt "
                     f"{attempt_id}: actor/subject mismatch")
            outcome_seqs = [int(r.get("sequence") or 0)
                            for r in outcomes.get(attempt_id, [])]
            rec_seqs = [int(r.get("sequence") or 0) for r in
                        reconciled_events.get(attempt_id, [])]
            if not outcome_seqs or seq <= max(
                    outcome_seqs + rec_seqs):
                fail(f"tool_call.replayed attempt "
                     f"{attempt_id}: replay before outcome")
            replay_at = _parse_dt(event.get("occurred_at"))
            intent_at = intent_occurred.get(attempt_id)
            if replay_at is not None and intent_at is not None \
                    and replay_at < intent_at:
                fail(f"tool_call.replayed attempt "
                     f"{attempt_id}: occurred before its "
                     "intent (temporal coherence)")
        elif event_type == "tool_call.replay_denied":
            attempt_id = str(payload.get("attempt_id") or "")
            attempt = attempts.get(attempt_id)
            reasons = payload.get("reasons")
            if attempt is None or attempt_id not in intents:
                fail(f"tool_call.replay_denied sequence {seq} "
                     f"attempt {attempt_id}: no such attempt "
                     "(fake replay_denied event)")
            elif str(event.get("actor") or "") != str(
                    attempt.get("actor") or "") or str(
                    event.get("subject") or "") != str(
                    attempt.get("operation_key") or "") or not \
                    isinstance(reasons, list) or not reasons \
                    or not all(isinstance(r, str) and r
                               for r in reasons):
                fail(f"tool_call.replay_denied attempt "
                     f"{attempt_id}: actor/subject/reasons "
                     "mismatch")
            elif str(attempt.get("status") or "") not in (
                    "succeeded", "reconciled_succeeded",
                    "reconciled"):
                # The gateway only replay-denies a succeeded
                # attempt whose replay now fails policy.
                fail(f"tool_call.replay_denied attempt "
                     f"{attempt_id}: attempt did not succeed "
                     "(fake replay_denied event)")
            elif seq <= intent_sequence.get(attempt_id, 0):
                fail(f"tool_call.replay_denied attempt "
                     f"{attempt_id}: before its intent")
        elif event_type in ("tool_call.denied",
                            "tool_call.approval_required"):
            operation = str(payload.get("operation")
                            or event.get("subject") or "")
            if operation not in manifests:
                fail(f"{event_type} sequence {seq}: operation "
                     f"{operation} has no manifest (fake "
                     "denied/approval_required event)")
                continue
            binding = payload.get("action_binding")
            recomputed = _recompute_action_digest(
                actor=str(event.get("actor") or ""),
                operation=operation,
                resource=str(payload.get("resource") or ""),
                idempotency_key=str(payload.get(
                    "idempotency_key") or ""),
                arguments_digest=str(payload.get(
                    "arguments_digest") or ""),
                binding=binding)
            if recomputed is None or (
                    payload.get("action_digest") is not None
                    and recomputed != payload.get(
                        "action_digest")):
                fail(f"{event_type} sequence {seq}: "
                     "action_digest does not recompute from "
                     "action_binding (fake denied/"
                     "approval_required event)")
            if event_type == "tool_call.denied":
                reasons = payload.get("reasons")
                if not isinstance(reasons, list) or not reasons \
                        or not all(isinstance(r, str) and r
                                   for r in reasons):
                    fail(f"tool_call.denied sequence {seq}: "
                         "no reasons recorded")
            # 0.10.3: a refusal is bound to the same chain
            # as an effect -- a real context, a real actor
            # binding in that tenant/deployment, binding
            # terms matching the context row and the signed
            # manifest.  An invented actor (mallory) with a
            # copied binding no longer verifies.
            context_id = str(payload.get("context_id") or "")
            context_row = contexts.get(context_id)
            if not context_id or context_row is None:
                fail(f"{event_type} sequence {seq}: context "
                     f"{context_id!r} missing (fake "
                     "denied/approval_required event)")
            actor = str(event.get("actor") or "")
            actor_bindings = [
                row for row in bindings.values()
                if str(row.get("actor_id") or "") == actor]
            if not actor_bindings:
                fail(f"{event_type} sequence {seq}: actor "
                     f"{actor!r} has no actor_binding row "
                     "(fake denied/approval_required event)")
            elif context_row is not None and not any(
                    str(row.get("tenant_id") or "") == str(
                        context_row.get("tenant_id") or "")
                    and str(row.get("deployment_id") or "")
                    == str(context_row.get(
                        "deployment_id") or "")
                    for row in actor_bindings):
                fail(f"{event_type} sequence {seq}: actor "
                     "binding tenant/deployment != context "
                     "tenant/deployment")
            if isinstance(binding, dict) \
                    and context_row is not None:
                if str(binding.get("tenant_id") or "") != str(
                        context_row.get("tenant_id") or "") \
                        or str(binding.get(
                            "deployment_id") or "") != str(
                            context_row.get(
                                "deployment_id") or ""):
                    fail(f"{event_type} sequence {seq}: "
                         "action_binding tenant/deployment "
                         "!= context row")
                manifest = manifests.get(operation) or {}
                if str(binding.get("component_version")
                       or "") != str(manifest.get("version")
                                     or "") or binding.get(
                        "operation_definition") != \
                        _operation_definition(manifest):
                    fail(f"{event_type} sequence {seq}: "
                         "action_binding terms != signed "
                         "manifest terms")
            if not _is_digest(str(payload.get(
                    "arguments_digest") or "")) or not str(
                    payload.get("idempotency_key") or ""):
                fail(f"{event_type} sequence {seq}: "
                     "arguments_digest/idempotency_key "
                     "malformed")
            if event_type == "tool_call.approval_required":
                manifest = manifests.get(operation) or {}
                if not manifest.get("approval_required") \
                        and str(manifest.get(
                            "approval_mode") or "") != \
                        "policy_based":
                    fail(f"tool_call.approval_required "
                         f"sequence {seq}: manifest for "
                         f"{operation} requires no approval "
                         "(fake approval_required event)")
                state, handler = handler_at(operation, seq)
                if state != "registered" or (
                        isinstance(binding, dict) and handler
                        and str(binding.get(
                            "handler_identity") or "")
                        != handler):
                    fail(f"tool_call.approval_required "
                         f"sequence {seq}: no registered "
                         "handler matching action_binding")
            grant_id = str(payload.get("grant_id") or "")
            if grant_id and grant_id not in grants:
                fail(f"{event_type} sequence {seq}: grant "
                     f"{grant_id} missing")
            elif grant_id and context_row is not None and (
                    str(grants[grant_id].get("tenant_id")
                        or "") != str(context_row.get(
                            "tenant_id") or "")
                    or str(grants[grant_id].get(
                        "deployment_id") or "") != str(
                        context_row.get("deployment_id")
                        or "")):
                fail(f"{event_type} sequence {seq}: grant "
                     "tenant/deployment != context "
                     "tenant/deployment")
            session_id = str(payload.get(
                "actor_session_ref") or "")
            if session_id and session_id not in sessions:
                fail(f"{event_type} sequence {seq}: session "
                     f"{session_id} missing")
            elif session_id and (
                    str(sessions[session_id].get("actor_id")
                        or "") != actor
                    or str(sessions[session_id].get(
                        "context_id") or "") != context_id):
                fail(f"{event_type} sequence {seq}: session "
                     "actor/context mismatch")
        elif event_type == \
                "tool_call.recovered_unknown_outcome":
            attempt_id = str(payload.get("attempt_id") or "")
            case_id = str(payload.get(
                "reconciliation_case_id") or "")
            attempt = attempts.get(attempt_id)
            case = reconciliation_cases.get(case_id)
            if attempt is None or attempt_id not in intents:
                fail(f"tool_call.recovered_unknown_outcome "
                     f"sequence {seq} attempt {attempt_id}: "
                     "no such attempt (fake recovered event)")
            elif str(event.get("actor") or "") != "system":
                # Crash recovery is the gateway itself, never
                # a caller-named actor.
                fail(f"tool_call.recovered_unknown_outcome "
                     f"attempt {attempt_id}: actor "
                     f"{event.get('actor')!r} is not system "
                     "(fake recovered event)")
            elif case is None or str(case.get("attempt_id")
                                    or "") != attempt_id:
                fail(f"tool_call.recovered_unknown_outcome "
                     f"attempt {attempt_id}: reconciliation "
                     f"case {case_id} missing or bound to "
                     "another attempt")
            elif str(attempt.get("status") or "") not in (
                    "unknown_outcome", "reconciled_succeeded",
                    "reconciled_failed", "reconciled"):
                fail(f"tool_call.recovered_unknown_outcome "
                     f"attempt {attempt_id}: attempt status "
                     f"{attempt.get('status')!r} is not "
                     "unknown/reconciled")
            elif str(event.get("subject") or "") != str(
                    attempt.get("operation_key") or ""):
                fail(f"tool_call.recovered_unknown_outcome "
                     f"attempt {attempt_id}: subject mismatch")
            elif seq <= intent_sequence.get(attempt_id, 0):
                fail(f"tool_call.recovered_unknown_outcome "
                     f"attempt {attempt_id}: before its "
                     "intent")
        elif event_type == "tool_call.reconciled":
            attempt_id = str(payload.get("attempt_id") or "")
            case_id = str(payload.get(
                "reconciliation_case_id") or "")
            attempt = attempts.get(attempt_id)
            case = reconciliation_cases.get(case_id)
            if attempt_id not in unknown_outcomes:
                fail(f"reconciliation sequence {seq} attempt "
                     f"{attempt_id}: no prior unknown_outcome")
            if attempt is None or case is None or str(
                    case.get("attempt_id") or "") != attempt_id:
                fail(f"tool_call.reconciled sequence {seq} "
                     f"attempt {attempt_id}: reconciliation "
                     f"case {case_id} missing or mismatched "
                     "(fake reconciled event)")
                continue
            resolution = str(payload.get("resolution") or "")
            expected_status = {
                "succeeded": ("reconciled_succeeded",
                              "reconciled"),
                "failed": ("reconciled_failed",),
            }.get(resolution, ())
            if str(attempt.get("status") or "") not in \
                    expected_status:
                fail(f"tool_call.reconciled attempt "
                     f"{attempt_id}: resolution {resolution!r} "
                     "!= attempt status "
                     f"{attempt.get('status')!r}")
            if str(case.get("status") or "") not in (
                    "resolved", "resolved_succeeded",
                    "resolved_failed") or (
                    case.get("resolution") is not None
                    and str(case.get("resolution")) !=
                    resolution) or (
                    str(case.get("status") or "")
                    == "resolved_succeeded"
                    and resolution != "succeeded") or (
                    str(case.get("status") or "")
                    == "resolved_failed"
                    and resolution != "failed"):
                fail(f"tool_call.reconciled attempt "
                     f"{attempt_id}: case row status/"
                     "resolution mismatch")
            if payload.get("result_digest") != _digest(
                    attempt.get("result")):
                fail(f"tool_call.reconciled attempt "
                     f"{attempt_id}: result_digest does not "
                     "match attempt row result")
            evidence_kind = str(payload.get("evidence_kind")
                                or "")
            if evidence_kind in ("probe", "external_receipt"):
                manifest = manifests.get(str(
                    attempt.get("operation_key") or "")) or {}
                if not str(manifest.get("outcome_probe") or ""):
                    fail(f"tool_call.reconciled attempt "
                         f"{attempt_id}: probe evidence but "
                         "manifest declares no outcome_probe")
            elif evidence_kind != "human_attestation":
                fail(f"tool_call.reconciled attempt "
                     f"{attempt_id}: evidence_kind "
                     f"{evidence_kind!r} unknown")
        elif event_type == "reconciliation.resolved":
            payload_attempt = str(payload.get("attempt_id")
                                  or event.get("subject") or "")
            if payload_attempt and payload_attempt not in \
                    unknown_outcomes:
                fail(f"reconciliation sequence {seq} attempt "
                     f"{payload_attempt}: no prior "
                     "unknown_outcome")
        elif event_type in ("tool_call.handler_registered",
                            "tool_call.handler_replaced",
                            "tool_call.handler_removed"):
            operation = str(payload.get("operation_key")
                            or event.get("subject") or "")
            if operation not in manifests:
                fail(f"{event_type} sequence {seq}: operation "
                     f"{operation} has no manifest (fake "
                     "handler event)")
            if event_type != "tool_call.handler_removed" \
                    and not str(payload.get("handler") or ""):
                fail(f"{event_type} sequence {seq}: no "
                     "handler identity")
        elif event_type == "tool_call.handler_table_tampered":
            fail(f"tool_call.handler_table_tampered sequence "
                 f"{seq}: handler table tampering recorded; "
                 "use after it is unbacked")
    # Consumption caps per grant (ancestors charged too).
    for grant_id in sorted(calls_used):
        grant = grants.get(grant_id) or {}
        max_calls = grant.get("max_calls")
        if isinstance(max_calls, int) and \
                calls_used[grant_id] > max_calls:
            fail(f"grant {grant_id}: {calls_used[grant_id]} "
                 f"calls exceed max_calls {max_calls}")
        budget = grant.get("budget_units")
        if isinstance(budget, int) and \
                budget_used.get(grant_id, 0) > budget:
            fail(f"grant {grant_id}: budget "
                 f"{budget_used.get(grant_id, 0)} exceeds "
                 f"budget_units {budget} (cost from manifest)")
        if str(grant.get("status") or "") == "exhausted" \
                and isinstance(max_calls, int) \
                and calls_used[grant_id] < max_calls \
                and isinstance(budget, int) \
                and budget_used.get(grant_id, 0) < budget:
            fail(f"grant {grant_id}: status exhausted but "
                 "consumption below both caps (forged "
                 "lifecycle state)")
    stats = {
        "intents": len(intents),
        "outcomes": sum(len(v) for v in outcomes.values()),
        "calls_used": dict(sorted(calls_used.items())),
    }
    return failures, unbacked, stats
