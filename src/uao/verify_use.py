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
        base = p_parts[:-1]
        child_base = c_parts[:-1] if c_parts and \
            c_parts[-1] in {"*", "**"} else c_parts
        if len(child_base) < len(base):
            return False
        if p_parts[-1] == "*" and c_parts and \
                c_parts[-1] == "**" and child_base == base:
            return False
        return all(
            (fnmatch.fnmatchcase(child_base[i], base[i])
             if "*" not in child_base[i]
             else child_base[i] == base[i])
            for i in range(len(base)))
    if len(c_parts) != len(p_parts):
        return False
    for c_seg, p_seg in zip(c_parts, p_parts):
        if p_seg == "*":
            continue
        if "*" in c_seg:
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
    # P3: the parent row itself must be the parent the child
    # was issued under (rewriting the parent is visible).
    recorded = str(child.get("parent_terms_digest") or "")
    if recorded and recorded != grant_terms_digest(parent):
        violations.append(
            "parent_terms_digest does not match the exported "
            "parent grant terms")
    return violations


def verify_use(*, events, grants, grant_backing, sessions,
               session_backing, attempts, approvals,
               approval_backing, manifests, manifest_backing,
               plans, plan_approvals):
    """Re-force the gateway decision over the export (I-USE).

    Returns (failures, unbacked_count, stats).  ``*_backing``
    maps id -> ed25519|hmac|superseded|unbacked from the
    issuance verifier; this function adds the use chain.
    """
    failures: list[str] = []
    unbacked = 0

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
            if grant_id and grant_id not in ancestors(session_grant):
                fail(f"{label}: session grant {session_grant} "
                     f"does not descend from intent grant "
                     f"{grant_id}")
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
                        pinned = ""
                        if task.get("component_id") and \
                                task.get("operation_id"):
                            pinned = (f"{task['component_id']}:"
                                      f"{task['operation_id']}")
                        if pinned and pinned != operation:
                            fail(f"{label}: operation {operation} "
                                 f"!= plan task operation {pinned}")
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
        # 4. manifest exists, backed; approval as it demands.
        if manifest is None:
            fail(f"{label}: operation manifest missing for "
                 f"{operation} (manifest signature absent)")
        else:
            if manifest_backing.get(operation, "unbacked") \
                    == "unbacked":
                fail(f"{label}: operation manifest for "
                     f"{operation} is unbacked (manifest "
                     "signature invalid or absent)")
            if manifest.get("approval_required"):
                approval_id = str(payload.get("approval_id") or "")
                if not approval_id:
                    fail(f"{label}: approval required by "
                         f"manifest for {operation} but intent "
                         "carries no approval_id")
                else:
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
                        if str(approval.get("status") or "") in (
                                "rejected", "cancelled",
                                "revoked", "pending"):
                            fail(f"{label}: approval "
                                 f"{approval_id} was "
                                 f"{approval.get('status')} "
                                 "before intent (revoked/"
                                 "rejected approval cannot back "
                                 "use)")
                        if approval_backing.get(
                                approval_id, "unbacked") \
                                == "unbacked":
                            fail(f"{label}: approval "
                                 f"{approval_id} is unbacked")
                        if manifest.get("dual_control"):
                            approvers = [str(a) for a in
                                         approval.get("approvers")
                                         or ()]
                            if approval.get("approver"):
                                approvers.append(str(
                                    approval["approver"]))
                            requester = str(approval.get(
                                "requested_by") or "")
                            if not approvers or all(
                                    a == requester
                                    for a in approvers):
                                fail(f"{label}: dual_control "
                                     "approver must differ from "
                                     "requester")
                            if len(set(approvers)) < 2:
                                fail(f"{label}: dual_control "
                                     "requires two approvers")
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

    # Outcomes bind to a prior intent of the same attempt.
    for event in events:
        event_type = str(event.get("event_type") or "")
        if event_type not in OUTCOME_EVENT_TYPES:
            continue  # intents/non-outcomes judged above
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
            if attempt.get("status") != "failed" or \
                    attempt.get("error") != payload.get("error"):
                fail(f"outcome failed attempt {attempt_id}: "
                     "attempt row status/error mismatch")
    for attempt_id, rows in outcomes.items():
        kinds = [str(r.get("event_type")) for r in rows]
        if "tool_call.unknown_outcome" in kinds and \
                "tool_call.succeeded" in kinds and \
                attempt_id not in reconciled:
            fail(f"attempt {attempt_id}: unknown_outcome "
                 "became succeeded without "
                 "reconciliation.resolved evidence")
    # Attempt rows with a terminal status need their outcome
    # event; a row claiming success alone is not evidence.
    for attempt_id in sorted(attempts):
        status = str(attempts[attempt_id].get("status") or "")
        if status in ("succeeded", "failed", "unknown_outcome") \
                and attempt_id not in intents:
            fail(f"attempt row {attempt_id} status {status} "
                 "has no intent in the chain")
    # Reconciliation needs a prior unknown outcome.
    for event in events:
        if event.get("event_type") not in (
                "tool_call.reconciled",
                "reconciliation.resolved"):
            continue  # other events judged in their passes
        payload = event.get("payload") \
            if isinstance(event.get("payload"), dict) else {}
        attempt_id = str(payload.get("attempt_id")
                         or event.get("subject") or "")
        if attempt_id and attempt_id not in unknown_outcomes:
            fail(f"reconciliation sequence "
                 f"{event.get('sequence')} attempt {attempt_id}: "
                 "no prior unknown_outcome")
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
    stats = {
        "intents": len(intents),
        "outcomes": sum(len(v) for v in outcomes.values()),
        "calls_used": dict(sorted(calls_used.items())),
    }
    return failures, unbacked, stats
