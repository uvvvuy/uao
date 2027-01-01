"""Provider-shaped connector templates, exercised only against local servers.

These adapters have the wire shape of real integrations (OpenAI-compatible
chat completions, MCP JSON-RPC, signed webhooks, human/company task HTTP)
but ship with no real keys and no default external endpoints.  Register
them in the AdapterCatalog and every call still passes policy,
delegation, approval, idempotency, and audit in the ToolGateway.
Secrets arrive only as broker-lease header/env providers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlparse

from .adapters import Adapter, AdapterSpec, HumanTaskService
from .canonical import canonical_json, digest, redact, scrub_text, strict_json_loads
from .errors import AdapterError, IdentityError, ValidationError
from .isolation import (
    FilePolicy,
    NetworkPolicy,
    ResourceLimits,
    SafeHttpClient,
    SubprocessPolicy,
    run_jsonrpc_subprocess,
    _canonical_origin,
    _checked_path,
)
from .models import utcnow


class OpenAICompatibleAdapter(Adapter):
    """Chat-completions shaped model connector (local server in tests)."""

    def __init__(
        self,
        spec: AdapterSpec,
        base_url: str,
        *,
        model: str,
        allowed_origins: frozenset[str],
        allow_private: bool = False,
        header_provider: Callable[[], dict[str, str]] | None = None,
        timeout_seconds: float = 30.0,
        max_response_bytes: int = 2_000_000,
        fixed_options: dict[str, Any] | None = None,
        max_input_chars: int = 200_000,
    ) -> None:
        if not isinstance(model, str) or not model.strip() or len(model) > 200:
            raise ValidationError("fixed model is required")
        options = dict(fixed_options or {})
        if set(options) - {"temperature", "max_tokens", "top_p"}:
            raise ValidationError("unsupported fixed model option")
        if "temperature" in options and not 0 <= float(options["temperature"]) <= 2:
            raise ValidationError("temperature out of range")
        if "top_p" in options and not 0 < float(options["top_p"]) <= 1:
            raise ValidationError("top_p out of range")
        if "max_tokens" in options and not 1 <= int(options["max_tokens"]) <= 200_000:
            raise ValidationError("max_tokens out of range")
        parsed_base = urlparse(base_url)
        if parsed_base.query or parsed_base.fragment or parsed_base.username or parsed_base.password or parsed_base.path not in {"", "/", "/v1"}:
            raise ValidationError("model base_url must be an origin optionally ending /v1")
        self.spec = spec
        self.base_url = _canonical_origin(base_url.rstrip("/").removesuffix("/v1")) + ("/v1" if parsed_base.path == "/v1" else "")
        self.model = model
        self.fixed_options = options
        self.max_input_chars = max_input_chars
        self.header_provider = header_provider
        self.client = SafeHttpClient(
            NetworkPolicy(
                allowed_origins=allowed_origins,
                allow_private=allow_private,
                timeout_seconds=timeout_seconds,
                max_response_bytes=max_response_bytes,
                allowed_path_prefixes=("/v1/chat/completions", "/chat/completions"),
            )
        )

    def execute(self, arguments: dict[str, Any], *,
                resource: str | None = None) -> dict[str, Any]:
        forbidden = {"model", "options", "temperature", "max_tokens", "top_p"} & set(arguments)
        if forbidden:
            raise AdapterError(f"model option override refused: {sorted(forbidden)}")
        messages = arguments.get("messages")
        prompt = arguments.get("prompt")
        if prompt is not None and not isinstance(prompt, str):
            raise AdapterError("prompt must be a string")
        if not messages and prompt:
            messages = [{"role": "user", "content": prompt}]
        if not isinstance(messages, list) or not messages or len(messages) > 200:
            raise AdapterError("model connector requires prompt or messages")
        total = 0
        clean: list[dict[str, Any]] = []
        for message in messages:
            if not isinstance(message, dict) or set(message) - {"role", "content"}:
                raise AdapterError("model messages may contain only role/content")
            if message.get("role") not in {"system", "user", "assistant", "tool"} or not isinstance(message.get("content"), str):
                raise AdapterError("invalid model message")
            total += len(message["content"])
            clean.append({"role": message["role"], "content": message["content"]})
        if total > self.max_input_chars:
            raise AdapterError("model input exceeded cap")
        body: dict[str, Any] = {"model": self.model, "messages": clean, **self.fixed_options}
        path = "/v1/chat/completions" if not self.base_url.endswith("/v1") else "/chat/completions"
        headers = self.header_provider() if self.header_provider else None
        status, result, _ = self.client.request_json(
            "POST", self.base_url + path, body=body, headers=headers
        )
        choices = result.get("choices") or []
        text = ""
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message") or {}
            text = str(message.get("content", ""))
        return {
            "http_status": status,
            "text": scrub_text(text),
            "model": result.get("model", body["model"]),
            "usage": redact(result.get("usage", {})),
            "finish_reason": (choices[0].get("finish_reason") if choices else None),
            "provider_response_digest": digest(redact(result)),
        }


class McpSubprocessAdapter(Adapter):
    """MCP JSON-RPC over a restricted subprocess (one session per call).

    Sends initialize, notifications/initialized, then tools/list or
    tools/call depending on the operation id.  The server command is a
    fixed allowlisted argv; tool arguments travel as JSON, never shell.
    """

    def __init__(
        self,
        spec: AdapterSpec,
        argv: list[str],
        *,
        allowed_executables: frozenset[str],
        tool_name: str = "",
        timeout_seconds: float = 15.0,
        file_policy: FilePolicy | None = None,
        secret_env_provider: Callable[[], dict[str, str]] | None = None,
    ) -> None:
        self.spec = spec
        self.argv = list(argv)
        self.tool_name = tool_name or spec.operation_id
        if not self.tool_name.strip() or len(self.tool_name) > 200 or any(ord(c) <= 32 for c in self.tool_name):
            raise ValidationError("invalid fixed MCP tool name")
        self.secret_env_provider = secret_env_provider
        self.policy = SubprocessPolicy(
            allowed_executables=allowed_executables,
            limits=ResourceLimits(timeout_seconds=timeout_seconds),
            file_policy=file_policy,
        )
        self.policy.validate_argv(self.argv)

    def execute(self, arguments: dict[str, Any], *,
                resource: str | None = None) -> dict[str, Any]:
        secret_env = self.secret_env_provider() if self.secret_env_provider else None
        method, params = _mcp_params(self.spec, self.tool_name, arguments)
        call_id = f"uao-{uuid.uuid4().hex[:12]}"
        responses = run_jsonrpc_subprocess(
            self.argv,
            policy=self.policy,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": "uao-init",
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "uao", "version": "0.1.0"},
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": call_id, "method": method, "params": params},
            ],
            secret_env=secret_env,
        )
        result = next((r for r in responses if r.get("id") == call_id), None)
        if result is None:
            raise AdapterError("MCP subprocess returned no response for the call")
        return _mcp_result(result, method)


class McpHttpAdapter(Adapter):
    """MCP JSON-RPC over allowlisted HTTP (local server in tests)."""

    def __init__(
        self,
        spec: AdapterSpec,
        endpoint_url: str,
        *,
        allowed_origins: frozenset[str],
        tool_name: str = "",
        allow_private: bool = False,
        header_provider: Callable[[], dict[str, str]] | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.spec = spec
        self.endpoint_url = endpoint_url
        self.tool_name = tool_name or spec.operation_id
        if not self.tool_name.strip() or len(self.tool_name) > 200 or any(ord(c) <= 32 for c in self.tool_name):
            raise ValidationError("invalid fixed MCP tool name")
        self.header_provider = header_provider
        parsed = urlparse(endpoint_url)
        self.client = SafeHttpClient(
            NetworkPolicy(
                allowed_origins=allowed_origins,
                allow_private=allow_private,
                timeout_seconds=timeout_seconds,
                allowed_path_prefixes=(parsed.path or "/",),
            )
        )

    def execute(self, arguments: dict[str, Any], *,
                resource: str | None = None) -> dict[str, Any]:
        headers = self.header_provider() if self.header_provider else None
        init = {
            "jsonrpc": "2.0",
            "id": "uao-init",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "uao", "version": "0.1.0"},
            },
        }
        _status, init_result, response_headers = self.client.request_json(
            "POST", self.endpoint_url, body=init, headers=headers
        )
        session_headers = dict(headers or {})
        session_id = response_headers.get("mcp-session-id")
        if session_id:
            session_headers["Mcp-Session-Id"] = session_id
        method, params = _mcp_params(self.spec, self.tool_name, arguments)
        request = {
            "jsonrpc": "2.0",
            "id": f"uao-{uuid.uuid4().hex[:12]}",
            "method": method,
            "params": params,
        }
        _status, result, _ = self.client.request_json(
            "POST", self.endpoint_url, body=request, headers=session_headers
        )
        out = _mcp_result(result, method)
        out["mcp_server"] = redact((init_result.get("result") or {}).get("serverInfo", {}))
        return out



def _mcp_params(spec: AdapterSpec, tool_name: str, arguments: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if spec.operation_id in {"list_tools", "tools_list"}:
        if "tool" in arguments:
            raise AdapterError("MCP tool override refused")
        return "tools/list", {}
    if "tool" in arguments and str(arguments["tool"]) != tool_name:
        raise AdapterError("MCP tool override refused; tool is fixed by the adapter spec")
    nested = arguments.get("arguments", {k: v for k, v in arguments.items() if k != "tool"})
    if not isinstance(nested, dict):
        raise AdapterError("MCP arguments must be an object")
    return "tools/call", {"name": tool_name, "arguments": dict(nested)}

def _mcp_result(result: dict[str, Any], method: str) -> dict[str, Any]:
    if result.get("error"):
        raise AdapterError(scrub_text(f"MCP error: {result['error']}"))
    payload = result.get("result", result)
    if not isinstance(payload, dict):
        payload = {"value": payload}
    return {"mcp_method": method, **redact(payload)}


def webhook_signature(secret: str, timestamp: str, body: bytes) -> str:
    signed = timestamp.encode() + b"." + body
    return "sha256=" + hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()


class WebhookSenderAdapter(Adapter):
    """Signed outbound webhook through allowlisted HTTP."""

    def __init__(
        self,
        spec: AdapterSpec,
        endpoint_url: str,
        *,
        allowed_origins: frozenset[str],
        secret_provider: Callable[[], str],
        allow_private: bool = False,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.spec = spec
        self.endpoint_url = endpoint_url
        self.secret_provider = secret_provider
        parsed = urlparse(endpoint_url)
        self.client = SafeHttpClient(
            NetworkPolicy(
                allowed_origins=allowed_origins,
                allow_private=allow_private,
                timeout_seconds=timeout_seconds,
                allowed_path_prefixes=(parsed.path or "/",),
            )
        )

    def execute(self, arguments: dict[str, Any], *,
                resource: str | None = None) -> dict[str, Any]:
        event_id = str(arguments.get("event_id", f"evt-{uuid.uuid4().hex[:16]}"))
        event_type = str(arguments.get("event_type", "uao.event"))
        for label, value in (("event_id", event_id), ("event_type", event_type)):
            if not value or len(value) > 200 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
                raise AdapterError(f"invalid webhook {label}")
        if not isinstance(arguments.get("data", {}), dict):
            raise AdapterError("webhook data must be an object")
        secret = self.secret_provider()
        if not isinstance(secret, str) or len(secret) < 16:
            raise AdapterError("webhook secret is too short")
        event = {
            "id": event_id, "type": event_type,
            "created_at": utcnow().isoformat(),
            "data": redact(dict(arguments.get("data", {}))),
        }
        body = canonical_json(event).encode("utf-8")
        timestamp = str(int(time.time()))
        headers = {
            "X-UAO-Event-Id": event["id"],
            "X-UAO-Timestamp": timestamp,
            "X-UAO-Signature": webhook_signature(secret, timestamp, body),
        }
        # Send exactly the signed bytes; re-serialising could change them.
        status, result, _ = self.client.request_json(
            "POST", self.endpoint_url, body_bytes=body, headers=headers
        )
        return {"http_status": status, "event_id": event["id"], "response": redact(result)}


class WebhookReceiver:
    """Verify signed inbound webhooks; dedupe durably; then hand off.

    Verification is HMAC over ``timestamp.body`` with a freshness window.
    A replayed event id is acknowledged as duplicate and never handed to
    the callback twice.
    """

    def __init__(
        self,
        *,
        secret_provider: Callable[[], str],
        store: Any | None = None,
        max_age_seconds: int = 300,
        max_body_bytes: int = 1_000_000,
        on_event: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        if not 1 <= max_age_seconds <= 3600 or not 1024 <= max_body_bytes <= 16_000_000:
            raise ValidationError("webhook limits out of range")
        self.max_body_bytes = max_body_bytes
        self.secret_provider = secret_provider
        self._store = store
        self.max_age_seconds = max_age_seconds
        self.on_event = on_event
        self._lock = threading.RLock()
        self._seen: set[str] = set()
        self._pending: set[str] = set()
        if store is not None:
            for record in store.load_records("webhook_events"):
                # Pending records are retryable after a crash/failure;
                # only completed handling is a duplicate.
                if record.get("status", "completed") == "completed":
                    self._seen.add(str(record["id"]))

    def receive(
        self, *, body: bytes, signature: str, timestamp: str, event_id: str
    ) -> dict[str, Any]:
        if not isinstance(body, (bytes, bytearray)) or len(body) > self.max_body_bytes:
            raise ValidationError("webhook body too large")
        body = bytes(body)
        if not event_id or len(event_id) > 200 or any(ord(c) <= 32 for c in event_id):
            raise ValidationError("webhook event id invalid")
        if not isinstance(timestamp, str) or not timestamp.isdigit():
            raise IdentityError("webhook timestamp invalid")
        ts = int(timestamp)
        if abs(int(time.time()) - ts) > self.max_age_seconds:
            raise IdentityError("webhook timestamp outside freshness window")
        secret = self.secret_provider()
        if not isinstance(secret, str) or len(secret) < 16:
            raise IdentityError("webhook secret is too short")
        expected = webhook_signature(secret, timestamp, body)
        if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
            raise IdentityError("webhook signature invalid")
        try:
            event = strict_json_loads(body.decode("utf-8"))
        except ValueError as exc:
            raise ValidationError("webhook body is not JSON") from exc
        if not isinstance(event, dict) or str(event.get("id", "")) != event_id:
            raise ValidationError("webhook event id mismatch")
        record = {
            "id": event_id, "type": str(event.get("type", ""))[:200],
            "received_at": utcnow().isoformat(),
            "payload_digest": digest(redact(event)),
        }
        with self._lock:
            if event_id in self._seen:
                return {"status": "duplicate", "event_id": event_id, "handled": False}
            if event_id in self._pending:
                return {"status": "pending", "event_id": event_id, "handled": False}
            self._pending.add(event_id)
            if self._store is not None:
                try:
                    self._store.save_record(
                        "webhook_events", {**record, "status": "pending"}
                    )
                except BaseException:
                    self._pending.discard(event_id)
                    raise
        try:
            result = self.on_event(event) if self.on_event else {}
            if not isinstance(result, dict):
                result = {"value": result}
        except BaseException:
            # Handler failure is retryable: never mark seen before success.
            with self._lock:
                self._pending.discard(event_id)
            raise
        with self._lock:
            if self._store is not None:
                self._store.save_record(
                    "webhook_events", {**record, "status": "completed"}
                )
            self._pending.discard(event_id)
            self._seen.add(event_id)
        return {
            "status": "accepted", "event_id": event_id,
            "handled": True, "result": redact(result),
        }

def _human_task_signature(
    secret: str, *, principal: str, method: str, path: str,
    timestamp: str, nonce: str, body: bytes,
) -> str:
    message = "\n".join([
        principal, method, path, timestamp, nonce,
        hashlib.sha256(body).hexdigest(),
    ]).encode("utf-8")
    return "sha256=" + hmac.new(
        secret.encode("utf-8"), message, hashlib.sha256
    ).hexdigest()


class HumanCompanyHttpAdapter(Adapter):
    """Assign/check human/company tasks over an HMAC-signed HTTP channel.

    The assignee/actor is fixed at registration and the signing principal
    is fixed separately; neither comes from arguments.
    """

    def __init__(
        self, spec: AdapterSpec, base_url: str, *,
        allowed_origins: frozenset[str], allow_private: bool = False,
        header_provider: Callable[[], dict[str, str]] | None = None,
        timeout_seconds: float = 10.0,
        trusted_actor: str | None = None,
        auth_principal: str | None = None,
        auth_secret_provider: Callable[[], str] | None = None,
    ) -> None:
        if auth_secret_provider is None:
            raise ValidationError(
                "human/company HTTP requires an HMAC auth_secret_provider"
            )
        parsed = urlparse(base_url)
        if parsed.query or parsed.fragment or parsed.username or parsed.password or parsed.path not in {"", "/"}:
            raise ValidationError("human/company base_url must be a bare origin")
        self.spec = spec
        self.base_url = _canonical_origin(base_url.rstrip("/"))
        self.header_provider = header_provider
        self.trusted_actor = trusted_actor or spec.component_id
        self.auth_principal = auth_principal or self.trusted_actor
        self.auth_secret_provider = auth_secret_provider
        self.client = SafeHttpClient(NetworkPolicy(
            allowed_origins=allowed_origins, allow_private=allow_private,
            timeout_seconds=timeout_seconds, allowed_methods=frozenset({"POST"}),
            allowed_path_prefixes=("/tasks",),
        ))

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        raw = canonical_json(body).encode("utf-8")
        secret = self.auth_secret_provider()
        if not isinstance(secret, str) or len(secret) < 16:
            raise AdapterError("human/company auth secret is too short")
        timestamp, nonce = str(int(time.time())), uuid.uuid4().hex
        headers = dict(self.header_provider() if self.header_provider else {})
        if any(name.lower().startswith("x-uao-") for name in headers):
            raise AdapterError("header_provider may not override auth headers")
        headers.update({
            "X-UAO-Principal": self.auth_principal,
            "X-UAO-Timestamp": timestamp,
            "X-UAO-Nonce": nonce,
            "X-UAO-Signature": _human_task_signature(
                secret, principal=self.auth_principal, method="POST",
                path=path, timestamp=timestamp, nonce=nonce, body=raw,
            ),
        })
        _status, result, _ = self.client.request_json(
            "POST", self.base_url + path, body_bytes=raw, headers=headers
        )
        return result

    def execute(self, arguments: dict[str, Any], *,
                resource: str | None = None) -> dict[str, Any]:
        op = self.spec.operation_id
        if "actor" in arguments and str(arguments["actor"]) != self.trusted_actor:
            raise AdapterError("actor override refused")
        if op == "assign_task":
            if "assignee" in arguments and str(arguments["assignee"]) != self.trusted_actor:
                raise AdapterError("assignee override refused")
            result = self._post("/tasks", {
                "title": str(arguments.get("title", "")),
                "assignee": self.trusted_actor,
                "assignee_kind": self.spec.kind,
                "instructions": str(arguments.get("instructions", "")),
                "task_id": arguments.get("task_id"),
                "due_in_seconds": arguments.get("due_in_seconds"),
            })
            return {"status": "pending", "human_task_id": result["id"],
                    "task_status": result["status"], "assignee": result["assignee"]}
        task_id = str(arguments.get("human_task_id", ""))
        if not task_id or len(task_id) > 200:
            raise AdapterError("human_task_id is required")
        action = {
            "accept_task": "accept", "reject_task": "reject",
            "complete_task": "complete", "escalate_task": "escalate",
            "check_task": "check",
        }.get(op)
        if action is None:
            raise AdapterError(f"unknown human HTTP operation: {op}")
        # Encode as exactly one opaque path segment: '/', '..' and '%'
        # in the id can never become path structure.
        segment = "id." + base64.urlsafe_b64encode(task_id.encode()).decode().rstrip("=")
        path = f"/tasks/{segment}/{action}"
        result = self._post(path, {
            "reason": str(arguments.get("reason", "")),
            "evidence": dict(arguments.get("evidence", {})),
        })
        return {
            "human_task_id": result["id"], "task_status": result["status"],
            "status": result["status"], "evidence": result.get("evidence", []),
            "assignee": result["assignee"],
        }


def make_human_task_http_server(
    service: HumanTaskService, *, host: str = "127.0.0.1", port: int = 0,
    principal_secrets: dict[str, str] | None = None,
    assigners: frozenset[str] = frozenset(),
    max_body_bytes: int = 1_000_000, max_threads: int = 16,
    request_timeout_seconds: float = 10.0,
) -> ThreadingHTTPServer:
    """HMAC-authenticated task channel; loopback-only by construction."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValidationError("human task HTTP server binds loopback only")
    if not principal_secrets:
        raise ValidationError("human task HTTP server requires principal_secrets")
    for principal, secret in principal_secrets.items():
        if not principal or len(secret) < 16:
            raise ValidationError("each principal requires a >=16 char secret")
    if not 1024 <= max_body_bytes <= 16_000_000 or not 1 <= max_threads <= 128:
        raise ValidationError("human task server limits out of range")
    if not math.isfinite(request_timeout_seconds) or not 0.1 <= request_timeout_seconds <= 60:
        raise ValidationError("human task server timeout out of range")
    semaphore = threading.BoundedSemaphore(max_threads)
    seen_nonces: dict[tuple[str, str], float] = {}
    nonce_lock = threading.Lock()

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 32
        def process_request(self, request: Any, client_address: Any) -> None:
            if not semaphore.acquire(blocking=False):
                try:
                    request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                    pass
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                semaphore.release()
                raise
        def process_request_thread(self, request: Any, client_address: Any) -> None:
            try:
                super().process_request_thread(request, client_address)
            finally:
                semaphore.release()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(request_timeout_seconds)
        def log_message(self, *_args: Any) -> None:
            pass
        def _send(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True
        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                self._send(400, {"error": "exactly one Content-Length required"}); return
            try:
                length = int(lengths[0])
            except ValueError:
                length = -1
            if length < 0 or length > max_body_bytes:
                self._send(413, {"error": "body too large"}); return
            try:
                raw = self.rfile.read(length) if length else b""
            except OSError:
                return
            if len(raw) != length:
                self._send(400, {"error": "truncated body"}); return
            principal = self.headers.get("X-UAO-Principal", "")
            timestamp = self.headers.get("X-UAO-Timestamp", "")
            nonce = self.headers.get("X-UAO-Nonce", "")
            signature = self.headers.get("X-UAO-Signature", "")
            secret = principal_secrets.get(principal)
            if secret is None or not timestamp.isdigit() or not nonce or len(nonce) > 128:
                self._send(401, {"error": "unauthenticated"}); return
            if abs(int(time.time()) - int(timestamp)) > 300:
                self._send(401, {"error": "stale timestamp"}); return
            expected = _human_task_signature(
                secret, principal=principal, method="POST", path=path,
                timestamp=timestamp, nonce=nonce, body=raw,
            )
            if not hmac.compare_digest(expected, signature):
                self._send(401, {"error": "bad signature"}); return
            now = time.time()
            with nonce_lock:
                for key, seen_at in list(seen_nonces.items()):
                    if now - seen_at > 600:
                        del seen_nonces[key]
                if (principal, nonce) in seen_nonces:
                    self._send(401, {"error": "nonce replay"}); return
                seen_nonces[(principal, nonce)] = now
            try:
                body = strict_json_loads(raw.decode("utf-8") or "{}")
                if not isinstance(body, dict):
                    raise ValidationError("JSON object required")
                parts = [p for p in path.split("/") if p]
                if parts == ["tasks"]:
                    assignee = str(body.get("assignee", ""))
                    if principal != assignee and principal not in assigners:
                        self._send(403, {"error": "principal may not assign to another"}); return
                    task = service.assign(
                        title=str(body.get("title", "")), assignee=assignee,
                        assignee_kind=str(body.get("assignee_kind", "human")),
                        instructions=str(body.get("instructions", "")),
                        due_in_seconds=body.get("due_in_seconds"),
                        task_id=body.get("task_id"),
                    )
                elif len(parts) == 3 and parts[0] == "tasks":
                    from urllib.parse import unquote
                    raw_id, action = unquote(parts[1]), parts[2]
                    if raw_id.startswith("id."):
                        encoded = raw_id[3:]
                        task_id = base64.urlsafe_b64decode(
                            encoded + "=" * (-len(encoded) % 4)
                        ).decode()
                    else:
                        task_id = raw_id
                    # Actor is the authenticated principal, never body data.
                    if action == "accept":
                        task = service.accept(task_id, actor=principal)
                    elif action == "reject":
                        task = service.reject(task_id, actor=principal, reason=str(body.get("reason", "")))
                    elif action == "complete":
                        task = service.complete(task_id, actor=principal, evidence=dict(body.get("evidence", {})))
                    elif action == "escalate":
                        task = service.escalate(task_id, actor=principal, reason=str(body.get("reason", "")))
                    elif action == "check":
                        existing = service.tasks.get(task_id)
                        if existing is None:
                            raise AdapterError(f"unknown human task: {task_id}")
                        if principal != existing.assignee and principal not in assigners:
                            self._send(403, {"error": "principal may not inspect this task"}); return
                        task = service.check(task_id)
                    else:
                        self._send(404, {"error": "unknown action"}); return
                else:
                    self._send(404, {"error": "not found"}); return
                self._send(200, task.to_record())
            except Exception as exc:  # noqa: BLE001 - channel boundary
                self._send(400, {"error": scrub_text(str(exc))[:500]})
    return Server((host, port), Handler)
