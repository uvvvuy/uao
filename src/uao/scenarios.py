"""Reference universal system + end-to-end acceptance scenario.

One plan coordinates, through the same gateway: a company/team human task
with evidence, a programming tool (restricted subprocess), an agent, a
model, a local HTTP service, an algorithm, a library, a data source, and
a workflow sub-DAG.  Everything is local and deterministic; real external
systems plug in through the same adapters once linked and authorised.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .canonical import strict_json_loads
from .adapters import (
    AdapterCatalog,
    AdapterSpec,
    CallableAdapter,
    HttpAdapter,
    HumanTaskAdapter,
    HumanTaskService,
    ModelAdapter,
    SQLiteDataSourceAdapter,
    SubprocessAdapter,
)
from .gateway import ToolGateway
from .kernel import Kernel
from .kernel.bootstrap import ensure_bootstrap
from .models import Identity, SideEffect
from .orchestrator import Orchestrator, Plan, PlanTask
from .registry import CapabilityRegistry
from .security import ApprovalStore, AuditLog, DelegationAuthority
from .storage import SQLiteStore, assert_simulated_state_path


@dataclass
class UniversalSystem:
    registry: CapabilityRegistry
    gateway: ToolGateway
    catalog: AdapterCatalog
    authority: DelegationAuthority
    approvals: ApprovalStore
    audit: AuditLog
    orchestrator: Orchestrator
    human_tasks: HumanTaskService
    owner: Identity
    approver: Identity
    actor: Identity
    _store: SQLiteStore | None = None
    kernel: Kernel | None = None
    http_server: ThreadingHTTPServer | None = None
    shared: dict[str, Any] | None = None
    bootstrap_mode: str = "signed"
    # Temporary scenario data DB owned by this system (deleted on
    # close; previously leaked one uao-acceptance-*.data.db in /tmp
    # per in-process build -- F-08).
    _temp_data_db: Path | None = None

    def close(self) -> None:
        if self.http_server is not None:
            self.http_server.shutdown()
            self.http_server.server_close()
            self.http_server = None
        if self._store is not None:
            self._store.close()
            self._store = None
        if self._temp_data_db is not None:
            for suffix in ("", "-wal", "-shm", "-journal"):
                Path(str(self._temp_data_db) + suffix).unlink(
                    missing_ok=True)
            self._temp_data_db = None


def _start_local_http(shared: dict[str, Any]) -> tuple[ThreadingHTTPServer, str]:
    semaphore = threading.BoundedSemaphore(16)
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self) -> None:
            super().setup(); self.connection.settimeout(10)
        def do_POST(self) -> None:  # noqa: N802 - stdlib API
            if not semaphore.acquire(blocking=False):
                self.send_response(503); self.send_header("Content-Length", "0"); self.end_headers(); return
            try:
                lengths = self.headers.get_all("Content-Length") or []
                if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                    raise ValueError("exactly one Content-Length required")
                length = int(lengths[0])
                if length < 0 or length > 1_000_000:
                    raise ValueError("body too large")
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("truncated body")
                payload = strict_json_loads(raw or b"{}")
            except Exception:
                body = b'{"error":"bad request"}'
                self.send_response(400); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            finally:
                semaphore.release()
            shared["http_calls"] = shared.get("http_calls", 0) + 1
            body = json.dumps(
                {"service": "local-http", "echo": payload, "status": "ok"}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.request_queue_size = 32
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def build_universal_system(
    state_path: str | Path | None = None,
    *,
    store: SQLiteStore | None = None,
    mode: str = "reference_scenario",
    kernel_key_file: str | Path | None = None,
) -> UniversalSystem:
    """mode="service": no automatic approver (C1) — writes wait for a
    signed human envelope.  mode="reference_scenario": simulated
    approver, honestly labelled, for the acceptance demo only."""
    if mode not in {"service", "reference_scenario"}:
        raise ValueError(f"unknown universal system mode: {mode!r}")
    simulated = mode == "reference_scenario"
    if simulated and store is None and state_path is not None:
        # H-01: refuse before a writable open writes anything.
        assert_simulated_state_path(state_path)
    if store is None and state_path is not None:
        # T7: service-mode stores take the kernel key from the
        # operator-supplied file / UAO_KERNEL_KEY_FILE, outside the
        # state directory; the default sibling is refused by the
        # kernel process on non-simulated profiles.
        store = SQLiteStore(
            state_path,
            kernel_key_file=kernel_key_file
            or os.environ.get("UAO_KERNEL_KEY_FILE") or None)
    # One trust root (Q2): service mode approves only by signed
    # envelope from an enrolled principal; reference mode is simulated.
    kernel = Kernel(store, simulated=simulated)
    # Embedded adapters activate only from the verified signed
    # bootstrap set (Q6).  Service mode with no enrolled owner
    # fails NoOwnerEnrolled (T6); only the simulated reference
    # scenario uses labelled simulated local init.
    try:
        bootstrap_components, bootstrap_mode = ensure_bootstrap(kernel)
    except Exception:
        if store is not None:
            store.close()
        raise
    registry = kernel.registry
    approvals = kernel.approvals
    audit = kernel.audit
    gateway = kernel.gateway
    catalog = AdapterCatalog(
        registry, gateway, store=store,
        bootstrap_components=bootstrap_components, simulated=simulated)
    authority = kernel.authority
    human_tasks = HumanTaskService(store)
    owner = Identity(id="vooo", kind="user")
    approver = Identity(id="human-approver", kind="human")
    actor = Identity(id="uao.orchestrator", kind="agent")
    # Kernel-side orchestrator for the workflow adapter handler and
    # the in-process reference system.  Client processes (service,
    # workers, plan-demo) build their own Orchestrator over a
    # KernelClient to the kernel subprocess instead.
    from .kernel_host import HostedSystem, InProcessKernelClient
    import warnings as _warnings
    _host = HostedSystem(
        "universal-service" if not simulated else "universal-reference",
        kernel, None, store, bootstrap_mode)
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        # Workflow sub-DAG speaks as its own wrapper principal; on
        # the non-simulated service profile it is not auto-enrolled,
        # so a workflow task fails closed until an owner enrolls
        # runtime:kernel-workflow, binds the actor, and issues a
        # root grant for the sub-plan (documented limit).
        _in_process_client = InProcessKernelClient(
            _host, principal_id="runtime:kernel-workflow")
    orchestrator = Orchestrator(
        kernel_client=_in_process_client,
        registry=registry,
        catalog=catalog,
        owner=owner,
        actor=actor,
        approver=approver,
        approval_provider=(
            (lambda _operation, _digest: approver) if simulated else None
        ),
        approval_mode="simulated" if simulated else "human",
        store=store,
    )
    shared: dict[str, Any] = {"notes": {}, "http_calls": 0}
    server, base_url = _start_local_http(shared)

    # Data source: a tiny read-only SQLite database beside the state.
    temp_data_db: Path | None = None
    if state_path:
        data_db = Path(state_path).expanduser().resolve().with_suffix(".data.db")
        data_db.parent.mkdir(parents=True, exist_ok=True)
        if data_db.is_symlink():
            raise ValueError("refusing symlinked scenario data DB")
        fd = os.open(data_db, os.O_CREAT | os.O_RDWR, 0o600); os.close(fd)
        os.chmod(data_db, 0o600)
    else:
        fd, name = tempfile.mkstemp(prefix="uao-acceptance-", suffix=".data.db")
        os.close(fd); data_db = Path(name); os.chmod(data_db, 0o600)
        temp_data_db = data_db
    conn = sqlite3.connect(str(data_db), timeout=5.0)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS facts(id INTEGER PRIMARY KEY, text TEXT)")
        conn.execute("INSERT OR IGNORE INTO facts(id, text) VALUES(1, 'UAO coordinates anything linkable')")
        conn.commit()
    finally:
        conn.close()

    def algorithm(arguments: dict[str, Any]) -> dict[str, Any]:
        values = [float(v) for v in arguments.get("values", [])]
        return {"sum": sum(values), "count": len(values), "mean": sum(values) / len(values) if values else 0}

    def library(arguments: dict[str, Any]) -> dict[str, Any]:
        text = str(arguments.get("text", ""))
        return {"normalized": " ".join(text.split()).lower(), "words": len(text.split())}

    def agent(arguments: dict[str, Any]) -> dict[str, Any]:
        return {"plan": ["inspect", "execute", "verify"], "goal": arguments.get("goal", "")}

    def model_transport(arguments: dict[str, Any]) -> dict[str, Any]:
        return {"text": f"summary: {arguments.get('prompt', '')[:80]}"}

    def write_note(arguments: dict[str, Any], *,
                   resource: str | None = None) -> dict[str, Any]:
        # Touch exactly the authorised resource (R7).
        note_id = resource.split("/", 1)[1] if resource else str(
            arguments.get("note_id", "note-1"))
        shared["notes"][note_id] = str(arguments.get("text", ""))
        return {"note_id": note_id, "written": True}

    def delete_note(arguments: dict[str, Any], *,
                    resource: str | None = None) -> dict[str, Any]:
        note_id = resource.split("/", 1)[1] if resource else str(
            arguments.get("note_id", "note-1"))
        return {"note_id": note_id, "rolled_back": shared["notes"].pop(note_id, None) is not None}

    registrations = [
        CallableAdapter(
            AdapterSpec(component_id="uao.algorithm-stats", kind="algorithm", name="Stats",
                        operation_id="compute", capability="math.stats",
                        resource_template="none"),
            algorithm,
        ),
        CallableAdapter(
            AdapterSpec(component_id="uao.library-text", kind="library", name="Text Library",
                        operation_id="normalize", capability="text.normalize",
                        resource_template="none"),
            library,
        ),
        CallableAdapter(
            AdapterSpec(component_id="uao.agent-planner", kind="agent", name="Planner Agent",
                        operation_id="plan", capability="agent.plan",
                        resource_template="none"),
            agent,
        ),
        ModelAdapter(
            AdapterSpec(component_id="uao.model-local", kind="model", name="Local Model",
                        operation_id="generate", capability="model.generate",
                        resource_template="none"),
            model_transport,
        ),
        CallableAdapter(
            AdapterSpec(component_id="uao.notes-writer2", kind="tool", name="Notes Writer",
                        operation_id="write_note", capability="notes.write",
                        side_effect=SideEffect.REVERSIBLE_WRITE,
                        approval_required=True, reversible=True,
                        resource_template="notes/{note_id}"),
            write_note,
            compensate=delete_note,
        ),
        CallableAdapter(
            AdapterSpec(component_id="uao.notes-writer2", kind="tool", name="Notes Writer",
                        operation_id="rollback_note", capability="notes.rollback",
                        side_effect=SideEffect.REVERSIBLE_WRITE,
                        approval_required=True, reversible=True,
                        resource_template="notes/{note_id}"),
            delete_note,
        ),
        SubprocessAdapter(
            AdapterSpec(component_id="uao.programming-tool", kind="tool", name="Programming Tool",
                        operation_id="run_check", capability="code.check",
                        resource_template="none"),
            [sys.executable, "-c",
             "import json,sys; "
             "d=json.loads(sys.stdin.read(), "
             "object_pairs_hook=lambda p: (_ for _ in ()).throw("
             "ValueError('duplicate')) if len(p)!=len(dict(p)) "
             "else dict(p), "
             "parse_constant=lambda c: (_ for _ in ()).throw("
             "ValueError('non-standard constant')), "
             "parse_float=lambda t: (_ for _ in ()).throw("
             "ValueError('non-finite number')) "
             "if abs(float(t)) == float('inf') else float(t)); "
             "print(json.dumps({'checked': True, 'lines': len(str(d.get('code','')).splitlines())}))"],
            allowed_executables=frozenset({sys.executable}),
            timeout_seconds=10,
        ),
        HttpAdapter(
            AdapterSpec(component_id="uao.local-service", kind="service", name="Local HTTP Service",
                        operation_id="call", capability="service.call",
                        resource_template="none"),
            base_url,
            allowed_origins=frozenset({base_url}),
            path="/echo",
            allow_private=True,  # deliberately local, exact origin allowlisted
        ),
        SQLiteDataSourceAdapter(
            AdapterSpec(component_id="uao.data-facts", kind="data_source", name="Facts",
                        operation_id="query", capability="data.query",
                        resource_template="none"),
            data_db,
            queries={"fact": "SELECT id, text FROM facts WHERE id = ?"},
        ),
    ]
    for adapter in registrations:
        catalog.register(adapter)

    # Company/team/human component: assign/check/accept/complete/escalate.
    for operation_id, side_effect in (
        ("assign_task", SideEffect.EXTERNAL_WRITE),
        # Assignee state transitions are internal, audited, reversible
        # records; requiring a second human approval for the assignee's
        # own signed action would deadlock the human loop (C1).
        ("accept_task", SideEffect.REVERSIBLE_WRITE),
        ("reject_task", SideEffect.REVERSIBLE_WRITE),
        ("complete_task", SideEffect.REVERSIBLE_WRITE),
        ("escalate_task", SideEffect.REVERSIBLE_WRITE),
        ("check_task", SideEffect.READ_ONLY),
    ):
        catalog.register(
            HumanTaskAdapter(
                AdapterSpec(
                    component_id="company.example-ops", kind="company",
                    name="Example Ops Company", operation_id=operation_id,
                    capability=f"human.{operation_id}",
                    side_effect=side_effect,
                    resource_template=(
                        "human/{assignee}"
                        if operation_id in {"assign_task", "check_task"}
                        else "human/{actor}"),
                    # Assigning work to a human/company needs approval;
                    # the assignee accepting/completing their own task
                    # is authorized by assignment + signed identity, not
                    # by a second approval of their own action.
                    approval_required=operation_id == "assign_task",
                ),
                human_tasks,
            )
        )

    # Workflow component: a governed sub-DAG, not a bypass.
    subplan = Plan(
        id="workflow-verify",
        goal="verify with algorithm and library",
        tasks=(
            PlanTask(id="stats", capability="math.stats",
                     arguments={"values": [2, 4, 6]}, resource="tasks/workflow-stats"),
            PlanTask(id="normalize", capability="text.normalize",
                     arguments={"text": "  UAO   Workflow  "},
                     depends_on=("stats",), resource="tasks/workflow-normalize"),
        ),
        max_parallel=2,
    )
    catalog.register(
        CallableAdapter(
            AdapterSpec(component_id="uao.workflow-verify", kind="workflow", name="Verify Workflow",
                        operation_id="run", capability="workflow.verify",
                        resource_template="none"),
            orchestrator.workflow_handler(subplan),
        )
    )

    return UniversalSystem(
        registry=registry,
        gateway=gateway,
        catalog=catalog,
        authority=authority,
        approvals=approvals,
        audit=audit,
        orchestrator=orchestrator,
        human_tasks=human_tasks,
        owner=owner,
        approver=approver,
        actor=actor,
        _store=store,
        kernel=kernel,
        http_server=server,
        shared=shared,
        bootstrap_mode=bootstrap_mode,
        _temp_data_db=temp_data_db,
    )


def acceptance_plan(plan_id: str = "acceptance-plan") -> Plan:
    return Plan(
        id=plan_id,
        goal="coordinate company, code tool, agent, model, HTTP, algorithm, library, data, workflow",
        max_parallel=4,
        tasks=(
            PlanTask(id="data", capability="data.query",
                     arguments={"query": "fact", "params": [1]},
                     resource="tasks/data"),
            PlanTask(id="algorithm", capability="math.stats",
                     arguments={"values": [10, 20, 30]},
                     depends_on=("data",), resource="tasks/algorithm"),
            PlanTask(id="model", capability="model.generate",
                     arguments={"prompt": "Summarize UAO coordination"},
                     resource="tasks/model"),
            PlanTask(id="agent", capability="agent.plan",
                     arguments={"goal": "$model.text"},
                     depends_on=("model",), resource="tasks/agent"),
            PlanTask(id="http", capability="service.call",
                     arguments={"ping": "uao"}, resource="tasks/http"),
            PlanTask(id="code", capability="code.check",
                     arguments={"code": "print('uao')\nprint('ok')"},
                     resource="tasks/code"),
            PlanTask(id="company", capability="human.assign_task",
                     arguments={
                         "title": "Review the coordinated result",
                         "assignee": "company.example-ops",
                         "instructions": "Confirm with evidence",
                         "due_in_seconds": 3600,
                     },
                     resource="human/company-review"),
            PlanTask(id="workflow", capability="workflow.verify",
                     arguments={}, depends_on=("algorithm",),
                     resource="tasks/workflow"),
            PlanTask(
                id="final-note", capability="notes.write",
                arguments={"note_id": "acceptance", "text": "coordinated by UAO"},
                depends_on=("agent", "http", "code", "workflow"),
                resource="notes/acceptance",
                compensation={
                    "component_id": "uao.notes-writer2",
                    "operation_id": "rollback_note",
                    "arguments": {"note_id": "acceptance"},
                    "resource": "notes/acceptance",
                },
            ),
        ),
    )


def run_acceptance(state_path: str | Path | None = None) -> dict[str, Any]:
    """Full scenario through a kernel subprocess (Q5).

    The orchestrator here is a client: handlers/adapters live in the
    kernel process (universal-reference profile, simulated approval
    labelled).  UAO_IN_PROCESS_KERNEL=1 is the warned dev fallback.
    """
    from .kernel.client import in_process_kernel_requested
    if in_process_kernel_requested():
        result = _run_acceptance_in_process(state_path)
        result["kernel_mode"] = "in_process (dev)"
        return result
    if state_path is not None:
        # H-01: plan-demo is simulated; refuse a non-simulated
        # state before launching a kernel against it.
        assert_simulated_state_path(state_path)
    import tempfile
    from .kernel.client import connect_or_launch_kernel
    from .orchestrator import client_orchestrator

    tmp: tempfile.TemporaryDirectory | None = None
    if state_path is None:
        tmp = tempfile.TemporaryDirectory(prefix="uao-acceptance-")
        state_path = str(Path(tmp.name) / "state.db")
    kernel_process = connect_or_launch_kernel(
        state_path, profile="universal-reference")
    try:
        client = kernel_process.client
        orchestrator = client_orchestrator(client, simulated=True)
        plan = acceptance_plan()
        orchestrator.submit(plan)
        first = orchestrator.run(plan.id)
        human_task_id = ""
        for task in first["tasks"]:
            if task["task_id"] == "company":
                human_task_id = task["human_task_id"]
        company_plan = Plan(
            id="company-response",
            goal="company accepts and completes with evidence",
            max_parallel=1,
            tasks=(
                PlanTask(
                    id="accept", capability="human.accept_task",
                    arguments={"human_task_id": human_task_id,
                               "actor": "company.example-ops"},
                    resource="human/company-review"),
                PlanTask(
                    id="complete", capability="human.complete_task",
                    arguments={
                        "human_task_id": human_task_id,
                        "actor": "company.example-ops",
                        "evidence": {"report_ref": "evidence://company-review-1",
                                     "decision": "approved"}},
                    depends_on=("accept",),
                    resource="human/company-review"),
            ),
        )
        orchestrator.submit(company_plan)
        previous_actor = orchestrator.actor
        orchestrator.actor = Identity(id="company.example-ops", kind="company")
        try:
            company_status = orchestrator.run(company_plan.id)
        finally:
            orchestrator.actor = previous_actor
        final = orchestrator.run(plan.id)
        catalog = client.call("catalog", {})
        status = client.status()
        notes: dict[str, Any] = {}
        for task in final["tasks"]:
            if task["task_id"] == "final-note" and task.get("result"):
                notes["acceptance"] = task["result"]
        return {
            "kind": "uao_acceptance_scenario",
            "kernel_mode": "process",
            "bootstrap_mode": catalog["bootstrap_mode"],
            "first_run_status": first["status"],
            "company_status": company_status["status"],
            "final_status": final["status"],
            "tasks": final["tasks"],
            "counts": catalog["counts"],
            "catalog": catalog["catalog_counts"],
            "audit_events": status["audit_events"],
            "audit_chain_valid": status["audit_chain_valid"],
            "http_calls": (status.get("shared") or {}).get("http_calls"),
            "notes": (status.get("shared") or {}).get("notes") or notes,
            "message_ar": (
                "خطة واحدة نسّقت شركة وأداة برمجة ووكيلًا ونموذجًا وخدمة HTTP "
                "وخوارزمية ومكتبة ومصدر بيانات وworkflow عبر نواة عملية "
                "مستقلة وعميل موقّع."),
        }
    finally:
        kernel_process.close()
        if tmp is not None:
            tmp.cleanup()


def _run_acceptance_in_process(state_path: str | Path | None = None) -> dict[str, Any]:
    """Full scenario: plan waits on the company task, evidence completes it."""
    system = build_universal_system(state_path)
    try:
        plan = acceptance_plan()
        system.orchestrator.submit(plan)
        first = system.orchestrator.run(plan.id)
        human_task_id = ""
        for task in first["tasks"]:
            if task["task_id"] == "company":
                human_task_id = task["human_task_id"]
        # The company side acts through the gateway too (accept + complete
        # with evidence), as its own governed operations.
        company_plan = Plan(
            id="company-response",
            goal="company accepts and completes with evidence",
            max_parallel=1,
            tasks=(
                PlanTask(
                    id="accept", capability="human.accept_task",
                    arguments={"human_task_id": human_task_id, "actor": "company.example-ops"},
                    resource="human/company-review",
                ),
                PlanTask(
                    id="complete", capability="human.complete_task",
                    arguments={
                        "human_task_id": human_task_id,
                        "actor": "company.example-ops",
                        "evidence": {"report_ref": "evidence://company-review-1", "decision": "approved"},
                    },
                    depends_on=("accept",),
                    resource="human/company-review",
                ),
            ),
        )
        system.orchestrator.submit(company_plan)
        # Local simulation of the company acting as itself: the gateway
        # actor is the company identity, not the orchestrator agent
        # impersonating it via an arguments field.
        previous_actor = system.orchestrator.actor
        system.orchestrator.actor = Identity(id="company.example-ops", kind="company")
        try:
            company_status = system.orchestrator.run(company_plan.id)
        finally:
            system.orchestrator.actor = previous_actor
        final = system.orchestrator.run(plan.id)
        return {
            "kind": "uao_acceptance_scenario",
            "first_run_status": first["status"],
            "company_status": company_status["status"],
            "final_status": final["status"],
            "tasks": final["tasks"],
            "counts": system.registry.counts(),
            "catalog": system.catalog.counts(),
            "audit_events": len(system.audit.events),
            "audit_chain_valid": system.audit.verify(),
            "http_calls": (system.shared or {}).get("http_calls", 0),
            "notes": dict((system.shared or {}).get("notes", {})),
            "message_ar": (
                "خطة واحدة نسّقت شركة وأداة برمجة ووكيلًا ونموذجًا وخدمة HTTP "
                "وخوارزمية ومكتبة ومصدر بيانات وworkflow عبر البوابة نفسها."
            ),
        }
    finally:
        system.close()


def format_acceptance_ar(report: dict[str, Any]) -> str:
    lines = [
        "سيناريو قبول UAO الشامل (محلي)",
        f"- أول تشغيل: {report['first_run_status']} (ينتظر مهمة الشركة)",
        f"- رد الشركة بدليل: {report['company_status']}",
        f"- الحالة النهائية: {report['final_status']}",
    ]
    for task in report["tasks"]:
        lines.append(
            f"  - {task['task_id']}: {task['status']} عبر {task['selected_operation']}"
        )
    lines.append(
        f"- تدقيق: {report['audit_events']} حدثًا، السلسلة سليمة: {report['audit_chain_valid']}"
    )
    lines.append(f"- {report['message_ar']}")
    return "\n".join(lines)


def in_process_service_client(state_path: str | Path | None) -> Any:
    """UAO_IN_PROCESS_KERNEL=1 fallback client (warned, dev/test only).

    Returns an object with .client (in-process dispatch) and .close().
    Production service/worker paths use a kernel subprocess instead.
    """
    import warnings as _warnings
    from .kernel_host import InProcessKernelClient

    system = build_universal_system(state_path, mode="service")
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        client = InProcessKernelClient.from_system(
            system, profile="universal-service")

    class _Holder:
        pass

    holder = _Holder()
    holder.client = client
    holder.close = system.close
    return holder
