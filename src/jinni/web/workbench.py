"""Loopback-only native workbench; writes use the existing offline pipeline."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import tempfile
import threading
import uuid
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.errors import JinniError
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import MAX_SPAN_LINES, Artifact, SpanRef
from jinni.contracts.enums import ArtifactKind, FindingStatus, Trust
from jinni.contracts.finding import FindingRecord
from jinni.contracts.ledger import BudgetLimits
from jinni.eval.harness import run_eval
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerApprovalVerifier,
    LedgerIntentVerifier,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.ekg import EkgStore
from jinni.kernel.coverage import query_coverage
from jinni.kernel.free_agent import run_free_agent
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.resolution import UNRESOLVED_INTENT, resolve_finding
from jinni.kernel.source_worker import run_source_audit_mission
from jinni.kernel.supervisor import list_resumable_hypotheses
from jinni.kernel.trial import run_authorized_trial
from jinni.kernel.webapi_agent import run_autonomous_webapi_agent, run_site_auto_recon
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.materials import index_l0
from jinni.materials.read_l2 import read_locator
from jinni.packs.source_audit import (
    SourceRouteHint,
    extract_source_route_hints,
    source_hints_to_ekg_batch,
)
from jinni.packs.webapi.authorization import require_authorized_scope
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.js_extract import parse_js_file
from jinni.packs.webapi.openapi import parse_openapi_text
from jinni.packs.webapi.policy_profile import get_policy_profile
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.recon import parse_recon_file
from jinni.packs.webapi.site_recon import normalize_target_url
from jinni.report.render import (
    CredentialLeakError,
    assert_no_credentials,
    render_json,
    render_src_report,
    render_task_src_bundle,
)
from jinni.web.chat import handle_chat_turn
from jinni.web.demo import import_har, seed_demo
from jinni.web.jobs import JobHandle, JobManager

STATIC = Path(__file__).with_name("static")
RESOURCES = Path(__file__).with_name("resources")
MAX_UPLOAD = 8 * 1024 * 1024
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def create_app(
    data_dir: Path | str,
    *,
    canaries: Iterable[str] = (),
    golden_dir: Path | str | None = None,
    thresholds_path: Path | str | None = None,
    resume_runner: Callable[[str, str | None], dict[str, Any]] | None = None,
    runtime_config: RuntimeConfig | None = None,
    vault_paths: tuple[Path | str, Path | str] | None = None,
    chat_provider: Any = None,
    audit_provider: Any = None,
    trial_runner: Callable[..., dict[str, Any]] | None = None,
    egress_override: Any = None,
) -> FastAPI:
    root = Path(data_dir)
    db = root / "jinni.db"
    init_db(db)
    cas = Cas(root / "blobs")
    runtime_secrets = list(canaries)
    if runtime_config is not None:
        for k in (runtime_config.llm.extractor.api_key, runtime_config.llm.worker.api_key):
            if k:
                runtime_secrets.append(k)
    secrets = tuple(dict.fromkeys(s for s in runtime_secrets if s))
    runtime_canaries: list[str] = []
    actions = threading.Lock()
    job_manager_holder: list[JobManager] = []

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if job_manager_holder:
                job_manager_holder[0].shutdown(wait=True)

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, lifespan=_lifespan)
    latest_eval: dict[str, Any] | None = None
    chat_history: list[dict[str, Any]] = []
    init_ts = SystemClock().now_ms()
    chat_sessions: dict[str, dict[str, Any]] = {
        "ses_default": {
            "session_id": "ses_default",
            "title": "默认对话",
            "task_id": None,
            "created_at": init_ts,
            "updated_at": init_ts,
            "turn_count": 0,
            "preview": "",
        }
    }
    active_session_holder: list[str] = ["ses_default"]

    def all_canaries() -> tuple[str, ...]:
        if not runtime_canaries:
            return secrets
        return tuple(dict.fromkeys([*secrets, *runtime_canaries]))

    job_manager = JobManager(db, canaries=all_canaries)
    job_manager_holder.append(job_manager)

    def scan(value: Any) -> None:
        active_secrets = all_canaries()
        if isinstance(value, str):
            assert_no_credentials(value, canaries=active_secrets)
            # Ledger events/detail fields can themselves contain JSON-encoded strings.
            # Scan decoded values too so escaping cannot conceal configured canaries.
            if value.lstrip().startswith(("{", "[", '"')):
                try:
                    decoded = json.loads(value)
                except ValueError:
                    pass
                else:
                    scan(decoded)
        elif isinstance(value, dict):
            for k, v in value.items():
                scan(k)
                scan(v)
        elif isinstance(value, (list, tuple)):
            for v in value:
                scan(v)

    def checked(value: Any, status: int = 200) -> Response:
        try:
            scan(value)
        except CredentialLeakError:
            value, status = {"detail": "Output blocked by credential check"}, 500
        # Valid JSON with HTML metacharacters escaped, even when viewed outside this UI.
        text = json.dumps(value, ensure_ascii=True).replace("<", "\\u003c")
        text = text.replace(">", "\\u003e").replace("&", "\\u0026")
        return Response(text, status_code=status, media_type="application/json")

    @app.middleware("http")
    async def protect(request: Request, call_next: Any) -> Response:
        host = request.url.hostname
        if host != "127.0.0.1":
            response: Response = checked({"detail": "Loopback host required"}, 403)
        elif request.method not in ("GET", "HEAD") and (
            request.headers.get("X-Jinni-Action") != "local-workbench"
            or (
                request.headers.get("origin") is not None
                and request.headers["origin"] != f"http://{request.url.netloc}"
            )
            or request.headers.get("sec-fetch-site") == "cross-site"
        ):
            response = checked(
                {
                    "detail": (
                        "Same-origin action header required "
                        "(send header 'X-Jinni-Action: local-workbench')"
                    )
                },
                403,
            )
        else:
            try:
                response = await call_next(request)
            except Exception:
                response = checked({"detail": "Local operation failed; check the local data"}, 500)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        return checked({"detail": exc.detail}, exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> Response:
        return checked({"detail": "Invalid request parameters"}, 422)

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    def rows(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [dict(r) for r in read_all(db, sql, params)]

    def _task_meta_map() -> dict[str, dict[str, Any]]:
        meta: dict[str, dict[str, Any]] = {}
        for tr in rows("SELECT task_id, name, state, scope_json, updated_at FROM tasks"):
            hosts: list[str] = []
            try:
                sc = json.loads(str(tr.get("scope_json") or "{}"))
                if isinstance(sc, dict):
                    hosts = [str(h) for h in (sc.get("allowed_hosts") or []) if h]
            except ValueError:
                hosts = []
            meta[str(tr["task_id"])] = {
                "task_id": str(tr["task_id"]),
                "task_name": str(tr["name"]),
                "task_state": str(tr["state"]),
                "target_hosts": hosts,
                "updated_at": int(tr["updated_at"] or 0),
            }
        return meta

    def findings_data() -> list[dict[str, Any]]:
        result = []
        query = "SELECT task_id,record_json FROM findings ORDER BY created_at DESC"
        for row in read_all(db, query):
            record = FindingRecord.model_validate_json(row["record_json"])
            result.append({**record.model_dump(mode="json"), "task_id": row["task_id"]})
        return result

    def endpoint_count_for(task_id: str) -> int:
        row = read_one(
            db,
            "SELECT COUNT(*) FROM ekg_nodes WHERE task_id=? AND type='Endpoint'",
            (task_id,),
        )
        return int(row[0]) if row else 0

    def configured_vault_principals() -> list[str]:
        if vault_paths is None:
            return []
        v_file, k_file = Path(vault_paths[0]), Path(vault_paths[1])
        if not (v_file.is_file() and k_file.is_file()):
            return []
        try:
            return [
                p.strip().lower()
                for p in SessionVault(v_file, k_file).list_principals()
                if p.strip()
            ]
        except (JinniError, OSError):
            return []

    @app.get("/api/overview")
    def overview() -> Response:
        return checked(
            {
                "tasks": rows(
                    "SELECT task_id,name,state,created_at,updated_at FROM tasks"
                    " ORDER BY created_at DESC"
                ),
                "budgets": rows("SELECT * FROM budgets ORDER BY task_id,level,owner_id"),
                "events": rows("SELECT * FROM events ORDER BY event_id DESC LIMIT 100"),
            }
        )

    @app.post("/api/tasks")
    async def create_task(request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("task payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("task payload must be an object")
            raw_name = body.get("name")
            if not isinstance(raw_name, str) or not 1 <= len(raw_name.strip()) <= 200:
                raise ValueError("task name must be 1..200 characters")
            name = raw_name.strip()
            scan(name)

            raw_hosts = body.get("allowed_hosts")
            if not isinstance(raw_hosts, list) or not raw_hosts:
                raise ValueError("allowed_hosts must be a non-empty list")
            allowed_hosts = tuple(
                str(h).strip() for h in raw_hosts if isinstance(h, str) and str(h).strip()
            )
            if not allowed_hosts:
                raise ValueError("allowed_hosts must contain at least one host")
            for host in allowed_hosts:
                scan(host)
            raw_excl = body.get("excluded_hosts") or []
            if not isinstance(raw_excl, list):
                raise ValueError("excluded_hosts must be a list")
            excluded_hosts = tuple(
                str(h).strip() for h in raw_excl if isinstance(h, str) and str(h).strip()
            )
            raw_ports = body.get("allowed_ports") or []
            if not isinstance(raw_ports, list):
                raise ValueError("allowed_ports must be a list")
            scope = ScopeConfig(
                allowed_hosts=allowed_hosts,
                excluded_hosts=excluded_hosts,
                allowed_ports=tuple(int(p) for p in raw_ports),
            )
            limits = BudgetLimits(
                max_steps=int(body.get("max_steps", 200)),
                max_prompt_tokens=int(body.get("max_prompt_tokens", 100_000)),
                max_completion_tokens=int(body.get("max_completion_tokens", 20_000)),
                max_http_requests=int(body.get("max_http_requests", 200)),
            )

            def execute() -> dict[str, Any]:
                clock = SystemClock()
                idgen = UlidIdGen(clock)
                tid = idgen.new_id("tsk")
                bid = idgen.new_id("bud")
                now = clock.now_ms()
                with actions, Writer(db) as writer:

                    def _txn(conn: Any) -> None:
                        conn.execute(
                            "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                            " VALUES (?,?,?,?,?,?)",
                            (tid, name, "CREATED", scope.model_dump_json(), now, now),
                        )
                        budget.create(
                            conn,
                            budget_id=bid,
                            task_id=tid,
                            level=BudgetLevel.TASK,
                            owner_id=tid,
                            limits=limits,
                        )

                    writer.run(_txn, name="workbench_task_create")
                return {
                    "task_id": tid,
                    "name": name,
                    "allowed_hosts": list(scope.allowed_hosts),
                }

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(
                400, "Invalid task configuration; check name, allowed_hosts and budget"
            ) from None
        return checked(result)

    @app.post("/api/tasks/{task_id}/import")
    async def import_assets(
        task_id: str,
        request: Request,
        kind: str = Query(...),
        origin: str | None = Query(default=None),
    ) -> Response:
        from starlette.concurrency import run_in_threadpool

        if kind not in ("openapi", "recon", "js"):
            raise HTTPException(400, "Unsupported import kind; expected openapi, recon or js")
        if kind == "js" and not (origin and origin.strip()):
            raise HTTPException(400, "JS import requires origin parameter")

        content = bytearray()
        async for chunk in request.stream():
            content.extend(chunk)
            if len(content) > MAX_UPLOAD:
                raise HTTPException(413, "Upload exceeds 8 MiB limit")

        task_row = read_one(db, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        scope = ScopeConfig.model_validate_json(str(task_row["scope_json"]))

        try:
            text_data = bytes(content).decode("utf-8", errors="strict")

            def execute() -> dict[str, Any]:
                if kind == "openapi":
                    default_host = (
                        scope.allowed_hosts[0] if scope.allowed_hosts else "api.example.com"
                    )
                    oa_res = parse_openapi_text(
                        text_data,
                        trust=Trust.TRUSTED_LOCAL,
                        default_host=default_host,
                    )
                    batch = oa_res.batch
                    art_kind = ArtifactKind.OPENAPI
                    source_kind = "OPENAPI"
                elif kind == "recon":
                    with tempfile.TemporaryDirectory() as tmpdir:
                        path = Path(tmpdir) / "input.jsonl"
                        path.write_text(text_data, encoding="utf-8")
                        batch = parse_recon_file(path, scope=scope).batch
                    art_kind = ArtifactKind.RECON_JSON
                    source_kind = "RECON"
                else:
                    assert origin is not None
                    with tempfile.TemporaryDirectory() as tmpdir:
                        path = Path(tmpdir) / "input.js"
                        path.write_text(text_data, encoding="utf-8")
                        batch = parse_js_file(path, origin=origin.strip(), scope=scope)
                    art_kind = ArtifactKind.SOURCE
                    source_kind = "JS_BUNDLE"

                clock = SystemClock()
                idgen = UlidIdGen(clock)
                payload = batch.model_dump_json().encode("utf-8")
                art = Artifact(
                    artifact_id=idgen.new_id("art"),
                    kind=art_kind,
                    trust=Trust.TRUSTED_LOCAL if kind == "openapi" else Trust.UNTRUSTED_EXTERNAL,
                    sha256=cas.put(payload),
                    size_bytes=len(payload),
                    media_type="application/json",
                    parent_id=None,
                    sanitized=True,
                )
                with actions, Writer(db) as writer:
                    aid = register_artifact(writer, clock, task_id=task_id, artifact=art)
                    sid, delta = EkgStore(writer, clock, idgen).ingest(
                        task_id, source_kind, batch, source_artifact_id=aid
                    )
                return {
                    "task_id": task_id,
                    "snapshot_id": sid,
                    "delta_empty": delta.is_empty,
                    "added": len(delta.added),
                    "changed": len(delta.changed),
                }

            result = await run_in_threadpool(execute)
        except (UnicodeDecodeError, ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid or unusable import payload") from None
        return checked(result)

    @app.get("/api/tasks/{task_id}/findings/{finding_id}/export")
    def export_finding(
        task_id: str,
        finding_id: str,
        format: str = Query(default="md"),
    ) -> Response:
        if format not in ("md", "json"):
            raise HTTPException(400, "Export format must be md or json")
        row = read_one(
            db,
            "SELECT f.record_json, t.name FROM findings f JOIN tasks t ON f.task_id=t.task_id "
            "WHERE f.task_id=? AND f.finding_id=?",
            (task_id, finding_id),
        )
        if row is None:
            raise HTTPException(404, "Finding not found")
        record = FindingRecord.model_validate_json(str(row["record_json"]))
        try:
            if format == "md":
                content = render_src_report(
                    record, task_name=str(row["name"]), canaries=secrets
                )
            else:
                content = render_json([record], canaries=secrets)
        except CredentialLeakError:
            return checked({"detail": "Output blocked by credential check"}, 500)
        return checked(
            {
                "task_id": task_id,
                "finding_id": finding_id,
                "format": format,
                "filename": f"jinni-{finding_id}.{format}",
                "content": content,
            }
        )

    @app.get("/api/tasks/{task_id}/export")
    def export_task_report(
        task_id: str,
        format: str = Query(default="md"),
        only_confirmed: bool = Query(default=False),
    ) -> Response:
        if format not in ("md", "json"):
            raise HTTPException(400, "Export format must be md or json")
        task_row = read_one(db, "SELECT name FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        task_name = str(task_row["name"])
        rows = read_all(
            db,
            "SELECT record_json FROM findings WHERE task_id=? ORDER BY finding_id",
            (task_id,),
        )
        records = [FindingRecord.model_validate_json(str(r["record_json"])) for r in rows]
        if only_confirmed:
            records = [r for r in records if r.status is FindingStatus.CONFIRMED]
        try:
            if format == "md":
                content = render_task_src_bundle(
                    records, task_name=task_name, canaries=secrets
                )
            else:
                content = render_json(records, canaries=secrets)
        except CredentialLeakError:
            return checked({"detail": "Output blocked by credential check"}, 500)
        return checked(
            {
                "task_id": task_id,
                "format": format,
                "only_confirmed": only_confirmed,
                "count": len(records),
                "filename": f"jinni-task-{task_id}.{format}",
                "content": content,
            }
        )

    @app.get("/api/tasks/compare")
    def compare_tasks(
        left: str = Query(min_length=1),
        right: str = Query(min_length=1),
    ) -> Response:
        def _snapshot_task(tid: str) -> dict[str, Any]:
            t_row = read_one(
                db,
                "SELECT task_id, name, state, created_at, updated_at FROM tasks WHERE task_id=?",
                (tid,),
            )
            if t_row is None:
                raise HTTPException(404, f"Task not found: {tid}")
            eps = {
                str(r["canonical_key"])
                for r in read_all(
                    db,
                    "SELECT canonical_key FROM ekg_nodes WHERE task_id=? AND type='Endpoint'",
                    (tid,),
                )
            }
            f_rows = read_all(
                db,
                "SELECT finding_id, status, record_json FROM findings WHERE task_id=?",
                (tid,),
            )
            f_map: dict[tuple[str, str, str], dict[str, Any]] = {}
            for r in f_rows:
                title = ""
                target = ""
                with contextlib.suppress(ValueError, TypeError):
                    rec = json.loads(str(r["record_json"] or "{}"))
                    title = str(rec.get("title") or "")
                    target = str(rec.get("target") or "")
                st = str(r["status"])
                f_map[(title, target, st)] = {
                    "finding_id": str(r["finding_id"]),
                    "title": title,
                    "target": target,
                    "status": st,
                }
            rep_row = read_one(
                db,
                "SELECT payload FROM events WHERE task_id=? AND kind='FREE_AGENT_REPORT' "
                "ORDER BY event_id DESC LIMIT 1",
                (tid,),
            )
            outcome = None
            requests_used = 0
            if rep_row is not None and rep_row["payload"]:
                with contextlib.suppress(ValueError, TypeError):
                    rep = json.loads(str(rep_row["payload"]))
                    outcome = rep.get("outcome")
                    requests_used = int((rep.get("coverage") or {}).get("requests_used", 0))
            return {
                "meta": {
                    "task_id": str(t_row["task_id"]),
                    "name": str(t_row["name"]),
                    "state": str(t_row["state"]),
                    "created_at": int(t_row["created_at"]),
                    "updated_at": int(t_row["updated_at"]),
                    "outcome": outcome,
                    "requests_used": requests_used,
                    "endpoint_count": len(eps),
                    "finding_count": len(f_map),
                },
                "endpoints": eps,
                "findings": f_map,
            }

        l_snap = _snapshot_task(left)
        r_snap = _snapshot_task(right)
        l_eps = l_snap["endpoints"]
        r_eps = r_snap["endpoints"]
        l_f = l_snap["findings"]
        r_f = r_snap["findings"]
        added_f = [v for k, v in r_f.items() if k not in l_f]
        removed_f = [v for k, v in l_f.items() if k not in r_f]
        return checked(
            {
                "left": l_snap["meta"],
                "right": r_snap["meta"],
                "status_change": {
                    "from": l_snap["meta"]["state"],
                    "to": r_snap["meta"]["state"],
                    "changed": l_snap["meta"]["state"] != r_snap["meta"]["state"],
                },
                "added_endpoints": sorted(r_eps - l_eps),
                "removed_endpoints": sorted(l_eps - r_eps),
                "added_findings": added_f,
                "removed_findings": removed_f,
            }
        )

    @app.post("/api/tasks/{task_id}/delete")
    def delete_task(task_id: str) -> Response:
        t_row = read_one(db, "SELECT task_id FROM tasks WHERE task_id=?", (task_id,))
        if t_row is None:
            raise HTTPException(404, "Task not found")
        active_jobs = [
            j
            for j in job_manager.list_jobs(task_id=task_id)
            if j.get("status") in ("QUEUED", "RUNNING")
        ]
        if active_jobs:
            raise HTTPException(409, "Task has active running jobs; stop them before deleting")

        with actions, Writer(db) as writer:

            def _del_txn(conn: Any) -> None:
                conn.execute(
                    "DELETE FROM budget_ledger WHERE budget_id IN "
                    "(SELECT budget_id FROM budgets WHERE task_id=?)",
                    (task_id,),
                )
                conn.execute("DELETE FROM budgets WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM findings WHERE task_id=?", (task_id,))
                conn.execute(
                    "DELETE FROM hypothesis_transitions WHERE hypothesis_id IN "
                    "(SELECT node_id FROM ptg_nodes WHERE task_id=?)",
                    (task_id,),
                )
                conn.execute("DELETE FROM ptg_edges WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM ptg_nodes WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM graph_deltas WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM ekg_edges WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM ekg_nodes WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM snapshots WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM step_receipts WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM step_intents WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM host_baselines WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM events WHERE task_id=?", (task_id,))
                conn.execute("UPDATE artifacts SET parent_id=NULL WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM artifacts WHERE task_id=?", (task_id,))
                conn.execute("DELETE FROM tasks WHERE task_id=?", (task_id,))

            writer.run(_del_txn, name="delete_task")

        auth_file = root / "auth" / f"{task_id}.toml"
        auth_file.unlink(missing_ok=True)
        return checked({"task_id": task_id, "deleted": True})

    @app.get("/api/tasks/{task_id}/free-report")
    def get_free_agent_report(task_id: str) -> Response:
        task_row = read_one(db, "SELECT task_id FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        ev_row = read_one(
            db,
            "SELECT payload FROM events WHERE task_id=? AND kind='FREE_AGENT_REPORT' "
            "ORDER BY event_id DESC LIMIT 1",
            (task_id,),
        )
        if ev_row is None or not ev_row["payload"]:
            return checked({"task_id": task_id, "report": None})
        return checked({"task_id": task_id, "report": json.loads(str(ev_row["payload"]))})

    def _decode_event_rows(rows: list[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in rows:
            raw_p = str(r["payload"] or "")
            parsed_p: Any = raw_p
            if raw_p:
                with contextlib.suppress(ValueError, TypeError):
                    parsed_p = json.loads(raw_p)
            out.append(
                {
                    "event_id": int(r["event_id"]),
                    "ts": int(r["ts"]),
                    "kind": str(r["kind"]),
                    "ref_id": str(r["ref_id"]) if r["ref_id"] is not None else None,
                    "payload": parsed_p,
                }
            )
        return out

    @app.get("/api/tasks/{task_id}/events")
    def get_task_events(
        task_id: str,
        limit: int = Query(default=100, ge=1, le=200),
    ) -> Response:
        task_row = read_one(db, "SELECT task_id FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        rows = read_all(
            db,
            "SELECT event_id, ts, kind, ref_id, payload FROM events "
            "WHERE task_id=? ORDER BY event_id DESC LIMIT ?",
            (task_id, limit),
        )
        items = _decode_event_rows(rows)
        return checked({"task_id": task_id, "count": len(items), "events": items})

    @app.get("/api/tasks/{task_id}/diagnostic-bundle")
    def get_task_diagnostic_bundle(task_id: str) -> Response:
        task_row = read_one(
            db,
            "SELECT task_id, name, state, scope_json, created_at, updated_at "
            "FROM tasks WHERE task_id=?",
            (task_id,),
        )
        if task_row is None:
            raise HTTPException(404, "Task not found")
        scope_val: Any = {}
        with contextlib.suppress(ValueError, TypeError):
            scope_val = json.loads(str(task_row["scope_json"] or "{}"))
        intent_rows = read_all(
            db,
            "SELECT status, COUNT(*) AS cnt FROM step_intents WHERE task_id=? GROUP BY status",
            (task_id,),
        )
        intent_counts = {str(r["status"]): int(r["cnt"]) for r in intent_rows}
        rep_row = read_one(
            db,
            "SELECT payload FROM events WHERE task_id=? AND kind='FREE_AGENT_REPORT' "
            "ORDER BY event_id DESC LIMIT 1",
            (task_id,),
        )
        latest_free_report: Any = None
        if rep_row is not None and rep_row["payload"]:
            with contextlib.suppress(ValueError, TypeError):
                latest_free_report = json.loads(str(rep_row["payload"]))
        ev_rows = read_all(
            db,
            "SELECT event_id, ts, kind, ref_id, payload FROM events "
            "WHERE task_id=? ORDER BY event_id DESC LIMIT 100",
            (task_id,),
        )
        bundle = {
            "schema": "jinni.diagnostic.v1",
            "generated_at": SystemClock().now_ms(),
            "task": {
                "task_id": str(task_row["task_id"]),
                "name": str(task_row["name"]),
                "state": str(task_row["state"]),
                "scope": scope_val,
                "created_at": int(task_row["created_at"]),
                "updated_at": int(task_row["updated_at"]),
            },
            "jobs": job_manager.list_jobs(task_id=task_id),
            "intent_counts": intent_counts,
            "latest_free_report": latest_free_report,
            "events": _decode_event_rows(ev_rows),
        }
        return checked(bundle)

    @app.get("/api/findings")
    def findings(status: str | None = None, task_id: str | None = None) -> Response:
        records = findings_data()
        tmeta = _task_meta_map()
        clean_tid = str(task_id or "").strip()
        filtered = [
            r
            for r in records
            if (not status or r["status"] == status)
            and (not clean_tid or r["task_id"] == clean_tid)
        ]
        return checked(
            {
                "findings": filtered,
                "task_names": {tid: info["task_name"] for tid, info in tmeta.items()},
            }
        )

    def _build_task_groups(
        *,
        task_id_filter: str = "",
        include_indeterminate: bool = False,
    ) -> dict[str, Any]:
        all_records = findings_data()
        tmeta = _task_meta_map()

        pending_findings = [
            r
            for r in all_records
            if r["status"] in ("NEEDS_HUMAN_INPUT", "UNKNOWN")
            and (not task_id_filter or r["task_id"] == task_id_filter)
        ]
        indeterminate_findings = (
            [
                r
                for r in all_records
                if r["status"] == "INDETERMINATE"
                and (not task_id_filter or r["task_id"] == task_id_filter)
            ]
            if include_indeterminate
            else []
        )
        unk_hyps = rows(
            "SELECT task_id,node_id,title,detail_json FROM ptg_nodes"
            " WHERE type='Hypothesis' AND status='UNKNOWN'"
        )
        unk_ints = rows(
            "SELECT task_id,intent_id,hypothesis_id,status FROM step_intents"
            " WHERE " + UNRESOLVED_INTENT
        )
        resumables = list_resumable_hypotheses(db)
        if task_id_filter:
            unk_hyps = [h for h in unk_hyps if h["task_id"] == task_id_filter]
            unk_ints = [i for i in unk_ints if i["task_id"] == task_id_filter]
            resumables = [x for x in resumables if x["task_id"] == task_id_filter]

        groups: dict[str, dict[str, Any]] = {}

        def _grp(tid_key: str) -> dict[str, Any]:
            if tid_key not in groups:
                info = tmeta.get(tid_key) or {
                    "task_id": tid_key,
                    "task_name": tid_key,
                    "task_state": "UNKNOWN",
                    "target_hosts": [],
                    "updated_at": 0,
                }
                groups[tid_key] = {
                    **info,
                    "findings": [],
                    "indeterminate_findings": [],
                    "unknown_hypotheses": [],
                    "unknown_intents": [],
                    "resumable_hypotheses": [],
                    "pending_count": 0,
                }
            return groups[tid_key]

        for f in pending_findings:
            _grp(str(f["task_id"]))["findings"].append(f)
        for f in indeterminate_findings:
            _grp(str(f["task_id"]))["indeterminate_findings"].append(f)
        for h in unk_hyps:
            _grp(str(h["task_id"]))["unknown_hypotheses"].append(h)
        for it in unk_ints:
            _grp(str(it["task_id"]))["unknown_intents"].append(it)
        for r in resumables:
            _grp(str(r["task_id"]))["resumable_hypotheses"].append(r)

        task_groups = list(groups.values())
        for g in task_groups:
            g["pending_count"] = (
                len(g["findings"])
                + len(g["indeterminate_findings"])
                + len(g["unknown_hypotheses"])
                + len(g["unknown_intents"])
                + len(g["resumable_hypotheses"])
            )
        task_groups.sort(
            key=lambda g: (-int(g["pending_count"]), -int(g.get("updated_at") or 0))
        )
        return {
            "findings": pending_findings,
            "indeterminate_findings": indeterminate_findings,
            "unknown_hypotheses": unk_hyps,
            "unknown_intents": unk_ints,
            "resumable_hypotheses": resumables,
            "task_groups": task_groups,
        }

    @app.get("/api/inbox")
    def inbox(task_id: str | None = None) -> Response:
        data = _build_task_groups(
            task_id_filter=str(task_id or "").strip(),
            include_indeterminate=False,
        )
        return checked(
            {
                "findings": data["findings"],
                "unknown_hypotheses": data["unknown_hypotheses"],
                "unknown_intents": data["unknown_intents"],
                "resumable_hypotheses": data["resumable_hypotheses"],
                "task_groups": data["task_groups"],
            }
        )

    @app.get("/api/review/by-task")
    def review_by_task(task_id: str | None = None) -> Response:
        return checked(
            _build_task_groups(
                task_id_filter=str(task_id or "").strip(),
                include_indeterminate=True,
            )
        )

    @app.post("/api/tasks/{task_id}/resume")
    async def resume_task(task_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        task_row = read_one(db, "SELECT 1 FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("resume payload too large")
            body = json.loads(raw) if raw.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("resume payload must be an object")
            raw_hid = body.get("hypothesis_id")
            if raw_hid is not None:
                if not isinstance(raw_hid, str) or not raw_hid.strip():
                    raise ValueError("hypothesis_id must be a non-empty string")
                hid: str | None = raw_hid.strip()
                scan(hid)
            else:
                hid = None
        except (ValueError, KeyError, JinniError):
            raise HTTPException(400, "Invalid resume request") from None

        items = list_resumable_hypotheses(db, task_id, hypothesis_id=hid)
        if not items:
            raise HTTPException(400, "No resumable INDETERMINATE hypotheses for task")

        def record_request() -> None:
            clock = SystemClock()
            now = clock.now_ms()
            payload_json = json.dumps(
                {"hypothesis_id": hid, "resumable_count": len(items)},
                ensure_ascii=False,
                sort_keys=True,
            )
            with actions, Writer(db) as writer:
                writer.run(
                    lambda conn: conn.execute(
                        "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                        (
                            task_id,
                            now,
                            "CREDENTIAL_REFRESH_REQUESTED",
                            hid or task_id,
                            payload_json,
                        ),
                    ),
                    name="workbench_resume_request",
                )

        await run_in_threadpool(record_request)

        if resume_runner is not None:
            def run_job() -> dict[str, Any]:
                with actions:
                    return resume_runner(task_id, hid)

            try:
                result = await run_in_threadpool(run_job)
            except (ValueError, KeyError, JinniError):
                raise HTTPException(400, "Resume failed; check authorization and vault") from None
            return checked(result)

        return checked(
            {
                "status": "cli_required",
                "task_id": task_id,
                "hypothesis_id": hid,
                "resumable_count": len(items),
                "command": f"jinni resume {task_id} --auth <authorization.toml>",
            }
        )

    @app.post("/api/tasks/{task_id}/hypotheses/{hypothesis_id}/approve")
    async def approve(task_id: str, hypothesis_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        from jinni.common.idgen import UlidIdGen
        from jinni.kernel.approvals import grant_write_approval

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("approval payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("approval must be an object")

            reason_val = body.get("reason")
            approved_by_val = body.get("approved_by")
            if not isinstance(reason_val, str) or not isinstance(approved_by_val, str):
                raise ValueError("reason and approved_by must be strings")

            def execute() -> dict[str, Any]:
                clock = SystemClock()
                with actions, Writer(db) as writer:
                    return grant_write_approval(
                        db,
                        writer,
                        clock,
                        UlidIdGen(clock),
                        task_id=task_id,
                        hypothesis_id=hypothesis_id,
                        reason=reason_val,
                        approved_by=approved_by_val,
                    ).model_dump(mode="json")

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, JinniError):
            raise HTTPException(
                400, "Approval rejected; check target, identity and reason"
            ) from None
        return checked(result)

    @app.post("/api/tasks/{task_id}/findings/{finding_id}/resolve")
    async def resolve(task_id: str, finding_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("resolution payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("resolution must be an object")
            decision, note = body.get("decision"), body.get("note")
            if decision not in ("CONFIRMED", "RETRACTED") or not isinstance(note, str):
                raise ValueError("invalid decision or note")
            scan(note)

            def execute() -> dict[str, str]:
                with actions, Writer(db) as writer:
                    return resolve_finding(
                        db,
                        writer,
                        SystemClock(),
                        task_id,
                        finding_id,
                        decision=decision,
                        note=note,
                    )

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, JinniError):
            raise HTTPException(
                400, "Resolution rejected; check evidence, status and note"
            ) from None
        return checked(result)

    @app.get("/api/tasks/{task_id}/slice")
    def slice_view(task_id: str, locator: str = Query(max_length=512)) -> Response:
        try:
            result = read_locator(db, cas, locator, task_id=task_id)
            # Only sanitized artifacts can be exposed by this workbench.
            aid = result.span.artifact_id
            if aid.startswith("ev_"):
                eligible = read_one(
                    db,
                    "SELECT 1 FROM step_receipts r JOIN artifacts a"
                    " ON r.evidence_artifact_id=a.artifact_id"
                    " WHERE r.task_id=? AND a.task_id=? AND a.sanitized=1"
                    " AND json_extract(r.summary_json,'$.evidence_id')=?",
                    (task_id, task_id, aid),
                )
            else:
                eligible = read_one(
                    db,
                    "SELECT 1 FROM artifacts WHERE task_id=? AND artifact_id=? AND sanitized=1",
                    (task_id, aid),
                )
            if eligible is None:
                raise KeyError("sanitized artifact unavailable")
        except (KeyError, ValueError, JinniError, FileNotFoundError):
            raise HTTPException(404, "Slice unavailable") from None
        payload = result.model_dump(mode="json")
        if result.span.unit == "line":
            padding = min(5, MAX_SPAN_LINES - (result.span.end - result.span.start))
            context_start = max(1, result.span.start - padding)
            context_span = SpanRef(
                artifact_id=result.span.artifact_id,
                part=result.span.part,
                unit="line",
                start=context_start,
                end=min(result.total_units, context_start + MAX_SPAN_LINES, result.span.end + 30),
            )
            context = read_locator(db, cas, context_span.to_locator(), task_id=task_id)
            payload["context"] = context.model_dump(mode="json")
        return checked(payload)

    @app.get("/api/tasks/{task_id}/artifacts/{artifact_id}")
    def artifact_full_view(task_id: str, artifact_id: str) -> Response:
        task_row = read_one(db, "SELECT task_id FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        clean_ref = artifact_id.strip()
        sha_cand = (
            clean_ref.split(":", 1)[1].strip().lower()
            if clean_ref.startswith("sha256:")
            else clean_ref.lower()
        )
        row = read_one(
            db,
            "SELECT artifact_id, sha256, media_type, size_bytes FROM artifacts "
            "WHERE task_id=? AND sanitized=1 AND (artifact_id=? OR sha256=?) "
            "ORDER BY created_at DESC",
            (task_id, clean_ref, sha_cand),
        )
        if row is None or not row["sha256"]:
            raise HTTPException(404, "Sanitized artifact not found")
        try:
            raw_bytes = cas.get(str(row["sha256"]))
        except (FileNotFoundError, KeyError, JinniError, ValueError):
            raise HTTPException(404, "Artifact blob unavailable") from None
        full_text = raw_bytes.decode("utf-8", errors="replace")
        max_chars = 200_000
        truncated = len(full_text) > max_chars
        content = full_text[:max_chars] if truncated else full_text
        return checked(
            {
                "task_id": task_id,
                "artifact_id": str(row["artifact_id"]),
                "sha256": str(row["sha256"]),
                "media_type": str(row["media_type"] or "text/plain"),
                "byte_size": int(row["size_bytes"] or len(raw_bytes)),
                "truncated": truncated,
                "content": content,
            }
        )

    @app.get("/api/eval")
    def eval_latest() -> Response:
        return checked({"report": latest_eval})

    @app.post("/api/eval")
    def evaluate() -> Response:
        nonlocal latest_eval
        with actions:
            report = run_eval(
                golden_dir or RESOURCES / "golden",
                thresholds_path=thresholds_path or RESOURCES / "thresholds.toml",
            )
            latest_eval = report.model_dump(mode="json")
        return checked({"report": latest_eval})

    @app.post("/api/demo")
    def demo() -> Response:
        with actions:
            task_id = seed_demo(root)
        return checked({"task_id": task_id})

    @app.post("/api/range-run")
    async def range_run_route() -> Response:
        from starlette.concurrency import run_in_threadpool

        from jinni.common.config import RuntimeConfig
        from jinni.kernel.range_run import run_range

        def execute() -> dict[str, Any]:
            with actions:
                return run_range(RuntimeConfig(data_dir=root), llm_mode="fake")

        result = await run_in_threadpool(execute)
        return checked(result)

    @app.post("/api/import-har")
    async def upload(request: Request, filename: str = "upload.har") -> Response:
        if not filename.lower().endswith(".har"):
            raise HTTPException(400, "Choose a .har file")
        content = bytearray()
        async for chunk in request.stream():
            content.extend(chunk)
            if len(content) > MAX_UPLOAD:
                raise HTTPException(413, "HAR exceeds 8 MiB limit")
        try:
            raw = json.loads(content)
            if not isinstance(raw, dict):
                raise ValueError("HAR must be an object")
            # A synchronous worker avoids blocking the ASGI event loop during ledger writes.
            from starlette.concurrency import run_in_threadpool

            def ingest() -> str:
                with actions:
                    return import_har(root, raw)

            task_id = await run_in_threadpool(ingest)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid or unusable HAR; raw data was not saved") from None
        return checked({"task_id": task_id})

    @app.get("/api/status")
    def status_info() -> Response:
        if runtime_config is None and vault_paths is None:
            return checked(
                {
                    "mode": "isolated",
                    "llm_mode": "offline",
                    "llm_model": "",
                    "llm_ready": False,
                    "vault_enabled": False,
                    "vault_principals": [],
                }
            )
        llm_mode = runtime_config.llm.mode if runtime_config is not None else "fake"
        llm_model = runtime_config.llm.worker.model if runtime_config is not None else ""
        llm_ready = (
            runtime_config is not None
            and runtime_config.llm.mode == "openai_compatible"
            and bool(runtime_config.llm.worker.api_key)
        )
        principals: list[str] = []
        if vault_paths is not None:
            v_file, k_file = Path(vault_paths[0]), Path(vault_paths[1])
            if v_file.is_file() and k_file.is_file():
                try:
                    principals = list(SessionVault(v_file, k_file).list_principals())
                except JinniError:
                    principals = []
        return checked(
            {
                "mode": "local_live" if llm_ready else "local_offline",
                "llm_mode": llm_mode,
                "llm_model": llm_model,
                "llm_ready": llm_ready,
                "vault_enabled": vault_paths is not None,
                "vault_principals": principals,
            }
        )

    def _ensure_session(
        session_id: str | None = None,
        *,
        task_id: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        sid = str(session_id or "").strip() or active_session_holder[0]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sid):
            raise ValueError("invalid session_id")
        if sid not in chat_sessions:
            now_s = SystemClock().now_ms()
            chat_sessions[sid] = {
                "session_id": sid,
                "title": (str(title or "").strip()[:40] or "新对话"),
                "task_id": task_id,
                "created_at": now_s,
                "updated_at": now_s,
                "turn_count": 0,
                "preview": "",
            }
        active_session_holder[0] = sid
        return chat_sessions[sid]

    def _ordered_sessions() -> list[dict[str, Any]]:
        return sorted(
            (dict(s) for s in chat_sessions.values()),
            key=lambda s: int(s["updated_at"]),
            reverse=True,
        )

    @app.get("/api/chat/sessions")
    def list_chat_sessions() -> Response:
        with actions:
            sessions = _ordered_sessions()
            active_sid = active_session_holder[0]
        return checked({"sessions": sessions, "active_session_id": active_sid})

    @app.post("/api/chat/sessions")
    async def create_chat_session(request: Request) -> Response:
        try:
            raw = await request.body()
            if len(raw) > 8000:
                raise ValueError("session payload too large")
            body = json.loads(raw) if raw.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("session payload must be an object")
            raw_title = str(body.get("title") or "").strip()[:40]
            raw_tid = body.get("task_id")
            tid = (
                str(raw_tid).strip()[:64] if isinstance(raw_tid, str) and raw_tid.strip() else None
            )
            scan(body)
        except CredentialLeakError:
            raise HTTPException(400, "输入包含疑似凭据，已安全拦截") from None
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "无效的会话参数") from None

        sid = f"ses_{uuid.uuid4().hex[:16]}"
        with actions:
            session_obj = _ensure_session(sid, task_id=tid, title=raw_title or "新对话")
            snap = dict(session_obj)
        return checked({"session": snap, "active_session_id": sid})

    @app.delete("/api/chat/sessions/{session_id}")
    def delete_chat_session(session_id: str) -> Response:
        clean_sid = str(session_id or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", clean_sid):
            raise HTTPException(400, "无效的会话编号")
        with actions:
            if clean_sid not in chat_sessions:
                raise HTTPException(404, "对话会话不存在")
            del chat_sessions[clean_sid]
            chat_history[:] = [t for t in chat_history if t.get("session_id") != clean_sid]
            if not chat_sessions:
                now_s = SystemClock().now_ms()
                fresh_sid = f"ses_{uuid.uuid4().hex[:16]}"
                chat_sessions[fresh_sid] = {
                    "session_id": fresh_sid,
                    "title": "新对话",
                    "task_id": None,
                    "created_at": now_s,
                    "updated_at": now_s,
                    "turn_count": 0,
                    "preview": "",
                }
                active_session_holder[0] = fresh_sid
            elif active_session_holder[0] == clean_sid:
                active_session_holder[0] = _ordered_sessions()[0]["session_id"]
            sessions = _ordered_sessions()
            active_sid = active_session_holder[0]
        return checked(
            {"deleted": clean_sid, "sessions": sessions, "active_session_id": active_sid}
        )

    @app.get("/api/chat/history")
    def get_chat_history(task_id: str | None = None, session_id: str | None = None) -> Response:
        clean_sid = str(session_id or "").strip() or None
        if clean_sid:
            with actions:
                mem_turns = [dict(t) for t in chat_history if t.get("session_id") == clean_sid]
            if mem_turns:
                return checked({"session_id": clean_sid, "turns": mem_turns[-30:]})
            if task_id:
                ev_rows = read_all(
                    db,
                    "SELECT payload, ts FROM events WHERE task_id=? AND kind='CHAT_TURN'"
                    " ORDER BY event_id DESC LIMIT 60",
                    (task_id,),
                )
                turns: list[dict[str, Any]] = []
                for r in reversed(ev_rows):
                    try:
                        p = json.loads(str(r["payload"]))
                        if isinstance(p, dict) and p.get("session_id") == clean_sid:
                            turns.append({**p, "ts": r["ts"]})
                    except ValueError:
                        continue
                return checked({"session_id": clean_sid, "turns": turns[-30:]})
            return checked({"session_id": clean_sid, "turns": []})

        if task_id:
            ev_rows = read_all(
                db,
                "SELECT payload, ts FROM events WHERE task_id=? AND kind='CHAT_TURN'"
                " ORDER BY event_id DESC LIMIT 30",
                (task_id,),
            )
            turns = []
            for r in reversed(ev_rows):
                try:
                    p = json.loads(str(r["payload"]))
                    if isinstance(p, dict):
                        turns.append({**p, "ts": r["ts"]})
                except ValueError:
                    continue
            return checked({"turns": turns})
        return checked({"turns": list(chat_history[-30:])})

    @app.post("/api/chat")
    async def post_chat(request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("chat payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("chat payload must be an object")
            message = str(body.get("message") or "").strip()
            if not message or len(message) > 4000:
                raise ValueError("message must be 1..4000 characters")
            raw_tid = body.get("task_id")
            tid = str(raw_tid).strip() if isinstance(raw_tid, str) and raw_tid.strip() else None
            raw_fid = body.get("finding_id")
            fid = str(raw_fid).strip() if isinstance(raw_fid, str) and raw_fid.strip() else None
            raw_sid = body.get("session_id")
            req_sid = str(raw_sid).strip() if isinstance(raw_sid, str) and raw_sid.strip() else None
            scan(message)
        except CredentialLeakError:
            raise HTTPException(
                400, "检测到疑似明文凭据，已安全拦截；请勿在对话中输入 Token 或 Cookie"
            ) from None
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "无效的对话请求") from None

        with actions:
            try:
                sess = _ensure_session(req_sid, task_id=tid)
            except ValueError:
                raise HTTPException(400, "无效的会话编号") from None
            sid = str(sess["session_id"])
            sess_turns = [t for t in chat_history if t.get("session_id") == sid]

        recent_turns: list[dict[str, str]] = []
        for item in sess_turns[-6:]:
            if isinstance(item.get("user_message"), str):
                recent_turns.append({"role": "user", "content": item["user_message"]})
            if isinstance(item.get("reply"), str):
                recent_turns.append({"role": "assistant", "content": item["reply"]})

        def execute() -> dict[str, Any]:
            result = handle_chat_turn(
                db,
                message,
                task_id=tid,
                finding_id=fid,
                history=recent_turns,
                runtime_config=runtime_config,
                canaries=all_canaries(),
                provider_override=chat_provider,
            )
            clock = SystemClock()
            now = clock.now_ms()
            turn_entry = {
                "session_id": sid,
                "task_id": tid,
                "finding_id": fid,
                "user_message": message,
                "reply": result["reply"],
                "suggested_actions": result["suggested_actions"],
                "mode": result["mode"],
                "ts": now,
            }
            with actions:
                chat_history.append(turn_entry)
                if len(chat_history) > 200:
                    del chat_history[: len(chat_history) - 200]
                if sid in chat_sessions:
                    cur_s = chat_sessions[sid]
                    if cur_s.get("title") in ("默认对话", "新对话"):
                        snippet = re.sub(r"\s+", " ", message).strip()[:28]
                        cur_s["title"] = snippet or cur_s["title"]
                    if tid:
                        cur_s["task_id"] = tid
                    cur_s["updated_at"] = now
                    cur_s["turn_count"] = int(cur_s.get("turn_count", 0)) + 1
                    cur_s["preview"] = str(result["reply"]).strip()[:80]
                if tid and read_one(db, "SELECT 1 FROM tasks WHERE task_id=?", (tid,)) is not None:
                    encoded = json.dumps(turn_entry, ensure_ascii=False, sort_keys=True)
                    with Writer(db) as writer:
                        writer.run(
                            lambda conn: conn.execute(
                                "INSERT INTO events(task_id,ts,kind,ref_id,payload)"
                                " VALUES (?,?,?,?,?)",
                                (tid, now, "CHAT_TURN", fid or tid, encoded),
                            ),
                            name="workbench_chat_turn",
                        )
            return {**result, "session_id": sid}

        try:
            res = await run_in_threadpool(execute)
        except CredentialLeakError:
            raise HTTPException(
                400, "检测到疑似明文凭据，已安全拦截；请勿在对话中输入 Token 或 Cookie"
            ) from None
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "对话处理失败，请检查任务上下文") from None
        return checked(res)

    @app.post("/api/tasks/{task_id}/principals")
    async def set_task_principals(task_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        task_row = read_one(db, "SELECT config_json FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("principals payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("principals payload must be an object")
            shared = str(body.get("shared_tenancy") or "UNKNOWN").strip().upper()
            raw_list = body.get("principals")
            if not isinstance(raw_list, list) or not raw_list:
                raise ValueError("principals must be a non-empty list")
            entries: list[PrincipalEntry] = []
            for item in raw_list:
                if not isinstance(item, dict):
                    raise ValueError("principal item must be an object")
                pname = str(item.get("principal") or "").strip().lower()
                if not pname or pname == "anon" or not re.fullmatch(r"[a-z0-9_-]{1,40}", pname):
                    raise ValueError("invalid principal name")
                role = str(item.get("role") or "member").strip()[:40]
                scan(pname)
                scan(role)
                entries.append(
                    PrincipalEntry(principal=pname, role=role, credential_ref=f"vault:{pname}")
                )
            cfg = PrincipalsConfig(shared_tenancy=shared, principals=tuple(entries))  # type: ignore[arg-type]

            def execute() -> dict[str, Any]:
                now = SystemClock().now_ms()
                with actions, Writer(db) as writer:

                    def _txn(conn: Any) -> None:
                        row = conn.execute(
                            "SELECT config_json FROM tasks WHERE task_id=?", (task_id,)
                        ).fetchone()
                        existing = json.loads(str(row[0] or "{}")) if row else {}
                        if not isinstance(existing, dict):
                            existing = {}
                        existing["principals"] = cfg.model_dump(mode="json")
                        conn.execute(
                            "UPDATE tasks SET config_json=?, updated_at=? WHERE task_id=?",
                            (json.dumps(existing, ensure_ascii=False), now, task_id),
                        )

                    writer.run(_txn, name="workbench_principals_set")
                return {
                    "status": "ok",
                    "task_id": task_id,
                    "shared_tenancy": cfg.shared_tenancy,
                    "principals": [p.principal for p in cfg.principals],
                }

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid principals configuration") from None
        return checked(result)

    @app.post("/api/tasks/{task_id}/import-source")
    async def import_source_dir(task_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        task_row = read_one(db, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        scope = ScopeConfig.model_validate_json(str(task_row["scope_json"]))
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("source import payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("source import payload must be an object")
            source_dir = str(body.get("source_dir") or "").strip()
            host = str(body.get("host") or "").strip()
            if not source_dir or not host:
                raise ValueError("source_dir and host are required")
            scan(source_dir)
            scan(host)
            src_path = Path(source_dir)
            if not src_path.is_dir():
                raise ValueError("source_dir does not exist or is not a directory")

            def execute() -> dict[str, Any]:
                hints = extract_source_route_hints(src_path)
                batch = source_hints_to_ekg_batch(hints, host=host, scope=scope)
                clock = SystemClock()
                idgen = UlidIdGen(clock)
                payload = json.dumps(
                    [h.model_dump(mode="json") for h in hints],
                    sort_keys=True,
                    ensure_ascii=False,
                ).encode("utf-8")
                art = Artifact(
                    artifact_id=idgen.new_id("art"),
                    kind=ArtifactKind.SOURCE,
                    trust=Trust.TRUSTED_LOCAL,
                    sha256=cas.put(payload),
                    size_bytes=len(payload),
                    media_type="application/json",
                    parent_id=None,
                    sanitized=True,
                )
                with actions, Writer(db) as writer:
                    aid = register_artifact(writer, clock, task_id=task_id, artifact=art)
                    sid, delta = EkgStore(writer, clock, idgen).ingest(
                        task_id, "SOURCE_AUDIT", batch, source_artifact_id=aid
                    )
                return {
                    "task_id": task_id,
                    "snapshot_id": sid,
                    "routes_extracted": len(hints),
                    "missing_auth_hints": sum(1 for h in hints if h.missing_auth_hint),
                    "delta_empty": delta.is_empty,
                }

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(
                400, "Invalid source directory or host outside task scope"
            ) from None
        return checked(result)

    @app.post("/api/tasks/{task_id}/authorize")
    async def authorize_task(task_id: str, request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        task_row = read_one(db, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        scope = ScopeConfig.model_validate_json(str(task_row["scope_json"]))
        if not scope.allowed_hosts:
            raise HTTPException(400, "Task scope allowed_hosts is empty")
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("authorization payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("authorization payload must be an object")
            program_name = str(body.get("program_name") or "").strip()
            authorized_by = str(body.get("authorized_by") or "").strip()
            valid_days = int(body.get("valid_days", 7))
            max_rps = float(body.get("max_rps", 3.0))
            if not program_name or not authorized_by:
                raise ValueError("program_name and authorized_by are required")
            if not 1 <= valid_days <= 365:
                raise ValueError("valid_days must be in 1..365")
            if not 0.1 <= max_rps <= 5.0:
                raise ValueError("max_rps must be in [0.1, 5.0]")
            scan(program_name)
            scan(authorized_by)

            def execute() -> dict[str, Any]:
                today = dt.datetime.now(dt.UTC).date()
                vf = today.isoformat()
                vu = (today + dt.timedelta(days=valid_days)).isoformat()
                auth_dir = root / "auth"
                auth_dir.mkdir(parents=True, exist_ok=True)
                auth_file = auth_dir / f"{task_id}.toml"
                hosts_toml = ", ".join(json.dumps(h) for h in scope.allowed_hosts)
                auth_file.write_text(
                    f"program_name = {json.dumps(program_name)}\n"
                    f"authorized_by = {json.dumps(authorized_by)}\n"
                    "authorized = true\n"
                    f'valid_from = "{vf}"\n'
                    f'valid_until = "{vu}"\n'
                    f"allowed_hosts = [{hosts_toml}]\n"
                    f"max_rps = {max_rps}\n",
                    encoding="utf-8",
                )
                verified = require_authorized_scope(auth_file, scope)
                now = SystemClock().now_ms()
                ev_payload = json.dumps(
                    {
                        "program_name": verified.program_name,
                        "authorized_by": verified.authorized_by,
                        "valid_until": vu,
                        "max_rps": verified.max_rps,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
                with actions, Writer(db) as writer:
                    writer.run(
                        lambda conn: conn.execute(
                            "INSERT INTO events(task_id,ts,kind,ref_id,payload)"
                            " VALUES (?,?,?,?,?)",
                            (task_id, now, "AUTHORIZATION_CONFIGURED", task_id, ev_payload),
                        ),
                        name="workbench_authorize_task",
                    )
                return {
                    "status": "ok",
                    "task_id": task_id,
                    "auth_path": str(auth_file),
                    "program_name": verified.program_name,
                    "valid_until": vu,
                    "max_rps": verified.max_rps,
                }

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid authorization parameters") from None
        return checked(result)

    @app.post("/api/vault/credentials")
    async def provision_vault_credential(request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        if vault_paths is None:
            raise HTTPException(403, "Vault provisioning disabled in isolated mode")
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("credential payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("credential payload must be an object")
            principal = str(body.get("principal") or "").strip().lower()
            origin = str(body.get("origin") or "").strip()
            header_name = str(body.get("header_name") or "Authorization").strip()
            header_value = str(body.get("header_value") or "")
            if not principal or principal == "anon":
                raise ValueError("principal must be non-empty and cannot be anon")
            if not origin or not header_name or not header_value.strip():
                raise ValueError("origin, header_name and header_value are required")
            if any(ord(c) <= 32 for c in header_name):
                raise ValueError("invalid header_name")

            def execute() -> dict[str, Any]:
                v_file, k_file = Path(vault_paths[0]), Path(vault_paths[1])
                with actions:
                    trimmed = header_value.strip()
                    if len(trimmed) >= 3 and trimmed not in runtime_canaries:
                        runtime_canaries.append(trimmed)
                    vault = SessionVault(vault_path=v_file, key_path=k_file)
                    vault.set_principal(
                        principal,
                        allowed_origins=[origin],
                        headers={header_name: header_value},
                    )
                    principals_list = list(vault.list_principals())
                return {
                    "status": "ok",
                    "principal": principal,
                    "origins": [origin],
                    "header_names": [header_name],
                    "vault_principals": principals_list,
                }

            result = await run_in_threadpool(execute)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid vault credential configuration") from None
        return checked(result)

    @app.get("/api/jobs")
    def list_jobs_route(task_id: str | None = None) -> Response:
        return checked({"jobs": job_manager.list_jobs(task_id=task_id)})

    @app.get("/api/jobs/{job_id}")
    def get_job_route(job_id: str) -> Response:
        job = job_manager.get(job_id)
        if job is None:
            raise HTTPException(404, "Job not found")
        return checked(job)

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel_job_route(job_id: str) -> Response:
        job = job_manager.get(job_id)
        if job is None:
            raise HTTPException(404, "Job not found")
        return checked({"job_id": job_id, "cancelled": job_manager.cancel(job_id)})

    @app.post("/api/jobs/{job_id}/hint")
    async def hint_job_route(job_id: str, request: Request) -> Response:
        job = job_manager.get(job_id)
        if job is None:
            raise HTTPException(404, "Job not found")
        try:
            raw = await request.body()
            if len(raw) > 8000:
                raise ValueError("hint payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("hint payload must be an object")
            hint_text = body.get("hint")
            if not isinstance(hint_text, str) or not hint_text.strip() or len(hint_text) > 500:
                raise ValueError("hint must be a non-empty string (<= 500 chars)")
            accepted = job_manager.push_hint(job_id, hint_text)
        except CredentialLeakError:
            raise HTTPException(400, "Hint blocked by credential check") from None
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        if not accepted:
            return checked({"job_id": job_id, "accepted": False}, 409)
        return checked({"job_id": job_id, "accepted": True})

    @app.post("/api/missions/launch")
    async def launch_mission(request: Request) -> Response:
        from starlette.concurrency import run_in_threadpool

        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("mission payload too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("mission payload must be an object")
            mission_type = str(body.get("mission_type") or "source_audit").strip()
            if mission_type not in (
                "source_audit",
                "webapi_src",
                "greybox_autonomous",
                "free_autonomous",
            ):
                raise ValueError(
                    "mission_type must be source_audit, webapi_src, greybox_autonomous, "
                    "or free_autonomous"
                )
            policy_profile_name = str(body.get("policy_profile") or "sandbox_full").strip().lower()
            get_policy_profile(policy_profile_name)
            task_name = str(body.get("task_name") or "").strip()[:120]
            raw_target = str(body.get("target_host") or "").strip()
            if not task_name:
                raise ValueError("valid task_name and target_host are required")
            norm_scheme, target_host, _ = normalize_target_url(raw_target)
            raw_source = body.get("source_dir")
            source_dir = (
                str(raw_source).strip()[:300]
                if isinstance(raw_source, str) and raw_source.strip()
                else ""
            )
            if source_dir and not Path(source_dir).is_dir():
                raise ValueError("source_dir does not exist or is not a directory")
            vault_prins = configured_vault_principals()
            if "principals" in body and body["principals"] is not None:
                if not isinstance(body["principals"], list):
                    raise ValueError("principals must be a list")
                raw_prins = list(body["principals"])
                if (
                    mission_type in ("webapi_src", "greybox_autonomous", "free_autonomous")
                    and egress_override is None
                    and vault_paths is not None
                    and not vault_prins
                ):
                    raw_prins = []
            elif vault_prins:
                raw_prins = vault_prins
            elif egress_override is not None or mission_type == "source_audit":
                raw_prins = ["user_a", "user_b"]
            else:
                raw_prins = []
            principals_list: list[PrincipalEntry] = []
            for p_raw in raw_prins[:10]:
                pname = str(p_raw).strip().lower()
                if not pname or pname == "anon" or not re.fullmatch(r"[a-z0-9_-]{1,40}", pname):
                    raise ValueError("invalid principal name")
                principals_list.append(
                    PrincipalEntry(principal=pname, role="member", credential_ref=f"vault:{pname}")
                )
            shared = str(body.get("shared_tenancy") or "NO").strip().upper()
            if shared not in ("NO", "UNKNOWN", "YES"):
                raise ValueError("invalid shared_tenancy")
            program_name = str(body.get("program_name") or task_name).strip()[:120]
            authorized_by = str(body.get("authorized_by") or "local-operator").strip()[:120]
            max_rps = float(body.get("max_rps", 3.0))
            if not 0.1 <= max_rps <= 5.0:
                raise ValueError("max_rps must be in [0.1, 5.0]")
            hostname = (
                target_host.rsplit(":", 1)[0]
                if ":" in target_host and not target_host.endswith("]")
                else target_host
            ).strip("[]")
            mission_scheme = str(body.get("scheme") or norm_scheme).strip().lower()
            if mission_scheme not in ("https", "http"):
                raise ValueError("scheme must be https or http")
            focus_hint = str(body.get("focus_hint") or "").strip()[:400]
            auto_recon = bool(body.get("auto_recon", True))
            scan(body)

            allowed_ports: tuple[int, ...] = ()
            if ":" in target_host and not target_host.endswith("]"):
                allowed_ports = (int(target_host.rsplit(":", 1)[1]),)
            scope = ScopeConfig(allowed_hosts=(hostname,), allowed_ports=allowed_ports)
            principals_cfg = PrincipalsConfig(
                shared_tenancy=shared,  # type: ignore[arg-type]
                principals=tuple(principals_list),
            )
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid mission launch parameters") from None

        def setup_and_enqueue() -> dict[str, Any]:
            clock = SystemClock()
            idgen = UlidIdGen(clock)
            tid = idgen.new_id("tsk")
            bid = idgen.new_id("bud")
            now = clock.now_ms()
            limits = BudgetLimits(
                max_steps=300,
                max_prompt_tokens=150_000,
                max_completion_tokens=30_000,
                max_http_requests=200,
            )
            cfg_json = json.dumps(
                {
                    "principals": principals_cfg.model_dump(mode="json"),
                    "focus_hint": focus_hint,
                },
                ensure_ascii=False,
            )
            routes_extracted = 0
            missing_auth_hints = 0
            extracted_hints: list[SourceRouteHint] = []

            with actions, Writer(db) as writer:

                def _create_txn(conn: Any) -> None:
                    conn.execute(
                        "INSERT INTO tasks"
                        "(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                        " VALUES (?,?,?,?,?,?,?)",
                        (tid, task_name, "RUNNING", scope.model_dump_json(), cfg_json, now, now),
                    )
                    budget.create(
                        conn,
                        budget_id=bid,
                        task_id=tid,
                        level=BudgetLevel.TASK,
                        owner_id=tid,
                        limits=limits,
                    )

                writer.run(_create_txn, name="mission_create_task")

                today = dt.datetime.now(dt.UTC).date()
                vu = (today + dt.timedelta(days=7)).isoformat()
                auth_dir = root / "auth"
                auth_dir.mkdir(parents=True, exist_ok=True)
                auth_file = auth_dir / f"{tid}.toml"
                hosts_toml = ", ".join(json.dumps(h) for h in scope.allowed_hosts)
                auth_file.write_text(
                    f"program_name = {json.dumps(program_name)}\n"
                    f"authorized_by = {json.dumps(authorized_by)}\n"
                    "authorized = true\n"
                    f'valid_from = "{today.isoformat()}"\n'
                    f'valid_until = "{vu}"\n'
                    f"allowed_hosts = [{hosts_toml}]\n"
                    f"max_rps = {max_rps}\n",
                    encoding="utf-8",
                )
                require_authorized_scope(auth_file, scope)

                if source_dir:
                    hints = extract_source_route_hints(source_dir)
                    extracted_hints.extend(hints)
                    batch = source_hints_to_ekg_batch(hints, host=target_host, scope=scope)
                    routes_extracted = len(hints)
                    missing_auth_hints = sum(1 for h in hints if h.missing_auth_hint)
                    payload = json.dumps(
                        [h.model_dump(mode="json") for h in hints],
                        sort_keys=True,
                        ensure_ascii=False,
                    ).encode("utf-8")
                    art = Artifact(
                        artifact_id=idgen.new_id("art"),
                        kind=ArtifactKind.SOURCE,
                        trust=Trust.TRUSTED_LOCAL,
                        sha256=cas.put(payload),
                        size_bytes=len(payload),
                        media_type="application/json",
                        parent_id=None,
                        sanitized=True,
                    )
                    aid = register_artifact(writer, clock, task_id=tid, artifact=art)
                    EkgStore(writer, clock, idgen).ingest(
                        tid, "SOURCE_AUDIT", batch, source_artifact_id=aid
                    )

            def _run_mission(handle: JobHandle) -> dict[str, Any]:
                if mission_type == "free_autonomous":
                    handle.update(
                        "free_agent", 15, f"启动模型全主导自主托管 ({policy_profile_name})"
                    )
                    if egress_override is not None:
                        free_rep = run_free_agent(
                            db,
                            cas_dir=root / "blobs",
                            task_id=tid,
                            target_host=target_host,
                            scope=scope,
                            principals=principals_cfg,
                            egress=egress_override,
                            runtime_config=runtime_config,
                            provider_override=audit_provider,
                            policy_profile=policy_profile_name,
                            scheme=mission_scheme,
                            focus_hint=focus_hint,
                            canaries=all_canaries(),
                            on_progress=handle.update,
                            check_cancelled=handle.check_cancelled,
                        )
                    elif runtime_config is not None and bool(runtime_config.gateway_url):
                        from jinni.kernel.runtime import build_runtime

                        with build_runtime(runtime_config) as rt:
                            rt.bind_task(tid)
                            free_rep = run_free_agent(
                                db,
                                cas_dir=root / "blobs",
                                task_id=tid,
                                target_host=target_host,
                                scope=scope,
                                principals=principals_cfg,
                                egress=rt.egress,
                                runtime_config=runtime_config,
                                provider_override=audit_provider,
                                policy_profile=policy_profile_name,
                                scheme=mission_scheme,
                                focus_hint=focus_hint,
                                canaries=all_canaries(),
                                on_progress=handle.update,
                                check_cancelled=handle.check_cancelled,
                                drain_hints=handle.drain_hints,
                            )
                    else:
                        direct_gw = _build_builtin_direct_egress(
                            tid,
                            scheme=mission_scheme,
                            allow_sandbox_writes=(policy_profile_name == "sandbox_full"),
                        )
                        free_rep = run_free_agent(
                            db,
                            cas_dir=root / "blobs",
                            task_id=tid,
                            target_host=target_host,
                            scope=scope,
                            principals=principals_cfg,
                            egress=direct_gw,
                            runtime_config=runtime_config,
                            provider_override=audit_provider,
                            policy_profile=policy_profile_name,
                            scheme=mission_scheme,
                            focus_hint=focus_hint,
                            canaries=all_canaries(),
                            on_progress=handle.update,
                            check_cancelled=handle.check_cancelled,
                            drain_hints=handle.drain_hints,
                        )

                    handle.check_cancelled()
                    next_state = (
                        "PAUSED"
                        if free_rep.get("outcome") == "BLOCKED_NEEDS_INPUT"
                        else "COMPLETED"
                    )
                    ts_end = SystemClock().now_ms()
                    b_stats = free_rep.get("budget") or {}
                    cov_stats = free_rep.get("coverage") or {}
                    summary = {
                        "task_id": tid,
                        "mission_type": mission_type,
                        "policy_profile": policy_profile_name,
                        "outcome": free_rep.get("outcome"),
                        "outcome_source": free_rep.get("outcome_source"),
                        "headline": free_rep.get("headline"),
                        "blocker": free_rep.get("blocker"),
                        "coverage": cov_stats,
                        "budget": b_stats,
                        "endpoints_indexed": max(
                            endpoint_count_for(tid), int(cov_stats.get("unique_endpoints", 0))
                        ),
                        "findings_created": len(free_rep.get("findings") or []),
                        "confirmed_count": len(free_rep.get("findings") or []),
                        "audit_mode": f"free_autonomous_{policy_profile_name}",
                        "fallback_reason": (
                            str((free_rep.get("blocker") or {}).get("code") or "")
                            if free_rep.get("outcome_source") == "harness_forced"
                            else ""
                        ),
                        "agent_turns": int(b_stats.get("turns_used", 0)),
                        "probes_sent": int(b_stats.get("requests_used", 0)),
                        "next_state": next_state,
                    }
                    summary_json = json.dumps(summary, ensure_ascii=False, sort_keys=True)
                    with actions, Writer(db) as writer:

                        def _fin_free(conn: Any) -> None:
                            conn.execute(
                                "UPDATE tasks SET state=?, updated_at=? WHERE task_id=?",
                                (next_state, ts_end, tid),
                            )
                            conn.execute(
                                "INSERT INTO events(task_id,ts,kind,ref_id,payload)"
                                " VALUES (?,?,?,?,?)",
                                (tid, ts_end, "MISSION_TRIAGE_SUMMARY", tid, summary_json),
                            )

                        writer.run(_fin_free, name="mission_finalize_free")
                    handle.update("done", 95, "自主托管诊断与交付已完成")
                    return summary

                handle.update("verify_setup", 20, "校验任务账本、Scope 与授权边界")
                l0 = index_l0.build(db, tid)
                handle.update("triage", 30, f"构建 L0 索引完成（{len(l0.routes)} 个端点）")

                audit_summary: dict[str, Any] = {
                    "files_indexed": 0,
                    "symbols_indexed": 0,
                    "candidates_analyzed": 0,
                    "findings_created": 0,
                    "finding_ids": [],
                    "audit_mode": "none",
                    "agent_turns": 0,
                    "tool_calls": 0,
                }
                if source_dir:
                    audit_summary = run_source_audit_mission(
                        db,
                        task_id=tid,
                        source_dir=source_dir,
                        target_host=target_host,
                        hints=extracted_hints,
                        runtime_config=runtime_config,
                        provider_override=audit_provider,
                        canaries=all_canaries(),
                        on_progress=handle.update,
                        check_cancelled=handle.check_cancelled,
                    )

                eval_passed = None
                if mission_type == "webapi_src":
                    rep = run_eval(
                        golden_dir or RESOURCES / "golden",
                        thresholds_path=thresholds_path or RESOURCES / "thresholds.toml",
                    )
                    eval_passed = rep.thresholds_passed

                has_gw = egress_override is not None or runtime_config is not None
                recon_res: dict[str, int] = {
                    "requests_sent": 0,
                    "endpoints_discovered": 0,
                    "scripts_scanned": 0,
                }
                if (
                    auto_recon
                    and has_gw
                    and mission_type in ("webapi_src", "greybox_autonomous")
                ):
                    handle.update("auto_recon", 45, "启动域内受控只读自动资产发现")
                    recon_res = _execute_site_auto_recon(
                        tid,
                        target_host=target_host,
                        scheme=mission_scheme,
                        scope=scope,
                        principals=principals_cfg,
                        handle=handle,
                    )
                    l0 = index_l0.build(db, tid)

                webapi_res: dict[str, Any] = {}
                run_webapi_chain = mission_type == "greybox_autonomous" or (
                    mission_type == "webapi_src" and has_gw
                )
                if run_webapi_chain:
                    handle.update("webapi_chain", 72, "白到黑融合：启动自主 Web/API 规划与闭环验证")
                    webapi_res = _execute_webapi_autonomous(
                        tid,
                        scheme=mission_scheme,
                        max_turns=16,
                        max_probes=24,
                        can_probe=has_gw,
                        handle=handle,
                        focus_hint=focus_hint,
                    )

                handle.check_cancelled()
                all_fids = list(
                    dict.fromkeys(
                        [
                            *audit_summary["finding_ids"],
                            *(webapi_res.get("finding_ids") or []),
                        ]
                    )
                )
                next_state = (
                    "COMPLETED"
                    if mission_type in ("source_audit", "greybox_autonomous")
                    else "PAUSED"
                )
                ts_end = SystemClock().now_ms()
                summary = {
                    "task_id": tid,
                    "mission_type": mission_type,
                    "endpoints_indexed": endpoint_count_for(tid),
                    "fallback_reason": webapi_res.get("fallback_reason") or audit_summary.get(
                        "fallback_reason", ""
                    ),
                    "recon_endpoints_discovered": recon_res["endpoints_discovered"],
                    "recon_requests_sent": recon_res["requests_sent"],
                    "routes_extracted": routes_extracted,
                    "missing_auth_hints": missing_auth_hints,
                    "files_indexed": audit_summary["files_indexed"],
                    "symbols_indexed": audit_summary["symbols_indexed"],
                    "candidates_analyzed": audit_summary["candidates_analyzed"],
                    "findings_created": len(all_fids)
                    if all_fids
                    else audit_summary["findings_created"],
                    "finding_ids": all_fids,
                    "audit_mode": webapi_res.get("audit_mode") or audit_summary["audit_mode"],
                    "source_audit_mode": audit_summary["audit_mode"],
                    "agent_turns": audit_summary.get("agent_turns", 0)
                    + int(webapi_res.get("agent_turns", 0)),
                    "tool_calls": audit_summary.get("tool_calls", 0)
                    + int(webapi_res.get("tool_calls", 0)),
                    "probes_sent": int(webapi_res.get("probes_sent", 0)),
                    "hypotheses_proposed": int(webapi_res.get("hypotheses_proposed", 0)),
                    "verifications_run": int(webapi_res.get("verifications_run", 0)),
                    "confirmed_count": int(webapi_res.get("confirmed_count", 0)),
                    "eval_passed": eval_passed,
                    "next_state": next_state,
                }
                summary_json = json.dumps(summary, ensure_ascii=False, sort_keys=True)
                with actions, Writer(db) as writer:

                    def _fin(conn: Any) -> None:
                        conn.execute(
                            "UPDATE tasks SET state=?, updated_at=? WHERE task_id=?",
                            (next_state, ts_end, tid),
                        )
                        conn.execute(
                            "INSERT INTO events(task_id,ts,kind,ref_id,payload)"
                            " VALUES (?,?,?,?,?)",
                            (tid, ts_end, "MISSION_TRIAGE_SUMMARY", tid, summary_json),
                        )

                    writer.run(_fin, name="mission_finalize")
                handle.update("done", 95, "托管建项与预扫描已完成")
                return summary

            job = job_manager.submit(tid, f"mission_{mission_type}", _run_mission)
            return {
                "status": "launched",
                "task_id": tid,
                "job": job,
                "routes_extracted": routes_extracted,
                "missing_auth_hints": missing_auth_hints,
            }

        try:
            res = await run_in_threadpool(setup_and_enqueue)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(
                400, "Failed to launch mission; check scope and directory"
            ) from None
        return checked(res)

    def compute_readiness(task_id: str) -> dict[str, Any]:
        task_row = read_one(
            db,
            "SELECT name, state, scope_json, config_json FROM tasks WHERE task_id=?",
            (task_id,),
        )
        if task_row is None:
            raise HTTPException(404, "Task not found")
        scope = ScopeConfig.model_validate_json(str(task_row["scope_json"]))

        auth_file = root / "auth" / f"{task_id}.toml"
        has_auth_file = False
        program_name = ""
        max_rps = 0.0
        if auth_file.is_file():
            try:
                auth_cfg = require_authorized_scope(auth_file, scope)
                has_auth_file = True
                program_name = auth_cfg.program_name
                max_rps = float(auth_cfg.max_rps)
            except (OSError, ValueError, KeyError, TypeError, JinniError):
                has_auth_file = False

        endpoint_count = endpoint_count_for(task_id)
        has_assets = endpoint_count > 0

        principals: list[str] = []
        try:
            parsed_cfg = json.loads(str(task_row["config_json"] or "{}"))
            p_cfg = parsed_cfg.get("principals") if isinstance(parsed_cfg, dict) else None
            if isinstance(p_cfg, dict):
                principals = [
                    str(item.get("principal") or "")
                    for item in (p_cfg.get("principals") or [])
                    if isinstance(item, dict) and item.get("principal")
                ]
        except ValueError:
            principals = []
        has_principals = len(principals) > 0

        vault_principals: list[str] = []
        if vault_paths is not None:
            v_file, k_file = Path(vault_paths[0]), Path(vault_paths[1])
            if v_file.is_file() and k_file.is_file():
                try:
                    vault_principals = list(SessionVault(v_file, k_file).list_principals())
                except JinniError:
                    vault_principals = []
        has_vault_credentials = bool(vault_principals)

        gateway_configured = trial_runner is not None or (
            runtime_config is not None and (bool(runtime_config.gateway_url) or has_auth_file)
        )

        missing_items: list[str] = []
        if not has_auth_file:
            missing_items.append("未生成书面授权凭据档")
        if not has_assets:
            missing_items.append("尚未导入任何端点资产（HAR/OpenAPI/Recon/源码）")
        if not gateway_configured:
            missing_items.append(
                "未配置出站代理 gateway_url 且无有效本地直连授权（请通过 jinni start 启动）"
            )

        warnings: list[str] = []
        if not has_principals:
            warnings.append("未配置多主体角色矩阵（仅适用 anon 未授权探测）")
        if not has_vault_credentials:
            warnings.append("SessionVault 暂无主体凭据（若需越权回放请在向导第 2 步录入）")

        return {
            "task_id": task_id,
            "task_name": str(task_row["name"]),
            "task_state": str(task_row["state"]),
            "ready": has_auth_file and has_assets and gateway_configured,
            "has_auth_file": has_auth_file,
            "program_name": program_name,
            "max_rps": max_rps,
            "endpoint_count": endpoint_count,
            "has_assets": has_assets,
            "principals": principals,
            "has_principals": has_principals,
            "vault_principals": vault_principals,
            "has_vault_credentials": has_vault_credentials,
            "gateway_configured": gateway_configured,
            "missing_items": missing_items,
            "warnings": warnings,
        }

    @app.get("/api/tasks/{task_id}/readiness")
    def task_readiness(task_id: str) -> Response:
        return checked(compute_readiness(task_id))

    @app.post("/api/tasks/{task_id}/run-trial")
    async def run_trial_job_route(task_id: str, request: Request) -> Response:
        readiness = compute_readiness(task_id)
        if not readiness["ready"]:
            raise HTTPException(
                400,
                "任务尚未满足托管试跑条件：" + "；".join(readiness["missing_items"]),
            )
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("run-trial payload too large")
            body = json.loads(raw) if raw.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("run-trial payload must be an object")
            scheme = str(body.get("scheme") or "https").strip().lower()
            if scheme not in ("https", "http"):
                raise ValueError("scheme must be https or http")
            default_mode = (
                "live"
                if (
                    runtime_config is not None
                    and runtime_config.llm.mode == "openai_compatible"
                    and bool(runtime_config.llm.worker.api_key)
                )
                else "fake"
            )
            llm_mode = str(body.get("llm_mode") or default_mode).strip().lower()
            if llm_mode not in ("live", "fake"):
                raise ValueError("llm_mode must be live or fake")
            scan(body)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid run-trial parameters") from None

        auth_file = root / "auth" / f"{task_id}.toml"

        def _run_trial_job(handle: JobHandle) -> dict[str, Any]:
            handle.update("trial_precheck", 20, "校验授权范围、主机基线与出站网关")
            handle.check_cancelled()
            handle.update(
                "trial_execute", 55, f"执行授权 Web/API 托管挖掘（{scheme} / {llm_mode}）"
            )
            if trial_runner is not None:
                trial_res = trial_runner(task_id, auth_file, scheme=scheme, llm_mode=llm_mode)
            else:
                assert runtime_config is not None
                trial_res = run_authorized_trial(
                    runtime_config,
                    task_id,
                    auth_file,
                    thresholds_path=thresholds_path or RESOURCES / "thresholds.toml",
                    llm_mode=llm_mode,
                    scheme=scheme,
                )
            handle.check_cancelled()

            run_part = trial_res.get("run_result")
            raw_fids = (
                run_part.get("finding_ids")
                if isinstance(run_part, dict)
                else trial_res.get("finding_ids")
            )
            finding_ids = [str(f) for f in raw_fids] if isinstance(raw_fids, list) else []
            llm_calls = int(trial_res.get("llm_calls", 0) or 0)
            http_requests = int(trial_res.get("http_requests", 0) or 0)
            trial_status = str(trial_res.get("status") or "completed")

            summary = {
                "task_id": task_id,
                "trial_status": trial_status,
                "findings_created": len(finding_ids),
                "finding_ids": finding_ids,
                "llm_calls": llm_calls,
                "http_requests": http_requests,
                "audit_mode": llm_mode,
            }
            scan(summary)
            ts_end = SystemClock().now_ms()
            encoded = json.dumps(summary, ensure_ascii=False, sort_keys=True)
            with actions, Writer(db) as writer:
                writer.run(
                    lambda conn: conn.execute(
                        "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                        (task_id, ts_end, "TRIAL_JOB_SUMMARY", task_id, encoded),
                    ),
                    name="trial_job_summary",
                )
            handle.update("done", 95, "授权托管试跑完成")
            return summary

        job = job_manager.submit(task_id, "webapi_trial", _run_trial_job)
        return checked(
            {
                "status": "launched",
                "task_id": task_id,
                "job": job,
                "readiness": readiness,
            }
        )

    def _task_focus_hint(task_id: str) -> str:
        row = read_one(db, "SELECT config_json FROM tasks WHERE task_id=?", (task_id,))
        if row is None:
            return ""
        try:
            cfg_obj = json.loads(str(row["config_json"] or "{}"))
            if isinstance(cfg_obj, dict):
                return str(cfg_obj.get("focus_hint") or "").strip()[:400]
        except ValueError:
            return ""
        return ""

    def _build_builtin_direct_egress(
        task_id: str,
        *,
        scheme: str,
        allow_sandbox_writes: bool = False,
    ) -> GatewayEngine | None:
        """未部署独立进程外网关时，构建同 Scope/限速/Vault 守卫的内置直连网关。"""
        task_row = read_one(db, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None or not task_row["scope_json"]:
            return None
        try:
            scope = ScopeConfig.model_validate_json(str(task_row["scope_json"]))
            auth_file = root / "auth" / f"{task_id}.toml"
            auth_cfg = require_authorized_scope(auth_file, scope)
        except (OSError, ValueError, KeyError, TypeError, JinniError):
            return None

        if not scope.allowed_hosts:
            return None
        ports = (
            tuple(scope.allowed_ports)
            if scope.allowed_ports
            else ((443,) if scheme == "https" else (80,))
        )
        gw_scope = GatewayScope(
            allowed_hosts=scope.allowed_hosts,
            excluded_hosts=scope.excluded_hosts,
            allowed_ports=ports,
            require_https=(scheme == "https"),
        )
        vault_obj: SessionVault | None = None
        if vault_paths is not None:
            v_file, k_file = Path(vault_paths[0]), Path(vault_paths[1])
            if v_file.is_file() and k_file.is_file():
                with contextlib.suppress(JinniError, OSError):
                    vault_obj = SessionVault(v_file, k_file)

        return GatewayEngine(
            GatewayConfig(
                scope=gw_scope,
                rate_limit=RateLimitConfig(default_rps=float(auth_cfg.max_rps)),
                allow_private_ips_for_testing=False,
            ),
            cas=cas,
            intent_verifier=LedgerIntentVerifier(db),
            approval_verifier=None if allow_sandbox_writes else LedgerApprovalVerifier(db),
            vault=vault_obj,
        )

    def _execute_site_auto_recon(
        task_id: str,
        *,
        target_host: str,
        scheme: str,
        scope: ScopeConfig,
        principals: PrincipalsConfig,
        handle: JobHandle,
    ) -> dict[str, int]:
        if egress_override is not None:
            return run_site_auto_recon(
                db,
                cas_dir=root / "blobs",
                task_id=task_id,
                target_host=target_host,
                scope=scope,
                principals=principals,
                egress=egress_override,
                scheme=scheme,
                canaries=all_canaries(),
                on_progress=handle.update,
                check_cancelled=handle.check_cancelled,
            )
        if runtime_config is not None and bool(runtime_config.gateway_url):
            from jinni.kernel.runtime import build_runtime

            with build_runtime(runtime_config) as rt:
                rt.bind_task(task_id)
                return run_site_auto_recon(
                    db,
                    cas_dir=root / "blobs",
                    task_id=task_id,
                    target_host=target_host,
                    scope=scope,
                    principals=principals,
                    egress=rt.egress,
                    scheme=scheme,
                    canaries=all_canaries(),
                    on_progress=handle.update,
                    check_cancelled=handle.check_cancelled,
                )
        if runtime_config is not None:
            direct_gw = _build_builtin_direct_egress(task_id, scheme=scheme)
            if direct_gw is not None:
                return run_site_auto_recon(
                    db,
                    cas_dir=root / "blobs",
                    task_id=task_id,
                    target_host=target_host,
                    scope=scope,
                    principals=principals,
                    egress=direct_gw,
                    scheme=scheme,
                    canaries=all_canaries(),
                    on_progress=handle.update,
                    check_cancelled=handle.check_cancelled,
                )
        return {"requests_sent": 0, "endpoints_discovered": 0, "scripts_scanned": 0}

    def _execute_webapi_autonomous(
        task_id: str,
        *,
        scheme: str,
        max_turns: int,
        max_probes: int,
        can_probe: bool,
        handle: JobHandle,
        focus_hint: str = "",
    ) -> dict[str, Any]:
        eff_focus = focus_hint or _task_focus_hint(task_id)
        if egress_override is not None:
            return run_autonomous_webapi_agent(
                db,
                cas_dir=root / "blobs",
                task_id=task_id,
                egress=egress_override,
                runtime_config=runtime_config,
                provider_override=audit_provider,
                scheme=scheme,
                focus_hint=eff_focus,
                canaries=all_canaries(),
                max_turns=max_turns,
                max_probes=max_probes,
                on_progress=handle.update,
                check_cancelled=handle.check_cancelled,
            )
        if can_probe and runtime_config is not None and bool(runtime_config.gateway_url):
            from jinni.kernel.runtime import build_runtime

            with build_runtime(runtime_config) as rt:
                rt.bind_task(task_id)
                return run_autonomous_webapi_agent(
                    db,
                    cas_dir=root / "blobs",
                    task_id=task_id,
                    egress=rt.egress,
                    runtime_config=runtime_config,
                    provider_override=audit_provider,
                    scheme=scheme,
                    focus_hint=eff_focus,
                    canaries=all_canaries(),
                    max_turns=max_turns,
                    max_probes=max_probes,
                    on_progress=handle.update,
                    check_cancelled=handle.check_cancelled,
                )
        if can_probe and runtime_config is not None:
            direct_gw = _build_builtin_direct_egress(task_id, scheme=scheme)
            if direct_gw is not None:
                return run_autonomous_webapi_agent(
                    db,
                    cas_dir=root / "blobs",
                    task_id=task_id,
                    egress=direct_gw,
                    runtime_config=runtime_config,
                    provider_override=audit_provider,
                    scheme=scheme,
                    focus_hint=eff_focus,
                    canaries=all_canaries(),
                    max_turns=max_turns,
                    max_probes=max_probes,
                    on_progress=handle.update,
                    check_cancelled=handle.check_cancelled,
                )
        return run_autonomous_webapi_agent(
            db,
            cas_dir=root / "blobs",
            task_id=task_id,
            egress=None,
            runtime_config=runtime_config,
            provider_override=audit_provider,
            scheme=scheme,
            focus_hint=eff_focus,
            canaries=all_canaries(),
            max_turns=max_turns,
            max_probes=0,
            on_progress=handle.update,
            check_cancelled=handle.check_cancelled,
        )

    @app.post("/api/tasks/{task_id}/run-autonomous")
    async def run_autonomous_job_route(task_id: str, request: Request) -> Response:
        readiness = compute_readiness(task_id)
        if not readiness["has_assets"]:
            raise HTTPException(
                400,
                "任务尚未导入任何端点资产（HAR/OpenAPI/Recon/源码），无法启动自主规划",
            )
        try:
            raw = await request.body()
            if len(raw) > 20000:
                raise ValueError("run-autonomous payload too large")
            body = json.loads(raw) if raw.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("run-autonomous payload must be an object")
            scheme = str(body.get("scheme") or "https").strip().lower()
            if scheme not in ("https", "http"):
                raise ValueError("scheme must be https or http")
            max_turns = int(body.get("max_turns", 16))
            if not 1 <= max_turns <= 30:
                raise ValueError("max_turns must be in 1..30")
            max_probes = int(body.get("max_probes", 24))
            if not 0 <= max_probes <= 40:
                raise ValueError("max_probes must be in 0..40")
            scan(body)
        except (ValueError, KeyError, TypeError, JinniError):
            raise HTTPException(400, "Invalid run-autonomous parameters") from None

        can_probe = egress_override is not None or (
            runtime_config is not None
            and (bool(runtime_config.gateway_url) or bool(readiness["has_auth_file"]))
        )

        def _run_autonomous_job(handle: JobHandle) -> dict[str, Any]:
            handle.update("webapi_init", 15, "装载 EKG 资产图谱、主体角色与自主工具箱")
            handle.check_cancelled()
            res = _execute_webapi_autonomous(
                task_id,
                scheme=scheme,
                max_turns=max_turns,
                max_probes=max_probes,
                can_probe=can_probe,
                handle=handle,
            )

            handle.check_cancelled()
            res["endpoints_indexed"] = endpoint_count_for(task_id)
            scan(res)
            ts_end = SystemClock().now_ms()
            encoded = json.dumps(res, ensure_ascii=False, sort_keys=True)
            with actions, Writer(db) as writer:
                writer.run(
                    lambda conn: conn.execute(
                        "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                        (task_id, ts_end, "AUTONOMOUS_AGENT_SUMMARY", task_id, encoded),
                    ),
                    name="autonomous_agent_summary",
                )
            handle.update("done", 95, "自主 Web/API 规划与取证已完成")
            return res

        job = job_manager.submit(task_id, "webapi_autonomous", _run_autonomous_job)
        return checked({"status": "launched", "task_id": task_id, "job": job})

    @app.get("/api/tasks/{task_id}/agent-trace")
    def get_agent_trace(task_id: str) -> Response:
        task_row = read_one(db, "SELECT 1 FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        ev_rows = read_all(
            db,
            "SELECT event_id, ts, payload FROM events"
            " WHERE task_id=? AND kind='AGENT_STEP' ORDER BY event_id ASC LIMIT 100",
            (task_id,),
        )
        steps: list[dict[str, Any]] = []
        for r in ev_rows:
            try:
                parsed = json.loads(str(r["payload"]))
            except ValueError:
                continue
            if isinstance(parsed, dict):
                steps.append(
                    {
                        "event_id": int(r["event_id"]),
                        "ts": int(r["ts"]),
                        **parsed,
                    }
                )
        return checked({"task_id": task_id, "steps": steps})

    @app.get("/api/tasks/{task_id}/coverage")
    def get_task_coverage(task_id: str) -> Response:
        task_row = read_one(db, "SELECT 1 FROM tasks WHERE task_id=?", (task_id,))
        if task_row is None:
            raise HTTPException(404, "Task not found")
        return checked(query_coverage(db, task_id))

    return app


def create_default_app() -> FastAPI:
    """无参应用工厂，供 uvicorn --reload 热重载模式使用。"""
    from dataclasses import replace

    from jinni.common.config import RuntimeConfig, load_config

    cfg_env = os.environ.get("JINNI_RELOAD_CONFIG", "").strip()
    data_env = os.environ.get("JINNI_RELOAD_DATA_DIR", "").strip()
    cfg = load_config(cfg_env) if cfg_env and Path(cfg_env).is_file() else RuntimeConfig()
    if data_env:
        cfg = replace(cfg, data_dir=Path(data_env))
    data_dir = cfg.data_dir.resolve()
    vault_dir = data_dir.parent / "vault"
    return create_app(
        data_dir,
        runtime_config=cfg,
        vault_paths=(vault_dir / "sessions.json", vault_dir / "key"),
    )
