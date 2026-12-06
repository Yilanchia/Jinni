"""Loopback-only native workbench; writes use the existing offline pipeline."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from jinni.common.clock import SystemClock
from jinni.common.errors import JinniError
from jinni.contracts.artifact import MAX_SPAN_LINES, SpanRef
from jinni.contracts.finding import FindingRecord
from jinni.eval.harness import run_eval
from jinni.kernel.resolution import UNRESOLVED_INTENT, resolve_finding
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.materials.read_l2 import read_locator
from jinni.report.render import CredentialLeakError, assert_no_credentials
from jinni.web.demo import import_har, seed_demo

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
) -> FastAPI:
    root = Path(data_dir)
    db = root / "jinni.db"
    init_db(db)
    cas = Cas(root / "blobs")
    secrets = tuple(canaries)
    actions = threading.Lock()
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    latest_eval: dict[str, Any] | None = None

    def scan(value: Any) -> None:
        if isinstance(value, str):
            assert_no_credentials(value, canaries=secrets)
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
            response = checked({"detail": "Same-origin action header required"}, 403)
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

    def findings_data() -> list[dict[str, Any]]:
        result = []
        query = "SELECT task_id,record_json FROM findings ORDER BY created_at DESC"
        for row in read_all(db, query):
            record = FindingRecord.model_validate_json(row["record_json"])
            result.append({**record.model_dump(mode="json"), "task_id": row["task_id"]})
        return result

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

    @app.get("/api/findings")
    def findings(status: str | None = None) -> Response:
        records = findings_data()
        return checked({"findings": [r for r in records if not status or r["status"] == status]})

    @app.get("/api/inbox")
    def inbox() -> Response:
        return checked(
            {
                "findings": [
                    r for r in findings_data() if r["status"] in ("NEEDS_HUMAN_INPUT", "UNKNOWN")
                ],
                "unknown_hypotheses": rows(
                    "SELECT task_id,node_id,title,detail_json FROM ptg_nodes"
                    " WHERE type='Hypothesis' AND status='UNKNOWN'"
                ),
                "unknown_intents": rows(
                    "SELECT task_id,intent_id,hypothesis_id,status FROM step_intents"
                    " WHERE " + UNRESOLVED_INTENT
                ),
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
                        reason=body.get("reason"),
                        approved_by=body.get("approved_by"),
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

    return app
