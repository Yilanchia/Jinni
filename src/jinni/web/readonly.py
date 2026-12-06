"""Optional GET-only ledger and same-source L2 views."""

from __future__ import annotations

import json
from collections.abc import Iterable
from html import escape
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from jinni.common.errors import JinniError
from jinni.contracts.finding import FindingRecord
from jinni.ledger.cas import DEFAULT_MAX_SIZE, Cas
from jinni.ledger.reader import read_one, read_page
from jinni.materials.read_l2 import read_locator
from jinni.report.render import CredentialLeakError, assert_no_credentials, render_json


class _ReadOnlyCas(Cas):
    def __init__(self, root: Path | str) -> None:
        # Reuse verified CAS reads without creating directories when serving reports.
        self.root = Path(root)
        self.max_size = DEFAULT_MAX_SIZE
        self._objects = self.root / "objects"
        self._tmp = self.root / "tmp"


def create_app(
    db_path: Path | str, blob_dir: Path | str, *, canaries: Iterable[str] = ()
) -> FastAPI:
    """No startup migrations or writer; every SQLite read uses ledger.reader."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    secrets = tuple(canaries)
    cas = _ReadOnlyCas(blob_dir)

    def safe(text: str) -> str:
        try:
            assert_no_credentials(text, canaries=secrets)
        except CredentialLeakError:
            raise HTTPException(500, "Output blocked by credential check") from None
        return escape(text, quote=True)

    def scan_values(value: object) -> None:
        """Scan decoded strings so JSON escaping cannot hide a configured canary."""
        if isinstance(value, str):
            safe(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                scan_values(key)
                scan_values(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                scan_values(item)

    def page(body: str) -> HTMLResponse:
        return HTMLResponse(
            "<!doctype html><html><body>" + body + "</body></html>",
            headers={
                "Content-Security-Policy": "default-src 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )

    def require_task(task_id: str) -> None:
        if read_one(db_path, "SELECT 1 FROM tasks WHERE task_id=?", (task_id,)) is None:
            raise HTTPException(404, "Task not found")

    @app.get("/tasks", response_class=HTMLResponse)
    def tasks(limit: int = Query(100, ge=1, le=100), offset: int = Query(0, ge=0)) -> HTMLResponse:
        rows = read_page(
            db_path,
            "SELECT task_id,name,state FROM tasks ORDER BY task_id",
            limit=limit,
            offset=offset,
        )
        scan_values([dict(r) for r in rows])
        return page(
            "<h1>Tasks</h1><pre>"
            + safe(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
            + "</pre>"
        )

    @app.get("/tasks/{task_id}/findings", response_class=HTMLResponse)
    def findings(
        task_id: str, limit: int = Query(100, ge=1, le=100), offset: int = Query(0, ge=0)
    ) -> HTMLResponse:
        require_task(task_id)
        rows = read_page(
            db_path,
            "SELECT record_json FROM findings WHERE task_id=? ORDER BY created_at,finding_id",
            (task_id,),
            limit=limit,
            offset=offset,
        )
        try:
            records = [FindingRecord.model_validate_json(str(r[0])) for r in rows]
            scan_values([r.model_dump() for r in records])
            payload = render_json(records, canaries=secrets)
        except (ValueError, CredentialLeakError):
            raise HTTPException(500, "Finding output validation failed") from None
        links = []
        for record in records:
            for evidence in record.evidence_chain:
                url = f"/tasks/{task_id}/slice?" + urlencode({"locator": evidence.artifact_locator})
                links.append(
                    '<li><a href="'
                    + safe(url)
                    + '">'
                    + safe(evidence.artifact_locator)
                    + "</a></li>"
                )
        return page(
            "<h1>Findings</h1><pre>" + safe(payload) + "</pre><ul>" + "".join(links) + "</ul>"
        )

    @app.get("/tasks/{task_id}/slice", response_class=HTMLResponse)
    def slice_view(task_id: str, locator: str) -> HTMLResponse:
        require_task(task_id)
        try:
            result = read_locator(db_path, cas, locator, task_id=task_id)
        except (KeyError, ValueError, JinniError):
            raise HTTPException(404, "Slice unavailable") from None
        # Inspect both raw text and metadata before HTML escaping.
        scan_values(result.model_dump())
        return page(
            "<h1>L2 provenance</h1><pre>" + safe(result.model_dump_json(indent=2)) + "</pre>"
        )

    return app
