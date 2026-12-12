"""Unit tests for v3.1.0 Slice 3 modern SPA async chunk JS discovery and manifest extraction."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import Outcome
from jinni.contracts.ledger import BudgetLimits
from jinni.kernel.webapi_agent import run_site_auto_recon
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.site_recon import (
    extract_from_html,
    extract_js_chunk_refs,
    extract_manifest_js_paths,
)


def test_extract_from_html_includes_modulepreload_and_preload_scripts() -> None:
    scope = ScopeConfig(allowed_hosts=("spa.example",), allowed_ports=(443,))
    html = """
    <html>
      <head>
        <link rel="modulepreload" href="/assets/vendor-1122.js" />
        <link href="/assets/runtime-3344.mjs" rel="preload" as="script" />
        <link rel="modulepreload" href="https://cdn.other.example/evil.js" />
        <link rel="preload" as="style" href="/assets/main.css" />
        <script type="module" src="/assets/index-0001.js"></script>
      </head>
      <body><div id="root"></div></body>
    </html>
    """
    scripts, links = extract_from_html(html, origin="https://spa.example", scope=scope)
    assert scripts == [
        "/assets/index-0001.js",
        "/assets/vendor-1122.js",
        "/assets/runtime-3344.mjs",
    ]
    assert links == []


def test_extract_manifest_js_paths_handles_vite_and_cra_manifests() -> None:
    scope = ScopeConfig(allowed_hosts=("spa.example",), allowed_ports=(443,))
    vite_manifest = json.dumps(
        {
            "src/main.tsx": {
                "file": "assets/main-a1b2.js",
                "isEntry": True,
                "dynamicImports": ["src/pages/Billing.tsx"],
            },
            "src/pages/Billing.tsx": {
                "file": "assets/Billing-c3d4.js",
                "imports": ["_shared-x9y8.js"],
            },
            "_shared-x9y8.js": {
                "file": "assets/shared-x9y8.js",
            },
            "external": "https://cdn.outside.example/leak.js",
        }
    )
    vite_paths = extract_manifest_js_paths(
        vite_manifest, origin="https://spa.example", scope=scope
    )
    assert "/assets/main-a1b2.js" in vite_paths
    assert "/assets/Billing-c3d4.js" in vite_paths
    assert "/assets/shared-x9y8.js" in vite_paths
    assert all("outside" not in p for p in vite_paths)

    cra_manifest = json.dumps(
        {
            "files": {
                "main.js": "/static/js/main.ab12.js",
                "main.css": "/static/css/main.cd34.css",
                "admin.js": "/static/js/admin.ef56.js",
            },
            "entrypoints": ["static/js/main.ab12.js", "static/css/main.cd34.css"],
        }
    )
    cra_paths = extract_manifest_js_paths(cra_manifest, origin="https://spa.example", scope=scope)
    assert cra_paths == ["/static/js/main.ab12.js", "/static/js/admin.ef56.js"]
    assert extract_manifest_js_paths("not-json", origin="https://spa.example", scope=scope) == []


def test_extract_js_chunk_refs_resolves_relative_and_filters_unsafe() -> None:
    scope = ScopeConfig(allowed_hosts=("spa.example",), allowed_ports=(443,))
    bundle = """
    const loadBilling = () => import("./chunks/billing-7f8a.js");
    const s1 = "/static/js/orders.chunk.mjs";
    const s2 = "assets/reports-9b10.js";
    const selfRef = "/assets/index-0001.js";
    const evil = "https://attacker.invalid/pwn.js";
    const vendor = "/node_modules/lodash/index.js";
    const tiny = "a.js";
    const tmpl = `./chunks/${name}.js`;
    """
    chunks = extract_js_chunk_refs(
        bundle,
        origin="https://spa.example",
        scope=scope,
        base_script_path="/assets/index-0001.js",
    )
    assert chunks == [
        "/assets/chunks/billing-7f8a.js",
        "/static/js/orders.chunk.mjs",
        "/assets/reports-9b10.js",
    ]


def test_run_site_auto_recon_follows_manifest_and_async_chunks(tmp_path: Path) -> None:
    db = tmp_path / "jinni.db"
    cas_dir = tmp_path / "blobs"
    init_db(db)
    cas = Cas(cas_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    scope = ScopeConfig(allowed_hosts=("spa.example",), allowed_ports=(443,))
    principals = PrincipalsConfig(principals=())
    tid = idgen.new_id("tsk")
    now = clock.now_ms()

    with Writer(db) as writer:

        def _create(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,'RUNNING',?,?,?)",
                (tid, "spa-test", json.dumps(scope.model_dump()), now, now),
            )
            budget.create(
                conn,
                budget_id=idgen.new_id("bud"),
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=BudgetLimits(
                    max_steps=100,
                    max_prompt_tokens=50000,
                    max_completion_tokens=10000,
                    max_http_requests=100,
                ),
            )

        writer.run(_create)

    html = b'<html><head><script type="module" src="/assets/index.js"></script></head></html>'
    entry_js = (
        b'import("./chunks/billing-22.js"); '
        b'fetch("/api/v1/profile");'
    )
    chunk_billing = b'axios.get("/api/v2/invoices/505/detail");'
    manifest_json = json.dumps(
        {"admin": {"file": "assets/chunks/admin-99.js"}}
    ).encode("utf-8")
    chunk_admin = b'fetch("/api/v2/admin/audit-logs");'

    routes: dict[str, tuple[int, bytes]] = {
        "/": (200, html),
        "/assets/index.js": (200, entry_js),
        "/assets/chunks/billing-22.js": (200, chunk_billing),
        "/manifest.json": (200, manifest_json),
        "/assets/chunks/admin-99.js": (200, chunk_admin),
    }

    class _MockSpaEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            path = "/" + str(req.url).split("://", 1)[1].split("/", 1)[1]
            code, body = routes.get(path, (404, b"not found"))
            sha = cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=code,
                response_headers_sanitized={"content-type": "application/javascript"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    summary = run_site_auto_recon(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        target_host="spa.example",
        scope=scope,
        principals=principals,
        egress=_MockSpaEgress(),
        scheme="https",
    )
    assert summary["scripts_scanned"] == 1
    assert summary["chunks_scanned"] == 2
    assert summary["endpoints_discovered"] >= 3

    ekg_keys = {
        r[0]
        for r in read_all(
            db, "SELECT canonical_key FROM ekg_nodes WHERE task_id=? AND type='Endpoint'", (tid,)
        )
    }
    assert any("/api/v1/profile" in k for k in ekg_keys)
    assert any("/api/v2/invoices/{id}/detail" in k for k in ekg_keys)
    assert any("/api/v2/admin/audit-logs" in k for k in ekg_keys)
