"""Integration tests for v2.8.0 Slice 1 conversational intake, focus_hint, and auto recon."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import Outcome
from jinni.contracts.llm import LLMResponse
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all
from jinni.web.chat import sanitize_actions
from jinni.web.workbench import create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


def test_chat_accepts_full_url_and_populates_focus_hint(tmp_path: Path) -> None:
    app = create_app(tmp_path)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "帮我测测 https://mysite.example/app 重点看订单与账单越权"},
        )
        assert resp.status_code == 200
        data = resp.json()
        launch_cards = [a for a in data["suggested_actions"] if a["type"] == "launch_mission"]
        assert len(launch_cards) == 1
        params = launch_cards[0]["params"]
        assert params["target_host"] == "mysite.example"
        assert params["scheme"] == "https"
        assert "订单" in params["focus_hint"]

    cleaned = sanitize_actions(
        [
            {
                "type": "launch_mission",
                "label": "一键开测",
                "params": {
                    "mission_type": "webapi_src",
                    "task_name": "my-site",
                    "target_host": "https://portal.example.org:8443/login",
                    "focus_hint": "重点看用户资料越权",
                },
            }
        ]
    )
    assert len(cleaned) == 1
    assert cleaned[0]["params"]["target_host"] == "portal.example.org:8443"
    assert cleaned[0]["params"]["scheme"] == "https"
    assert cleaned[0]["params"]["focus_hint"] == "重点看用户资料越权"


def test_mission_launch_auto_site_recon_discovers_endpoints_and_passes_focus_hint(
    tmp_path: Path,
) -> None:
    cas = Cas(tmp_path / "blobs")
    idgen = UlidIdGen(SystemClock())

    openapi_doc = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "MySite", "version": "1.0"},
            "paths": {
                "/api/v2/billing/{id}": {
                    "get": {"summary": "get invoice", "responses": {"200": {"description": "ok"}}}
                }
            },
        }
    ).encode("utf-8")
    html_home = b'<html><head><script src="/static/main.js"></script></head><body>ok</body></html>'
    js_bundle = b"fetch('/api/v2/orders/1001'); fetch('/api/v2/profile');"
    robots_txt = b"User-agent: *\nDisallow: /internal/metrics\n"

    class _ReconEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            url = str(req.url)
            if url.endswith("/openapi.json"):
                code, body = 200, openapi_doc
            elif url.endswith("/robots.txt"):
                code, body = 200, robots_txt
            elif url.endswith("/static/main.js"):
                code, body = 200, js_bundle
            elif url.endswith("/"):
                code, body = 200, html_home
            elif "/api/v2/billing/1001" in url:
                code, body = 200, b'{"id":"1001","owner":"user_a","tax_id":"TAX-88"}'
            else:
                code, body = 404, b'{"error":"not found"}'
            sha = cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=code,
                response_headers_sanitized={"content-type": "application/json"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _FocusCheckingProvider:
        def __init__(self) -> None:
            self.saw_focus = False
            self.saw_recon_billing = False
            self.saw_js_orders = False

        def call(self, req: Any) -> LLMResponse:
            ov = json.loads(str(req.messages[1]["content"]).split("\n", 1)[-1])
            if "重点测账单" in str(ov.get("focus_hint") or ""):
                self.saw_focus = True
            eps = ov["endpoints_preview"]["endpoints"]
            keys = {str(ep["canonical_key"]) for ep in eps}
            self.saw_recon_billing = any("/api/v2/billing/{id}" in k for k in keys)
            self.saw_js_orders = any("/api/v2/orders/{id}" in k for k in keys)
            return LLMResponse(
                content=json.dumps(
                    {
                        "thought": "已收齐自动侦察资产与用户重点关注线索。",
                        "action": "finish",
                        "summary": "auto recon 与 focus_hint 验证完成。",
                        "next_steps": [],
                    },
                    ensure_ascii=False,
                ),
                prompt_tokens=60,
                completion_tokens=20,
                model=req.model,
            )

    prov = _FocusCheckingProvider()
    app = create_app(tmp_path, audit_provider=prov, egress_override=_ReconEgress())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        launch_resp = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "webapi_src",
                "task_name": "mysite-auto-recon",
                "target_host": "http://127.0.0.1:8000/home",
                "focus_hint": "重点测账单与订单接口",
            },
        )
        assert launch_resp.status_code == 200
        launched = launch_resp.json()
        tid = launched["task_id"]
        job_id = launched["job"]["job_id"]

        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)

        assert final_job is not None and final_job["status"] == "COMPLETED"
        r = final_job["result"]
        assert r["recon_endpoints_discovered"] >= 3
        assert prov.saw_focus is True
        assert prov.saw_recon_billing is True
        assert prov.saw_js_orders is True

        ekg_rows = read_all(
            tmp_path / "jinni.db",
            "SELECT canonical_key FROM ekg_nodes WHERE task_id=? AND type='Endpoint'",
            (tid,),
        )
        ekg_keys = {str(row["canonical_key"]) for row in ekg_rows}
        assert "GET 127.0.0.1:8000 /api/v2/billing/{id}" in ekg_keys
        assert "GET 127.0.0.1 /api/v2/orders/{id}" in ekg_keys
        assert "GET 127.0.0.1:8000 /internal/metrics" in ekg_keys
