"""Unit tests for v3.1.0 Slice 1 WebApiToolbox safe headers & run_security_checks tool."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import Outcome
from jinni.contracts.ledger import BudgetLimits
from jinni.contracts.llm import LLMResponse
from jinni.kernel.webapi_agent import WebApiToolbox, run_autonomous_webapi_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.writer import Writer
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig


class _SecAuditEgress:
    """Simulated egress exposing CORS reflection, open redirect, and GraphQL introspection."""

    def __init__(self, cas: Cas) -> None:
        self._cas = cas
        self._idgen = UlidIdGen(SystemClock())
        self.requests: list[ExecuteRequest] = []

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        self.requests.append(req)
        url = str(req.url)
        headers: dict[str, str] = {"content-type": "application/json"}
        code = 404
        body_bytes = b'{"error":"not found"}'

        if "__jinni_baseline_probe_" in url:
            code = 404
        elif "/graphql" in url and req.method == "POST":
            code = 200
            body_bytes = json.dumps(
                {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "Invoice"}]}}}
            ).encode("utf-8")
        elif "next=https" in url:
            code = 302
            headers["location"] = "https://jinni-redirect-check.invalid/"
            body_bytes = b""
        elif req.headers.get("origin"):
            code = 200
            headers["access-control-allow-origin"] = req.headers["origin"]
            headers["access-control-allow-credentials"] = "true"
            body_bytes = b'{"ok": true}'
        elif url.endswith("/openapi.json"):
            code = 200
            body_bytes = json.dumps(
                {"openapi": "3.0.3", "paths": {"/api/orders": {"get": {}}}}
            ).encode("utf-8")

        sha = self._cas.put(body_bytes)
        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=Outcome.OK,
            status_code=code,
            response_headers_sanitized=headers,
            evidence_id=self._idgen.new_id("ev"),
            evidence_sha256=sha,
            elapsed_ms=2,
            attempt=1,
        )


def _seed_task(tmp_path: Path) -> tuple[Path, Path, str, PrincipalsConfig]:
    db = tmp_path / "jinni.db"
    cas_dir = tmp_path / "blobs"
    init_db(db)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    bid = idgen.new_id("bud")
    now = clock.now_ms()
    scope = ScopeConfig(allowed_hosts=("127.0.0.1",), allowed_ports=(8000,))
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="vault:user_a"),
        ),
    )
    with Writer(db) as writer:

        def _tx(conn: Any) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    tid,
                    "sec-checks-test",
                    "RUNNING",
                    scope.model_dump_json(),
                    json.dumps({"principals": principals.model_dump(mode="json")}),
                    now,
                    now,
                ),
            )
            budget.create(
                conn,
                budget_id=bid,
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=BudgetLimits(
                    max_steps=100,
                    max_prompt_tokens=150_000,
                    max_completion_tokens=30_000,
                    max_http_requests=50,
                ),
            )

        writer.run(_tx, name="seed_sec_checks")
    return db, cas_dir, tid, principals


def test_probe_url_enforces_header_whitelist_and_runs_security_checks(tmp_path: Path) -> None:
    db, cas_dir, tid, principals = _seed_task(tmp_path)
    egress = _SecAuditEgress(Cas(cas_dir))
    tb = WebApiToolbox(
        db,
        Cas(cas_dir),
        task_id=tid,
        egress=egress,
        principals=principals,
        scheme="http",
        max_probes=20,
    )

    bad = tb.probe_url(
        path="/",
        headers={"Authorization": "Bearer steal_attempt"},
        principal="anon",
    )
    assert "FORBIDDEN_HEADER" in str(bad.get("error") or "")
    assert len(egress.requests) == 0

    good = tb.probe_url(
        path="/",
        headers={"Origin": "https://cors-probe.invalid"},
        principal="anon",
    )
    assert good["status_code"] == 200
    assert good["headers"].get("access-control-allow-origin") == "https://cors-probe.invalid"

    suite = tb.run_security_checks(checks=["cors", "redirect", "exposure"], target_path="/")
    assert suite["checks_run"] == ["cors", "redirect", "exposure"]
    kinds = {f["check_kind"] for f in suite["findings"]}
    assert {"cors_credentials", "open_redirect", "readonly_exposure"} <= kinds


def test_autonomous_agent_can_invoke_run_security_checks(tmp_path: Path) -> None:
    db, cas_dir, tid, _ = _seed_task(tmp_path)
    egress = _SecAuditEgress(Cas(cas_dir))

    class _SecSuiteProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.saw_findings = 0

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                body: dict[str, Any] = {
                    "thought": "先运行只读安全配置实证套件检查 CORS、重定向与 GraphQL/OpenAPI 暴露",
                    "action": "run_security_checks",
                    "args": {"checks": ["cors", "redirect", "exposure"], "target_path": "/"},
                }
            else:
                obs_txt = str(req.messages[-1]["content"]).split("：\n", 1)[-1]
                obs = json.loads(obs_txt)
                self.saw_findings = int(obs.get("findings_count", 0))
                body = {
                    "thought": "已获取专项实证结果，输出总结",
                    "action": "finish",
                    "summary": f"完成专项实证，命中 {self.saw_findings} 条只读风险。",
                    "next_steps": ["修复 CORS 反射与外部重定向校验"],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=60,
                completion_tokens=25,
                model=req.model,
            )

    prov = _SecSuiteProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        provider_override=prov,
        scheme="http",
    )
    assert res["audit_mode"] == "autonomous_live"
    assert res["agent_turns"] == 2
    assert prov.saw_findings >= 3
