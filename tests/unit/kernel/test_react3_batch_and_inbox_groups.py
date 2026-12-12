"""Unit tests for v3.0.0 Slice 1 ReAct 3.0 batch actions & per-task inbox grouping."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ArtifactKind, FindingStatus, Outcome, ReasonCode, Trust, VulnClass
from jinni.contracts.finding import CostMetrics, FindingRecord
from jinni.contracts.llm import LLMResponse
from jinni.graph.ekg import EkgStore
from jinni.graph.ptg import create_hypothesis
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.webapi_agent import run_autonomous_webapi_agent
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.source_audit import SourceRouteHint, source_hints_to_ekg_batch
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.web.workbench import create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


def test_webapi_agent_batch_actions_security_headers_and_inline_hints(tmp_path: Path) -> None:
    db = tmp_path / "jinni.db"
    cas_dir = tmp_path / "blobs"
    init_db(db)
    cas = Cas(cas_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    now = clock.now_ms()
    scope = ScopeConfig(allowed_hosts=("127.0.0.1",), allowed_ports=(8000,))
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="vault:user_a"),
            PrincipalEntry(principal="user_b", role="member", credential_ref="vault:user_b"),
        ),
    )

    with Writer(db) as writer:
        writer.run(
            lambda conn: conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    tid,
                    "react3-batch",
                    "RUNNING",
                    scope.model_dump_json(),
                    json.dumps({"principals": principals.model_dump(mode="json")}),
                    now,
                    now,
                ),
            )
        )

    class _BatchHintEgress:
        def __init__(self) -> None:
            self.requests: list[ExecuteRequest] = []

        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            self.requests.append(req)
            url = str(req.url)
            if "/api/v2/portal" in url:
                payload: dict[str, Any] = {
                    "version": "2.0",
                    "next": "/api/v2/admin/billing/3001",
                    "health": "/public/health",
                }
            elif "/api/v2/admin/billing/3001" in url:
                payload = {"invoice_id": "3001", "owner": "user_a", "tax_id": "TAX-331"}
            else:
                payload = {"ok": True}
            sha = cas.put(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=200,
                response_headers_sanitized={
                    "content-type": "application/json",
                    "access-control-allow-origin": "*",
                    "server": "uvicorn-test",
                    "set-cookie": "should_never_pass_filter",
                },
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _BatchProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.saw_cors_header = False
            self.saw_discovered_hint = False
            self.last_max_tokens = 0

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            self.last_max_tokens = int(getattr(req, "max_tokens", 0) or 0)
            if self.turns == 1:
                body: dict[str, Any] = {
                    "thought": "首轮并发查看主体列表并探索 /api/v2/portal 关联线索",
                    "actions": [
                        {"action": "list_principals", "args": {}},
                        {
                            "action": "probe_url",
                            "args": {"path": "/api/v2/portal", "principal": "user_b"},
                        },
                    ],
                }
            elif self.turns == 2:
                obs_txt = str(req.messages[-1]["content"]).split("：\n", 1)[-1]
                batch_obs = json.loads(obs_txt)
                probe_obs = batch_obs[1]["result"]
                if probe_obs["headers"].get("access-control-allow-origin") == "*":
                    self.saw_cors_header = True
                if "set-cookie" in probe_obs["headers"]:
                    raise AssertionError("set-cookie must not pass safe headers filter")
                if "/api/v2/admin/billing/3001" in probe_obs.get("discovered_hints", []):
                    self.saw_discovered_hint = True
                body = {
                    "thought": "沿 discovered_hints 探测 /api/v2/admin/billing/3001",
                    "action": "probe_url",
                    "args": {"path": "/api/v2/admin/billing/3001", "principal": "user_b"},
                }
            else:
                obs_txt = str(req.messages[-1]["content"]).split("：\n", 1)[-1]
                probe_obs = json.loads(obs_txt)
                nid = str(probe_obs["discovered_endpoint_node_id"])
                body = {
                    "thought": "同轮提案假设并收敛结束",
                    "actions": [
                        {
                            "action": "propose_hypothesis",
                            "args": {
                                "endpoint_node_id": nid,
                                "vuln_class": "BOLA",
                                "title": "[BOLA] 账单接口越权",
                                "rationale": "batch probe_url 命中敏感字段 tax_id",
                                "risk": "READ_ONLY",
                                "sample_id": "3001",
                                "sensitive_fields": ["/tax_id"],
                            },
                        },
                        {
                            "action": "finish",
                            "summary": "ReAct 3.0 批量多步探测与提案完成。",
                            "next_steps": ["运行差分实证"],
                        },
                    ],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=80,
                completion_tokens=40,
                model=req.model,
            )

    egress = _BatchHintEgress()
    prov = _BatchProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        provider_override=prov,
        scheme="http",
    )

    assert res["audit_mode"] == "autonomous_live"
    assert res["agent_turns"] == 3
    assert res["tool_calls"] == 4
    assert res["hypotheses_proposed"] == 1
    assert prov.last_max_tokens >= 2400
    assert prov.saw_cors_header is True
    assert prov.saw_discovered_hint is True

    steps = read_all(db, "SELECT kind FROM events WHERE task_id=? AND kind='AGENT_STEP'", (tid,))
    assert len(steps) == 5


def test_inbox_and_findings_group_and_filter_by_task(tmp_path: Path) -> None:
    app = create_app(tmp_path)
    db = tmp_path / "jinni.db"
    clock = SystemClock()
    idgen = UlidIdGen(clock)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        t1 = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "site-alpha", "allowed_hosts": ["alpha.example.com"]},
        ).json()["task_id"]
        t2 = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "site-beta", "allowed_hosts": ["beta.example.com"]},
        ).json()["task_id"]

        cas = Cas(tmp_path / "blobs")
        with Writer(db) as writer:
            for tid_val, host_val in ((t1, "alpha.example.com"), (t2, "beta.example.com")):
                batch = source_hints_to_ekg_batch(
                    [
                        SourceRouteHint(
                            method="GET",
                            path_template="/api/test",
                            id_param_name=None,
                            handler_name="test_ep",
                            rel_path="app.py",
                            line=1,
                        )
                    ],
                    host=host_val,
                    scope=ScopeConfig(allowed_hosts=(host_val,)),
                )
                art_id = register_artifact(
                    writer,
                    clock,
                    task_id=tid_val,
                    artifact=Artifact(
                        artifact_id=idgen.new_id("art"),
                        kind=ArtifactKind.SOURCE,
                        trust=Trust.TRUSTED_LOCAL,
                        sha256=cas.put(b"[]"),
                        size_bytes=2,
                        media_type="application/json",
                        parent_id=None,
                        sanitized=True,
                    ),
                )
                EkgStore(writer, clock, idgen).ingest(
                    tid_val, "SOURCE_AUDIT", batch, source_artifact_id=art_id
                )

            def _seed_findings(conn: Any) -> None:
                now = clock.now_ms()
                for tid_val, host_val, status_val, title_val, reason_val in (
                    (
                        t1,
                        "alpha.example.com",
                        FindingStatus.NEEDS_HUMAN_INPUT,
                        "Alpha 需要补充登录态",
                        ReasonCode.SESSION_EXPIRED,
                    ),
                    (
                        t2,
                        "beta.example.com",
                        FindingStatus.INDETERMINATE,
                        "Beta 写操作待审批",
                        ReasonCode.WRITE_INTENT_UNKNOWN,
                    ),
                ):
                    ep_row = read_one(
                        db,
                        "SELECT node_id FROM ekg_nodes WHERE task_id=? AND type='Endpoint' LIMIT 1",
                        (tid_val,),
                    )
                    assert ep_row is not None
                    ep_nid = str(ep_row["node_id"])
                    hid = idgen.new_id("hyp")
                    fid = idgen.new_id("fnd")
                    create_hypothesis(
                        conn,
                        hypothesis_id=hid,
                        task_id=tid_val,
                        vuln_class=VulnClass.BOLA,
                        target_endpoint_node=ep_nid,
                        title=title_val,
                        detail={"endpoint_key": f"GET {host_val} /api/test"},
                        created_at=now,
                    )
                    rec = FindingRecord(
                        finding_id=fid,
                        status=status_val,
                        title=title_val,
                        vuln_class=VulnClass.BOLA,
                        target=f"GET {host_val} /api/test",
                        evidence_chain=(),
                        reason_codes=(
                            (reason_val,)
                            if status_val is FindingStatus.NEEDS_HUMAN_INPUT
                            else (ReasonCode.MISSING_REPLAY,)
                        ),
                        reasoning_summary="待按任务核查",
                        questions_for_human=(
                            ("请补充新登录态凭据",)
                            if status_val is FindingStatus.NEEDS_HUMAN_INPUT
                            else ()
                        ),
                        cost_metrics=CostMetrics(),
                    )
                    conn.execute(
                        "INSERT INTO findings"
                        "(finding_id,task_id,hypothesis_id,status,record_json,created_at)"
                        " VALUES (?,?,?,?,?,?)",
                        (fid, tid_val, hid, status_val.value, rec.model_dump_json(), now),
                    )

            writer.run(_seed_findings, name="seed_multi_task_inbox")

        inbox_only = client.get("/api/inbox").json()
        assert len(inbox_only["findings"]) == 1
        assert len(inbox_only["task_groups"]) == 1
        assert inbox_only["task_groups"][0]["task_id"] == t1

        review_all = client.get("/api/review/by-task").json()
        assert len(review_all["findings"]) == 1
        assert len(review_all["indeterminate_findings"]) == 1
        groups = {g["task_id"]: g for g in review_all["task_groups"]}
        assert set(groups) == {t1, t2}
        assert groups[t1]["task_name"] == "site-alpha"
        assert groups[t1]["target_hosts"] == ["alpha.example.com"]
        assert len(groups[t1]["findings"]) == 1
        assert groups[t2]["task_name"] == "site-beta"
        assert len(groups[t2]["indeterminate_findings"]) == 1

        alpha_res = client.get(f"/api/findings?task_id={t1}").json()
        assert len(alpha_res["findings"]) == 1
        assert alpha_res["task_names"][t1] == "site-alpha"

        beta_review = client.get(f"/api/review/by-task?task_id={t2}").json()
        assert len(beta_review["task_groups"]) == 1
        assert beta_review["task_groups"][0]["task_id"] == t2
        assert read_one(db, "SELECT 1 FROM tasks WHERE task_id=?", (t2,)) is not None
