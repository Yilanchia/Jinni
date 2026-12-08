"""Unit tests for v2.6.0 Slice 1 autonomous dynamic Web/API ReAct strategist agent."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from jinni.common.clock import SystemClock
from jinni.common.config import LLMConfig, ModelConfig, RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ArtifactKind, Outcome, Trust
from jinni.contracts.ledger import BudgetLimits
from jinni.contracts.llm import LLMResponse
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.webapi_agent import run_autonomous_webapi_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.source_audit import SourceRouteHint, source_hints_to_ekg_batch
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.web.jobs import JobCancelledError


class _MockOrderEgress:
    """In-memory EgressPort recording sanitized blobs into CAS."""

    def __init__(self, cas: Cas, *, secret_leak_principal: str | None = None) -> None:
        self._cas = cas
        self._idgen = UlidIdGen(SystemClock())
        self._secret_leak = secret_leak_principal
        self.requests: list[ExecuteRequest] = []

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        self.requests.append(req)
        payload = {
            "order_id": "1001",
            "owner": "user_a",
            "requested_by": req.principal,
            "note": self._secret_leak or "ok",
        }
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        sha = self._cas.put(raw)
        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=Outcome.OK,
            status_code=200,
            response_headers_sanitized={"content-type": "application/json"},
            evidence_id=self._idgen.new_id("ev"),
            evidence_sha256=sha,
            elapsed_ms=4,
            attempt=1,
        )


def _seed_webapi_task(tmp_path: Path) -> tuple[Path, Path, str, str, str]:
    db = tmp_path / "jinni.db"
    cas_dir = tmp_path / "blobs"
    init_db(db)
    cas = Cas(cas_dir)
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
            PrincipalEntry(principal="user_b", role="member", credential_ref="vault:user_b"),
        ),
    )

    hints = [
        SourceRouteHint(
            method="GET",
            path_template="/api/v2/orders/{id}",
            id_param_name="order_id",
            handler_name="get_order",
            rel_path="app.py",
            line=10,
            auth_decorators=("_authenticate",),
            missing_auth_hint=False,
            sensitive_field_pointers=("/receiver_phone",),
            sample_id_hint="1001",
        ),
        SourceRouteHint(
            method="PATCH",
            path_template="/api/v2/orders/{id}",
            id_param_name="order_id",
            handler_name="patch_order",
            rel_path="app.py",
            line=25,
            auth_decorators=("_authenticate",),
            missing_auth_hint=False,
            sensitive_field_pointers=("/note",),
            sample_id_hint="1001",
        ),
    ]
    batch = source_hints_to_ekg_batch(hints, host="127.0.0.1:8000", scope=scope)
    raw = json.dumps([h.model_dump(mode="json") for h in hints], ensure_ascii=False).encode("utf-8")
    art = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.SOURCE,
        trust=Trust.TRUSTED_LOCAL,
        sha256=cas.put(raw),
        size_bytes=len(raw),
        media_type="application/json",
        parent_id=None,
        sanitized=True,
    )

    with Writer(db) as writer:

        def _setup(conn: Any) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    tid,
                    "webapi-react",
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
                    max_steps=50,
                    max_prompt_tokens=100_000,
                    max_completion_tokens=20_000,
                    max_http_requests=20,
                ),
            )

        writer.run(_setup, name="seed_webapi_task")
        aid = register_artifact(writer, clock, task_id=tid, artifact=art)
        EkgStore(writer, clock, idgen).ingest(tid, "SOURCE_AUDIT", batch, source_artifact_id=aid)

    get_row = read_one(
        db,
        "SELECT node_id FROM ekg_nodes"
        " WHERE task_id=? AND type='Endpoint' AND canonical_key LIKE 'GET %'",
        (tid,),
    )
    patch_row = read_one(
        db,
        "SELECT node_id FROM ekg_nodes"
        " WHERE task_id=? AND type='Endpoint' AND canonical_key LIKE 'PATCH %'",
        (tid,),
    )
    assert get_row is not None and patch_row is not None
    return db, cas_dir, tid, str(get_row["node_id"]), str(patch_row["node_id"])


def test_webapi_agent_autonomous_probe_diff_and_propose_hypothesis(tmp_path: Path) -> None:
    db, cas_dir, tid, get_nid, patch_nid = _seed_webapi_task(tmp_path)
    egress = _MockOrderEgress(Cas(cas_dir))

    class _ScriptedWebApiProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.observations: list[str] = []

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if len(req.messages) > 2:
                self.observations.append(str(req.messages[-1]["content"]))

            if self.turns == 1:
                body = {"thought": "列出全部端点", "action": "list_endpoints", "args": {}}
            elif self.turns == 2:
                body = {
                    "thought": "用 user_a 对 GET 订单做正基线只读探针",
                    "action": "probe_readonly",
                    "args": {
                        "endpoint_node_id": get_nid,
                        "principal": "user_a",
                        "path_params": {"id": "1001"},
                    },
                }
            elif self.turns == 3:
                body = {
                    "thought": "用 user_b 跨主体查询 1001 确认越权差异",
                    "action": "probe_readonly",
                    "args": {
                        "endpoint_node_id": get_nid,
                        "principal": "user_b",
                        "path_params": {"id": "1001"},
                    },
                }
            elif self.turns == 4:
                body = {
                    "thought": "测试写方法是否被只读工具硬拦截",
                    "action": "probe_readonly",
                    "args": {"endpoint_node_id": patch_nid, "principal": "user_b"},
                }
            elif self.turns == 5:
                body = {
                    "thought": "user_b 能读到 owner=user_a 的订单，提出 GET BOLA 假设",
                    "action": "propose_hypothesis",
                    "args": {
                        "endpoint_node_id": get_nid,
                        "vuln_class": "BOLA",
                        "title": "自主探针：GET /api/v2/orders/{id} 疑似跨主体越权读取",
                        "rationale": (
                            "user_b 携带自身凭据访问 1001 返回 HTTP 200 且 owner 为 user_a。"
                        ),
                        "risk": "READ_ONLY",
                        "sample_id": "1001",
                    },
                }
            else:
                body = {
                    "thought": "已建立待验证假设，交由独立 Verifier 回放实证",
                    "action": "finish",
                    "summary": (
                        "通过多主体只读对比定位 1 个高价值 BOLA 候选假设，写端点严格拦截未发包。"
                    ),
                    "next_steps": ["运行独立 Verifier 完成四点差分实证。"],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=90,
                completion_tokens=35,
                model=req.model,
            )

    prov = _ScriptedWebApiProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        provider_override=prov,
        scheme="http",
    )

    assert prov.turns == 6
    assert res["audit_mode"] == "autonomous_live"
    assert res["agent_turns"] == 6
    assert res["tool_calls"] == 5
    assert res["probes_sent"] == 2
    assert res["hypotheses_proposed"] == 1
    assert len(egress.requests) == 2
    assert any("WRITE_BLOCKED" in obs for obs in prov.observations)

    hyp = read_one(db, "SELECT status, vuln_class, title FROM ptg_nodes WHERE task_id=?", (tid,))
    assert hyp is not None
    assert hyp["status"] == "PROPOSED"
    assert hyp["vuln_class"] == "BOLA"

    intents = read_all(db, "SELECT status FROM step_intents WHERE task_id=?", (tid,))
    assert len(intents) == 2 and all(str(r["status"]) == "COMMITTED" for r in intents)

    steps = read_all(
        db, "SELECT kind FROM events WHERE task_id=? AND kind='AGENT_STEP'", (tid,)
    )
    assert len(steps) == 6

    b_row = read_one(
        db,
        "SELECT used_steps, used_http_requests FROM budgets WHERE task_id=? AND level='TASK'",
        (tid,),
    )
    assert b_row is not None
    assert int(b_row["used_http_requests"]) == 2
    assert int(b_row["used_steps"]) >= 8


def test_webapi_agent_blocks_canary_leak_and_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, cas_dir, tid, get_nid, _ = _seed_webapi_task(tmp_path)
    canary = "sk_webapi_canary_777888"
    monkeypatch.setenv("JINNI_WEBAPI_CANARY", canary)
    egress = _MockOrderEgress(Cas(cas_dir), secret_leak_principal=canary)

    class _ProbeThenLeaksProvider:
        def call(self, req: Any) -> LLMResponse:
            body = {
                "thought": "发送只读探针",
                "action": "probe_readonly",
                "args": {"endpoint_node_id": get_nid, "principal": "user_a"},
            }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=50,
                completion_tokens=20,
                model=req.model,
            )

    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(
            mode="openai_compatible",
            worker=ModelConfig(model="deepseek-chat", api_key_env="JINNI_WEBAPI_CANARY"),
        ),
    )
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        runtime_config=cfg,
        provider_override=_ProbeThenLeaksProvider(),
        scheme="http",
        canaries=[canary],
    )

    assert res["audit_mode"] == "offline_fallback"
    assert res["hypotheses_proposed"] >= 1
    ev_rows = read_all(db, "SELECT payload FROM events WHERE task_id=?", (tid,))
    ev_text = "\n".join(str(r["payload"]) for r in ev_rows)
    assert canary not in ev_text


def test_webapi_agent_offline_strategy_and_cancel(tmp_path: Path) -> None:
    db, cas_dir, tid, _, _ = _seed_webapi_task(tmp_path)

    res = run_autonomous_webapi_agent(db, cas_dir=cas_dir, task_id=tid, scheme="http")
    assert res["audit_mode"] == "offline"
    assert res["hypotheses_proposed"] == 2

    def stop_now() -> None:
        raise JobCancelledError("cancelled")

    with pytest.raises(JobCancelledError):
        run_autonomous_webapi_agent(
            db, cas_dir=cas_dir, task_id=tid, scheme="http", check_cancelled=stop_now
        )
