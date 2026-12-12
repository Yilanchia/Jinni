"""End-to-end tests for v3.1.0 Slice 2 Harvest-then-Diff multi-principal BOLA confirmation."""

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
from jinni.kernel.webapi_agent import run_autonomous_webapi_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_one
from jinni.ledger.writer import Writer
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig


class _HarvestOrderEgress:
    """List endpoint exposes user_a's order ID ord_7782; detail endpoint leaks it to user_b."""

    def __init__(self, cas: Cas) -> None:
        self._cas = cas
        self._idgen = UlidIdGen(SystemClock())
        self.requests: list[ExecuteRequest] = []

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        self.requests.append(req)
        url = str(req.url)
        if "__jinni_baseline_probe_" in url or "/99999999" in url or "ord_7782_nonexistent" in url:
            code = 404
            payload: Any = {"error": "not found"}
        elif url.endswith("/api/v2/orders"):
            code = 200
            if req.principal == "user_a":
                payload = {
                    "items": [
                        {
                            "order_id": "ord_7782",
                            "owner": "user_a",
                            "receiver_phone": "13800138000",
                            "amount": "520.00",
                        }
                    ]
                }
            else:
                payload = {"items": []}
        elif url.endswith("/api/v2/orders/ord_7782"):
            code = 200
            payload = {
                "order_id": "ord_7782",
                "owner": "user_a",
                "receiver_phone": "13800138000",
                "amount": "520.00",
            }
        else:
            code = 404
            payload = {"error": "not found"}

        sha = self._cas.put(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=Outcome.OK,
            status_code=code,
            response_headers_sanitized={"content-type": "application/json"},
            evidence_id=self._idgen.new_id("ev"),
            evidence_sha256=sha,
            elapsed_ms=2,
            attempt=1,
        )


def test_harvest_then_diff_auto_binds_sample_id_and_confirms_bola(tmp_path: Path) -> None:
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
            PrincipalEntry(principal="user_b", role="member", credential_ref="vault:user_b"),
        ),
    )

    with Writer(db) as writer:

        def _tx(conn: Any) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    tid,
                    "harvest-diff-test",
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

        writer.run(_tx, name="seed_harvest_task")

    egress = _HarvestOrderEgress(Cas(cas_dir))

    class _HarvestProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.detail_nid = ""
            self.hyp_id = ""
            self.saw_harvested_ord = False

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                body: dict[str, Any] = {
                    "thought": "先以 user_a 探测订单列表 /api/v2/orders 自动收割名下真实样本 ID",
                    "action": "probe_url",
                    "args": {"path": "/api/v2/orders", "principal": "user_a"},
                }
            elif self.turns == 2:
                obs = json.loads(str(req.messages[-1]["content"]).split("：\n", 1)[-1])
                if any(h["resource_id"] == "ord_7782" for h in obs.get("harvested_ids", [])):
                    self.saw_harvested_ord = True
                body = {
                    "thought": (
                        "检查已收割 ID 及邻近样本，并探测详情路由 /api/v2/orders/ord_7782 入图"
                    ),
                    "actions": [
                        {"action": "list_harvested_ids", "args": {"principal": "user_a"}},
                        {
                            "action": "probe_url",
                            "args": {"path": "/api/v2/orders/ord_7782", "principal": "user_a"},
                        },
                    ],
                }
            elif self.turns == 3:
                batch_obs = json.loads(str(req.messages[-1]["content"]).split("：\n", 1)[-1])
                self.detail_nid = str(batch_obs[1]["result"]["discovered_endpoint_node_id"])
                body = {
                    "thought": (
                        "不传 sample_id 与 sensitive_fields，"
                        "测试 propose_hypothesis 自动绑定已收割的 user_a 真实样本 ord_7782"
                    ),
                    "action": "propose_hypothesis",
                    "args": {
                        "endpoint_node_id": self.detail_nid,
                        "vuln_class": "BOLA",
                        "title": "[BOLA] /api/v2/orders/{id} Harvest-then-Diff 越权",
                        "rationale": "从 user_a 列表收割 ord_7782 并自动关联敏感字段",
                        "risk": "READ_ONLY",
                    },
                }
            elif self.turns == 4:
                obs = json.loads(str(req.messages[-1]["content"]).split("：\n", 1)[-1])
                self.hyp_id = str(obs["hypothesis_id"])
                body = {
                    "thought": "执行四点差分实证",
                    "action": "verify_hypothesis",
                    "args": {"hypothesis_id": self.hyp_id},
                }
            else:
                body = {
                    "thought": "自动收割并实证 BOLA 完成",
                    "action": "finish",
                    "summary": "成功从 user_a 列表收割 ord_7782 并实证跨主体 BOLA。",
                    "next_steps": ["校验订单详情接口当前登录态与属主一致性"],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=90,
                completion_tokens=40,
                model=req.model,
            )

    prov = _HarvestProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        provider_override=prov,
        scheme="http",
    )

    assert res["audit_mode"] == "autonomous_live"
    assert prov.saw_harvested_ord is True
    assert res["confirmed_count"] == 1
    assert res["verifications_run"] == 1

    hyp_row = read_one(db, "SELECT detail_json FROM ptg_nodes WHERE node_id=?", (prov.hyp_id,))
    assert hyp_row is not None
    detail = json.loads(str(hyp_row["detail_json"]))
    assert detail["resource_id_owned"] == "ord_7782"
    assert "/receiver_phone" in detail["sensitive_fields"]

    fnd_row = read_one(db, "SELECT status FROM findings WHERE task_id=?", (tid,))
    assert fnd_row is not None and str(fnd_row["status"]) == "CONFIRMED"
