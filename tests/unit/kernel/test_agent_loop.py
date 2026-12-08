"""Unit tests for v2.5.0 Slice 2 autonomous ReAct source investigation agent."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from jinni.common.clock import SystemClock
from jinni.common.config import LLMConfig, ModelConfig, RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.enums import ArtifactKind, FindingStatus, ReasonCode, Trust
from jinni.contracts.finding import FindingRecord
from jinni.contracts.ledger import BudgetLimits
from jinni.contracts.llm import LLMResponse
from jinni.graph.ekg import EkgStore
from jinni.kernel.agent_loop import SourceToolbox, run_autonomous_source_agent
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.source_worker import run_source_audit_mission
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.source_audit import extract_source_route_hints, source_hints_to_ekg_batch
from jinni.packs.webapi.har import ScopeConfig
from jinni.web.jobs import JobCancelledError


def _seed_project(tmp_path: Path) -> tuple[Path, str, Path]:
    src_dir = tmp_path / "app_repo"
    src_dir.mkdir()
    (src_dir / "auth_helpers.py").write_text(
        "def verify_login(user):\n"
        "    return user is not None\n\n"
        "def check_owner(order, principal):\n"
        "    return order.get('owner') == principal\n",
        encoding="utf-8",
    )
    (src_dir / "routes.py").write_text(
        "from auth_helpers import check_owner, verify_login\n\n"
        "@app.get('/orders/{order_id}')\n"
        "def get_order_checked(order_id: str, user=verify_login):\n"
        "    order = {'order_id': order_id, 'owner': 'user_a'}\n"
        "    if not check_owner(order, user):\n"
        "        return {'error': 'forbidden'}\n"
        "    return order\n\n"
        "@app.get('/invoices/{invoice_id}')\n"
        "def get_invoice_unsafe(invoice_id: str):\n"
        "    return {'invoice_id': invoice_id, 'tax_id': 'TAX-123'}\n",
        encoding="utf-8",
    )

    db = tmp_path / "jinni.db"
    init_db(db)
    cas = Cas(tmp_path / "blobs")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    bid = idgen.new_id("bud")
    now = clock.now_ms()
    scope = ScopeConfig(allowed_hosts=("127.0.0.1",), allowed_ports=(8000,))

    hints = extract_source_route_hints(src_dir)
    batch = source_hints_to_ekg_batch(hints, host="127.0.0.1:8000", scope=scope)
    payload = json.dumps(
        [h.model_dump(mode="json") for h in hints], sort_keys=True, ensure_ascii=False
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

    with Writer(db) as writer:

        def _setup(conn: Any) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (tid, "autonomous-audit", "RUNNING", scope.model_dump_json(), now, now),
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

        writer.run(_setup, name="seed_autonomous_task")
        aid = register_artifact(writer, clock, task_id=tid, artifact=art)
        EkgStore(writer, clock, idgen).ingest(tid, "SOURCE_AUDIT", batch, source_artifact_id=aid)

    return db, tid, src_dir


def test_autonomous_source_agent_multi_turn_cross_file_investigation(tmp_path: Path) -> None:
    db, tid, src_dir = _seed_project(tmp_path)

    class _ScriptedReactProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.seen_observations: list[str] = []

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if len(req.messages) > 2:
                self.seen_observations.append(str(req.messages[-1]["content"]))

            if self.turns == 1:
                body = {
                    "thought": "先列出全部提取路由，识别鉴权缺口",
                    "action": "list_routes",
                    "args": {"limit": 20},
                }
            elif self.turns == 2:
                body = {
                    "thought": "追踪 check_owner 符号定义，核实 /orders 是否安全",
                    "action": "search_symbol",
                    "args": {"query": "check_owner", "limit": 10},
                }
            elif self.turns == 3:
                body = {
                    "thought": "跨文件读取 auth_helpers.py 核对属主校验实现",
                    "action": "read_code_slice",
                    "args": {"rel_path": "auth_helpers.py", "start_line": 1, "end_line": 30},
                }
            else:
                body = {
                    "thought": "/orders 已校验属主，收敛输出 /invoices 未授权风险",
                    "action": "finish",
                    "summary": (
                        "排查 2 个端点，排除 /orders 误报，识别 /invoices/{invoice_id} 缺鉴权。"
                    ),
                    "findings": [
                        {
                            "method": "GET",
                            "path_template": "/invoices/{id}",
                            "rel_path": "routes.py",
                            "line": 11,
                            "vuln_class": "UNAUTH",
                            "title": "自主调查：GET /invoices/{id} 疑似缺少认证与属主校验",
                            "reasoning_summary": (
                                "已跨文件追踪 auth_helpers.py 确认 get_order_checked 安全，"
                                "而 routes.py:11 的 get_invoice_unsafe 未绑定任何鉴权依赖。"
                            ),
                            "unverified_boundaries": ["需动态确认是否存在全局中间件拦截"],
                            "questions_for_human": ["请核实 /invoices/{id} 是否预期允许匿名访问"],
                        }
                    ],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=100,
                completion_tokens=40,
                model=req.model,
            )

    prov = _ScriptedReactProvider()
    summary = run_source_audit_mission(
        db,
        task_id=tid,
        source_dir=src_dir,
        target_host="127.0.0.1:8000",
        provider_override=prov,
    )

    assert prov.turns == 4
    assert summary["audit_mode"] == "autonomous_live"
    assert summary["agent_turns"] == 4
    assert summary["tool_calls"] == 3
    assert summary["findings_created"] == 1
    assert any("check_owner" in obs for obs in prov.seen_observations)

    rows = read_all(db, "SELECT status, record_json FROM findings WHERE task_id=?", (tid,))
    assert len(rows) == 1
    rec = FindingRecord.model_validate_json(str(rows[0]["record_json"]))
    assert rec.status is FindingStatus.INDETERMINATE
    assert ReasonCode.MISSING_REPLAY in rec.reason_codes
    assert "自主调查" in rec.title

    steps = read_all(
        db,
        "SELECT payload FROM events WHERE task_id=? AND kind='AGENT_STEP' ORDER BY event_id",
        (tid,),
    )
    assert len(steps) == 4
    actions_seq = [json.loads(str(s["payload"]))["action"] for s in steps]
    assert actions_seq == ["list_routes", "search_symbol", "read_code_slice", "finish"]

    b_row = read_one(
        db,
        "SELECT used_steps, used_prompt_tokens FROM budgets"
        " WHERE task_id=? AND level='TASK' AND owner_id=?",
        (tid, tid),
    )
    assert b_row is not None
    assert int(b_row["used_steps"]) == 4
    assert int(b_row["used_prompt_tokens"]) == 400


def test_autonomous_source_agent_blocks_path_traversal_and_canary_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, tid, src_dir = _seed_project(tmp_path)
    toolbox = SourceToolbox(src_dir)
    bad = toolbox.dispatch("read_code_slice", {"rel_path": "../secret.txt", "start_line": 1})
    assert "error" in bad and "PathTraversalError" in bad["error"]

    canary = "sk_react_canary_leak_999999"
    monkeypatch.setenv("JINNI_REACT_CANARY", canary)

    class _TraversalThenLeakProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.saw_traversal_error = False

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if len(req.messages) > 2 and "PathTraversalError" in str(req.messages[-1]["content"]):
                self.saw_traversal_error = True
            if self.turns == 1:
                body = {
                    "thought": "尝试读取越界路径测试沙箱防护",
                    "action": "read_code_slice",
                    "args": {"rel_path": "../secret.txt", "start_line": 1, "end_line": 10},
                }
            else:
                body = {
                    "thought": f"泄漏金丝雀测试 {canary}",
                    "action": "finish",
                    "summary": "test",
                    "findings": [],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=60,
                completion_tokens=20,
                model=req.model,
            )

    prov = _TraversalThenLeakProvider()
    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(
            mode="openai_compatible",
            worker=ModelConfig(model="deepseek-chat", api_key_env="JINNI_REACT_CANARY"),
        ),
    )
    summary = run_source_audit_mission(
        db,
        task_id=tid,
        source_dir=src_dir,
        target_host="127.0.0.1:8000",
        runtime_config=cfg,
        provider_override=prov,
        canaries=[canary],
    )

    assert prov.saw_traversal_error is True
    assert summary["audit_mode"] == "offline_fallback"
    event_rows = read_all(db, "SELECT payload FROM events WHERE task_id=?", (tid,))
    all_events = "\n".join(str(r["payload"]) for r in event_rows)
    assert canary not in all_events


def test_autonomous_source_agent_respects_cancellation(tmp_path: Path) -> None:
    db, tid, src_dir = _seed_project(tmp_path)
    calls = {"n": 0}

    def cancel_immediately() -> None:
        calls["n"] += 1
        if calls["n"] >= 2:
            raise JobCancelledError("stop react loop")

    class _DummyProvider:
        def call(self, req: Any) -> LLMResponse:
            return LLMResponse(content="{}", model=req.model)

    with pytest.raises(JobCancelledError):
        run_autonomous_source_agent(
            db,
            task_id=tid,
            source_dir=src_dir,
            target_host="127.0.0.1:8000",
            provider_override=_DummyProvider(),
            check_cancelled=cancel_immediately,
        )
