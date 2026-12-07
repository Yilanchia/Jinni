"""Unit tests for v2.4.0 Slice 2 pure-source AI deep audit worker."""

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


def _seed_source_task(
    tmp_path: Path,
    source_dir: Path,
    *,
    task_name: str = "range-source-audit",
    host: str = "127.0.0.1:8000",
) -> tuple[Path, str]:
    db = tmp_path / "jinni.db"
    init_db(db)
    cas = Cas(tmp_path / "blobs")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    bid = idgen.new_id("bud")
    now = clock.now_ms()
    scope = ScopeConfig(allowed_hosts=("127.0.0.1",), allowed_ports=(8000,))

    hints = extract_source_route_hints(source_dir)
    batch = source_hints_to_ekg_batch(hints, host=host, scope=scope)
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

    with Writer(db) as writer:

        def _setup(conn: Any) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (tid, task_name, "RUNNING", scope.model_dump_json(), now, now),
            )
            budget.create(
                conn,
                budget_id=bid,
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=BudgetLimits(
                    max_steps=100,
                    max_prompt_tokens=100_000,
                    max_completion_tokens=20_000,
                    max_http_requests=50,
                ),
            )

        writer.run(_setup, name="seed_source_task")
        aid = register_artifact(writer, clock, task_id=tid, artifact=art)
        EkgStore(writer, clock, idgen).ingest(tid, "SOURCE_AUDIT", batch, source_artifact_id=aid)

    return db, tid


def test_source_worker_offline_audit_persists_indeterminate_findings(tmp_path: Path) -> None:
    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    db, tid = _seed_source_task(tmp_path, range_dir)

    progress_updates: list[tuple[str, int, str]] = []
    summary = run_source_audit_mission(
        db,
        task_id=tid,
        source_dir=range_dir,
        target_host="127.0.0.1:8000",
        on_progress=lambda stage, pct, msg: progress_updates.append((stage, pct, msg)),
    )

    assert summary["audit_mode"] == "offline"
    assert summary["files_indexed"] >= 1
    assert summary["candidates_analyzed"] >= 1
    assert summary["findings_created"] >= 1
    assert progress_updates and progress_updates[0][0] == "source_l0"

    rows = read_all(db, "SELECT status, record_json FROM findings WHERE task_id=?", (tid,))
    assert len(rows) == summary["findings_created"]
    for row in rows:
        assert row["status"] == FindingStatus.INDETERMINATE.value
        rec = FindingRecord.model_validate_json(str(row["record_json"]))
        assert rec.status is FindingStatus.INDETERMINATE
        assert ReasonCode.MISSING_REPLAY in rec.reason_codes
        assert rec.unverified_boundaries
        assert rec.questions_for_human

    tr_rows = read_all(
        db,
        "SELECT ht.from_status, ht.to_status FROM hypothesis_transitions ht"
        " JOIN ptg_nodes p ON ht.hypothesis_id = p.node_id"
        " WHERE p.task_id=? ORDER BY ht.tr_id",
        (tid,),
    )
    pairs = [(str(r["from_status"]), str(r["to_status"])) for r in tr_rows]
    assert ("PROPOSED", "INVESTIGATING") in pairs
    assert ("INVESTIGATING", "INDETERMINATE") in pairs


def test_source_worker_live_provider_and_canary_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary = "sk_live_canary_secret_value_888"
    monkeypatch.setenv("JINNI_TEST_CANARY_KEY", canary)
    src_dir = tmp_path / "mini_app"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "def require_auth(user):\n"
        "    return user\n\n"
        "@app.get('/items/{item_id}')\n"
        "def get_item(item_id: str):\n"
        "    return {'item_id': item_id, 'secret_note': 'abc'}\n\n"
        "@app.get('/admin/stats')\n"
        "def admin_stats(user=require_auth):\n"
        "    return {'count': 1}\n\n"
        "@app.get('/orders/{order_id}')\n"
        "def get_order(order_id: str, user=require_auth):\n"
        "    return {'order_id': order_id, 'phone': '13800000000'}\n",
        encoding="utf-8",
    )
    db, tid = _seed_source_task(tmp_path, src_dir)

    class _MixedFakeProvider:
        def __init__(self) -> None:
            self.calls = 0

        def call(self, req: Any) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                body = {
                    "is_suspect": True,
                    "vuln_class": "UNAUTH",
                    "title": "AI 研判：/items/{item_id} 未绑定认证依赖",
                    "reasoning_summary": (
                        "app.py 第 5 行路由处理函数未调用 require_auth，可能匿名读取敏感字段。"
                    ),
                    "unverified_boundaries": ["需动态确认前置网关拦截情况"],
                    "questions_for_human": ["请核实 /items/{item_id} 是否允许匿名访问"],
                }
                return LLMResponse(
                    content=json.dumps(body, ensure_ascii=False),
                    prompt_tokens=120,
                    completion_tokens=45,
                    model=req.model,
                )
            # Second candidate leaks canary -> must fall back without persisting secret
            leaked = {
                "is_suspect": True,
                "vuln_class": "BOLA",
                "title": f"泄漏凭据测试 {canary}",
                "reasoning_summary": "包含金丝雀凭据",
                "unverified_boundaries": ["test"],
                "questions_for_human": ["test"],
            }
            return LLMResponse(
                content=json.dumps(leaked, ensure_ascii=False),
                prompt_tokens=50,
                completion_tokens=20,
                model=req.model,
            )

    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(
            mode="openai_compatible",
            worker=ModelConfig(model="deepseek-chat", api_key_env="JINNI_TEST_CANARY_KEY"),
        ),
    )
    prov = _MixedFakeProvider()
    summary = run_source_audit_mission(
        db,
        task_id=tid,
        source_dir=src_dir,
        target_host="127.0.0.1:8000",
        runtime_config=cfg,
        provider_override=prov,
        canaries=[canary],
        max_candidates=2,
    )

    assert prov.calls == 2
    assert summary["llm_calls"] == 2
    assert summary["prompt_tokens"] == 170
    assert summary["completion_tokens"] == 65
    assert summary["audit_mode"] == "offline_fallback"
    assert summary["findings_created"] == 2

    rows = read_all(db, "SELECT record_json FROM findings WHERE task_id=?", (tid,))
    joined = "\n".join(str(r["record_json"]) for r in rows)
    assert canary not in joined
    assert "AI 研判" in joined

    b_row = read_one(
        db,
        "SELECT used_steps, used_prompt_tokens, used_completion_tokens FROM budgets"
        " WHERE task_id=? AND level='TASK' AND owner_id=?",
        (tid, tid),
    )
    assert b_row is not None
    assert int(b_row["used_steps"]) == 2
    assert int(b_row["used_prompt_tokens"]) == 170
    assert int(b_row["used_completion_tokens"]) == 65


def test_source_worker_respects_cancellation(tmp_path: Path) -> None:
    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    db, tid = _seed_source_task(tmp_path, range_dir)

    counter = {"n": 0}

    def cancel_after_l0() -> None:
        counter["n"] += 1
        if counter["n"] >= 2:
            raise JobCancelledError("cancelled by test")

    with pytest.raises(JobCancelledError):
        run_source_audit_mission(
            db,
            task_id=tid,
            source_dir=range_dir,
            target_host="127.0.0.1:8000",
            check_cancelled=cancel_after_l0,
        )

    rows = read_all(db, "SELECT finding_id FROM findings WHERE task_id=?", (tid,))
    assert rows == []
