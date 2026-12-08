"""Unit tests for v2.7.0 Slice 1 coverage working memory & surface ranking."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ArtifactKind, Outcome, Trust
from jinni.contracts.ledger import BudgetLimits
from jinni.contracts.llm import LLMResponse
from jinni.graph.ekg import EkgStore
from jinni.kernel.coverage import query_coverage, record_coverage_note
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.webapi_agent import WebApiToolbox, run_autonomous_webapi_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.packs.source_audit import SourceRouteHint, source_hints_to_ekg_batch
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.report.render import CredentialLeakError


def _seed_ranked_task(tmp_path: Path) -> tuple[Path, Path, str]:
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
            path_template="/public/health",
            id_param_name=None,
            handler_name="health",
            rel_path="app.py",
            line=5,
            auth_decorators=(),
            missing_auth_hint=False,
            sensitive_field_pointers=(),
        ),
        SourceRouteHint(
            method="GET",
            path_template="/api/v2/admin/billing/{id}",
            id_param_name="invoice_id",
            handler_name="get_admin_billing",
            rel_path="app.py",
            line=20,
            auth_decorators=(),
            missing_auth_hint=True,
            sensitive_field_pointers=("/tax_id",),
            sample_id_hint="3001",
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
                    "coverage-rank-test",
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

        writer.run(_setup, name="seed_ranked_task")
        aid = register_artifact(writer, clock, task_id=tid, artifact=art)
        EkgStore(writer, clock, idgen).ingest(tid, "SOURCE_AUDIT", batch, source_artifact_id=aid)

    return db, cas_dir, tid


def test_coverage_working_memory_roundtrip_and_canary_guard(tmp_path: Path) -> None:
    db, _, tid = _seed_ranked_task(tmp_path)
    canary = "sk_cov_canary_555666"

    record_coverage_note(
        db,
        task_id=tid,
        asset_key="GET 127.0.0.1:8000 /api/v2/admin/billing/{id}",
        tried="probe_readonly:anon",
        result="lead",
        evidence_ref="ev_001",
        note="匿名返回 tax_id",
        canaries=[canary],
    )
    record_coverage_note(
        db,
        task_id=tid,
        asset_key="GET 127.0.0.1:8000 /public/health",
        tried="manual_check",
        result="none",
        note="公开健康检查",
        canaries=[canary],
    )

    with pytest.raises(CredentialLeakError):
        record_coverage_note(
            db,
            task_id=tid,
            asset_key="GET 127.0.0.1:8000 /public/health",
            tried=f"leak {canary}",
            result="observed",
            canaries=[canary],
        )

    all_cov = query_coverage(db, tid)
    assert all_cov["total_notes"] == 2
    assert len(all_cov["by_asset"]) == 2
    assert (
        all_cov["by_asset"]["GET 127.0.0.1:8000 /api/v2/admin/billing/{id}"]["result"] == "lead"
    )

    filtered = query_coverage(db, tid, asset_filter="billing")
    assert filtered["total_notes"] == 1
    assert len(filtered["recent"]) == 1


def test_surface_scoring_prioritizes_missing_auth_and_deprioritizes_covered(
    tmp_path: Path,
) -> None:
    db, cas_dir, tid = _seed_ranked_task(tmp_path)
    principals = PrincipalsConfig(principals=())
    toolbox = WebApiToolbox(db, Cas(cas_dir), task_id=tid, egress=None, principals=principals)

    initial = toolbox.list_endpoints()["endpoints"]
    assert initial[0]["path_template"] == "/api/v2/admin/billing/{id}"
    assert initial[0]["surface_score"] > initial[1]["surface_score"]
    assert "missing_auth_hint" in initial[0]["surface_signals"]
    assert initial[0]["coverage_status"] == "untested"

    # Marking the admin billing endpoint as 'skip' deprioritizes it by -30
    toolbox.record_coverage(
        asset_key=initial[0]["canonical_key"],
        tried="2x 无进展",
        result="skip",
        note="需网关白名单",
    )
    after = toolbox.list_endpoints()["endpoints"]
    covered_ep = next(e for e in after if e["path_template"] == "/api/v2/admin/billing/{id}")
    assert covered_ep["coverage_status"] == "skip"
    assert "already_covered" in covered_ep["surface_signals"]
    assert covered_ep["surface_score"] == initial[0]["surface_score"] - 30


def test_webapi_agent_uses_coverage_tools_and_auto_records(tmp_path: Path) -> None:
    db, cas_dir, tid = _seed_ranked_task(tmp_path)
    cas = Cas(cas_dir)
    idgen = UlidIdGen(SystemClock())

    class _SimpleEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            sha = cas.put(b'{"invoice_id":"3001","tax_id":"TAX-1"}')
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=200,
                response_headers_sanitized={"content-type": "application/json"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _CovReactProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.billing_eid = ""
            self.health_key = ""
            self.saw_cov = False

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                ov = json.loads(str(req.messages[1]["content"]).split("\n", 1)[-1])
                eps = ov["endpoints_preview"]["endpoints"]
                self.billing_eid = str(eps[0]["endpoint_node_id"])
                self.health_key = str(eps[1]["canonical_key"])
                body = {
                    "thought": "先标记公开 health 端点为 none 跳过",
                    "action": "record_coverage",
                    "args": {
                        "asset_key": self.health_key,
                        "tried": "triage_review",
                        "result": "none",
                        "note": "公开接口无需越权测试",
                    },
                }
            elif self.turns == 2:
                body = {
                    "thought": "对高分 billing 端点发只读探针",
                    "action": "probe_readonly",
                    "args": {
                        "endpoint_node_id": self.billing_eid,
                        "principal": "anon",
                        "path_params": {"id": "3001"},
                    },
                }
            elif self.turns == 3:
                body = {"thought": "回查覆盖率工作记忆", "action": "get_coverage", "args": {}}
            else:
                if "total_notes" in str(req.messages[-1]["content"]):
                    self.saw_cov = True
                body = {
                    "thought": "完成覆盖率驱动调查",
                    "action": "finish",
                    "summary": "已排除公开接口并记录高敏 billing 探针。",
                    "next_steps": [],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=60,
                completion_tokens=20,
                model=req.model,
            )

    prov = _CovReactProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=_SimpleEgress(),
        provider_override=prov,
        scheme="http",
    )

    assert res["audit_mode"] == "autonomous_live"
    assert prov.saw_cov is True
    notes = read_all(
        db, "SELECT payload FROM events WHERE task_id=? AND kind='COVERAGE_NOTE'", (tid,)
    )
    assert len(notes) == 2
