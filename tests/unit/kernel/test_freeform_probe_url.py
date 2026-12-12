"""Unit tests for v2.8.0 Slice 2 free-form probe_url & ReAct 2.0 brain."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
from jinni.kernel.webapi_agent import WebApiToolbox, run_autonomous_webapi_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.source_audit import SourceRouteHint, source_hints_to_ekg_batch
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig


class _BillingDiscoveryEgress:
    """In-memory egress serving a hidden /api/v2/secret-billing/{id} endpoint."""

    def __init__(self, cas: Cas, *, canary: str = "") -> None:
        self._cas = cas
        self._idgen = UlidIdGen(SystemClock())
        self._canary = canary
        self.requests: list[ExecuteRequest] = []

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        self.requests.append(req)
        url = str(req.url)
        if "__jinni_baseline_probe_" in url or "/99999999" in url:
            code = 404
            payload: dict[str, Any] = {"error": "not found"}
        elif "/api/v2/secret-billing/3001" in url:
            code = 200
            payload = {
                "invoice_id": "3001",
                "owner": "user_a",
                "tax_id": "TAX-SECRET-999",
                "note": self._canary or "ok",
            }
        elif "/public/health" in url:
            code = 200
            payload = {"ok": True}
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
            elapsed_ms=3,
            attempt=1,
        )


def _seed_minimal_task(tmp_path: Path) -> tuple[Path, Path, str, PrincipalsConfig]:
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
            line=1,
            auth_decorators=(),
            missing_auth_hint=False,
            sensitive_field_pointers=(),
        )
    ]
    batch = source_hints_to_ekg_batch(hints, host="127.0.0.1:8000", scope=scope)
    raw = json.dumps([h.model_dump(mode="json") for h in hints]).encode("utf-8")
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
                    "freeform-probe-test",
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
                    max_steps=80,
                    max_prompt_tokens=150_000,
                    max_completion_tokens=30_000,
                    max_http_requests=40,
                ),
            )

        writer.run(_setup, name="seed_freeform_probe")
        aid = register_artifact(writer, clock, task_id=tid, artifact=art)
        EkgStore(writer, clock, idgen).ingest(tid, "SOURCE_AUDIT", batch, source_artifact_id=aid)

    return db, cas_dir, tid, principals


def test_probe_url_discovers_hidden_endpoint_and_confirms_bola(tmp_path: Path) -> None:
    db, cas_dir, tid, _ = _seed_minimal_task(tmp_path)
    egress = _BillingDiscoveryEgress(Cas(cas_dir))

    class _FreeformExplorerProvider:
        def __init__(self) -> None:
            self.turns = 0
            self.discovered_nid = ""
            self.hyp_id = ""

        def call(self, req: Any) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                body = {
                    "thought": (
                        "图谱只有 /public/health，结合重点指令自由探索"
                        " /api/v2/secret-billing/3001。"
                    ),
                    "action": "probe_url",
                    "args": {
                        "path": "/api/v2/secret-billing/3001",
                        "principal": "user_b",
                        "method": "GET",
                    },
                }
            elif self.turns == 2:
                obs_txt = str(req.messages[-1]["content"]).split("返回结果：\n", 1)[-1]
                obs = json.loads(obs_txt)
                self.discovered_nid = str(obs["discovered_endpoint_node_id"])
                body = {
                    "thought": "命中隐藏账单接口且 user_b 可读取他人 tax_id，立刻提交 BOLA 假设。",
                    "action": "propose_hypothesis",
                    "args": {
                        "endpoint_node_id": self.discovered_nid,
                        "vuln_class": "BOLA",
                        "title": "[BOLA] 隐藏账单接口 /api/v2/secret-billing/{id} 越权",
                        "rationale": "probe_url 返回 200 及敏感字段 tax_id。",
                        "risk": "READ_ONLY",
                        "sample_id": "3001",
                        "sensitive_fields": ["/tax_id"],
                    },
                }
            elif self.turns == 3:
                obs_txt = str(req.messages[-1]["content"]).split("返回结果：\n", 1)[-1]
                obs = json.loads(obs_txt)
                self.hyp_id = str(obs["hypothesis_id"])
                body = {
                    "thought": "调度独立 Verifier 执行四点差分实证。",
                    "action": "verify_hypothesis",
                    "args": {"hypothesis_id": self.hyp_id},
                }
            else:
                body = {
                    "thought": "已自动发现隐藏端点并实证 CONFIRMED，完成收敛。",
                    "action": "finish",
                    "summary": "通过 probe_url 发现 /api/v2/secret-billing/{id} 并实证 BOLA。",
                    "next_steps": ["为隐藏账单接口增加属主校验"],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=90,
                completion_tokens=35,
                model=req.model,
            )

    prov = _FreeformExplorerProvider()
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        provider_override=prov,
        scheme="http",
        focus_hint="排查财务和隐藏账单接口",
    )

    assert res["audit_mode"] == "autonomous_live"
    assert res["confirmed_count"] == 1
    assert res["verifications_run"] == 1
    assert prov.discovered_nid

    ep = read_one(
        db,
        "SELECT canonical_key, attrs_json FROM ekg_nodes WHERE task_id=? AND node_id=?",
        (tid, prov.discovered_nid),
    )
    assert ep is not None
    assert str(ep["canonical_key"]) == "GET 127.0.0.1:8000 /api/v2/secret-billing/{id}"

    finding = read_one(db, "SELECT status FROM findings WHERE task_id=?", (tid,))
    assert finding is not None and str(finding["status"]) == "CONFIRMED"


def test_probe_url_blocks_write_methods_and_out_of_scope_hosts(tmp_path: Path) -> None:
    db, cas_dir, tid, principals = _seed_minimal_task(tmp_path)
    egress = _BillingDiscoveryEgress(Cas(cas_dir))
    toolbox = WebApiToolbox(
        db,
        Cas(cas_dir),
        task_id=tid,
        egress=egress,
        principals=principals,
        scheme="http",
        max_probes=5,
    )

    for write_method in ("POST", "DELETE", "PATCH", "PUT"):
        res = toolbox.probe_url(path="/api/v2/orders/1", method=write_method, principal="user_a")
        assert "WRITE_BLOCKED" in str(res.get("error") or "")

    for bad_target in (
        "https://evil.example/admin",
        "http://169.254.169.254/latest/meta-data",
        "../../etc/passwd",
        "//evil.example/leak",
    ):
        res = toolbox.probe_url(path=bad_target, principal="anon")
        err = str(res.get("error") or "")
        assert err.startswith(("OUT_OF_SCOPE", "INVALID_TARGET"))

    assert len(egress.requests) == 0


def test_probe_url_enforces_probe_limit_and_canary_guard(tmp_path: Path) -> None:
    db, cas_dir, tid, principals = _seed_minimal_task(tmp_path)
    canary = "sk_probe_canary_4499"
    egress = _BillingDiscoveryEgress(Cas(cas_dir), canary=canary)

    class _ProbeUrlCanaryProvider:
        def call(self, req: Any) -> LLMResponse:
            return LLMResponse(
                content=json.dumps(
                    {
                        "thought": "探测隐藏账单接口",
                        "action": "probe_url",
                        "args": {"path": "/api/v2/secret-billing/3001", "principal": "user_a"},
                    }
                ),
                prompt_tokens=40,
                completion_tokens=20,
                model=req.model,
            )

    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(mode="openai_compatible", worker=ModelConfig(model="deepseek-flash")),
    )
    res = run_autonomous_webapi_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        egress=egress,
        runtime_config=cfg,
        provider_override=_ProbeUrlCanaryProvider(),
        scheme="http",
        canaries=(canary,),
        max_probes=1,
    )
    assert res["audit_mode"] == "offline_fallback"
    ev_rows = read_all(db, "SELECT payload FROM events WHERE task_id=?", (tid,))
    assert canary not in "\n".join(str(r["payload"]) for r in ev_rows)

    # Probe limit guard check on toolbox
    egress_clean = _BillingDiscoveryEgress(Cas(cas_dir))
    tb_limit = WebApiToolbox(
        db,
        Cas(cas_dir),
        task_id=tid,
        egress=egress_clean,
        principals=principals,
        scheme="http",
        max_probes=1,
    )
    ok_res = tb_limit.probe_url(path="/public/health", principal="anon")
    assert ok_res["status_code"] == 200
    limited_res = tb_limit.probe_url(path="/public/health", principal="anon")
    assert "PROBE_LIMIT_REACHED" in str(limited_res.get("error") or "")
    assert len(egress_clean.requests) == 1
