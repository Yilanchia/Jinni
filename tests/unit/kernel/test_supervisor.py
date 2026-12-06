"""M2-13 单元测试：Supervisor 与 Workers（0 Token、防绕过权限与端到端闭环）。"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient
from tests.conftest import TmpLedger

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import (
    FindingStatus,
    HypothesisStatus,
    ReasonCode,
    Trust,
    VulnClass,
)
from jinni.contracts.finding import FindingRecord
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.replay import ReplayEgress, ReplayStub
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.delta import GraphDelta
from jinni.graph.ekg import EkgStore
from jinni.kernel.supervisor import Supervisor
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.reader import read_all
from jinni.llm.router import (
    FakeLLMProvider,
    LLMResponse,
    TieredLLMRouter,
    make_llm_budget_recorder,
)
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.workers import (
    EndpointCandidate,
    SurfaceTriageWorker,
    WorkerPermissionError,
    reject_confirmed_payload,
)


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


class _AsgiTransport(httpx.BaseTransport):
    def __init__(self, tc: TestClient) -> None:
        self._tc = tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._tc.request(
            request.method,
            str(request.url.path),
            content=request.read(),
            headers=dict(request.headers),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
        )


def _ingest_order_endpoint(tmp_ledger: TmpLedger, task_id: str) -> tuple[GraphDelta, str]:
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep_key = "GET api.example.com /api/v2/orders/{id}"
    param_key = f"{ep_key}::path:id"
    batch = EkgIngestBatch(
        nodes=(
            EkgNodeSpec(
                type="Endpoint",
                canonical_key=ep_key,
                attrs={
                    "method": "GET",
                    "host": "api.example.com",
                    "path_template": "/api/v2/orders/{id}",
                    "protocol": "REST",
                    "status_codes": [200],
                },
                trust=Trust.UNTRUSTED_EXTERNAL,
            ),
            EkgNodeSpec(
                type="Parameter",
                canonical_key=param_key,
                attrs={
                    "where": "path",
                    "name": "id",
                    "param_kind": "object_id",
                    "sample_values": ["1001"],
                },
                trust=Trust.UNTRUSTED_EXTERNAL,
            ),
            EkgNodeSpec(
                type="Principal",
                canonical_key="user_a",
                attrs={"role": "member"},
                trust=Trust.TRUSTED_LOCAL,
            ),
        ),
        edges=(
            EkgEdgeSpec(
                src_type="Endpoint",
                src_key=ep_key,
                dst_type="Parameter",
                dst_key=param_key,
                rel="HAS_PARAM",
            ),
            EkgEdgeSpec(
                src_type="Principal",
                src_key="user_a",
                dst_type="Endpoint",
                dst_key=ep_key,
                rel="OBSERVED_AS",
            ),
        ),
    )
    _, delta = ekg.ingest(task_id, source_kind="HAR", batch=batch)
    ep_node_id = next(
        str(item["node_id"])
        for item in delta.added
        if item.get("kind") == "node" and item.get("type") == "Endpoint"
    )
    return delta, ep_node_id


def test_packs_workers_never_import_ledger() -> None:
    """架构红线静态守卫：src/jinni/packs/ 下任何文件不得 import jinni.ledger。"""
    packs_dir = Path(__file__).resolve().parents[3] / "src" / "jinni" / "packs"
    for py_file in packs_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("jinni.ledger"), (
                        f"forbidden import in {py_file}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("jinni.ledger"), (
                    f"forbidden import in {py_file}"
                )


def test_empty_graph_delta_triggers_zero_llm_calls(tmp_ledger: TmpLedger) -> None:
    """空 GraphDelta（is_empty=True）绝对 0 Token，绝不调用 LLM。"""
    task_id = tmp_ledger.add_task()
    fake = FakeLLMProvider([])  # 若被调用会立即抛出 script exhausted
    router = TieredLLMRouter(fake)
    egress = ReplayEgress(tmp_ledger.cas, tmp_ledger.idgen)
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=router,
    )

    empty_delta = GraphDelta(
        delta_id="dlt_empty",
        task_id=task_id,
        from_snapshot="snp_1",
        to_snapshot="snp_2",
        is_empty=True,
    )
    res = sup.run_delta(task_id, empty_delta, egress=egress)
    assert res.skipped_empty_delta is True
    assert res.llm_calls == 0
    assert res.http_requests_sent == 0
    assert fake.calls == []
    assert egress.call_count == 0


def test_worker_cannot_bypass_verifier_to_write_confirmed(tmp_ledger: TmpLedger) -> None:
    """权限测试：Worker 句柄与输出守卫均严禁绕过独立 Verifier 直接写 CONFIRMED。"""
    task_id = tmp_ledger.add_task()
    _, ep_node_id = _ingest_order_endpoint(tmp_ledger, task_id)

    bad_resp = LLMResponse(
        content=json.dumps(
            {
                "proposals": [
                    {
                        "endpoint_node_id": ep_node_id,
                        "endpoint_key": "GET api.example.com /api/v2/orders/{id}",
                        "vuln_class": "BOLA",
                        "priority": "HIGH",
                        "rationale": "skip verifier",
                        "status": "CONFIRMED",
                    }
                ]
            }
        )
    )
    fake = FakeLLMProvider([bad_resp, bad_resp])
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )

    # 1. WorkerPtgHandle 架构上禁止将假设直接转移为 CONFIRMED
    hid = sup.ptg.create(
        task_id=task_id,
        vuln_class=VulnClass.BOLA,
        target_endpoint_node=ep_node_id,
        title="test hyp",
        detail={},
    )
    assert hid is not None
    sup.ptg.transition(hid, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
    sup.ptg.transition(hid, HypothesisStatus.PENDING_VERIFICATION, ReasonCode.FOUR_POINT_PASS)

    with pytest.raises(WorkerPermissionError):
        sup.worker_ptg.transition(hid, HypothesisStatus.CONFIRMED, ReasonCode.FOUR_POINT_PASS)

    # 数据库中假设仍停留在 PENDING_VERIFICATION，未被改写为 CONFIRMED
    row = read_all(tmp_ledger.db_path, "SELECT status FROM ptg_nodes WHERE node_id=?", (hid,))[0]
    assert str(row["status"]) == "PENDING_VERIFICATION"

    # 2. Worker 输出守卫直接拦截任何宣称 CONFIRMED 的载荷
    with pytest.raises(WorkerPermissionError):
        reject_confirmed_payload({"status": "CONFIRMED"})

    cand = EndpointCandidate(
        node_id=ep_node_id,
        canonical_key="GET api.example.com /api/v2/orders/{id}",
        method="GET",
        host="api.example.com",
        path_template="/api/v2/orders/{id}",
        observed_principals=("user_a",),
    )
    # 即使直接对 SurfaceTriageWorker 注入返回 status=CONFIRMED 的模型，也会被拒绝
    worker = SurfaceTriageWorker(TieredLLMRouter(fake))
    with pytest.raises(Exception) as exc_info:
        worker.triage((cand,))
    assert "CONFIRMED" in str(exc_info.value) or "forbidden" in str(exc_info.value)


@pytest.mark.parametrize("backend", ["replay", "http_gateway"])
def test_supervisor_e2e_delta_to_confirmed_finding_both_backends(
    tmp_ledger: TmpLedger, backend: str
) -> None:
    """使用 FakeLLMProvider 跑通 EKG Delta → Triage → AuthzDiff → 独立 Verifier → FindingRecord。"""
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=50, http=20)
    delta, ep_node_id = _ingest_order_endpoint(tmp_ledger, task_id)
    assert delta.is_empty is False

    fake = FakeLLMProvider(
        [
            # 1. SurfaceTriageWorker 输出
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_node_id,
                                "endpoint_key": "GET api.example.com /api/v2/orders/{id}",
                                "vuln_class": "BOLA",
                                "priority": "HIGH",
                                "rationale": "Object ID order endpoint observed under user_a",
                            }
                        ]
                    }
                ),
                prompt_tokens=120,
                completion_tokens=45,
            ),
            # 2. AuthzDiffWorker 输出
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "BOLA",
                        "other_principal": "user_b",
                        "sensitive_fields": ["/data/receiver_phone"],
                        "graphql_field_path": [],
                    }
                ),
                prompt_tokens=140,
                completion_tokens=35,
            ),
        ]
    )
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)
    router = TieredLLMRouter(fake, budget_recorder=recorder)
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=router,
    )

    principals = PrincipalsConfig(
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="v:a"),
            PrincipalEntry(principal="user_b", role="member", credential_ref="v:b"),
        ),
        shared_tenancy="NO",
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=404, body='{"code": 40401, "error": "not found"}'),
            BaselineSample(status_code=404, body='{"code": 40401, "error": "missing"}'),
        ],
    )

    pos_body = '{"code": 0, "data": {"order_id": 1001, "receiver_phone": "13800138000"}}'
    neg_body = '{"code": 40401, "error": "not found"}'

    if backend == "replay":
        egress = ReplayEgress(
            tmp_ledger.cas,
            SeqIdGen(500),
            stubs=[
                ReplayStub(
                    principal="user_a",
                    method="GET",
                    url="https://api.example.com/api/v2/orders/1001",
                    status_code=200,
                    body=pos_body,
                ),
                ReplayStub(
                    principal="user_a",
                    method="GET",
                    url="https://api.example.com/api/v2/orders/99999999",
                    status_code=404,
                    body=neg_body,
                ),
                ReplayStub(
                    principal="user_b",
                    method="GET",
                    url="https://api.example.com/api/v2/orders/1001",
                    status_code=200,
                    body=pos_body,
                ),
            ],
        )
        res = sup.run_delta(
            task_id, delta, egress=egress, principals=principals, baseline=baseline
        )
    else:
        vault = SessionVault()
        vault.set_principal(
            "user_a",
            allowed_origins=["https://api.example.com:443"],
            headers={"Authorization": "Bearer CANARY_SUP_A"},
        )
        vault.set_principal(
            "user_b",
            allowed_origins=["https://api.example.com:443"],
            headers={"Authorization": "Bearer CANARY_SUP_B"},
        )

        def upstream(request: httpx.Request) -> httpx.Response:
            hdrs = {"Content-Type": "application/json"}
            if str(request.url).endswith("/99999999"):
                return httpx.Response(404, headers=hdrs, text=neg_body)
            return httpx.Response(200, headers=hdrs, text=pos_body)

        engine = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
            ),
            cas=tmp_ledger.cas,
            intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
            vault=vault,
            resolver=_PublicResolver(),
            clock=FixedClock(1_700_000_000_000),
            idgen=SeqIdGen(900),
            transport_factory=lambda _ip: httpx.MockTransport(upstream),
        )
        app = create_gateway_app(engine)
        with TestClient(app) as tc, HttpGatewayClient(
            "http://gateway.local",
            max_readonly_retries=0,
            transport=_AsgiTransport(tc),
            clock=tmp_ledger.clock,
        ) as client:
            res = sup.run_delta(
                task_id, delta, egress=client, principals=principals, baseline=baseline
            )

    assert res.skipped_empty_delta is False
    assert len(res.proposed_hypotheses) == 1
    assert res.llm_calls == 2
    assert res.http_requests_sent == 3
    hid = res.proposed_hypotheses[0]
    assert res.verdicts[hid] is FindingStatus.CONFIRMED
    assert len(res.finding_ids) == 1

    # 校验落盘 FindingRecord 完整且通过全部契约不变量
    f_row = read_all(
        tmp_ledger.db_path,
        "SELECT record_json FROM findings WHERE finding_id=?",
        (res.finding_ids[0],),
    )[0]
    finding = FindingRecord.model_validate_json(str(f_row["record_json"]))
    assert finding.status is FindingStatus.CONFIRMED
    assert ReasonCode.FOUR_POINT_PASS in finding.reason_codes
    assert len(finding.evidence_chain) == 3
    assert finding.cost_metrics.llm_calls == 1
    assert finding.cost_metrics.prompt_tokens == 140
    assert finding.cost_metrics.completion_tokens == 35
    assert finding.cost_metrics.http_requests_sent == 3


def test_triage_degraded_writes_audit_event(tmp_ledger: TmpLedger) -> None:
    """SurfaceTriageWorker 触发 LLMDegradedToHuman 时写入 TRIAGE_DEGRADED 任务级审计事件。"""
    task_id = tmp_ledger.add_task()
    delta, _ = _ingest_order_endpoint(tmp_ledger, task_id)
    # 连续两次返回非法 JSON 触发重试后降级（LLMDegradedToHuman）
    fake = FakeLLMProvider([LLMResponse(content="not json"), LLMResponse(content="still bad")])
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    egress = ReplayEgress(tmp_ledger.cas, tmp_ledger.idgen)
    res = sup.run_delta(task_id, delta, egress=egress)
    assert res.proposed_hypotheses == ()
    assert res.http_requests_sent == 0

    rows = read_all(
        tmp_ledger.db_path,
        "SELECT kind, ref_id, payload FROM events WHERE task_id=? AND kind='TRIAGE_DEGRADED'",
        (task_id,),
    )
    assert len(rows) == 1
    assert str(rows[0]["ref_id"]) == delta.delta_id
    payload = json.loads(str(rows[0]["payload"]))
    assert payload["delta_id"] == delta.delta_id
    assert payload["reason"] == "SCHEMA_VALIDATION_FAILED"
    assert payload["candidate_count"] == 1


def test_triage_budget_exhausted_writes_audit_event(tmp_ledger: TmpLedger) -> None:
    """SurfaceTriageWorker 触发 LLMBudgetExhausted 时写入 TRIAGE_BUDGET_EXHAUSTED 审计事件。"""
    task_id = tmp_ledger.add_task()
    # 故意设置 0 步/0 Token 预算，触发 LLMBudgetExhausted
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=0, prompt=0, completion=0)
    delta, _ = _ingest_order_endpoint(tmp_ledger, task_id)
    fake = FakeLLMProvider([LLMResponse(content='{"proposals": []}')])
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake, budget_recorder=recorder),
    )
    egress = ReplayEgress(tmp_ledger.cas, tmp_ledger.idgen)
    res = sup.run_delta(task_id, delta, egress=egress)
    assert res.proposed_hypotheses == ()
    assert res.http_requests_sent == 0

    rows = read_all(
        tmp_ledger.db_path,
        "SELECT kind, ref_id, payload FROM events"
        " WHERE task_id=? AND kind='TRIAGE_BUDGET_EXHAUSTED'",
        (task_id,),
    )
    assert len(rows) == 1
    assert str(rows[0]["ref_id"]) == delta.delta_id
    payload = json.loads(str(rows[0]["payload"]))
    assert payload["delta_id"] == delta.delta_id
    assert payload["candidate_count"] == 1


def test_blocked_by_policy_is_not_misclassified_as_budget_exhausted(tmp_ledger: TmpLedger) -> None:
    """网关策略拦截（OUT_OF_SCOPE, attempt=0）不得被误判为 BUDGET_EXHAUSTED。"""
    from jinni.contracts.egress import ExecuteReceipt
    from jinni.contracts.enums import Outcome, PolicyBlock
    from jinni.gateway.port import EgressPort

    class _BlockedEgress(EgressPort):
        has_budget_recorder = True

        def execute(self, request):  # type: ignore[no-untyped-def]
            return ExecuteReceipt(
                intent_id=request.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.OUT_OF_SCOPE,
                elapsed_ms=1,
                attempt=0,
            )

    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=20, http=20)
    delta, ep_id = _ingest_order_endpoint(tmp_ledger, task_id)
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", credential_ref="vault:a"),
            PrincipalEntry(principal="user_b", credential_ref="vault:b"),
        ),
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_id,
                                "endpoint_key": "GET api.example.com /api/v2/orders/{id}",
                                "vuln_class": "BOLA",
                                "priority": "HIGH",
                                "rationale": "check bola",
                            }
                        ]
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "BOLA",
                        "other_principal": "user_b",
                        "sensitive_fields": ["/receiver_phone"],
                    }
                )
            ),
        ]
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    res = sup.run_delta(task_id, delta, egress=_BlockedEgress(), principals=principals)
    assert list(res.verdicts.values()) == [FindingStatus.INDETERMINATE]
    assert FindingStatus.BUDGET_EXHAUSTED not in res.verdicts.values()


def test_anon_only_unauth_static_route_confirmed(tmp_ledger: TmpLedger) -> None:
    """仅由 anon 观测到的无参数敏感路由走 UNAUTH 可借用白名单主体完成实证。"""
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=20, http=20)
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep_key = "GET api.example.com /users/v1/_debug"
    _, delta = store.ingest(
        task_id,
        "HAR",
        EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key=ep_key,
                    attrs={
                        "method": "GET",
                        "host": "api.example.com",
                        "path_template": "/users/v1/_debug",
                        "protocol": "REST",
                        "status_codes": [200],
                        "response_field_pointers": ["/users/0/password", "/users/0/email"],
                    },
                    trust=Trust.UNTRUSTED_EXTERNAL,
                ),
                EkgNodeSpec(
                    type="Principal",
                    canonical_key="anon",
                    attrs={},
                    trust=Trust.TRUSTED_LOCAL,
                ),
            ),
            edges=(
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="anon",
                    dst_type="Endpoint",
                    dst_key=ep_key,
                    rel="OBSERVED_AS",
                ),
            ),
        ),
    )
    ep_id = str(
        next(
            item["node_id"]
            for item in delta.added
            if item.get("type") == "Endpoint"
        )
    )
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", credential_ref="vault:a"),
            PrincipalEntry(principal="user_b", credential_ref="vault:b"),
        ),
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_id,
                                "endpoint_key": ep_key,
                                "vuln_class": "UNAUTH",
                                "priority": "HIGH",
                                "rationale": "debug endpoint leaks passwords without auth",
                            }
                        ]
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "UNAUTH",
                        "other_principal": None,
                        "sensitive_fields": ["/users/0/password"],
                    }
                )
            ),
        ]
    )
    debug_body = json.dumps({"users": [{"username": "admin", "password": "secret"}]})
    egress = ReplayEgress(
        tmp_ledger.cas,
        tmp_ledger.idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/users/v1/_debug",
                status_code=200,
                body=debug_body,
            ),
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/__jinni_nonexistent_unauth_baseline",
                status_code=404,
                body='{"detail":"Not Found"}',
            ),
            ReplayStub(
                principal="anon",
                method="GET",
                url="https://api.example.com/users/v1/_debug",
                status_code=200,
                body=debug_body,
            ),
        ],
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=404, body='{"detail":"Not Found"}'),
            BaselineSample(status_code=404, body='{"detail":"Not Found"}'),
        ],
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    res = sup.run_delta(task_id, delta, egress=egress, principals=principals, baseline=baseline)
    assert list(res.verdicts.values()) == [FindingStatus.CONFIRMED]
