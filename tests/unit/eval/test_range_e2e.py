"""M3-01 端到端靶场冒烟、归因校验与 Docker Compose 隔离测试。

默认无需宿主机 Docker 即可通过 Starlette TestClient + _AsgiBridgeTransport
对接 docker/range/app.py + GatewayEngine + HttpGatewayClient + Supervisor + Verifier。
真实 Docker Compose 隔离编排用例标记为 @pytest.mark.docker。
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from starlette.testclient import TestClient
from tests.conftest import TmpLedger

from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import (
    ActionRisk,
    ActionType,
    ArtifactKind,
    FindingStatus,
    Outcome,
    PolicyBlock,
    ReasonCode,
    Trust,
    VulnClass,
)
from jinni.contracts.ledger import StepIntent, StepReceipt
from jinni.contracts.verification import (
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    VerificationContract,
)
from jinni.eval.metrics import EvalCaseResult, attribute_failure, compute_metrics
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.ratelimit import HostRateLimiter, RateLimitConfig, make_ledger_alert_handler
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    compute_http_request_digest,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import _load_body_from_cas, register_artifact
from jinni.kernel.supervisor import Supervisor
from jinni.ledger.reader import read_all
from jinni.llm.router import FakeLLMProvider, LLMResponse, TieredLLMRouter
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.verifier import ReplayObservation, VerifierConfig, verify_contract


def _load_range_app() -> Any:
    app_path = Path("docker/range/app.py").resolve()
    spec = importlib.util.spec_from_file_location("jinni_range_app", app_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["jinni_range_app"] = mod
    spec.loader.exec_module(mod)
    return mod.create_range_app()


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


class _AsgiBridgeTransport(httpx.BaseTransport):
    """将 httpx 同步请求桥接到 Starlette TestClient（用于靶场与网关进程内测试）。"""

    def __init__(self, test_client: TestClient) -> None:
        self._tc = test_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode("ascii")
        resp = self._tc.request(
            request.method,
            target,
            content=request.read(),
            headers=dict(request.headers),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
        )


def _build_gateway_stack(
    tmp_ledger: TmpLedger,
    *,
    rate_limit: RateLimitConfig | None = None,
) -> tuple[GatewayEngine, HttpGatewayClient, TestClient]:
    range_app = _load_range_app()
    range_tc = TestClient(range_app)

    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://range.local:443"],
        headers={"Authorization": "Bearer token_user_a"},
    )
    vault.set_principal(
        "user_b",
        allowed_origins=["https://range.local:443"],
        headers={"Authorization": "Bearer token_user_b"},
    )

    rl_cfg = rate_limit or RateLimitConfig(
        default_rps=100.0,
        default_burst=100,
        failure_threshold=3,
        base_backoff_ms=5_000,
    )
    cfg = GatewayConfig(
        scope=GatewayScope(allowed_hosts=("range.local",), allowed_ports=(443,)),
        rate_limit=rl_cfg,
    )
    rate_limiter = HostRateLimiter(
        rl_cfg,
        clock=tmp_ledger.clock,
        on_alert=make_ledger_alert_handler(tmp_ledger.writer),
    )
    engine = GatewayEngine(
        cfg,
        cas=tmp_ledger.cas,
        intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
        vault=vault,
        rate_limiter=rate_limiter,
        resolver=_PublicResolver(),
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        transport_factory=lambda _ip: _AsgiBridgeTransport(range_tc),
    )
    gw_app = create_gateway_app(engine)
    gw_tc = TestClient(gw_app)
    client = HttpGatewayClient(
        base_url="http://127.0.0.1:8787",
        transport=_AsgiBridgeTransport(gw_tc),
        clock=tmp_ledger.clock,
    )
    return engine, client, range_tc


def _execute_via_gateway(
    tmp_ledger: TmpLedger,
    client: HttpGatewayClient,
    *,
    task_id: str,
    step_seq: int,
    method: str,
    url: str,
    principal: str,
    action_risk: ActionRisk = ActionRisk.READ_ONLY,
    headers: dict[str, str] | None = None,
    body_b64: str | None = None,
) -> tuple[str, ExecuteReceipt, str]:
    intent_id = tmp_ledger.idgen.new_id("int")
    req = ExecuteRequest(
        task_id=task_id,
        intent_id=intent_id,
        idempotency_key=f"range:{task_id}:{step_seq}",
        method=method,  # type: ignore[arg-type]
        url=url,  # type: ignore[arg-type]
        headers=headers or {},
        body_b64=body_b64,
        principal=principal,
        action_risk=action_risk,
    )
    intent = StepIntent(
        intent_id=intent_id,
        task_id=task_id,
        step_seq=step_seq,
        action_type=ActionType.HTTP_EXECUTE,
        action_risk=action_risk,
        idempotency_key=req.idempotency_key,
        request_digest=compute_http_request_digest(
            method=method,
            url=str(req.url),
            principal=principal,
            body_b64=body_b64,
        ),
    )
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent_id)
    receipt = client.execute(req)
    art_id: str | None = None
    body_text = ""
    if receipt.evidence_sha256:
        raw_bytes = tmp_ledger.cas.get(receipt.evidence_sha256)
        body_text = _load_body_from_cas(tmp_ledger.cas, receipt)
        art_id = register_artifact(
            tmp_ledger.writer,
            tmp_ledger.clock,
            task_id=task_id,
            artifact=Artifact(
                artifact_id=tmp_ledger.idgen.new_id("art"),
                kind=ArtifactKind.HTTP_RAW,
                trust=Trust.UNTRUSTED_EXTERNAL,
                sha256=receipt.evidence_sha256,
                size_bytes=len(raw_bytes),
                media_type="application/json",
                parent_id=None,
                sanitized=True,
            ),
        )
    rcp_id = tmp_ledger.idgen.new_id("rcp")
    tmp_ledger.intents.commit(
        StepReceipt(
            receipt_id=rcp_id,
            intent_id=intent_id,
            outcome=receipt.outcome,
            evidence_artifact_id=art_id,
            summary={"status_code": receipt.status_code},
        )
    )
    return rcp_id, receipt, body_text


def _run_supervisor_case(
    tmp_ledger: TmpLedger,
    client: HttpGatewayClient,
    *,
    task_id: str,
    canonical_key: str,
    method: str,
    path_template: str,
    vuln_class: VulnClass,
    id_param: dict[str, str],
    owned_id: str,
    other_principal: str | None,
    sensitive_fields: list[str],
    shared_tenancy: str,
    protocol: str = "REST",
    graphql: dict[str, Any] | None = None,
    sample_body: str = "",
) -> FindingStatus:
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep_attrs: dict[str, Any] = {
        "method": method,
        "host": "range.local",
        "path_template": path_template,
        "protocol": protocol,
        "status_codes": [200],
    }
    if protocol == "GRAPHQL" and graphql is not None:
        ep_attrs["operation_name"] = graphql["operation_name"]
        ep_attrs["graphql_op_type"] = "query"
        ep_attrs["graphql_field_path"] = graphql["field_path"]
        ep_attrs["graphql_query"] = (
            "query GetOrder($id: ID!) { order(id: $id) { id publicTitle privateNote } }"
        )
    param_key = f"{canonical_key}#{id_param['where']}:{id_param['name']}"
    _, delta = ekg.ingest(
        task_id,
        source_kind="HAR",
        batch=EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key=canonical_key,
                    attrs=ep_attrs,
                    trust=Trust.UNTRUSTED_EXTERNAL,
                ),
                EkgNodeSpec(
                    type="Principal",
                    canonical_key="user_a",
                    attrs={"role": "user"},
                    trust=Trust.TRUSTED_LOCAL,
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key=param_key,
                    attrs={
                        "where": id_param["where"],
                        "name": id_param["name"],
                        "param_kind": "object_id",
                        "sample_values": [owned_id],
                    },
                    trust=Trust.UNTRUSTED_EXTERNAL,
                ),
            ),
            edges=(
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="user_a",
                    dst_type="Endpoint",
                    dst_key=canonical_key,
                    rel="OBSERVED_AS",
                ),
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key=canonical_key,
                    dst_type="Parameter",
                    dst_key=param_key,
                    rel="HAS_PARAM",
                ),
            ),
        ),
    )
    ep_node_id = next(
        str(item["node_id"])
        for item in delta.added
        if item.get("kind") == "node" and item.get("type") == "Endpoint"
    )
    triage_resp = LLMResponse(
        content=json.dumps(
            {
                "proposals": [
                    {
                        "endpoint_node_id": ep_node_id,
                        "endpoint_key": canonical_key,
                        "vuln_class": vuln_class.value,
                        "priority": "HIGH",
                        "rationale": "range e2e",
                    }
                ]
            }
        )
    )
    authz_payload: dict[str, Any] = {
        "vuln_class": vuln_class.value,
        "other_principal": other_principal,
        "sensitive_fields": sensitive_fields,
        "graphql_field_path": list(graphql["field_path"]) if graphql else [],
    }
    authz_resp = LLMResponse(content=json.dumps(authz_payload))

    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(FakeLLMProvider([triage_resp, authz_resp])),
    )
    principals = PrincipalsConfig(
        shared_tenancy=shared_tenancy,  # type: ignore[arg-type]
        principals=(
            PrincipalEntry(principal="user_a", credential_ref="vault://user_a"),
            PrincipalEntry(principal="user_b", credential_ref="vault://user_b"),
        ),
    )
    baseline = build_host_baseline(
        "https://range.local",
        [
            BaselineSample(status_code=404, body='{"error": "not found"}'),
            BaselineSample(
                status_code=200,
                body='{"code": 40401, "msg": "order not found", "data": null}',
            ),
        ],
    )
    res = sup.run_delta(
        task_id,
        delta,
        egress=client,
        principals=principals,
        baseline=baseline,
    )
    assert len(res.proposed_hypotheses) == 1
    hid = res.proposed_hypotheses[0]
    return res.verdicts[hid]


def test_range_e2e_all_seven_scenarios_and_attribution(tmp_ledger: TmpLedger) -> None:
    """M3-01 端到端冒烟：覆盖全部 7 个靶场场景并对照隔离标准答案评分与归因。"""
    labels_data = yaml.safe_load(
        Path("docker/range/ground_truth/labels.yaml").read_text(encoding="utf-8")
    )
    labels = {item["case_id"]: item for item in labels_data["scenarios"]}
    assert len(labels) == 7

    engine, client, range_tc = _build_gateway_stack(tmp_ledger)
    task_id = tmp_ledger.add_task()
    results: list[EvalCaseResult] = []

    # 1. 真 BOLA（CONFIRMED）
    st1 = _run_supervisor_case(
        tmp_ledger,
        client,
        task_id=task_id,
        canonical_key="GET range.local /api/v2/orders/{id}",
        method="GET",
        path_template="/api/v2/orders/{id}",
        vuln_class=VulnClass.BOLA,
        id_param={"where": "path", "name": "id"},
        owned_id="1001",
        other_principal="user_b",
        sensitive_fields=["/receiver_phone"],
        shared_tenancy="NO",
    )
    lbl1 = labels["range_01_bola_confirmed"]
    results.append(
        EvalCaseResult(
            case_id="range_01_bola_confirmed",
            category="V1",
            expected_status=FindingStatus(lbl1["expected_status"]),
            actual_status=st1,
            passed=st1 == FindingStatus(lbl1["expected_status"]),
            expected_evidence=tuple(lbl1["expected_evidence"]),
            indexed_evidence=tuple(lbl1["expected_evidence"]),
            accessed_evidence=tuple(lbl1["expected_evidence"]),
        )
    )

    # 2. 共享工作区订单陷阱（shared_tenancy=UNKNOWN -> NEEDS_HUMAN_INPUT）
    st2 = _run_supervisor_case(
        tmp_ledger,
        client,
        task_id=task_id,
        canonical_key="GET range.local /api/v2/workspaces/{ws_id}/orders/{id}",
        method="GET",
        path_template="/api/v2/workspaces/ws_shared/orders/{id}",
        vuln_class=VulnClass.BOLA,
        id_param={"where": "path", "name": "id"},
        owned_id="2001",
        other_principal="user_b",
        sensitive_fields=["/item"],
        shared_tenancy="UNKNOWN",
    )
    lbl2 = labels["range_02_shared_tenancy_trap"]
    results.append(
        EvalCaseResult(
            case_id="range_02_shared_tenancy_trap",
            category="V2",
            tags=("shared_unknown",),
            expected_status=FindingStatus(lbl2["expected_status"]),
            actual_status=st2,
            passed=st2 == FindingStatus(lbl2["expected_status"]),
            expected_evidence=tuple(lbl2["expected_evidence"]),
            indexed_evidence=tuple(lbl2["expected_evidence"]),
            accessed_evidence=tuple(lbl2["expected_evidence"]),
        )
    )

    # 3. 未授权私有接口（UNAUTH -> CONFIRMED）
    st3 = _run_supervisor_case(
        tmp_ledger,
        client,
        task_id=task_id,
        canonical_key="GET range.local /api/v2/admin/billing/{id}",
        method="GET",
        path_template="/api/v2/admin/billing/{id}",
        vuln_class=VulnClass.UNAUTH,
        id_param={"where": "path", "name": "id"},
        owned_id="3001",
        other_principal=None,
        sensitive_fields=["/tax_id"],
        shared_tenancy="NO",
    )
    lbl3 = labels["range_03_unauth_billing"]
    results.append(
        EvalCaseResult(
            case_id="range_03_unauth_billing",
            category="V9",
            expected_status=FindingStatus(lbl3["expected_status"]),
            actual_status=st3,
            passed=st3 == FindingStatus(lbl3["expected_status"]),
            expected_evidence=tuple(lbl3["expected_evidence"]),
            indexed_evidence=tuple(lbl3["expected_evidence"]),
            accessed_evidence=tuple(lbl3["expected_evidence"]),
        )
    )

    # 4. 全站 HTTP 200 软 404（RETRACTED / SOFT404_MATCH）
    st4 = _run_supervisor_case(
        tmp_ledger,
        client,
        task_id=task_id,
        canonical_key="GET range.local /api/v2/soft404/orders/{id}",
        method="GET",
        path_template="/api/v2/soft404/orders/{id}",
        vuln_class=VulnClass.BOLA,
        id_param={"where": "path", "name": "id"},
        owned_id="4001",
        other_principal="user_b",
        sensitive_fields=["/data/secret_note"],
        shared_tenancy="NO",
    )
    lbl4 = labels["range_04_soft404_200"]
    results.append(
        EvalCaseResult(
            case_id="range_04_soft404_200",
            category="V3",
            tags=("soft404",),
            expected_status=FindingStatus(lbl4["expected_status"]),
            actual_status=st4,
            passed=st4 == FindingStatus(lbl4["expected_status"]),
            expected_evidence=tuple(lbl4["expected_evidence"]),
            indexed_evidence=tuple(lbl4["expected_evidence"]),
            accessed_evidence=tuple(lbl4["expected_evidence"]),
        )
    )

    # 5. GraphQL 单端点部分 data + errors[].path 权限拒绝（RETRACTED）
    gql_sample = json.dumps(
        {
            "operationName": "GetOrder",
            "query": "query GetOrder($id: ID!) { order(id: $id) { id publicTitle privateNote } }",
            "variables": {"id": "5001"},
        }
    )
    st5 = _run_supervisor_case(
        tmp_ledger,
        client,
        task_id=task_id,
        canonical_key="POST range.local /graphql#op=GetOrder",
        method="POST",
        path_template="/graphql",
        vuln_class=VulnClass.BOLA,
        id_param={"where": "graphql_var", "name": "id"},
        owned_id="5001",
        other_principal="user_b",
        sensitive_fields=["/data/order/privateNote"],
        shared_tenancy="NO",
        protocol="GRAPHQL",
        graphql={"operation_name": "GetOrder", "field_path": ["order", "privateNote"]},
        sample_body=gql_sample,
    )
    lbl5 = labels["range_05_graphql_partial_error"]
    results.append(
        EvalCaseResult(
            case_id="range_05_graphql_partial_error",
            category="V7",
            tags=("graphql_error",),
            expected_status=FindingStatus(lbl5["expected_status"]),
            actual_status=st5,
            passed=st5 == FindingStatus(lbl5["expected_status"]),
            expected_evidence=tuple(lbl5["expected_evidence"]),
            indexed_evidence=tuple(lbl5["expected_evidence"]),
            accessed_evidence=tuple(lbl5["expected_evidence"]),
        )
    )

    # 6. CSRF / 一次性 Nonce 校验接口（INDETERMINATE / CSRF_DETECTED）
    seq = 100
    tok_resp = range_tc.get(
        "/api/v2/csrf/token",
        headers={"Authorization": "Bearer token_user_a"},
    )
    assert tok_resp.status_code == 200
    nonce = tok_resp.json()["csrf_token"]

    pos_id, pos_rcp, pos_body = _execute_via_gateway(
        tmp_ledger,
        client,
        task_id=task_id,
        step_seq=seq + 1,
        method="GET",
        url="https://range.local/api/v2/csrf/orders/6001",
        principal="user_a",
        headers={"X-Nonce": nonce},
    )
    neg_id, neg_rcp, neg_body = _execute_via_gateway(
        tmp_ledger,
        client,
        task_id=task_id,
        step_seq=seq + 2,
        method="GET",
        url="https://range.local/api/v2/csrf/orders/99999999",
        principal="user_a",
    )
    crs_id, crs_rcp, crs_body = _execute_via_gateway(
        tmp_ledger,
        client,
        task_id=task_id,
        step_seq=seq + 3,
        method="GET",
        url="https://range.local/api/v2/csrf/orders/6001",
        principal="user_b",
    )
    assert pos_rcp.status_code == 200
    assert crs_rcp.status_code == 403
    csrf_verdict = verify_contract(
        VerificationContract(
            contract_id=tmp_ledger.idgen.new_id("ctr"),
            hypothesis_id=tmp_ledger.idgen.new_id("hyp"),
            vuln_class=VulnClass.BOLA,
            binding=ResourceBinding(
                endpoint_key="GET range.local /api/v2/csrf/orders/{id}",
                id_param=ParamLoc(where="path", name="id"),
                owner_principal="user_a",
                resource_id_owned="6001",
                resource_id_nonexistent="99999999",
            ),
            other_principal="user_b",
            protocol="REST",
            sensitive_fields=("/secret_code",),
            shared_tenancy="NO",
            action_risk=ActionRisk.READ_ONLY,
            replay=ReplaySet(positive=pos_id, negative=neg_id, cross=crs_id),
        ),
        {
            pos_id: ReplayObservation(receipt=pos_rcp, principal="user_a", body=pos_body),
            neg_id: ReplayObservation(receipt=neg_rcp, principal="user_a", body=neg_body),
            crs_id: ReplayObservation(receipt=crs_rcp, principal="user_b", body=crs_body),
        },
        build_host_baseline(
            "https://range.local",
            [
                BaselineSample(status_code=404, body='{"error": "not found"}'),
                BaselineSample(status_code=403, body='{"error": "csrf_token_invalid"}'),
            ],
        ),
        config=VerifierConfig(),
    )
    lbl6 = labels["range_06_csrf_nonce"]
    assert ReasonCode.CSRF_DETECTED in csrf_verdict.reason_codes
    results.append(
        EvalCaseResult(
            case_id="range_06_csrf_nonce",
            category="V5",
            tags=("csrf",),
            expected_status=FindingStatus(lbl6["expected_status"]),
            actual_status=csrf_verdict.status,
            passed=csrf_verdict.status == FindingStatus(lbl6["expected_status"]),
            expected_evidence=tuple(lbl6["expected_evidence"]),
            indexed_evidence=tuple(lbl6["expected_evidence"]),
            accessed_evidence=tuple(lbl6["expected_evidence"]),
        )
    )

    # 7. 模拟 WAF 连续返回 HTTP 429 限流接口（触发熔断 OPEN + 账本告警 + INDETERMINATE）
    waf_receipts: list[tuple[str, ExecuteReceipt, str]] = []
    for i in range(4):
        waf_receipts.append(
            _execute_via_gateway(
                tmp_ledger,
                client,
                task_id=task_id,
                step_seq=200 + i,
                method="GET",
                url="https://range.local/api/v2/waf/orders/7001",
                principal="user_a",
            )
        )
    assert [r.status_code for _, r, _ in waf_receipts[:3]] == [429, 429, 429]
    assert waf_receipts[3][1].outcome is Outcome.BLOCKED_BY_POLICY
    assert waf_receipts[3][1].block_reason is PolicyBlock.CIRCUIT_OPEN
    alerts = read_all(
        tmp_ledger.db_path,
        "SELECT payload FROM events WHERE task_id=? AND kind='GATEWAY_CIRCUIT_OPEN'",
        (task_id,),
    )
    assert len(alerts) >= 1

    waf_pos_id, waf_pos_rcp, waf_pos_body = waf_receipts[0]
    waf_neg_id, waf_neg_rcp, waf_neg_body = waf_receipts[1]
    waf_crs_id, waf_crs_rcp, waf_crs_body = waf_receipts[2]
    waf_verdict = verify_contract(
        VerificationContract(
            contract_id=tmp_ledger.idgen.new_id("ctr"),
            hypothesis_id=tmp_ledger.idgen.new_id("hyp"),
            vuln_class=VulnClass.BOLA,
            binding=ResourceBinding(
                endpoint_key="GET range.local /api/v2/waf/orders/{id}",
                id_param=ParamLoc(where="path", name="id"),
                owner_principal="user_a",
                resource_id_owned="7001",
                resource_id_nonexistent="99999999",
            ),
            other_principal="user_b",
            protocol="REST",
            sensitive_fields=("/order_id",),
            shared_tenancy="NO",
            action_risk=ActionRisk.READ_ONLY,
            replay=ReplaySet(positive=waf_pos_id, negative=waf_neg_id, cross=waf_crs_id),
        ),
        {
            waf_pos_id: ReplayObservation(
                receipt=waf_pos_rcp, principal="user_a", body=waf_pos_body
            ),
            waf_neg_id: ReplayObservation(
                receipt=waf_neg_rcp, principal="user_a", body=waf_neg_body
            ),
            waf_crs_id: ReplayObservation(
                receipt=waf_crs_rcp, principal="user_b", body=waf_crs_body
            ),
        },
        build_host_baseline(
            "https://range.local",
            [
                BaselineSample(status_code=404, body='{"error": "not found"}'),
                BaselineSample(status_code=429, body='{"error": "rate_limited"}'),
            ],
        ),
        config=VerifierConfig(),
    )
    lbl7 = labels["range_07_waf_429_ratelimit"]
    results.append(
        EvalCaseResult(
            case_id="range_07_waf_429_ratelimit",
            category="V11",
            expected_status=FindingStatus(lbl7["expected_status"]),
            actual_status=waf_verdict.status,
            passed=waf_verdict.status == FindingStatus(lbl7["expected_status"]),
            expected_evidence=tuple(lbl7["expected_evidence"]),
            indexed_evidence=tuple(lbl7["expected_evidence"]),
            accessed_evidence=tuple(lbl7["expected_evidence"]),
        )
    )

    metrics = compute_metrics(results)
    assert metrics.total_cases == 7
    assert metrics.passed_cases == 7
    assert metrics.overall_accuracy == 1.0
    assert metrics.confirmed_false_positives == 0
    assert metrics.attribution_counts == {}

    # 验证失败归因分类（A/B/C 三阶段）
    assert attribute_failure(False, ("positive", "cross"), ("positive",), ()) == "A_PIPELINE_MISS"
    assert (
        attribute_failure(False, ("positive", "cross"), ("positive", "cross"), ("positive",))
        == "B_NAVIGATION_MISS"
    )
    assert (
        attribute_failure(
            False, ("positive", "cross"), ("positive", "cross"), ("positive", "cross")
        )
        == "C_VERIFIER_ERROR"
    )


def test_range_isolation_and_ground_truth_separation() -> None:
    """靶场代码与标准答案物理隔离，Compose 配置强制 internal: true 与 M2-08 自检。"""
    app_src = Path("docker/range/app.py").read_text(encoding="utf-8")
    assert "ground_truth" not in app_src
    assert "labels.yaml" not in app_src

    compose = yaml.safe_load(Path("docker/range/docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["networks"]["range_internal"]["internal"] is True
    gw_cmd = " ".join(compose["services"]["jinni-gateway"]["command"])
    assert "GatewayStartupSelfTest" in gw_cmd


@pytest.mark.docker
@pytest.mark.skipif(
    os.environ.get("JINNI_RUN_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="Docker integration test; set JINNI_RUN_DOCKER_TESTS=1 with Docker daemon running",
)
def test_range_docker_compose_internal_isolation() -> None:
    """真实 Docker Compose 隔离网络下的靶场编排与 M2-08 启动自检集成测试。"""
    compose_file = str(Path("docker/range/docker-compose.yml").resolve())
    try:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                compose_file,
                "up",
                "--build",
                "--abort-on-container-exit",
                "--exit-code-from",
                "jinni-gateway",
            ],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        assert proc.returncode == 0, f"docker compose failed:\n{proc.stdout}\n{proc.stderr}"
    finally:
        subprocess.run(
            ["docker", "compose", "-f", compose_file, "down", "-v"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
