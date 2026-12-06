"""M2-09 单元测试：HttpGatewayClient 重试策略、预算扣减、网关幂等去重与协议错误处理。"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
from starlette.testclient import TestClient
from tests.conftest import TmpLedger

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ApprovalRef, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome
from jinni.gateway.client import (
    GatewayClientError,
    HttpGatewayClient,
    make_ledger_budget_recorder,
)
from jinni.gateway.port import EgressPort
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    compute_http_request_digest,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.reader import read_all


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


class _AsgiBridgeTransport(httpx.BaseTransport):
    """将同步 httpx.Client 请求桥接到 Starlette ASGI 应用，并支持按次注入网络故障。"""

    def __init__(
        self,
        test_client: TestClient,
        *,
        on_call: Callable[[int, httpx.Request, TestClient], httpx.Response] | None = None,
    ) -> None:
        self._tc = test_client
        self._on_call = on_call
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        if self._on_call is not None:
            return self._on_call(self.calls, request, self._tc)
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


def _setup_gateway(
    tmp_ledger: TmpLedger,
    upstream_handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[GatewayEngine, TestClient]:
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer CANARY_CLIENT_TOKEN_001"},
    )
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=tmp_ledger.cas,
        intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(100),
        transport_factory=lambda _ip: httpx.MockTransport(upstream_handler),
    )
    app = create_gateway_app(engine)
    return engine, TestClient(app)


def test_readonly_timeout_retries_dedup_and_charges_budget(tmp_ledger: TmpLedger) -> None:
    """READ_ONLY 首次响应在网络层超时丢失 → 客户端重试成功、网关幂等去重、每次尝试均计入预算。"""
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, http=5)
    intent = tmp_ledger.new_intent(
        task_id,
        risk=ActionRisk.READ_ONLY,
        key="ro-retry-1",
        digest=compute_http_request_digest(
            method="GET",
            url="https://api.example.com/v1/orders/1",
            principal="user_a",
        ),
    )
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)

    engine, tc = _setup_gateway(
        tmp_ledger,
        lambda _r: httpx.Response(
            200, headers={"Content-Type": "application/json"}, text='{"v":1}'
        ),
    )

    def flaky_after_gateway(
        call_no: int, request: httpx.Request, client: TestClient
    ) -> httpx.Response:
        # 第 1 次：请求实际已送达网关并执行完毕，但响应在回传途中超时丢失
        resp = client.request(
            request.method,
            str(request.url.path),
            content=request.read(),
            headers=dict(request.headers),
        )
        if call_no == 1:
            raise httpx.ReadTimeout("simulated response drop after gateway executed")
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
        )

    transport = _AsgiBridgeTransport(tc, on_call=flaky_after_gateway)
    recorder = make_ledger_budget_recorder(tmp_ledger.writer, tmp_ledger.clock)
    slept: list[float] = []

    with tc, HttpGatewayClient(
        "http://gateway.local",
        max_readonly_retries=2,
        retry_backoff_ms=50,
        transport=transport,
        clock=tmp_ledger.clock,
        sleep=slept.append,
        budget_recorder=recorder,
    ) as client:
        assert isinstance(client, EgressPort)
        req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent.intent_id,
            idempotency_key=intent.idempotency_key,
            method="GET",
            url="https://api.example.com/v1/orders/1",  # type: ignore[arg-type]
            principal="user_a",
            action_risk=ActionRisk.READ_ONLY,
        )
        rcp = client.execute(req)

    assert rcp.outcome is Outcome.OK
    assert rcp.status_code == 200
    assert rcp.attempt == 2
    assert rcp.evidence_id is not None
    assert client.total_attempts == 2
    assert slept == [0.05]
    # 网关侧按 (task_id, idempotency_key) 幂等去重：上游仅被调用 1 次
    assert engine.upstream_call_count == 1

    # 两次尝试全部记入 SQLite 预算账本
    b_row = read_all(tmp_ledger.db_path, "SELECT used_http_requests FROM budgets")[0]
    assert int(b_row["used_http_requests"]) == 2
    ledger_rows = read_all(
        tmp_ledger.db_path, "SELECT d_http_requests, reason FROM budget_ledger ORDER BY entry_id"
    )
    assert [(int(r["d_http_requests"]), str(r["reason"])) for r in ledger_rows] == [
        (1, "RETRY"),
        (1, "RETRY"),
    ]


def test_state_mutating_never_retries_on_timeout_and_charges_budget(tmp_ledger: TmpLedger) -> None:
    """STATE_MUTATING 写操作超时绝不重试，直接返回 TRANSPORT_ERROR 并记录失败预算。"""
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, http=5)
    intent = tmp_ledger.new_intent(
        task_id,
        risk=ActionRisk.STATE_MUTATING,
        key="mut-no-retry-1",
        digest=compute_http_request_digest(
            method="POST",
            url="https://api.example.com/v1/orders",
            principal="user_a",
        ),
    )
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)

    engine, tc = _setup_gateway(
        tmp_ledger,
        lambda _r: httpx.Response(200, text='{"mutated":true}'),
    )

    def always_timeout(_call_no: int, _req: httpx.Request, _client: TestClient) -> httpx.Response:
        raise httpx.ReadTimeout("network timeout on write")

    transport = _AsgiBridgeTransport(tc, on_call=always_timeout)
    recorder = make_ledger_budget_recorder(tmp_ledger.writer, tmp_ledger.clock)

    with tc, HttpGatewayClient(
        "http://gateway.local",
        max_readonly_retries=3,
        retry_backoff_ms=0,
        transport=transport,
        clock=tmp_ledger.clock,
        budget_recorder=recorder,
    ) as client:
        req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent.intent_id,
            idempotency_key=intent.idempotency_key,
            method="POST",
            url="https://api.example.com/v1/orders",  # type: ignore[arg-type]
            principal="user_a",
            action_risk=ActionRisk.STATE_MUTATING,
            approval=ApprovalRef(approval_id="apr_1"),
        )
        rcp = client.execute(req)

    assert rcp.outcome is Outcome.TRANSPORT_ERROR
    assert rcp.attempt == 1
    assert client.total_attempts == 1
    assert transport.calls == 1
    assert engine.upstream_call_count == 0

    b_row = read_all(tmp_ledger.db_path, "SELECT used_http_requests FROM budgets")[0]
    assert int(b_row["used_http_requests"]) == 1
    ledger_rows = read_all(tmp_ledger.db_path, "SELECT reason FROM budget_ledger")
    assert [str(r["reason"]) for r in ledger_rows] == ["FAILED"]


def test_readonly_retry_stops_when_budget_exhausted(tmp_ledger: TmpLedger) -> None:
    """预算仅剩 1 次 HTTP 请求时，READ_ONLY 首试超时耗尽预算，禁止发起第 2 次重试。"""
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, http=1)
    intent = tmp_ledger.new_intent(
        task_id,
        risk=ActionRisk.READ_ONLY,
        key="ro-budget-cap",
        digest=compute_http_request_digest(
            method="GET",
            url="https://api.example.com/v1/orders/1",
            principal="anon",
        ),
    )
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)

    _, tc = _setup_gateway(tmp_ledger, lambda _r: httpx.Response(200, text="ok"))

    def always_timeout(_call_no: int, _req: httpx.Request, _client: TestClient) -> httpx.Response:
        raise httpx.ConnectTimeout("timeout")

    transport = _AsgiBridgeTransport(tc, on_call=always_timeout)
    recorder = make_ledger_budget_recorder(tmp_ledger.writer, tmp_ledger.clock)

    with tc, HttpGatewayClient(
        "http://gateway.local",
        max_readonly_retries=3,
        retry_backoff_ms=0,
        transport=transport,
        clock=tmp_ledger.clock,
        budget_recorder=recorder,
    ) as client:
        req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent.intent_id,
            idempotency_key=intent.idempotency_key,
            method="GET",
            url="https://api.example.com/v1/orders/1",  # type: ignore[arg-type]
            principal="anon",
            action_risk=ActionRisk.READ_ONLY,
        )
        rcp = client.execute(req)

    assert rcp.outcome is Outcome.TRANSPORT_ERROR
    assert client.total_attempts == 1
    assert transport.calls == 1
    b_row = read_all(tmp_ledger.db_path, "SELECT used_http_requests, exhausted FROM budgets")[0]
    assert int(b_row["used_http_requests"]) == 1
    assert int(b_row["exhausted"]) == 1


def test_gateway_protocol_403_error_raises_without_retry(tmp_ledger: TmpLedger) -> None:
    """未登记 intent 返回 403 INTENT_REJECTED，客户端抛出 GatewayClientError 且不重试。"""
    task_id = tmp_ledger.add_task()
    missing_intent_id = tmp_ledger.idgen.new_id("int")

    _, tc = _setup_gateway(tmp_ledger, lambda _r: httpx.Response(200, text="ok"))
    transport = _AsgiBridgeTransport(tc)

    with tc, HttpGatewayClient(
        "http://gateway.local",
        max_readonly_retries=2,
        retry_backoff_ms=0,
        transport=transport,
        clock=tmp_ledger.clock,
    ) as client:
        req = ExecuteRequest(
            task_id=task_id,
            intent_id=missing_intent_id,
            idempotency_key="missing-intent",
            method="GET",
            url="https://api.example.com/v1/orders/1",  # type: ignore[arg-type]
            principal="anon",
            action_risk=ActionRisk.READ_ONLY,
        )
        with pytest.raises(GatewayClientError) as exc_info:
            client.execute(req)

    assert exc_info.value.status_code == 403
    assert exc_info.value.error_code == "INTENT_REJECTED"
    assert client.total_attempts == 1
