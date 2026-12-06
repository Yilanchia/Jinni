"""M2-09 参数化 EgressPort 契约测试：ReplayEgress 与 HttpGatewayClient 共跑同一套契约。"""

from __future__ import annotations

import base64
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ApprovalRef, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.port import EgressPort
from jinni.gateway.replay import ReplayEgress, ReplayStub
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    InMemoryIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.ledger.cas import Cas

CANARY_COOKIE = "CANARY_CONTRACT_COOKIE_8899aabb"
CANARY_API_KEY = "CANARY_CONTRACT_APIKEY_ccddeeff"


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


@dataclass
class _ContractHarness:
    backend_name: str
    egress: EgressPort
    cas: Cas
    idgen: SeqIdGen
    task_id: str
    _intents: InMemoryIntentVerifier | None = None

    def make_request(
        self,
        *,
        method: str = "GET",
        url: str = "https://api.example.com/v1/orders/1001",
        principal: str = "user_a",
        risk: ActionRisk = ActionRisk.READ_ONLY,
        body_b64: str | None = None,
        approval: ApprovalRef | None = None,
        idempotency_key: str | None = None,
    ) -> ExecuteRequest:
        intent_id = self.idgen.new_id("int")
        key = idempotency_key or f"k-{intent_id}"
        if self._intents is not None:
            self._intents.register(
                self.task_id,
                intent_id,
                status="SENT",
                action_risk=risk,
                idempotency_key=key,
            )
        return ExecuteRequest(
            task_id=self.task_id,
            intent_id=intent_id,
            idempotency_key=key,
            method=method,  # type: ignore[arg-type]
            url=url,  # type: ignore[arg-type]
            principal=principal,
            action_risk=risk,
            body_b64=body_b64,
            approval=approval,
        )


def _mock_upstream(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    method = request.method.upper()
    if method == "GET" and url == "https://api.example.com/v1/orders/1001":
        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": f"sid={CANARY_COOKIE}; HttpOnly",
            },
            text=f'{{"order_id": 1001, "api_key": "{CANARY_API_KEY}"}}',
        )
    if method == "GET" and url == "https://api.example.com/v1/error":
        return httpx.Response(
            503,
            headers={"Content-Type": "application/json"},
            text='{"error": "upstream unavailable"}',
        )
    if method == "GET" and url == "https://api.example.com/v1/redirect":
        return httpx.Response(
            302,
            headers={"Location": "https://other.example.com/landing"},
            text="",
        )
    if method == "POST" and url == "https://api.example.com/v1/orders":
        return httpx.Response(
            201,
            headers={"Content-Type": "application/json"},
            text='{"created": true}',
        )
    if method == "POST" and url == "https://api.example.com/graphql":
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            text='{"data": {"order": {"id": 1001}}}',
        )
    if method == "GET" and url == "https://api.example.com/v1/unreachable":
        raise httpx.ConnectError("simulated unreachable upstream")
    return httpx.Response(404, text='{"error": "not found"}')


@pytest.fixture(params=["replay", "http_gateway"])
def egress_harness(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[_ContractHarness]:
    backend = str(request.param)
    cas = Cas(tmp_path / f"blobs_{backend}")
    idgen = SeqIdGen(start=1)
    task_id = idgen.new_id("tsk")

    if backend == "replay":
        stubs = [
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/v1/orders/1001",
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Set-Cookie": f"sid={CANARY_COOKIE}; HttpOnly",
                },
                body=f'{{"order_id": 1001, "api_key": "{CANARY_API_KEY}"}}',
            ),
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/v1/error",
                status_code=503,
                headers={"Content-Type": "application/json"},
                body='{"error": "upstream unavailable"}',
            ),
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/v1/redirect",
                status_code=302,
                headers={"Location": "https://other.example.com/landing"},
                body="",
            ),
            ReplayStub(
                principal="user_a",
                method="POST",
                url="https://api.example.com/v1/orders",
                status_code=201,
                headers={"Content-Type": "application/json"},
                body='{"created": true}',
            ),
            ReplayStub(
                principal="user_a",
                method="POST",
                url="https://api.example.com/graphql",
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"data": {"order": {"id": 1001}}}',
            ),
        ]
        egress: EgressPort = ReplayEgress(cas, idgen, stubs=stubs)
        yield _ContractHarness(
            backend_name=backend,
            egress=egress,
            cas=cas,
            idgen=idgen,
            task_id=task_id,
        )
        return

    intents = InMemoryIntentVerifier()
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer CANARY_VAULT_SECRET_9999"},
    )
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=cas,
        intent_verifier=intents,
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(1000),
        transport_factory=lambda _ip: httpx.MockTransport(_mock_upstream),
    )
    app = create_gateway_app(engine)
    with TestClient(app) as tc, HttpGatewayClient(
        "http://gateway.local",
        max_readonly_retries=0,
        transport=_AsgiTransport(tc),
        clock=FixedClock(1_700_000_000_000),
    ) as client:
        yield _ContractHarness(
            backend_name=backend,
            egress=client,
            cas=cas,
            idgen=idgen,
            task_id=task_id,
            _intents=intents,
        )


def test_contract_implements_protocol(egress_harness: _ContractHarness) -> None:
    assert isinstance(egress_harness.egress, EgressPort)


def test_contract_ok_sanitized_and_persisted_in_cas(egress_harness: _ContractHarness) -> None:
    req = egress_harness.make_request()
    rcp = egress_harness.egress.execute(req)

    assert rcp.intent_id == req.intent_id
    assert rcp.outcome is Outcome.OK
    assert rcp.status_code == 200
    assert rcp.evidence_id is not None and rcp.evidence_id.startswith("ev_")
    assert rcp.evidence_sha256 is not None
    assert egress_harness.cas.verify(rcp.evidence_sha256) is True

    # 凭据零泄露：响应头与 CAS 报文均已脱敏
    lower_headers = {k.lower(): v for k, v in rcp.response_headers_sanitized.items()}
    assert CANARY_COOKIE not in lower_headers.get("set-cookie", "")
    cas_text = egress_harness.cas.get(rcp.evidence_sha256).decode("utf-8")
    assert CANARY_COOKIE not in cas_text
    assert CANARY_API_KEY not in cas_text


def test_contract_upstream_5xx_returns_upstream_error_with_evidence(
    egress_harness: _ContractHarness,
) -> None:
    req = egress_harness.make_request(url="https://api.example.com/v1/error")
    rcp = egress_harness.egress.execute(req)

    assert rcp.outcome is Outcome.UPSTREAM_ERROR
    assert rcp.status_code == 503
    assert rcp.evidence_id is not None
    assert rcp.evidence_sha256 is not None
    assert egress_harness.cas.verify(rcp.evidence_sha256) is True


def test_contract_redirect_returned_as_data_not_followed(
    egress_harness: _ContractHarness,
) -> None:
    req = egress_harness.make_request(url="https://api.example.com/v1/redirect")
    rcp = egress_harness.egress.execute(req)

    assert rcp.outcome is Outcome.OK
    assert rcp.status_code == 302
    assert rcp.redirect_location == "https://other.example.com/landing"
    assert rcp.evidence_id is not None


def test_contract_e3_write_gate_blocks_without_approval_and_allows_with_approval(
    egress_harness: _ContractHarness,
) -> None:
    req_blocked = egress_harness.make_request(
        method="POST",
        url="https://api.example.com/v1/orders",
        risk=ActionRisk.STATE_MUTATING,
        approval=None,
    )
    rcp_blocked = egress_harness.egress.execute(req_blocked)
    assert rcp_blocked.outcome is Outcome.BLOCKED_BY_POLICY
    assert rcp_blocked.block_reason is PolicyBlock.WRITE_NOT_APPROVED
    assert rcp_blocked.evidence_id is None

    req_ok = egress_harness.make_request(
        method="POST",
        url="https://api.example.com/v1/orders",
        risk=ActionRisk.STATE_MUTATING,
        approval=ApprovalRef(approval_id="apr_contract_1"),
    )
    rcp_ok = egress_harness.egress.execute(req_ok)
    assert rcp_ok.outcome is Outcome.OK
    assert rcp_ok.status_code == 201
    assert rcp_ok.evidence_id is not None


def test_contract_e5_readonly_graphql_post_allowed(egress_harness: _ContractHarness) -> None:
    gql_b64 = base64.b64encode(b'{"query": "query GetOrder { order { id } }"}').decode("ascii")
    req = egress_harness.make_request(
        method="POST",
        url="https://api.example.com/graphql",
        risk=ActionRisk.READ_ONLY,
        body_b64=gql_b64,
    )
    rcp = egress_harness.egress.execute(req)

    assert rcp.outcome is Outcome.OK
    assert rcp.status_code == 200
    assert rcp.evidence_id is not None


def test_contract_unreachable_returns_transport_error(egress_harness: _ContractHarness) -> None:
    req = egress_harness.make_request(url="https://api.example.com/v1/unreachable")
    rcp = egress_harness.egress.execute(req)

    assert rcp.outcome is Outcome.TRANSPORT_ERROR
    assert rcp.evidence_id is None
