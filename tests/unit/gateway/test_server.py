"""M2-01, M2-03, M2-07 单元测试：Starlette 网关服务、CONNECT 405、intent 校验、
幂等去重、301/302/307/308 重定向控制、E3 写操作门禁与 E5 method/risk 一致性。
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient
from tests.conftest import TmpLedger

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    InMemoryIntentVerifier,
    LedgerIntentVerifier,
    compute_http_request_digest,
    create_gateway_app,
)
from jinni.ledger.cas import Cas

_IDGEN = SeqIdGen(1)
TASK_1 = _IDGEN.new_id("tsk")
INT_1 = _IDGEN.new_id("int")
INT_2 = _IDGEN.new_id("int")
INT_MISSING = _IDGEN.new_id("int")


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


def _make_engine(
    tmp_path: Path,
    handler: Any,
    *,
    intents: InMemoryIntentVerifier | LedgerIntentVerifier | None = None,
    approval_verifier: Any = None,
) -> tuple[GatewayEngine, Cas, InMemoryIntentVerifier | LedgerIntentVerifier]:
    cas = Cas(tmp_path / "blobs")
    ver: InMemoryIntentVerifier | LedgerIntentVerifier = (
        intents if intents is not None else InMemoryIntentVerifier()
    )
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=cas,
        intent_verifier=ver,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(1),
        approval_verifier=approval_verifier,
        transport_factory=lambda _ip: httpx.MockTransport(handler),
    )
    return engine, cas, ver


def _req_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "task_id": TASK_1,
        "intent_id": INT_1,
        "idempotency_key": "k-1",
        "method": "GET",
        "url": "https://api.example.com/v1/orders/1",
        "headers": {"Accept": "application/json"},
        "principal": "anon",
        "action_risk": "READ_ONLY",
        "follow_redirects": False,
    }
    base.update(overrides)
    return base


def test_connect_method_returns_405_and_only_post_execute_exposed(tmp_path: Path) -> None:
    engine, _, _ = _make_engine(
        tmp_path, lambda _req: httpx.Response(200, text='{"ok":true}')
    )
    app = create_gateway_app(engine)

    with TestClient(app) as client:
        r_connect_root = client.request("CONNECT", "/")
        assert r_connect_root.status_code == 405

        r_connect_exec = client.request("CONNECT", "/v1/execute")
        assert r_connect_exec.status_code == 405

        r_get = client.get("/v1/execute")
        assert r_get.status_code == 405

        r_not_found = client.post("/v1/other", json={})
        assert r_not_found.status_code == 404


def test_intent_verification_with_real_ledger_and_idempotency(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    intent_sent = tmp_ledger.new_intent(
        task_id,
        risk=ActionRisk.READ_ONLY,
        key="idem-1",
        digest=compute_http_request_digest(
            method="GET",
            url="https://api.example.com/v1/orders/1",
            principal="anon",
        ),
    )
    tmp_ledger.intents.begin(intent_sent)
    tmp_ledger.intents.mark_sent(intent_sent.intent_id)

    intent_aborted = tmp_ledger.new_intent(task_id, risk=ActionRisk.READ_ONLY, key="idem-2")
    tmp_ledger.intents.begin(intent_aborted)
    tmp_ledger.intents.abort(intent_aborted.intent_id)

    verifier = LedgerIntentVerifier(tmp_ledger.db_path)
    engine, cas, _ = _make_engine(
        tmp_ledger.root,
        lambda _req: httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            text='{"id":1}',
        ),
        intents=verifier,
    )
    app = create_gateway_app(engine)

    with TestClient(app) as client:
        # 1. 不存在的 intent → 403
        r_missing = client.post(
            "/v1/execute",
            json=_req_payload(task_id=task_id, intent_id=INT_MISSING, idempotency_key="x"),
        )
        assert r_missing.status_code == 403
        assert engine.upstream_call_count == 0

        # 2. ABORTED 状态的 intent → 403
        r_aborted = client.post(
            "/v1/execute",
            json=_req_payload(
                task_id=task_id, intent_id=intent_aborted.intent_id, idempotency_key="idem-2"
            ),
        )
        assert r_aborted.status_code == 403
        assert engine.upstream_call_count == 0

        # 3. SENT 状态的 intent → 200 且 CAS 落盘带 evidence_id
        payload = _req_payload(
            task_id=task_id, intent_id=intent_sent.intent_id, idempotency_key="idem-1"
        )
        r_ok = client.post("/v1/execute", json=payload)
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert data["outcome"] == "OK"
        assert data["status_code"] == 200
        assert data["resolved_ip"] == "93.184.216.34"
        assert data["evidence_id"].startswith("ev_")
        assert cas.verify(data["evidence_sha256"]) is True
        assert engine.upstream_call_count == 1

        # 4. 相同 idempotency_key 重放 → 直接返回缓存回执，不重复向上游发包
        r_dup = client.post("/v1/execute", json=payload)
        assert r_dup.status_code == 200
        assert r_dup.json() == data
        assert engine.upstream_call_count == 1

        # 5a. 复用原 intent_sent 篡改 URL → 403 INTENT_REJECTED（request_digest 校验拦截）
        r_tampered = client.post(
            "/v1/execute",
            json=_req_payload(
                task_id=task_id,
                intent_id=intent_sent.intent_id,
                idempotency_key="idem-1",
                url="https://api.example.com/v1/orders/2",
            ),
        )
        assert r_tampered.status_code == 403

        # 5b. 新合法 SENT intent 复用已占用的 idempotency_key 但载荷不同 → 409 Conflict
        intent_conflict = tmp_ledger.new_intent(
            task_id,
            risk=ActionRisk.READ_ONLY,
            key="idem-conflict-ledger",
            digest=compute_http_request_digest(
                method="GET",
                url="https://api.example.com/v1/orders/2",
                principal="anon",
            ),
        )
        tmp_ledger.intents.begin(intent_conflict)
        tmp_ledger.intents.mark_sent(intent_conflict.intent_id)
        r_conflict = client.post(
            "/v1/execute",
            json=_req_payload(
                task_id=task_id,
                intent_id=intent_conflict.intent_id,
                idempotency_key="idem-1",
                url="https://api.example.com/v1/orders/2",
            ),
        )
        assert r_conflict.status_code == 409


@pytest.mark.parametrize("status_code", [301, 302, 307, 308])
def test_redirects_never_followed_and_recheck_blocks_internal_target(
    tmp_path: Path, status_code: int
) -> None:
    intents = InMemoryIntentVerifier()
    intents.register(TASK_1, INT_1, status="SENT", action_risk=ActionRisk.READ_ONLY)
    intents.register(TASK_1, INT_2, status="SENT", action_risk=ActionRisk.READ_ONLY)

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=status_code,
            headers={"Location": "https://127.0.0.1/internal-admin"},
            text="",
        )

    engine, _, _ = _make_engine(tmp_path, handler, intents=intents)
    app = create_gateway_app(engine)

    with TestClient(app) as client:
        r1 = client.post("/v1/execute", json=_req_payload(idempotency_key=f"redir-{status_code}"))
        assert r1.status_code == 200
        body = r1.json()
        assert body["outcome"] == "OK"
        assert body["status_code"] == status_code
        assert body["redirect_location"] == "https://127.0.0.1/internal-admin"
        assert engine.upstream_call_count == 1  # 未自动跟随

        # 新 intent 尝试跟进该 Location → 被 ScopeGuard 硬拦截
        r2 = client.post(
            "/v1/execute",
            json=_req_payload(
                intent_id=INT_2,
                idempotency_key=f"follow-{status_code}",
                url=body["redirect_location"],
            ),
        )
        assert r2.status_code == 200
        body2 = r2.json()
        assert body2["outcome"] == "BLOCKED_BY_POLICY"
        assert body2["block_reason"] in (
            PolicyBlock.OUT_OF_SCOPE.value,
            PolicyBlock.PRIVATE_IP.value,
        )
        assert engine.upstream_call_count == 1


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_e3_write_gate_blocks_without_approval_and_allows_with_approval(
    tmp_path: Path, method: str
) -> None:
    intents = InMemoryIntentVerifier()
    intents.register(TASK_1, INT_1, status="SENT", action_risk=ActionRisk.STATE_MUTATING)
    intents.register(TASK_1, INT_2, status="SENT", action_risk=ActionRisk.STATE_MUTATING)

    engine, _, _ = _make_engine(
        tmp_path,
        lambda _req: httpx.Response(200, text='{"updated":true}'),
        intents=intents,
    )
    app = create_gateway_app(engine)

    with TestClient(app) as client:
        # 无 ApprovalRef → 硬拦截 BLOCKED_BY_POLICY / WRITE_NOT_APPROVED
        r_blocked = client.post(
            "/v1/execute",
            json=_req_payload(
                intent_id=INT_1,
                idempotency_key=f"w-no-{method}",
                method=method,
                action_risk="STATE_MUTATING",
            ),
        )
        assert r_blocked.status_code == 200
        b = r_blocked.json()
        assert b["outcome"] == Outcome.BLOCKED_BY_POLICY.value
        assert b["block_reason"] == PolicyBlock.WRITE_NOT_APPROVED.value
        assert engine.upstream_call_count == 0

        # 携带 ApprovalRef → 放行执行
        r_ok = client.post(
            "/v1/execute",
            json=_req_payload(
                intent_id=INT_2,
                idempotency_key=f"w-ok-{method}",
                method=method,
                action_risk="STATE_MUTATING",
                approval={"approval_id": "apr_0001"},
            ),
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["outcome"] == Outcome.OK.value
        assert engine.upstream_call_count == 1


@pytest.mark.parametrize(
    ("method", "action_risk", "body_obj"),
    [
        ("GET", "STATE_MUTATING", None),
        ("HEAD", "STATE_MUTATING", None),
        ("OPTIONS", "STATE_MUTATING", None),
        ("PUT", "READ_ONLY", None),
        ("PATCH", "READ_ONLY", None),
        ("DELETE", "READ_ONLY", None),
        ("POST", "READ_ONLY", {"name": "rest-payload"}),
        ("POST", "READ_ONLY", {"query": "mutation { deleteUser(id: 1) }"}),
        ("POST", "PURE", None),
    ],
)
def test_e5_method_action_risk_mismatch_rejected(
    tmp_path: Path,
    method: str,
    action_risk: str,
    body_obj: dict[str, Any] | None,
) -> None:
    intents = InMemoryIntentVerifier()
    intents.register(TASK_1, INT_1, status="SENT", action_risk=ActionRisk(action_risk))
    engine, _, _ = _make_engine(
        tmp_path,
        lambda _req: httpx.Response(200, text='{"ok":true}'),
        intents=intents,
    )
    app = create_gateway_app(engine)

    body_b64 = (
        base64.b64encode(json.dumps(body_obj).encode("utf-8")).decode("ascii")
        if body_obj is not None
        else None
    )
    with TestClient(app) as client:
        resp = client.post(
            "/v1/execute",
            json=_req_payload(
                method=method,
                action_risk=action_risk,
                body_b64=body_b64,
            ),
        )
        assert resp.status_code == 422
        assert engine.upstream_call_count == 0


def test_e5_readonly_graphql_post_is_allowed(tmp_path: Path) -> None:
    intents = InMemoryIntentVerifier()
    intents.register(TASK_1, INT_1, status="SENT", action_risk=ActionRisk.READ_ONLY)
    engine, _, _ = _make_engine(
        tmp_path,
        lambda _req: httpx.Response(200, text='{"data":{"me":{"id":1}}}'),
        intents=intents,
    )
    app = create_gateway_app(engine)

    gql_b64 = base64.b64encode(b'{"query": "query Me { me { id } }"}').decode("ascii")
    with TestClient(app) as client:
        resp = client.post(
            "/v1/execute",
            json=_req_payload(
                method="POST",
                action_risk="READ_ONLY",
                body_b64=gql_b64,
            ),
        )
        assert resp.status_code == 200
        assert resp.json()["outcome"] == "OK"
        assert engine.upstream_call_count == 1
