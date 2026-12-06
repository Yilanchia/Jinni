"""M1-18 ReplayEgress 回放后端单元测试。"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ApprovalRef, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.gateway.port import EgressPort
from jinni.gateway.replay import ReplayEgress, ReplayStub, load_replay_script
from jinni.ledger.cas import Cas
from jinni.packs.webapi.har import ObservedExchange


def _req(
    idgen: SeqIdGen,
    *,
    method: str = "GET",
    url: str = "https://api.example.com/api/v1/orders/1001",
    principal: str = "user_a",
    risk: ActionRisk = ActionRisk.READ_ONLY,
    approval: ApprovalRef | None = None,
) -> ExecuteRequest:
    return ExecuteRequest(
        task_id=idgen.new_id("tsk"),
        intent_id=idgen.new_id("int"),
        idempotency_key=f"k-{idgen.new_id('int')}",
        method=method,  # type: ignore[arg-type]
        url=url,  # type: ignore[arg-type]
        principal=principal,
        action_risk=risk,
        approval=approval,
    )


def test_replay_hit_miss_and_yaml_script(tmp_path: Path) -> None:
    script = tmp_path / "replay_script.yaml"
    script.write_text(
        """
responses:
  - principal: user_b
    method: GET
    url: https://api.example.com/api/v1/orders/1001
    status_code: 200
    headers:
      Content-Type: application/json
      Set-Cookie: sid=CANARY_REPLAY_COOKIE; HttpOnly
    body: '{"order_id": 1001, "api_key": "CANARY_REPLAY_KEY"}'
""",
        encoding="utf-8",
    )
    stubs = load_replay_script(script)
    har_ex = ObservedExchange(
        har_entry_index=0,
        method="GET",
        url="https://api.example.com/api/v1/orders/999999",
        scheme="https",
        host="api.example.com",
        port=443,
        path="/api/v1/orders/999999",
        status_code=404,
        response_body='{"error": "not found"}',
        principal="user_a",
    )
    cas = Cas(tmp_path / "blobs")
    idgen = SeqIdGen(start=1)
    egress = ReplayEgress(cas, idgen, stubs=stubs, exchanges=[har_ex])
    assert isinstance(egress, EgressPort)

    # 1. 命中 YAML 脚本
    r_hit = egress.execute(_req(idgen, principal="user_b"))
    assert r_hit.outcome is Outcome.OK
    assert r_hit.status_code == 200
    assert r_hit.evidence_id is not None and r_hit.evidence_id.startswith("ev_")
    assert r_hit.evidence_sha256 is not None
    assert cas.verify(r_hit.evidence_sha256) is True
    # 凭据已脱敏（响应头与 CAS 均无金丝雀）
    assert "CANARY_REPLAY_COOKIE" not in r_hit.response_headers_sanitized.get("Set-Cookie", "")
    cas_text = cas.get(r_hit.evidence_sha256).decode("utf-8")
    assert "CANARY_REPLAY_COOKIE" not in cas_text
    assert "CANARY_REPLAY_KEY" not in cas_text

    # 2. 命中 HAR 样本（R_nonexistent）
    r_har = egress.execute(
        _req(idgen, principal="user_a", url="https://api.example.com/api/v1/orders/999999")
    )
    assert r_har.outcome is Outcome.OK
    assert r_har.status_code == 404

    # 3. 未命中 → TRANSPORT_ERROR（无 evidence_id）
    r_miss = egress.execute(
        _req(idgen, principal="anon", url="https://api.example.com/api/v1/unknown")
    )
    assert r_miss.outcome is Outcome.TRANSPORT_ERROR
    assert r_miss.evidence_id is None
    assert egress.call_count == 3


def test_replay_zero_network_socket_stubbed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _no_net(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network I/O is forbidden in ReplayEgress")

    monkeypatch.setattr(socket.socket, "connect", _no_net)
    monkeypatch.setattr(socket, "getaddrinfo", _no_net)

    cas = Cas(tmp_path / "blobs")
    idgen = SeqIdGen(start=1)
    egress = ReplayEgress(
        cas,
        idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/ping",
                status_code=503,
                body='{"err": "upstream down"}',
            )
        ],
    )
    rcp = egress.execute(_req(idgen, url="https://api.example.com/ping"))
    assert rcp.outcome is Outcome.UPSTREAM_ERROR
    assert rcp.evidence_id is not None
    assert egress.call_count == 1


def test_replay_contract_e1_to_e4_enforcement(tmp_path: Path) -> None:
    cas = Cas(tmp_path / "blobs")
    idgen = SeqIdGen(start=1)
    egress = ReplayEgress(
        cas,
        idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="POST",
                url="https://api.example.com/api/v1/orders",
                status_code=201,
                body='{"id": 1}',
            )
        ],
    )

    # E1: 请求含 Authorization 头被契约拒绝
    with pytest.raises(ValidationError):
        ExecuteRequest(
            task_id=idgen.new_id("tsk"),
            intent_id=idgen.new_id("int"),
            idempotency_key="k1",
            method="GET",
            url="https://api.example.com/a",  # type: ignore[arg-type]
            headers={"Authorization": "Bearer secret"},
            principal="user_a",
            action_risk=ActionRisk.READ_ONLY,
        )

    # E3: STATE_MUTATING 无 approval -> BLOCKED_BY_POLICY / WRITE_NOT_APPROVED
    rcp_blocked = egress.execute(
        _req(
            idgen,
            method="POST",
            url="https://api.example.com/api/v1/orders",
            risk=ActionRisk.STATE_MUTATING,
            approval=None,
        )
    )
    assert rcp_blocked.outcome is Outcome.BLOCKED_BY_POLICY
    assert rcp_blocked.block_reason is PolicyBlock.WRITE_NOT_APPROVED

    # E5: GET 却标 STATE_MUTATING -> 契约层直接拒绝
    with pytest.raises(ValidationError):
        _req(
            idgen,
            method="GET",
            url="https://api.example.com/api/v1/orders",
            risk=ActionRisk.STATE_MUTATING,
            approval=ApprovalRef(approval_id="apr_1"),
        )

    # POST + approval -> 放行
    rcp_ok = egress.execute(
        _req(
            idgen,
            method="POST",
            url="https://api.example.com/api/v1/orders",
            risk=ActionRisk.STATE_MUTATING,
            approval=ApprovalRef(approval_id="apr_1"),
        )
    )
    assert rcp_ok.outcome is Outcome.OK
    assert rcp_ok.evidence_id is not None
