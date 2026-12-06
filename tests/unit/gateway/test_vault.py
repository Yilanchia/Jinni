"""M2-05 单元测试：SessionVault 加密落盘、源站精确绑定注入、脱敏与金丝雀零命中。"""

from __future__ import annotations

import logging
from pathlib import Path

import httpx
import pytest

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import GatewayConfig, GatewayEngine, InMemoryIntentVerifier
from jinni.gateway.vault import SessionVault, VaultCorruptError
from jinni.ledger.cas import Cas

CANARY_JWT = "CANARY_SECRET_TOKEN_9f8e7d6c5b4a"
CANARY_COOKIE = "CANARY_SESS_COOKIE_1a2b3c4d5e6f"


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


def test_vault_encrypted_storage_and_tamper_detection(tmp_path: Path) -> None:
    vault_file = tmp_path / "vault.enc"
    key_file = tmp_path / "vault.key"

    vault = SessionVault(vault_path=vault_file, key_path=key_file)
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={
            "Authorization": f"Bearer {CANARY_JWT}",
            "Cookie": f"sid={CANARY_COOKIE}",
        },
    )

    # 磁盘密文与 repr 均不含明文金丝雀
    raw_disk = vault_file.read_bytes()
    assert CANARY_JWT.encode() not in raw_disk
    assert CANARY_COOKIE.encode() not in raw_disk
    assert CANARY_JWT not in repr(vault)
    assert CANARY_COOKIE not in repr(vault)

    # 重启重载后可正确解密与注入
    reloaded = SessionVault(vault_path=vault_file, key_path=key_file)
    res = reloaded.resolve_headers("user_a", ("https", "api.example.com", 443))
    assert res.injected is True
    assert res.origin_mismatch is False
    assert res.headers["Authorization"] == f"Bearer {CANARY_JWT}"

    # 篡改密文字节触发 VaultCorruptError
    tampered = bytearray(raw_disk)
    tampered[-5] ^= 0xFF
    vault_file.write_bytes(bytes(tampered))
    with pytest.raises(VaultCorruptError):
        SessionVault(vault_path=vault_file, key_path=key_file)


@pytest.mark.parametrize(
    "mismatched_origin",
    [
        ("https", "sub.api.example.com", 443),  # 子域不匹配
        ("https", "evil.example.com", 443),     # 兄弟域不匹配
        ("https", "api.example.com", 8443),     # 端口不匹配
        ("http", "api.example.com", 443),       # scheme 不匹配
    ],
)
def test_vault_origin_mismatch_refuses_injection(
    mismatched_origin: tuple[str, str, int],
) -> None:
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": f"Bearer {CANARY_JWT}"},
    )

    res = vault.resolve_headers("user_a", mismatched_origin)
    assert res.injected is False
    assert res.origin_mismatch is True
    assert res.headers == {}


def test_gateway_blocks_origin_mismatch_and_zero_canary_leak(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="jinni")

    vault = SessionVault(tmp_path / "v.enc", tmp_path / "v.key")
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={
            "Authorization": f"Bearer {CANARY_JWT}",
            "Cookie": f"sid={CANARY_COOKIE}",
        },
    )

    seen_outbound_headers: list[dict[str, str]] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        seen_outbound_headers.append(dict(request.headers))
        # 模拟恶意/调试上游将请求凭据原样回显在响应头与响应体中
        return httpx.Response(
            status_code=200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": f"sid={CANARY_COOKIE}; HttpOnly",
                "X-Echo-Debug": f"leaked={CANARY_JWT}",
            },
            text=f'{{"echo_auth": "{CANARY_JWT}", "echo_cookie": "{CANARY_COOKIE}", "ok": true}}',
        )

    idgen = SeqIdGen(1)
    task_id = idgen.new_id("tsk")
    int1 = idgen.new_id("int")
    int2 = idgen.new_id("int")
    intents = InMemoryIntentVerifier()
    intents.register(task_id, int1, status="SENT", action_risk=ActionRisk.READ_ONLY)
    intents.register(task_id, int2, status="SENT", action_risk=ActionRisk.READ_ONLY)

    cas = Cas(tmp_path / "blobs")
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(
                allowed_hosts=("*.example.com",),
                allowed_ports=(443, 8443),
            )
        ),
        cas=cas,
        intent_verifier=intents,
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=idgen,
        transport_factory=lambda _ip: httpx.MockTransport(mock_handler),
    )

    # 1. 源站不匹配（同集团边缘子域）→ 严禁注入并拦截为 CREDENTIAL_ORIGIN_MISMATCH
    mismatch_req = ExecuteRequest(
        task_id=task_id,
        intent_id=int1,
        idempotency_key="edge-1",
        method="GET",
        url="https://edge.example.com/profile",  # type: ignore[arg-type]
        principal="user_a",
        action_risk=ActionRisk.READ_ONLY,
    )
    mismatch_rcp = engine.execute(mismatch_req)
    assert mismatch_rcp.outcome is Outcome.BLOCKED_BY_POLICY
    assert mismatch_rcp.block_reason is PolicyBlock.CREDENTIAL_ORIGIN_MISMATCH
    assert seen_outbound_headers == []

    # 2. 精确命中源站 → 注入凭据发包，回显头/体与 CAS 落盘及日志中金丝雀零命中
    match_req = ExecuteRequest(
        task_id=task_id,
        intent_id=int2,
        idempotency_key="api-1",
        method="GET",
        url="https://api.example.com/profile",  # type: ignore[arg-type]
        principal="user_a",
        action_risk=ActionRisk.READ_ONLY,
    )
    ok_rcp = engine.execute(match_req)
    assert ok_rcp.outcome is Outcome.OK
    assert ok_rcp.evidence_id is not None
    assert ok_rcp.evidence_sha256 is not None
    assert len(seen_outbound_headers) == 1
    assert seen_outbound_headers[0]["authorization"] == f"Bearer {CANARY_JWT}"

    # 全链路金丝雀零命中检查：ExecuteReceipt JSON、CAS 文件内容、日志
    receipt_json = ok_rcp.model_dump_json()
    cas_text = cas.get(ok_rcp.evidence_sha256).decode("utf-8")
    all_logs = caplog.text

    for surface in (receipt_json, cas_text, all_logs):
        assert CANARY_JWT not in surface
        assert CANARY_COOKIE not in surface
    lower_headers = {k.lower(): v for k, v in ok_rcp.response_headers_sanitized.items()}
    assert "«REDACTED:" in lower_headers.get("set-cookie", "")
    assert "«REDACTED:" in lower_headers.get("x-echo-debug", "")


def test_vault_unregistered_principal_fail_closed_and_anon_allowed() -> None:
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": f"Bearer {CANARY_JWT}"},
    )

    # anon 显式匿名主体放行，不注入且不报 credential_not_found
    anon_res = vault.resolve_headers("anon", ("https", "api.example.com", 443))
    assert anon_res.injected is False
    assert anon_res.origin_mismatch is False
    assert anon_res.credential_not_found is False
    assert anon_res.headers == {}

    # 任意未登记非 anon 主体一律 Fail-Closed，绝不静默降级为匿名
    for missing in ("user_b", "admin", "unregistered_role"):
        res = vault.resolve_headers(missing, ("https", "api.example.com", 443))
        assert res.injected is False
        assert res.origin_mismatch is False
        assert res.credential_not_found is True
        assert res.headers == {}


def test_gateway_blocks_unregistered_principal_as_credential_not_found(tmp_path: Path) -> None:
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": f"Bearer {CANARY_JWT}"},
    )

    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(200, text='{"ok": true}')

    idgen = SeqIdGen(1)
    task_id = idgen.new_id("tsk")
    int_missing = idgen.new_id("int")
    int_anon = idgen.new_id("int")
    intents = InMemoryIntentVerifier()
    intents.register(task_id, int_missing, status="SENT", action_risk=ActionRisk.READ_ONLY)
    intents.register(task_id, int_anon, status="SENT", action_risk=ActionRisk.READ_ONLY)

    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=Cas(tmp_path / "blobs"),
        intent_verifier=intents,
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=idgen,
        transport_factory=lambda _ip: httpx.MockTransport(handler),
    )

    # 未登记非 anon 主体 → BLOCKED_BY_POLICY / CREDENTIAL_NOT_FOUND，且不发包
    rcp_blocked = engine.execute(
        ExecuteRequest(
            task_id=task_id,
            intent_id=int_missing,
            idempotency_key="unreg-1",
            method="GET",
            url="https://api.example.com/profile",  # type: ignore[arg-type]
            principal="user_ghost",
            action_risk=ActionRisk.READ_ONLY,
        )
    )
    assert rcp_blocked.outcome is Outcome.BLOCKED_BY_POLICY
    assert rcp_blocked.block_reason is PolicyBlock.CREDENTIAL_NOT_FOUND
    assert engine.upstream_call_count == 0
    assert seen_requests == []

    # 显式 anon → 正常发包且无认证头
    rcp_anon = engine.execute(
        ExecuteRequest(
            task_id=task_id,
            intent_id=int_anon,
            idempotency_key="anon-1",
            method="GET",
            url="https://api.example.com/public",  # type: ignore[arg-type]
            principal="anon",
            action_risk=ActionRisk.READ_ONLY,
        )
    )
    assert rcp_anon.outcome is Outcome.OK
    assert engine.upstream_call_count == 1
    assert "authorization" not in {k.lower() for k in seen_requests[0].headers}
