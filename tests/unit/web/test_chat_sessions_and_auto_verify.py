"""Tests for v2.9.0 Slice 1: multi-session chat, truncation recovery, and built-in direct egress."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni.common.config import LLMConfig, ModelConfig, RuntimeConfig
from jinni.contracts.llm import LLMResponse
from jinni.gateway.scope import GatewayScope, ScopeGuard, ScopeViolation
from jinni.gateway.server import GatewayEngine
from jinni.web.workbench import create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


def test_chat_sessions_create_isolate_and_delete(tmp_path: Path) -> None:
    app = create_app(tmp_path)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        s0 = client.get("/api/chat/sessions")
        assert s0.status_code == 200
        init_sid = s0.json()["active_session_id"]
        assert init_sid == "ses_default"

        r1 = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"session_id": init_sid, "message": "第一个会话：如何开始？"},
        )
        assert r1.status_code == 200
        assert r1.json()["session_id"] == init_sid

        c2 = client.post(
            "/api/chat/sessions",
            headers=HEADERS,
            json={"title": "账单审计会话"},
        )
        assert c2.status_code == 200
        sid2 = c2.json()["session"]["session_id"]
        assert sid2 != init_sid

        r2 = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"session_id": sid2, "message": "帮我测测 https://orders.example.com 越权"},
        )
        assert r2.status_code == 200
        assert r2.json()["session_id"] == sid2

        h1 = client.get(f"/api/chat/history?session_id={init_sid}").json()["turns"]
        h2 = client.get(f"/api/chat/history?session_id={sid2}").json()["turns"]
        assert len(h1) == 1 and "第一个会话" in h1[0]["user_message"]
        assert len(h2) == 1 and "orders.example.com" in h2[0]["user_message"]

        sessions_list = client.get("/api/chat/sessions").json()["sessions"]
        assert len(sessions_list) == 2

        d_resp = client.delete(f"/api/chat/sessions/{sid2}", headers=HEADERS)
        assert d_resp.status_code == 200
        after = d_resp.json()
        assert after["active_session_id"] == init_sid
        assert len(after["sessions"]) == 1


def test_chat_recovers_cleanly_from_truncated_json_reply(tmp_path: Path) -> None:
    class _TruncatedProvider:
        def __init__(self) -> None:
            self.last_max_tokens = 0

        def call(self, req: Any) -> LLMResponse:
            self.last_max_tokens = int(getattr(req, "max_tokens", 0) or 0)
            truncated_json = (
                '{"reply": "已识别两个核心疑点：\\n'
                '1. `/api/v2/billing/{id}` 缺少租户隔离校验；\\n'
                '2. `/api/v2/export` 疑似未校'
            )
            return LLMResponse(
                content=truncated_json,
                prompt_tokens=100,
                completion_tokens=3072,
                model=req.model,
                finish_reason="length",
            )

    prov = _TruncatedProvider()
    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(mode="openai_compatible", worker=ModelConfig(model="deepseek-flash")),
    )
    app = create_app(tmp_path, runtime_config=cfg, chat_provider=prov)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "总结当前风险点"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert prov.last_max_tokens >= 3072
        assert "已识别两个核心疑点" in data["reply"]
        assert '{"reply"' not in data["reply"]
        assert "如需继续展开" in data["reply"]


def test_builtin_direct_gateway_enables_readiness_and_enforces_scope(tmp_path: Path) -> None:
    src_dir = tmp_path / "svc"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "@app.get('/api/orders/{order_id}')\n"
        "def get_order(order_id: str):\n"
        "    return {'id': order_id}\n",
        encoding="utf-8",
    )
    cfg = RuntimeConfig(
        data_dir=tmp_path,
        gateway_url=None,
        llm=LLMConfig(mode="fake"),
    )
    app = create_app(tmp_path, runtime_config=cfg)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        created = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "public-site", "allowed_hosts": ["api.example.com"]},
        )
        tid = created.json()["task_id"]

        client.post(
            f"/api/tasks/{tid}/authorize",
            headers=HEADERS,
            json={"program_name": "p1", "authorized_by": "op", "valid_days": 7, "max_rps": 2.0},
        )
        client.post(
            f"/api/tasks/{tid}/import-source",
            headers=HEADERS,
            json={"source_dir": str(src_dir), "host": "api.example.com"},
        )

        readiness = client.get(f"/api/tasks/{tid}/readiness").json()
        assert readiness["gateway_configured"] is True
        assert readiness["ready"] is True

        # Verify GatewayEngine enforces scope and blocks unapproved SSRF/out-of-scope targets
        from jinni.gateway.ratelimit import RateLimitConfig
        from jinni.gateway.server import (
            GatewayConfig,
            LedgerApprovalVerifier,
            LedgerIntentVerifier,
        )
        from jinni.ledger.cas import Cas

        gw = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,)),
                rate_limit=RateLimitConfig(default_rps=2.0),
                allow_private_ips_for_testing=False,
            ),
            cas=Cas(tmp_path / "blobs"),
            intent_verifier=LedgerIntentVerifier(tmp_path / "jinni.db"),
            approval_verifier=LedgerApprovalVerifier(tmp_path / "jinni.db"),
        )
        assert isinstance(gw, GatewayEngine)
        assert gw._cfg.scope.is_host_allowed("api.example.com", 443) is True
        assert gw._cfg.scope.is_host_allowed("evil.example", 443) is False
        guard = ScopeGuard(gw._cfg.scope)
        try:
            guard.validate_and_resolve("https://evil.example/admin")
            raise AssertionError("expected ScopeViolation")
        except ScopeViolation:
            pass
