"""Tests for v2.3.0: jinni start, Copilot chat, SRC wizard APIs, and UI safety."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.config import LLMConfig, ModelConfig, RuntimeConfig
from jinni.contracts.llm import LLMResponse, LLMTransientError
from jinni.gateway.vault import SessionVault
from jinni.ledger.reader import read_all, read_one
from jinni.web.demo import seed_demo
from jinni.web.production import create_app as create_prod_app
from jinni.web.workbench import STATIC, create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


class _StubChatProvider:
    def __init__(self, content: str = "", *, error: Exception | None = None) -> None:
        self._content = content
        self._error = error
        self.calls: list[Any] = []

    def call(self, req: Any) -> LLMResponse:
        self.calls.append(req)
        if self._error is not None:
            raise self._error
        return LLMResponse(content=self._content, prompt_tokens=10, completion_tokens=10)


def test_status_and_vault_isolation(tmp_path: Path, monkeypatch: Any) -> None:
    data_dir = tmp_path / "data"
    tid = seed_demo(data_dir)

    # 1. Default isolated workbench & production factory must block vault provisioning
    with TestClient(create_app(data_dir), base_url="http://127.0.0.1") as client:
        st = client.get("/api/status").json()
        assert st["mode"] == "isolated"
        assert st["vault_enabled"] is False
        assert st["vault_principals"] == []

        denied = client.post(
            "/api/vault/credentials",
            headers=HEADERS,
            json={
                "principal": "user_a",
                "origin": "https://api.example.com:443",
                "header_name": "Authorization",
                "header_value": "Bearer super_secret_should_not_save",
            },
        )
        assert denied.status_code == 403

    monkeypatch.setenv("JINNI_DATA_DIR", str(data_dir))
    with TestClient(create_prod_app(), base_url="http://127.0.0.1") as prod_client:
        assert prod_client.get("/api/status").json()["mode"] == "isolated"
        assert (
            prod_client.post(
                "/api/vault/credentials",
                headers=HEADERS,
                json={
                    "principal": "user_a",
                    "origin": "https://api.example.com:443",
                    "header_name": "Authorization",
                    "header_value": "Bearer secret",
                },
            ).status_code
            == 403
        )

    # 2. Local mode (jinni start) enables encrypted Vault provisioning without echoing secrets
    vault_file = tmp_path / "vault" / "sessions.json"
    key_file = tmp_path / "vault" / "key"
    secret = "Bearer super_canary_wizard_secret_98765"
    cfg = RuntimeConfig(data_dir=data_dir, llm=LLMConfig(mode="fake"))

    with TestClient(
        create_app(data_dir, runtime_config=cfg, vault_paths=(vault_file, key_file)),
        base_url="http://127.0.0.1",
    ) as client:
        resp = client.post(
            "/api/vault/credentials",
            headers=HEADERS,
            json={
                "principal": "user_a",
                "origin": "https://api.example.com:443",
                "header_name": "Authorization",
                "header_value": secret,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["vault_principals"] == ["user_a"]
        assert secret not in resp.text

        st2 = client.get("/api/status").json()
        assert st2["mode"] == "local_offline"
        assert st2["vault_enabled"] is True
        assert st2["vault_principals"] == ["user_a"]

        # Verify secret was encrypted in Vault and never leaked into SQLite or CAS
        vault = SessionVault(vault_file, key_file)
        resolved = vault.resolve_headers("user_a", "https://api.example.com:443")
        assert resolved.injected and resolved.headers["Authorization"] == secret
        assert secret.encode("utf-8") not in (data_dir / "jinni.db").read_bytes()
        assert tid


def test_chat_offline_live_fallback_and_action_sanitization(tmp_path: Path) -> None:
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    canary = "sk-canary-chat-secret-123456"

    # 1. Offline copilot explains task/finding & persists CHAT_TURN
    with TestClient(create_app(tmp_path, canaries=[canary]), base_url="http://127.0.0.1") as client:
        findings = client.get("/api/findings").json()["findings"]
        confirmed = next(f for f in findings if f["status"] == "CONFIRMED")

        r1 = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "总结当前进展", "task_id": tid},
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["mode"] == "offline"
        assert tid in d1["reply"]
        assert any(a["type"] == "export_finding" for a in d1["suggested_actions"])

        r2 = client.post(
            "/api/chat",
            headers=HEADERS,
            json={
                "message": "请解释当前选中结论的原因码",
                "task_id": tid,
                "finding_id": confirmed["finding_id"],
            },
        )
        assert r2.status_code == 200
        assert confirmed["finding_id"] in r2.json()["reply"]

        hist = client.get(f"/api/chat/history?task_id={tid}").json()["turns"]
        assert len(hist) == 2

        # User pasting canary secret must be blocked 400
        blocked = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": f"帮我看看 {canary}", "task_id": tid},
        )
        assert blocked.status_code == 400

    # 2. Live provider mode: allowlisted actions preserved, dangerous actions stripped
    stub = _StubChatProvider(
        json.dumps(
            {
                "reply": "已分析上下文，建议先前往引导向导配置授权。",
                "suggested_actions": [
                    {"type": "switch_view", "label": "打开向导", "params": {"view": "wizard"}},
                    {"type": "shell_exec", "label": "危险命令", "params": {"cmd": "rm -rf"}},
                    {
                        "type": "switch_view",
                        "label": "非法视图",
                        "params": {"view": "javascript:alert(1)"},
                    },
                ],
            },
            ensure_ascii=False,
        )
    )
    with TestClient(
        create_app(tmp_path, chat_provider=stub), base_url="http://127.0.0.1"
    ) as client:
        live = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "下一步做什么？", "task_id": tid},
        )
        assert live.status_code == 200
        lj = live.json()
        assert lj["mode"] == "live"
        assert len(lj["suggested_actions"]) == 1
        assert lj["suggested_actions"][0]["type"] == "switch_view"
        assert lj["suggested_actions"][0]["params"]["view"] == "wizard"

    # 3. Live provider transient failure or secret leak triggers safe offline fallback
    err_stub = _StubChatProvider(error=LLMTransientError("timeout", status_code=503))
    with TestClient(
        create_app(tmp_path, chat_provider=err_stub), base_url="http://127.0.0.1"
    ) as client:
        fb = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "如何跑授权 SRC", "task_id": tid},
        )
        assert fb.status_code == 200
        assert fb.json()["mode"] == "offline_fallback"

    leak_stub = _StubChatProvider(json.dumps({"reply": f"leak {canary}", "suggested_actions": []}))
    with TestClient(
        create_app(tmp_path, canaries=[canary], chat_provider=leak_stub),
        base_url="http://127.0.0.1",
    ) as client:
        fb2 = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": "总结", "task_id": tid},
        )
        assert fb2.status_code == 200
        assert fb2.json()["mode"] == "offline_fallback"
        assert canary not in fb2.text

    ev_count = read_all(db, "SELECT 1 FROM events WHERE task_id=? AND kind='CHAT_TURN'", (tid,))
    assert len(ev_count) == 5


def test_wizard_principals_authorize_and_import_source(tmp_path: Path) -> None:
    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    with TestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        created = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "wizard-src", "allowed_hosts": ["127.0.0.1"]},
        )
        assert created.status_code == 200
        tid = created.json()["task_id"]

        pr = client.post(
            f"/api/tasks/{tid}/principals",
            headers=HEADERS,
            json={
                "shared_tenancy": "NO",
                "principals": [
                    {"principal": "user_a", "role": "member"},
                    {"principal": "user_b", "role": "member"},
                ],
            },
        )
        assert pr.status_code == 200
        assert pr.json()["principals"] == ["user_a", "user_b"]

        auth = client.post(
            f"/api/tasks/{tid}/authorize",
            headers=HEADERS,
            json={
                "program_name": "acme-src",
                "authorized_by": "sec@acme.test",
                "valid_days": 14,
                "max_rps": 3.0,
            },
        )
        assert auth.status_code == 200
        assert Path(auth.json()["auth_path"]).is_file()

        imp = client.post(
            f"/api/tasks/{tid}/import-source",
            headers=HEADERS,
            json={"source_dir": str(range_dir), "host": "127.0.0.1"},
        )
        assert imp.status_code == 200
        assert imp.json()["routes_extracted"] >= 8
        assert imp.json()["delta_empty"] is False

        # Verify principals stored in tasks.config_json
        row = read_one(
            tmp_path / "jinni.db", "SELECT config_json FROM tasks WHERE task_id=?", (tid,)
        )
        assert row is not None and "user_b" in str(row["config_json"])


def test_jinni_start_parser_and_static_security(tmp_path: Path) -> None:
    parser = cli.build_parser()
    args = parser.parse_args(
        ["start", "--port", "8088", "--data-dir", str(tmp_path), "--no-browser"]
    )
    assert args.cmd == "start"
    assert args.port == 8088
    assert args.no_browser is True

    # Static checks: no innerHTML/outerHTML/insertAdjacentHTML, no inline <script> or on*= handlers
    js_src = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js_src
    assert "outerHTML" not in js_src
    assert "insertAdjacentHTML" not in js_src

    html_src = (STATIC / "index.html").read_text(encoding="utf-8")
    for view in ("chat", "wizard", "overview", "findings", "inbox", "evaluation"):
        assert f'id="{view}"' in html_src
    assert re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_src, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html_src, re.IGNORECASE) is None

    # Validate runtime_config key presence never leaks via /api/status
    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(
            mode="openai_compatible",
            worker=ModelConfig(
                base_url="https://api.deepseek.com/v1",
                model="deepseek-chat",
                api_key_env="JINNI_TEST_MISSING_ENV_XYZ",
            ),
        ),
    )
    with TestClient(create_app(tmp_path, runtime_config=cfg), base_url="http://127.0.0.1") as c:
        st = c.get("/api/status").json()
        assert st["llm_model"] == "deepseek-chat"
        assert st["llm_ready"] is False
