"""Composition ownership, doctor and completely offline local range acceptance."""

import json
import sqlite3
from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.config import ConfigError, LLMConfig, ModelConfig, RuntimeConfig
from jinni.contracts.finding import FindingRecord
from jinni.contracts.ledger import BudgetLimits
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.replay import ReplayEgress
from jinni.kernel.range_run import run_range
from jinni.kernel.runtime import build_runtime, doctor
from jinni.ledger.errors import WriterStopped
from jinni.ledger.reader import read_all, read_one
from jinni.llm.router import FakeLLMProvider, TieredLLMRouter
from jinni.web.workbench import create_app


def config_file(tmp_path, text=""):
    path = tmp_path / "jinni.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_factory_replay_and_resource_lifecycle(tmp_path):
    rt = build_runtime(RuntimeConfig(data_dir=tmp_path / "data"))
    with rt:
        assert isinstance(rt.egress, ReplayEgress)
        assert isinstance(rt.router, TieredLLMRouter)
        assert rt.supervisor.router is rt.router
        assert rt.supervisor.extractor is not None
        with pytest.raises(ConfigError, match="start_task"):
            rt.router.complete("EXTRACTOR", [])
        task_id = rt.start_task()
        with pytest.raises(ConfigError, match="one task"):
            rt.start_task()
        response = rt.router.complete("EXTRACTOR", [])
        assert json.loads(response.content)["spans"] == []
        assert (
            read_one(rt.db_path, "SELECT used_steps FROM budgets WHERE task_id=?", (task_id,))[0]
            == 1
        )
        assert doctor(rt.config)["sqlite_wal"] == "wal"
    rt.close()  # Idempotent cleanup.
    with pytest.raises(WriterStopped):
        rt.writer.run(lambda conn: None)


def test_factory_http_gateway_wiring_without_requests(tmp_path):
    with build_runtime(RuntimeConfig(data_dir=tmp_path, gateway_url="http://127.0.0.1:8787")) as rt:
        assert isinstance(rt.egress, HttpGatewayClient)
        assert rt.egress.has_budget_recorder


def test_live_wiring_uses_env_without_calling_services(tmp_path, monkeypatch, capsys, caplog):
    from jinni.kernel import runtime

    received = []
    closed = []
    secret = "key-only-in-memory"
    monkeypatch.setenv("JINNI_LLM_API_KEY", secret)
    monkeypatch.setenv("JINNI_EXTRACTOR_API_KEY", secret + "-extractor")

    class FakeCompatible(FakeLLMProvider):
        def __init__(self, *, base_url, api_key, canaries):
            super().__init__([])
            received.append((base_url, api_key))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            closed.append(True)

    monkeypatch.setattr(runtime, "_SafeProvider", FakeCompatible)
    cfg = RuntimeConfig(data_dir=tmp_path, llm=LLMConfig(mode="openai_compatible"))
    with build_runtime(cfg) as rt:
        assert len(received) == 2
        rt.start_task()
        assert secret not in repr(rt)
    assert received[0][1] == secret + "-extractor"
    assert received[1][1] == secret
    assert len(closed) == 2
    assert secret not in capsys.readouterr().out + caplog.text
    assert secret.encode() not in (tmp_path / "jinni.db").read_bytes()


def test_missing_remote_key_closes_writer(tmp_path, monkeypatch):
    monkeypatch.delenv("MISSING_TEST_KEY", raising=False)
    remote = ModelConfig("https://provider.example/v1", "model", "MISSING_TEST_KEY")
    cfg = RuntimeConfig(
        data_dir=tmp_path, llm=LLMConfig(mode="openai_compatible", extractor=remote, worker=remote)
    )
    with pytest.raises(ConfigError):
        build_runtime(cfg)
    # A fresh runtime can immediately reopen/use the same database.
    with build_runtime(replace(cfg, llm=LLMConfig())) as rt:
        rt.start_task()
    assert doctor(cfg)["ok"] is False


def test_doctor_cli_safe_and_non_mutating(tmp_path, monkeypatch, capsys):
    secret = "doctor-secret-never-printed"
    monkeypatch.setenv("JINNI_LLM_API_KEY", secret)
    config = config_file(tmp_path)
    assert cli.main(["doctor", "--config", str(config)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["config"] == "ok" and report["sqlite_wal"] == "uninitialized"
    assert report["keys"]["worker"]["ready"]
    assert secret not in json.dumps(report)
    assert not (tmp_path / "data").exists()
    assert cli.main(["doctor", "--config", str(tmp_path / "missing.toml")]) == 2
    assert cli.main(["doctor", "--help"]) == 0


@pytest.mark.parametrize("health", ["ok", "unhealthy", "offline"])
def test_doctor_gateway_health_and_no_response_echo(tmp_path, monkeypatch, health):
    original = httpx.Client
    urls = []

    def handler(request):
        urls.append(str(request.url))
        if health == "offline":
            raise httpx.ConnectError("secret-upstream-detail")
        return httpx.Response(200 if health == "ok" else 503, text="secret-upstream-detail")

    monkeypatch.setattr(
        httpx, "Client", lambda **kwargs: original(transport=httpx.MockTransport(handler), **kwargs)
    )
    report = doctor(RuntimeConfig(data_dir=tmp_path, gateway_url="http://127.0.0.1:8787"))
    assert report["gateway"] == health
    assert urls == ["http://127.0.0.1:8787/health"]
    assert "secret-upstream-detail" not in str(report)
    assert report["ok"] == (health != "unhealthy")


def test_doctor_reports_existing_non_wal_without_modifying(tmp_path):
    db = tmp_path / "jinni.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE test(value)")
    report = doctor(RuntimeConfig(data_dir=tmp_path))
    assert report["sqlite_wal"] == "delete" and not report["ok"]


def test_range_fake_e2e_no_network_and_workbench_provenance(tmp_path, monkeypatch, capsys, caplog):
    def deny_network(*args, **kwargs):
        raise AssertionError("Fake ASGI range attempted network I/O")

    # Block real HTTP transports; Windows asyncio uses loopback sockets for its self-pipe.
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", deny_network)
    monkeypatch.setenv("JINNI_LLM_API_KEY", "acceptance-secret-not-used")
    config = config_file(tmp_path)
    assert cli.main(["range", "run", "--config", str(config), "--llm-mode", "fake"]) == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert "acceptance-secret-not-used" not in output + caplog.text
    assert len(report["results"]) == 7
    assert report["llm_calls"] == 21 and report["http_requests"] == 21
    db = tmp_path / "data" / "jinni.db"
    records = [
        FindingRecord.model_validate_json(r[0])
        for r in read_all(db, "SELECT record_json FROM findings ORDER BY created_at")
    ]
    assert [r.status.value for r in records] == [
        "CONFIRMED",
        "NEEDS_HUMAN_INPUT",
        "CONFIRMED",
        "RETRACTED",
        "RETRACTED",
        "INDETERMINATE",
        "INDETERMINATE",
    ]
    assert read_one(db, "SELECT state FROM tasks WHERE task_id=?", (report["task_id"],))[0]
    budget = read_one(db, "SELECT used_steps,used_http_requests FROM budgets")
    assert budget["used_http_requests"] == 21 and budget["used_steps"] == 42
    with TestClient(create_app(tmp_path / "data"), base_url="http://127.0.0.1") as client:
        assert len(client.get("/api/findings").json()["findings"]) == 7
        for ev in records[0].evidence_chain:
            response = client.get(
                f"/api/tasks/{report['task_id']}/slice", params={"locator": ev.artifact_locator}
            )
            assert response.status_code == 200
    assert read_one(db, "SELECT COUNT(*) FROM artifacts WHERE sanitized=0")[0] == 0


@pytest.mark.parametrize("url", ["https://evil.example", "http://10.0.0.1", "http://localhost"])
def test_range_rejects_non_loopback_before_writes(tmp_path, url):
    with pytest.raises(ConfigError):
        run_range(RuntimeConfig(data_dir=tmp_path, range_url=url))
    assert not (tmp_path / "jinni.db").exists()


def test_range_rejects_remote_gateway_and_cli_default_fake(tmp_path, monkeypatch, capsys):
    with pytest.raises(ConfigError):
        run_range(RuntimeConfig(data_dir=tmp_path, gateway_url="https://remote.example"))
    from jinni.kernel import range_run

    received = []
    monkeypatch.setattr(range_run, "run_range", lambda cfg, **kwargs: received.append(kwargs) or {})
    config = config_file(tmp_path, '[llm]\nmode="openai_compatible"')
    assert cli.main(["range", "run", "--config", str(config)]) == 0
    assert received == [{"llm_mode": "fake"}]
    assert cli.main(["range", "run", "--help"]) == 0


def test_range_respects_budget_degradation(tmp_path):
    config = RuntimeConfig(
        data_dir=tmp_path,
        budget=BudgetLimits(
            max_steps=1, max_prompt_tokens=100, max_completion_tokens=100, max_http_requests=1
        ),
    )
    report = run_range(config)
    assert report["http_requests"] == 0
    assert report["llm_calls"] == 1
    assert read_one(tmp_path / "jinni.db", "SELECT exhausted FROM budgets")[0] == 1


def test_gateway_health_endpoint(tmp_path):
    from jinni.gateway.scope import GatewayScope
    from jinni.gateway.server import (
        GatewayConfig,
        GatewayEngine,
        LedgerIntentVerifier,
        create_gateway_app,
    )

    with build_runtime(RuntimeConfig(data_dir=tmp_path)) as rt:
        engine = GatewayEngine(
            GatewayConfig(scope=GatewayScope(allowed_hosts=("example.com",))),
            cas=rt.cas,
            intent_verifier=LedgerIntentVerifier(rt.db_path),
        )
        with TestClient(create_gateway_app(engine)) as client:
            assert client.get("/health").json() == {"status": "ok"}
            assert client.request("CONNECT", "/health").status_code == 405


@pytest.mark.parametrize("status", [200, 400, 503])
def test_mocked_provider_errors_and_echoes_never_expose_key(status, caplog):
    from jinni.contracts.llm import LLMRouterError, LLMTransientError
    from jinni.kernel.runtime import _SafeProvider
    from jinni.llm.router import ProviderRequest

    secret = "mock-secret-echoed-by-upstream"
    other_key = "other-slot-key-echo"

    def handler(request):
        if status == 200:
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": other_key}, "finish_reason": "stop"}]},
            )
        return httpx.Response(status, text=secret)

    with _SafeProvider(
        base_url="https://provider.invalid/v1",
        api_key=secret,
        canaries=(other_key,),
        transport=httpx.MockTransport(handler),
    ) as provider:
        error = LLMTransientError if status == 503 else LLMRouterError
        with pytest.raises(error) as caught:
            provider.call(ProviderRequest(model="fake-model", tier="EXTRACTOR", messages=()))
        assert secret not in str(caught.value) + caplog.text
        assert other_key not in str(caught.value) + caplog.text
