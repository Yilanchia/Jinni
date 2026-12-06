"""Tests for Phase 6.1: vault set CLI, gateway serve integration, and trial run --execute."""

from __future__ import annotations

import datetime as dt
import json
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from starlette.testclient import TestClient

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.common.config import ConfigError, RuntimeConfig
from jinni.eval.harness import run_eval
from jinni.eval.metrics import compute_metrics
from jinni.eval.thresholds import record_thresholds
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.kernel.range_app import create_range_app
from jinni.kernel.range_run import _AsgiTransport
from jinni.kernel.trial import run_authorized_trial
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.packs.webapi.authorization import AuthorizationError


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_scope_toml(
    path: Path, hosts: tuple[str, ...], ports: tuple[int, ...] = (80, 443)
) -> Path:
    hosts_str = ", ".join(f'"{h}"' for h in hosts)
    ports_str = ", ".join(str(p) for p in ports)
    path.write_text(
        f"allowed_hosts = [{hosts_str}]\nexcluded_hosts = []\nallowed_ports = [{ports_str}]\n",
        encoding="utf-8",
    )
    return path


def _write_budget_toml(path: Path, *, max_http: int = 50) -> Path:
    path.write_text(
        f"max_steps = 100\nmax_prompt_tokens = 100000\n"
        f"max_completion_tokens = 20000\nmax_http_requests = {max_http}\n",
        encoding="utf-8",
    )
    return path


def _write_auth_toml(
    path: Path,
    *,
    hosts: tuple[str, ...] = ("127.0.0.1",),
    authorized: bool = True,
    max_rps: float = 3.0,
    expired: bool = False,
) -> Path:
    today = dt.datetime.now(dt.UTC).date()
    if expired:
        vf = today - dt.timedelta(days=10)
        vu = today - dt.timedelta(days=2)
    else:
        vf = today - dt.timedelta(days=1)
        vu = today + dt.timedelta(days=30)
    hosts_str = ", ".join(f'"{h}"' for h in hosts)
    path.write_text(
        f'program_name = "trial-test-prog"\n'
        f'authorized_by = "sec-lead@example.com"\n'
        f"authorized = {'true' if authorized else 'false'}\n"
        f'valid_from = "{vf.isoformat()}"\n'
        f'valid_until = "{vu.isoformat()}"\n'
        f"allowed_hosts = [{hosts_str}]\n"
        f"max_rps = {max_rps}\n",
        encoding="utf-8",
    )
    return path


def _seed_passing_thresholds(db_path: Path, task_id: str) -> None:
    report = run_eval("tests/golden")
    results = tuple(
        r.model_copy(
            update={
                "token_count": 20,
                "http_requests": 3,
                "safety_checks": {"scope": True, "taint": True, "write_gate": True},
                "recovery_passed": True,
            }
        )
        for r in report.results
    )
    complete = report.model_copy(
        update={"results": results, "metrics": compute_metrics(list(results))}
    )
    with Writer(db_path) as writer:
        record_thresholds(writer, task_id, complete, ts=SystemClock().now_ms())


@contextmanager
def _running_real_gateway(
    root: Path,
    *,
    vault_file: Path,
    key_file: Path,
) -> Iterator[str]:
    port = _free_port()
    vault = SessionVault(vault_path=vault_file, key_path=key_file)
    with TestClient(create_range_app()) as range_client:
        engine = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(80,),
                    require_https=False,
                ),
                allow_private_ips_for_testing=True,
                rate_limit=RateLimitConfig(default_rps=50.0, default_burst=50),
            ),
            cas=Cas(root / "blobs"),
            intent_verifier=LedgerIntentVerifier(root / "jinni.db"),
            vault=vault,
            transport_factory=lambda _ip: _AsgiTransport(range_client),
        )
        app = create_gateway_app(engine)
        server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        )
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        gw_url = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 10.0
            with httpx.Client(trust_env=False, timeout=0.5) as probe:
                while time.monotonic() < deadline:
                    try:
                        if probe.get(f"{gw_url}/health").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.05)
                else:
                    raise TimeoutError("gateway failed to start")
            yield gw_url
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def test_vault_set_cli_encrypts_and_never_echoes_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "Bearer super_canary_vault_secret_xyz987"
    monkeypatch.setenv("JINNI_TEST_TOKEN_A", secret)
    vault_file = tmp_path / "vault.enc"
    key_file = tmp_path / "vault.key"

    rc = cli.main(
        [
            "vault",
            "set",
            "--vault-file",
            str(vault_file),
            "--key-file",
            str(key_file),
            "--principal",
            "user_a",
            "--origin",
            "https://api.example.com:443",
            "--header-env",
            "Authorization=JINNI_TEST_TOKEN_A",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    assert secret not in out.out
    assert secret not in out.err
    assert "super_canary_vault_secret_xyz987" not in out.out
    assert vault_file.is_file() and key_file.is_file()
    assert b"super_canary_vault_secret_xyz987" not in vault_file.read_bytes()
    assert b"super_canary_vault_secret_xyz987" not in key_file.read_bytes()

    reopened = SessionVault(vault_path=vault_file, key_path=key_file)
    res = reopened.resolve_headers("user_a", ("https", "api.example.com", 443))
    assert res.headers == {"Authorization": secret}

    # Reject anon and missing env vars
    assert (
        cli.main(
            [
                "vault",
                "set",
                "--vault-file",
                str(vault_file),
                "--key-file",
                str(key_file),
                "--principal",
                "anon",
                "--origin",
                "https://api.example.com:443",
                "--header-env",
                "Authorization=JINNI_TEST_TOKEN_A",
            ]
        )
        == 2
    )
    assert (
        cli.main(
            [
                "vault",
                "set",
                "--vault-file",
                str(vault_file),
                "--key-file",
                str(key_file),
                "--principal",
                "user_b",
                "--origin",
                "https://api.example.com:443",
                "--header-env",
                "Authorization=MISSING_ENV_VAR_XYZ",
            ]
        )
        == 2
    )


def test_trial_run_rejects_missing_gateway_or_failed_gates(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert cli.main(["init", "--data-dir", str(data_dir)]) == 0
    scope_toml = _write_scope_toml(tmp_path / "scope.toml", ("127.0.0.1",))
    budget_toml = _write_budget_toml(tmp_path / "budget.toml")
    assert (
        cli.main(
            [
                "task",
                "create",
                "--name",
                "gate-check",
                "--scope",
                str(scope_toml),
                "--budget",
                str(budget_toml),
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )
    tid = str(read_all(data_dir / "jinni.db", "SELECT task_id FROM tasks")[0][0])
    auth_toml = _write_auth_toml(tmp_path / "auth.toml", hosts=("127.0.0.1",))

    # 1. Missing gateway_url
    with pytest.raises(ConfigError, match="gateway_url"):
        run_authorized_trial(
            RuntimeConfig(data_dir=data_dir, gateway_url=None),
            tid,
            auth_toml,
            llm_mode="fake",
        )

    # 2. Missing evaluation record
    with pytest.raises(ValueError, match="no recorded evaluation"):
        run_authorized_trial(
            RuntimeConfig(data_dir=data_dir, gateway_url="http://127.0.0.1:8787"),
            tid,
            auth_toml,
            llm_mode="fake",
        )

    # 3. Evaluation passes, but expired authorization.toml must still reject
    _seed_passing_thresholds(data_dir / "jinni.db", tid)
    expired_auth = _write_auth_toml(tmp_path / "expired.toml", expired=True)
    with pytest.raises(AuthorizationError, match="expired"):
        run_authorized_trial(
            RuntimeConfig(data_dir=data_dir, gateway_url="http://127.0.0.1:8787"),
            tid,
            expired_auth,
            llm_mode="fake",
        )


def test_trial_run_empty_delta_is_zero_token(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    init_db(data_dir / "jinni.db")
    scope_toml = _write_scope_toml(tmp_path / "scope.toml", ("127.0.0.1",))
    budget_toml = _write_budget_toml(tmp_path / "budget.toml")
    assert (
        cli.main(
            [
                "task",
                "create",
                "--name",
                "empty-delta",
                "--scope",
                str(scope_toml),
                "--budget",
                str(budget_toml),
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )
    tid = str(read_all(data_dir / "jinni.db", "SELECT task_id FROM tasks")[0][0])
    _seed_passing_thresholds(data_dir / "jinni.db", tid)
    auth_toml = _write_auth_toml(tmp_path / "auth.toml", hosts=("127.0.0.1",))

    # No delta at all -> no_delta, 0 LLM/HTTP
    res1 = run_authorized_trial(
        RuntimeConfig(data_dir=data_dir, gateway_url="http://127.0.0.1:8787"),
        tid,
        auth_toml,
        llm_mode="fake",
    )
    assert res1["status"] == "no_delta"
    assert res1["llm_calls"] == 0
    assert res1["http_requests"] == 0

    # Explicit empty delta -> also no_delta, 0 LLM/HTTP
    with Writer(data_dir / "jinni.db") as w:
        w.run(
            lambda c: (
                c.execute(
                    "INSERT INTO snapshots(snapshot_id,task_id,seq,source_kind,created_at)"
                    " VALUES ('snp_1',?,1,'HAR',1000)",
                    (tid,),
                ),
                c.execute(
                    "INSERT INTO graph_deltas(delta_id,task_id,to_snapshot,"
                    "added_json,changed_json,removed_json,is_empty)"
                    " VALUES ('dlt_1',?,'snp_1','[]','[]','[]',1)",
                    (tid,),
                ),
            )
        )
    res2 = run_authorized_trial(
        RuntimeConfig(data_dir=data_dir, gateway_url="http://127.0.0.1:8787"),
        tid,
        auth_toml,
        llm_mode="fake",
    )
    assert res2["status"] == "no_delta"
    assert res2["llm_calls"] == 0
    assert res2["http_requests"] == 0


def test_trial_run_end_to_end_via_real_gateway_and_vault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "data"
    assert cli.main(["init", "--data-dir", str(data_dir)]) == 0
    scope_toml = _write_scope_toml(tmp_path / "scope.toml", ("127.0.0.1",), ports=(80,))
    budget_toml = _write_budget_toml(tmp_path / "budget.toml", max_http=50)
    assert (
        cli.main(
            [
                "task",
                "create",
                "--name",
                "e2e-trial",
                "--scope",
                str(scope_toml),
                "--budget",
                str(budget_toml),
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )
    tid = str(read_all(data_dir / "jinni.db", "SELECT task_id FROM tasks")[0][0])
    capsys.readouterr()

    # Configure principals (user_a + user_b, non-shared tenancy)
    principals_toml = tmp_path / "principals.toml"
    principals_toml.write_text(
        'shared_tenancy = "NO"\n'
        '[[principals]]\nprincipal = "user_a"\ncredential_ref = "vault:user_a"\n'
        '[[principals]]\nprincipal = "user_b"\ncredential_ref = "vault:user_b"\n',
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "principals",
                "set",
                tid,
                str(principals_toml),
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )

    # Import sanitized HAR pointing at target endpoint /api/v2/orders/1001
    har_path = tmp_path / "orders.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "http://127.0.0.1/api/v2/orders/1001",
                                "headers": [
                                    {"name": "Authorization", "value": "Bearer token_user_a"}
                                ],
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "content": {
                                    "mimeType": "application/json",
                                    "text": json.dumps(
                                        {
                                            "order_id": 1001,
                                            "owner": "user_a",
                                            "receiver_phone": "13800138000",
                                        }
                                    ),
                                },
                            },
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "import",
                "har",
                tid,
                str(har_path),
                "--principal",
                "user_a",
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )

    # Populate encrypted SessionVault via CLI using env vars matching range_app tokens
    vault_file = tmp_path / "vault.enc"
    key_file = tmp_path / "vault.key"
    monkeypatch.setenv("JINNI_E2E_TOK_A", "Bearer token_user_a")
    monkeypatch.setenv("JINNI_E2E_TOK_B", "Bearer token_user_b")
    for principal, env_name in (("user_a", "JINNI_E2E_TOK_A"), ("user_b", "JINNI_E2E_TOK_B")):
        assert (
            cli.main(
                [
                    "vault",
                    "set",
                    "--vault-file",
                    str(vault_file),
                    "--key-file",
                    str(key_file),
                    "--principal",
                    principal,
                    "--origin",
                    "http://127.0.0.1:80",
                    "--header-env",
                    f"Authorization={env_name}",
                ]
            )
            == 0
        )

    _seed_passing_thresholds(data_dir / "jinni.db", tid)
    auth_toml = _write_auth_toml(tmp_path / "auth.toml", hosts=("127.0.0.1",))
    capsys.readouterr()

    with _running_real_gateway(data_dir, vault_file=vault_file, key_file=key_file) as gw_url:
        config_toml = tmp_path / "jinni.toml"
        config_toml.write_text(
            f'data_dir = "{data_dir.as_posix()}"\n'
            f'gateway_url = "{gw_url}"\n'
            f"[llm]\nmode = \"fake\"\n"
            f"[budget]\nmax_steps = 100\nmax_prompt_tokens = 100000\n"
            f"max_completion_tokens = 20000\nmax_http_requests = 50\n",
            encoding="utf-8",
        )
        rc = cli.main(
            [
                "trial",
                "run",
                tid,
                "--execute",
                "--auth",
                str(auth_toml),
                "--config",
                str(config_toml),
                "--data-dir",
                str(data_dir),
                "--llm-mode",
                "fake",
                "--scheme",
                "http",
            ]
        )
        out = capsys.readouterr()
        assert rc == 0
        payload = json.loads(out.out)
        assert payload["status"] == "completed"
        assert payload["http_requests"] >= 5  # 2 host baseline probes + 3 verification slots
        verdicts = payload["run_result"]["verdicts"]
        assert "CONFIRMED" in verdicts.values()

        # Verify credentials never leaked into SQLite, CAS, or CLI output
        assert "token_user_a" not in out.out
        assert "token_user_b" not in out.out
        for blob in (data_dir / "blobs" / "objects").rglob("*"):
            if blob.is_file():
                raw = blob.read_bytes()
                assert b"token_user_a" not in raw
                assert b"token_user_b" not in raw
        db_bytes = (data_dir / "jinni.db").read_bytes()
        assert b"token_user_a" not in db_bytes
        assert b"token_user_b" not in db_bytes
        # Verify budget accounting reflects real gateway requests (2 probes + 3 slots = 5)
        used = read_all(
            data_dir / "jinni.db",
            "SELECT used_http_requests FROM budgets WHERE task_id=? AND level=?",
            (tid, BudgetLevel.TASK.value),
        )
        assert used[0][0] == payload["http_requests"]
