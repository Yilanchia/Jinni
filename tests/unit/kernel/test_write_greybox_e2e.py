"""Deterministic E2 test: import source -> trial run -> approve -> verify-write -> export."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.eval.harness import run_eval
from jinni.eval.metrics import compute_metrics
from jinni.eval.thresholds import record_thresholds
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerApprovalVerifier,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.web.workbench import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_docker_range_app() -> Any:
    app_path = Path(__file__).resolve().parents[3] / "docker" / "range" / "app.py"
    spec = importlib.util.spec_from_file_location("jinni_docker_range_e2_test", app_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["jinni_docker_range_e2_test"] = mod
    spec.loader.exec_module(mod)
    return mod.create_range_app()


def _seed_passing_thresholds(db_path: Path, task_id: str) -> None:
    report = run_eval("tests/golden", thresholds_path="eval/thresholds.toml")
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


def test_greybox_source_write_verify_and_workbench_export_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data_dir = tmp_path / "data"
    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    range_port = _free_port()
    gw_port = _free_port()

    scope_toml = tmp_path / "scope.toml"
    scope_toml.write_text(
        f'allowed_hosts = ["127.0.0.1"]\nexcluded_hosts = []\nallowed_ports = [{range_port}]\n',
        encoding="utf-8",
    )
    budget_toml = tmp_path / "budget.toml"
    budget_toml.write_text(
        "max_steps = 300\nmax_prompt_tokens = 200000\n"
        "max_completion_tokens = 40000\nmax_http_requests = 200\n",
        encoding="utf-8",
    )
    principals_toml = tmp_path / "principals.toml"
    principals_toml.write_text(
        'shared_tenancy = "NO"\n'
        '[[principals]]\nprincipal = "user_a"\ncredential_ref = "vault:user_a"\n'
        '[[principals]]\nprincipal = "user_b"\ncredential_ref = "vault:user_b"\n',
        encoding="utf-8",
    )
    today = dt.datetime.now(dt.UTC).date()
    auth_toml = tmp_path / "auth.toml"
    auth_toml.write_text(
        f'program_name = "e2-greybox-test"\n'
        f'authorized_by = "sec@example.com"\n'
        f"authorized = true\n"
        f'valid_from = "{(today - dt.timedelta(days=1)).isoformat()}"\n'
        f'valid_until = "{(today + dt.timedelta(days=7)).isoformat()}"\n'
        f'allowed_hosts = ["127.0.0.1"]\n'
        f"max_rps = 5.0\n",
        encoding="utf-8",
    )

    assert cli.main(["init", "--data-dir", str(data_dir)]) == 0
    assert (
        cli.main(
            [
                "task",
                "create",
                "--name",
                "e2-greybox-write",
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
    db_path = data_dir / "jinni.db"
    task_id = str(read_all(db_path, "SELECT task_id FROM tasks")[0][0])
    assert (
        cli.main(["principals", "set", task_id, str(principals_toml), "--data-dir", str(data_dir)])
        == 0
    )

    vault_file = tmp_path / "vault.enc"
    key_file = tmp_path / "vault.key"
    monkeypatch.setenv("JINNI_E2_TEST_TOK_A", "Bearer token_user_a")
    monkeypatch.setenv("JINNI_E2_TEST_TOK_B", "Bearer token_user_b")
    for principal, env_key in (
        ("user_a", "JINNI_E2_TEST_TOK_A"),
        ("user_b", "JINNI_E2_TEST_TOK_B"),
    ):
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
                    f"http://127.0.0.1:{range_port}",
                    "--header-env",
                    f"Authorization={env_key}",
                ]
            )
            == 0
        )

    assert (
        cli.main(
            [
                "import",
                "source",
                task_id,
                str(range_dir),
                "--host",
                f"127.0.0.1:{range_port}",
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )
    _seed_passing_thresholds(db_path, task_id)
    capsys.readouterr()

    range_srv = uvicorn.Server(
        uvicorn.Config(
            _load_docker_range_app(), host="127.0.0.1", port=range_port, log_level="error"
        )
    )
    t_range = threading.Thread(target=range_srv.run, daemon=True)
    t_range.start()

    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(
                allowed_hosts=("127.0.0.1",),
                allowed_ports=(range_port,),
                require_https=False,
            ),
            allow_private_ips_for_testing=True,
            rate_limit=RateLimitConfig(
                default_rps=100.0, default_burst=100, base_backoff_ms=50
            ),
        ),
        cas=Cas(data_dir / "blobs"),
        intent_verifier=LedgerIntentVerifier(db_path),
        approval_verifier=LedgerApprovalVerifier(db_path),
        vault=SessionVault(vault_file, key_file),
    )
    gw_srv = uvicorn.Server(
        uvicorn.Config(
            create_gateway_app(engine), host="127.0.0.1", port=gw_port, log_level="error"
        )
    )
    t_gw = threading.Thread(target=gw_srv.run, daemon=True)
    t_gw.start()

    try:
        with httpx.Client(trust_env=False, timeout=0.5) as probe:
            for _ in range(50):
                try:
                    if (
                        probe.get(f"http://127.0.0.1:{range_port}/health").status_code == 200
                        and probe.get(f"http://127.0.0.1:{gw_port}/health").status_code == 200
                    ):
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)

        cfg_toml = tmp_path / "jinni.toml"
        cfg_toml.write_text(
            f'data_dir = "{data_dir.as_posix()}"\n'
            f'gateway_url = "http://127.0.0.1:{gw_port}"\n'
            f'[llm]\nmode = "fake"\n',
            encoding="utf-8",
        )

        rc_trial = cli.main(
            [
                "trial",
                "run",
                task_id,
                "--execute",
                "--auth",
                str(auth_toml),
                "--config",
                str(cfg_toml),
                "--data-dir",
                str(data_dir),
                "--llm-mode",
                "fake",
                "--scheme",
                "http",
            ]
        )
        assert rc_trial == 0
        capsys.readouterr()

        patch_row = read_one(
            db_path,
            "SELECT f.hypothesis_id, f.status FROM findings f"
            " WHERE f.task_id=? AND json_extract(f.record_json, '$.target') LIKE 'PATCH %'",
            (task_id,),
        )
        assert patch_row is not None
        assert patch_row["status"] == "INDETERMINATE"
        patch_hid = str(patch_row["hypothesis_id"])

        # Allow any WAF circuit breaker from /waf endpoint to cool down
        time.sleep(0.1)

        assert (
            cli.main(
                [
                    "approve",
                    task_id,
                    patch_hid,
                    "--by",
                    "sec-lead",
                    "--reason",
                    "Controlled PATCH BOLA verification",
                    "--data-dir",
                    str(data_dir),
                ]
            )
            == 0
        )
        capsys.readouterr()

        rc_vw = cli.main(
            [
                "verify-write",
                task_id,
                patch_hid,
                "--auth",
                str(auth_toml),
                "--config",
                str(cfg_toml),
                "--data-dir",
                str(data_dir),
                "--llm-mode",
                "fake",
                "--scheme",
                "http",
                "--payload-json",
                '{"note":"jinni-verified"}',
            ]
        )
        assert rc_vw == 0
        vw_out = json.loads(capsys.readouterr().out)
        assert vw_out["status"] == "CONFIRMED"
        finding_id = str(vw_out["finding_id"])

        # Verify payload was actually sent and sanitized in CAS, and no credentials leaked
        cas = Cas(data_dir / "blobs")
        found_payload = False
        for blob in (data_dir / "blobs" / "objects").rglob("*"):
            if blob.is_file():
                raw = blob.read_bytes()
                assert b"token_user_a" not in raw
                assert b"token_user_b" not in raw
                if b"jinni-verified" in raw:
                    found_payload = True
        assert found_payload
        assert cas is not None

        # Workbench one-click SRC export (.md & .json)
        with TestClient(create_app(data_dir), base_url="http://127.0.0.1") as wb:
            md_resp = wb.get(f"/api/tasks/{task_id}/findings/{finding_id}/export?format=md")
            assert md_resp.status_code == 200
            md_text = md_resp.json()["content"]
            assert "CONFIRMED" in md_text
            assert "token_user_a" not in md_text
            assert "token_user_b" not in md_text

            json_resp = wb.get(f"/api/tasks/{task_id}/findings/{finding_id}/export?format=json")
            assert json_resp.status_code == 200
            assert "CONFIRMED" in json_resp.json()["content"]
    finally:
        gw_srv.should_exit = True
        range_srv.should_exit = True
        t_gw.join(timeout=2)
        t_range.join(timeout=2)
