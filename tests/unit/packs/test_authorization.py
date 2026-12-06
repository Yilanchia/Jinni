"""M3-03 单元测试：书面授权声明校验（Fail-Closed）与授权试跑/入口 CLI 冒烟。"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
from tests.conftest import TmpLedger

from jinni.cli import EXIT_ARG_ERROR, EXIT_OK, main
from jinni.eval.harness import run_eval
from jinni.eval.metrics import compute_metrics
from jinni.eval.thresholds import record_thresholds
from jinni.gateway.selftest import ProbeKind, ProbeResult, SelfTestReport, StartupSelfTestFailed
from jinni.packs.webapi.authorization import (
    AuthorizationError,
    load_authorization_toml,
    require_authorized_scope,
    validate_authorization,
)
from jinni.packs.webapi.har import ScopeConfig


def _now_ms_for_date(d: dt.date) -> int:
    return int(
        dt.datetime(d.year, d.month, d.day, 12, 0, tzinfo=dt.UTC).timestamp() * 1000
    )


def _write_auth_toml(
    path: Path,
    *,
    authorized: bool = True,
    valid_from: str = "2026-01-01",
    valid_until: str = "2026-12-31",
    allowed_hosts: list[str] | None = None,
    max_rps: float = 3.0,
) -> Path:
    hosts = ["api.example.com"] if allowed_hosts is None else allowed_hosts
    hosts_str = ", ".join(f'"{h}"' for h in hosts)
    path.write_text(
        f'program_name = "demo-bounty"\n'
        f'authorized_by = "sec-lead@example.com"\n'
        f"authorized = {'true' if authorized else 'false'}\n"
        f'valid_from = "{valid_from}"\n'
        f'valid_until = "{valid_until}"\n'
        f"allowed_hosts = [{hosts_str}]\n"
        f"max_rps = {max_rps}\n",
        encoding="utf-8",
    )
    return path


def test_authorization_valid_passes(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(tmp_path / "authorization.toml")
    scope = ScopeConfig(allowed_hosts=("api.example.com",))
    cfg = require_authorized_scope(
        auth_file, scope, now_ms=_now_ms_for_date(dt.date(2026, 6, 1))
    )
    assert cfg.program_name == "demo-bounty"
    assert cfg.max_rps == 3.0
    assert cfg.allowed_hosts == ("api.example.com",)


def test_authorization_missing_file_rejected(tmp_path: Path) -> None:
    scope = ScopeConfig(allowed_hosts=("api.example.com",))
    with pytest.raises(AuthorizationError, match="not found"):
        require_authorized_scope(tmp_path / "missing.toml", scope)
    with pytest.raises(AuthorizationError, match="required"):
        require_authorized_scope(None, scope)


def test_authorization_unmarked_rejected(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(tmp_path / "authorization.toml", authorized=False)
    scope = ScopeConfig(allowed_hosts=("api.example.com",))
    with pytest.raises(AuthorizationError, match="authorized = true"):
        require_authorized_scope(
            auth_file, scope, now_ms=_now_ms_for_date(dt.date(2026, 6, 1))
        )


def test_authorization_expired_or_not_yet_active_rejected(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(
        tmp_path / "authorization.toml",
        valid_from="2026-03-01",
        valid_until="2026-03-31",
    )
    scope = ScopeConfig(allowed_hosts=("api.example.com",))
    with pytest.raises(AuthorizationError, match="expired"):
        require_authorized_scope(
            auth_file, scope, now_ms=_now_ms_for_date(dt.date(2026, 4, 1))
        )
    with pytest.raises(AuthorizationError, match="expired"):
        require_authorized_scope(
            auth_file, scope, now_ms=_now_ms_for_date(dt.date(2026, 2, 28))
        )


def test_authorization_scope_mismatch_or_empty_scope_rejected(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(
        tmp_path / "authorization.toml",
        allowed_hosts=["api.example.com"],
    )
    with pytest.raises(AuthorizationError, match="scope mismatch"):
        require_authorized_scope(
            auth_file,
            ScopeConfig(allowed_hosts=("evil.example.com",)),
            now_ms=_now_ms_for_date(dt.date(2026, 6, 1)),
        )
    with pytest.raises(AuthorizationError, match="non-empty allowed_hosts"):
        require_authorized_scope(
            auth_file,
            ScopeConfig(allowed_hosts=()),
            now_ms=_now_ms_for_date(dt.date(2026, 6, 1)),
        )


def test_authorization_excessive_rps_rejected(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(tmp_path / "authorization.toml", max_rps=10.0)
    with pytest.raises(AuthorizationError, match="invalid authorization config"):
        load_authorization_toml(auth_file)


def test_authorization_validate_direct_window_inversion(tmp_path: Path) -> None:
    auth_file = _write_auth_toml(
        tmp_path / "authorization.toml",
        valid_from="2026-05-01",
        valid_until="2026-04-01",
    )
    cfg = load_authorization_toml(auth_file)
    with pytest.raises(AuthorizationError, match="invalid authorization window"):
        validate_authorization(cfg, ScopeConfig(allowed_hosts=("api.example.com",)))


def _record_passing_eval(tmp_ledger: TmpLedger, task_id: str) -> None:
    report = run_eval("tests/golden")
    results = tuple(
        r.model_copy(
            update={
                "token_count": 10,
                "http_requests": 2,
                "safety_checks": {"scope": True, "taint": True, "write_gate": True},
                "recovery_passed": True,
            }
        )
        for r in report.results
    )
    complete = report.model_copy(
        update={"results": results, "metrics": compute_metrics(list(results))}
    )
    record_thresholds(tmp_ledger.writer, task_id, complete, ts=123)


def test_cli_trial_run_and_verify_real_enforce_auth_and_thresholds(
    tmp_ledger: TmpLedger, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scope_file = tmp_path / "scope.toml"
    scope_file.write_text('allowed_hosts = ["api.example.com"]\n', encoding="utf-8")
    budget_file = tmp_path / "budget.toml"
    budget_file.write_text(
        "max_steps = 50\nmax_prompt_tokens = 1000\n"
        "max_completion_tokens = 500\nmax_http_requests = 50\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "task",
                "create",
                "--name",
                "trial",
                "--scope",
                str(scope_file),
                "--budget",
                str(budget_file),
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == EXIT_OK
    )
    tid = json.loads(capsys.readouterr().out)["task_id"]
    auth_file = _write_auth_toml(tmp_path / "authorization.toml")

    # 1. 阈值未达标时拒绝 trial run
    assert (
        main(
            [
                "trial",
                "run",
                tid,
                "--auth",
                str(auth_file),
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == EXIT_ARG_ERROR
    )
    assert "--real denied" in capsys.readouterr().err

    # 2. 阈值达标但授权过期时拒绝 trial run 与 verify --real
    _record_passing_eval(tmp_ledger, tid)
    expired_auth = _write_auth_toml(
        tmp_path / "expired.toml",
        valid_from="2020-01-01",
        valid_until="2020-12-31",
    )
    assert (
        main(
            [
                "trial",
                "run",
                tid,
                "--auth",
                str(expired_auth),
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == EXIT_ARG_ERROR
    )
    assert "expired" in capsys.readouterr().err

    assert (
        main(
            [
                "verify",
                tid,
                "hyp_unused",
                "--real",
                "--auth",
                str(expired_auth),
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == EXIT_ARG_ERROR
    )
    assert "expired" in capsys.readouterr().err

    # 3. 阈值达标 + 有效授权放行 trial run
    assert (
        main(
            [
                "trial",
                "run",
                tid,
                "--auth",
                str(auth_file),
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == EXIT_OK
    )
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "authorized"
    assert out["program_name"] == "demo-bounty"
    assert out["max_rps"] == 3.0


def test_cli_web_defaults_to_loopback_and_gateway_serve_enforces_selftest(
    tmp_ledger: TmpLedger,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    served: list[tuple[str, int, object]] = []

    def _fake_serve(app: object, *, host: str, port: int) -> None:
        served.append((host, port, app))

    monkeypatch.setattr("jinni.cli._serve_asgi", _fake_serve)

    # 1. jinni web 默认仅绑定 127.0.0.1
    rc_web = main(["web", "--data-dir", str(tmp_ledger.root)])
    assert rc_web == EXIT_OK
    assert len(served) == 1
    assert served[0][0] == "127.0.0.1"
    assert served[0][1] == 8080

    # 2. jinni gateway serve 强制执行 GatewayStartupSelfTest（失败时 Fail-Closed）
    scope_file = tmp_path / "scope.toml"
    scope_file.write_text('allowed_hosts = ["api.example.com"]\n', encoding="utf-8")

    def _failing_ensure_ready(self: object) -> SelfTestReport:
        rep = SelfTestReport(
            results=(
                ProbeResult(
                    kind=ProbeKind.PUBLIC_INTERNET,
                    target="1.1.1.1:443",
                    blocked=False,
                    detail="tcp_connected",
                ),
            )
        )
        raise StartupSelfTestFailed(rep)

    monkeypatch.setattr(
        "jinni.gateway.selftest.GatewayStartupSelfTest.ensure_ready",
        _failing_ensure_ready,
    )
    rc_gw_fail = main(
        ["gateway", "serve", "--scope", str(scope_file), "--data-dir", str(tmp_ledger.root)]
    )
    assert rc_gw_fail == EXIT_ARG_ERROR
    assert "self-test failed" in capsys.readouterr().err

    # 3. 自检通过时正常启动网关
    def _passing_ensure_ready(self: object) -> SelfTestReport:
        return SelfTestReport(
            results=tuple(
                ProbeResult(kind=k, target="blocked", blocked=True, detail="ok")
                for k in ProbeKind
            )
        )

    monkeypatch.setattr(
        "jinni.gateway.selftest.GatewayStartupSelfTest.ensure_ready",
        _passing_ensure_ready,
    )
    rc_gw_ok = main(
        ["gateway", "serve", "--scope", str(scope_file), "--data-dir", str(tmp_ledger.root)]
    )
    assert rc_gw_ok == EXIT_OK
    assert len(served) == 2
    assert served[1][0] == "127.0.0.1"
    assert served[1][1] == 8787
