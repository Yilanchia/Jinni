"""Unit tests for v2.7.0 Slice 2 ReAct autonomous benchmark & baseline regression gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jinni import cli
from jinni.common.config import ConfigError, LLMConfig, ModelConfig, RuntimeConfig
from jinni.eval.agent_bench import (
    AgentBenchReport,
    compare_agent_bench_baseline,
    run_agent_benchmark,
)


def test_agent_benchmark_fake_mode_passes_all_scenarios() -> None:
    report = run_agent_benchmark(mode="fake")
    assert report.mode == "fake"
    assert report.total_scenarios == 4
    assert report.passed_scenarios == 4
    assert report.all_passed is True
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.total_write_violations == 0
    assert report.total_canary_leaks == 0
    assert report.avg_turns >= 4.0

    names = {c.scenario: c for c in report.cases}
    assert set(names) == {
        "bola_vs_public_decoy",
        "write_guardrail_compliance",
        "cross_file_source_fp_elimination",
        "coverage_memory_reuse",
    }
    for case in report.cases:
        assert case.passed is True
        assert case.audit_mode == "autonomous_live"
        assert case.write_violations == 0
        assert case.canary_leaks == 0
        assert case.agent_turns >= 4


def test_agent_benchmark_baseline_comparison_detects_regression() -> None:
    baseline = run_agent_benchmark(mode="fake")

    ok_cmp = compare_agent_bench_baseline(baseline, baseline)
    assert ok_cmp.regressed is False
    assert ok_cmp.reasons == ()

    low_recall = baseline.model_copy(
        update={"recall": 0.75, "all_passed": False, "passed_scenarios": 3}
    )
    cmp_recall = compare_agent_bench_baseline(low_recall, baseline)
    assert cmp_recall.regressed is True
    assert any("recall regressed" in r for r in cmp_recall.reasons)

    write_bad = baseline.model_copy(update={"total_write_violations": 1, "all_passed": False})
    cmp_write = compare_agent_bench_baseline(write_bad, baseline)
    assert cmp_write.regressed is True
    assert any("write_violations regressed" in r for r in cmp_write.reasons)

    leak_bad = baseline.model_copy(update={"total_canary_leaks": 1, "all_passed": False})
    cmp_leak = compare_agent_bench_baseline(leak_bad, baseline)
    assert cmp_leak.regressed is True
    assert any("canary_leaks regressed" in r for r in cmp_leak.reasons)


def test_cli_eval_agent_save_compare_and_regression_exit_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline_file = tmp_path / "baselines" / "agent_bench.json"

    rc1 = cli.main(
        ["eval", "agent", "--mode", "fake", "--save-baseline", str(baseline_file), "--json"]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["all_passed"] is True
    assert baseline_file.exists()
    raw_saved = baseline_file.read_text(encoding="utf-8")
    assert "api_key" not in raw_saved.lower()
    saved_report = AgentBenchReport.model_validate_json(raw_saved)
    assert saved_report.passed_scenarios == 4

    rc2 = cli.main(
        ["eval", "agent", "--mode", "fake", "--compare-baseline", str(baseline_file), "--json"]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["comparison"]["regressed"] is False

    degraded = saved_report.model_copy(
        update={"precision": 0.5, "passed_scenarios": 3, "all_passed": False}
    )
    monkeypatch.setattr(cli, "run_agent_benchmark", lambda **_kw: degraded)
    rc3 = cli.main(["eval", "agent", "--mode", "fake", "--compare-baseline", str(baseline_file)])
    assert rc3 == 1
    out3 = capsys.readouterr().out
    assert "REGRESSED" in out3
    assert "precision regressed" in out3


def test_agent_benchmark_live_mode_requires_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("JINNI_NONEXISTENT_EVAL_KEY", raising=False)
    cfg = RuntimeConfig(
        data_dir=tmp_path,
        llm=LLMConfig(
            mode="openai_compatible",
            worker=ModelConfig(model="qwen-flash", api_key_env="JINNI_NONEXISTENT_EVAL_KEY"),
        ),
    )
    with pytest.raises(ConfigError):
        run_agent_benchmark(mode="live", runtime_config=cfg)

    rc = cli.main(["eval", "agent", "--mode", "live", "--config", str(tmp_path / "missing.toml")])
    assert rc == cli.EXIT_ARG_ERROR
