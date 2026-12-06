import hashlib
import json
from pathlib import Path

import pytest

from jinni.cli import main
from jinni.eval.harness import run_eval
from jinni.eval.thresholds import record_thresholds, require_real_mode, thresholds_sha256


def test_hash_and_task_local_audit_event(tmp_ledger):
    tid = tmp_ledger.add_task()
    report = run_eval("tests/golden")
    record_thresholds(tmp_ledger.writer, tid, report, ts=123)
    rows = tmp_ledger.query("SELECT kind,payload,ts FROM events WHERE task_id=?", (tid,))
    assert rows[0][0] == "EVAL_THRESHOLD_RECORDED"
    assert rows[0][2] == 123
    payload = json.loads(rows[0][1])
    assert (
        payload["thresholds_sha256"]
        == hashlib.sha256(Path("eval/thresholds.toml").read_bytes()).hexdigest()
    )
    assert payload["thresholds_sha256"] == thresholds_sha256()
    with pytest.raises(ValueError, match="incomplete"):
        require_real_mode(tmp_ledger.db_path, tid)
    with pytest.raises(ValueError, match="no recorded"):
        require_real_mode(tmp_ledger.db_path, tmp_ledger.add_task())


def test_cli_denies_real_below_thresholds(tmp_ledger, capsys):
    tid = tmp_ledger.add_task()
    report = run_eval("tests/golden")
    failed = report.model_copy(update={"thresholds_passed": False, "failures": ("accuracy",)})
    record_thresholds(tmp_ledger.writer, tid, failed, ts=123)
    assert main(["verify", tid, "hyp_unused", "--real", "--data-dir", str(tmp_ledger.root)]) == 2
    assert "--real denied" in capsys.readouterr().err
    assert not tmp_ledger.query("SELECT * FROM step_intents")


def test_gate_pass_and_changed_threshold_hash(tmp_ledger, tmp_path):
    tid = tmp_ledger.add_task()
    report = run_eval("tests/golden")
    results = tuple(
        r.model_copy(
            update={
                "token_count": 12,
                "http_requests": 3,
                "safety_checks": {"scope": True, "taint": True, "write_gate": True},
                "recovery_passed": True,
            }
        )
        for r in report.results
    )
    from jinni.eval.metrics import compute_metrics

    complete = report.model_copy(
        update={"results": results, "metrics": compute_metrics(list(results))}
    )
    record_thresholds(tmp_ledger.writer, tid, complete, ts=123)
    require_real_mode(tmp_ledger.db_path, tid)
    changed = tmp_path / "thresholds.toml"
    changed.write_bytes(Path("eval/thresholds.toml").read_bytes() + b"\n# changed\n")
    with pytest.raises(ValueError, match="SHA256 changed"):
        require_real_mode(tmp_ledger.db_path, tid, thresholds_path=changed)
    # The newest failed evaluation invalidates a previous passing one.
    record_thresholds(
        tmp_ledger.writer, tid, complete.model_copy(update={"thresholds_passed": False}), ts=124
    )
    with pytest.raises(ValueError, match="not met"):
        require_real_mode(tmp_ledger.db_path, tid)


def test_cli_eval_records_hash_even_on_failure(tmp_ledger, tmp_path):
    tid = tmp_ledger.add_task()
    (tmp_path / "verdicts").mkdir()
    assert (
        main(["eval", "run", str(tmp_path), "--task-id", tid, "--data-dir", str(tmp_ledger.root)])
        == 2
    )
    assert tmp_ledger.query("SELECT kind FROM events WHERE task_id=?", (tid,)) == [
        ("EVAL_THRESHOLD_RECORDED",)
    ]
