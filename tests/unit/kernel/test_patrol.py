import json

import pytest

from jinni import cli
from jinni.common.config import RuntimeConfig
from jinni.kernel import patrol
from jinni.ledger.reader import read_one
from jinni.ledger.writer import Writer
from jinni.report.notify import WebhookConfig
from jinni.web.demo import seed_demo


@pytest.mark.parametrize("kind", ["js", "recon"])
def test_empty_delta_zero_calls(tmp_path, monkeypatch, kind):
    tid = seed_demo(tmp_path)
    with Writer(tmp_path / "jinni.db") as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?",
                (json.dumps({"allowed_hosts": ["target.example"]}), tid),
            )
        )
    source = tmp_path / ("input.js" if kind == "js" else "input.jsonl")
    source.write_text(
        "fetch('/api/new');"
        if kind == "js"
        else json.dumps({"url": "https://target.example/api/new"})
    )
    config = RuntimeConfig(data_dir=tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("No trial or webhook allowed for empty delta")

    monkeypatch.setattr(patrol, "run_authorized_trial", forbidden)
    monkeypatch.setattr(patrol, "notify_finding", forbidden)
    first = patrol.run_patrol(config, tid, source, kind=kind, origin="https://target.example")
    assert not first["delta_empty"]
    second = patrol.run_patrol(
        config,
        tid,
        source,
        kind=kind,
        origin="https://target.example",
        execute=True,
        auth="unused.toml",
        webhook=WebhookConfig(url="https://notify.example"),
    )
    assert second["delta_empty"]
    assert second["llm_calls"] == second["http_requests"] == second["notifications"] == 0


def test_execute_notifications_only_changed(tmp_path, monkeypatch):
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    source = tmp_path / "recon.jsonl"
    source.write_text(json.dumps({"url": "https://new.example/api/new"}))
    row = read_one(db, "SELECT finding_id,record_json FROM findings WHERE status='CONFIRMED'")
    called = []

    def trial(config, task_id, auth, **kwargs):
        assert auth == "auth.toml" and task_id == tid
        with Writer(db) as writer:
            data = json.loads(row[1])
            data["title"] = "Updated result"
            writer.run(
                lambda c: c.execute(
                    "UPDATE findings SET record_json=? WHERE finding_id=?",
                    (json.dumps(data), row[0]),
                )
            )
        return {"status": "completed", "llm_calls": 1, "http_requests": 2}

    monkeypatch.setattr(patrol, "run_authorized_trial", trial)
    monkeypatch.setattr(patrol, "notify_finding", lambda cfg, record: called.append(record) or True)
    result = patrol.run_patrol(
        RuntimeConfig(data_dir=tmp_path),
        tid,
        source,
        execute=True,
        auth="auth.toml",
        webhook=WebhookConfig(url="https://notify.example"),
    )
    assert result["notifications"] == 1 and len(called) == 1
    assert result["llm_calls"] == 1 and result["http_requests"] == 2


def test_cli_validation_and_smoke(tmp_path, capsys):
    tid = seed_demo(tmp_path)
    source = tmp_path / "snapshot.jsonl"
    source.write_text(json.dumps({"url": "https://new.example/api/new"}))
    args = ["patrol", tid, str(source), "--data-dir", str(tmp_path)]
    assert cli.main(args + ["--execute"]) == 2
    capsys.readouterr()
    assert cli.main(args) == 0
    assert not json.loads(capsys.readouterr().out)["delta_empty"]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["delta_empty"]
