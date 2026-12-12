"""Unit tests for v3.1.0 Slice 3 enhanced SRC report rendering and task-level export."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from jinni.contracts.finding import FindingRecord
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.report.render import (
    CredentialLeakError,
    render_src_report,
    render_task_src_bundle,
)
from jinni.web.demo import seed_demo
from jinni.web.workbench import create_app


@pytest.fixture
def workspace(tmp_path):
    tid = seed_demo(tmp_path)
    return tmp_path, tid


def client_for(root, **kwargs):
    return TestClient(create_app(root, **kwargs), base_url="http://127.0.0.1")


def test_enhanced_render_src_report_and_task_bundle(workspace) -> None:
    root, tid = workspace
    rows = read_all(
        root / "jinni.db",
        "SELECT record_json FROM findings WHERE task_id=? ORDER BY finding_id",
        (tid,),
    )
    records = [FindingRecord.model_validate_json(str(r[0])) for r in rows]
    confirmed = next(r for r in records if r.status.value == "CONFIRMED")

    single = render_src_report(confirmed, task_name="acme-src")
    assert "建议严重级别" in single
    assert "业务影响评估" in single
    assert "<VAULT_PRINCIPAL_A>" in single
    assert "<REDACTED_TOKEN>" in single

    bundle = render_task_src_bundle(records, task_name="acme-src")
    assert "# SRC 任务安全审计报告：acme-src" in bundle
    assert f"导出结论总数**: {len(records)}" in bundle
    assert "已确认漏洞（CONFIRMED）**: 1" in bundle
    assert f"`{confirmed.finding_id}`" in bundle

    empty_bundle = render_task_src_bundle([], task_name="empty-src")
    assert "暂无可导出的漏洞结论记录" in empty_bundle

    with pytest.raises(CredentialLeakError):
        render_task_src_bundle(
            [confirmed.model_copy(update={"reasoning_summary": "leak-canary-999"})],
            task_name="acme-src",
            canaries=("leak-canary-999",),
        )


def test_workbench_export_task_report_and_canary_blocking(workspace) -> None:
    root, tid = workspace
    with client_for(root) as client:
        all_res = client.get(f"/api/tasks/{tid}/export?format=md")
        assert all_res.status_code == 200
        body = all_res.json()
        assert body["task_id"] == tid
        assert body["format"] == "md"
        assert body["only_confirmed"] is False
        assert body["count"] == 4
        assert body["filename"] == f"jinni-task-{tid}.md"
        assert "SRC 任务安全审计报告" in body["content"]
        assert "建议严重级别" in body["content"]

        confirmed_res = client.get(f"/api/tasks/{tid}/export?format=json&only_confirmed=true")
        assert confirmed_res.status_code == 200
        c_body = confirmed_res.json()
        assert c_body["count"] == 1
        assert c_body["only_confirmed"] is True
        parsed = json.loads(c_body["content"])
        assert len(parsed) == 1
        assert parsed[0]["status"] == "CONFIRMED"

        assert client.get(f"/api/tasks/{tid}/export?format=xml").status_code == 400
        assert client.get("/api/tasks/tsk_NONE/export?format=md").status_code == 404

    secret = "task-export-secret-canary"
    db = root / "jinni.db"
    row = read_one(
        db, "SELECT finding_id, record_json FROM findings WHERE task_id=? LIMIT 1", (tid,)
    )
    fid = str(row[0])
    rec_data = json.loads(str(row[1]))
    rec_data["reasoning_summary"] = f"contains {secret}"
    with Writer(db) as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(rec_data), fid),
            )
        )
    with client_for(root, canaries=(secret,)) as client:
        for fmt in ("md", "json"):
            blocked = client.get(f"/api/tasks/{tid}/export?format={fmt}")
            assert blocked.status_code == 500
            assert secret not in blocked.text
            assert "credential check" in blocked.json()["detail"]
