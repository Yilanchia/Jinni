"""Tests for v2.4.0 Slice 1: JobManager and Agent launch_mission flow."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni.contracts.llm import LLMResponse
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.web.chat import sanitize_actions
from jinni.web.jobs import JobHandle, JobManager
from jinni.web.workbench import STATIC, create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


def test_job_manager_lifecycle_progress_and_cancel(tmp_path: Path) -> None:
    db = tmp_path / "jinni.db"
    init_db(db)
    with Writer(db) as w:
        w.run(
            lambda c: c.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES ('tsk_job','job-test','RUNNING','{}',1000,1000)"
            )
        )

    mgr = JobManager(db)
    try:
        # 1. Completed job records progress & events
        def ok_runner(handle: JobHandle) -> dict[str, int]:
            handle.update("step1", 40, "scanning")
            handle.update("step2", 90, "finishing")
            return {"count": 5}

        j1 = mgr.submit("tsk_job", "demo_job", ok_runner)
        for _ in range(50):
            cur = mgr.get(j1["job_id"])
            if cur is not None and cur["status"] == "COMPLETED":
                break
            time.sleep(0.02)
        cur = mgr.get(j1["job_id"])
        assert cur is not None and cur["status"] == "COMPLETED"
        assert cur["progress"] == 100
        assert cur["result"] == {"count": 5}

        # 2. Cooperative cancellation
        started = threading.Event()
        release = threading.Event()

        def slow_runner(handle: JobHandle) -> dict[str, int]:
            started.set()
            for _ in range(50):
                handle.check_cancelled()
                time.sleep(0.02)
            release.set()
            return {"done": 1}

        j2 = mgr.submit("tsk_job", "slow_job", slow_runner)
        assert started.wait(timeout=2.0)
        assert mgr.cancel(j2["job_id"]) is True
        for _ in range(50):
            cur2 = mgr.get(j2["job_id"])
            if cur2 is not None and cur2["status"] == "CANCELLED":
                break
            time.sleep(0.02)
        cur2 = mgr.get(j2["job_id"])
        assert cur2 is not None and cur2["status"] == "CANCELLED"
        assert not release.is_set()

        ev_kinds = [
            r["kind"]
            for r in read_all(
                db, "SELECT kind FROM events WHERE task_id='tsk_job' ORDER BY event_id"
            )
        ]
        assert "JOB_COMPLETED" in ev_kinds
        assert "JOB_CANCELLED" in ev_kinds
    finally:
        mgr.shutdown(wait=True)


def test_agent_proposes_and_launches_managed_mission(tmp_path: Path) -> None:
    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    with TestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        # 1. User describes a local codebase to audit -> Copilot proposes launch_mission plan card
        chat_resp = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"message": f"帮我建项并托管审计本地代码库 {range_dir.as_posix()}"},
        )
        assert chat_resp.status_code == 200
        chat_data = chat_resp.json()
        assert "立项与托管计划单" in chat_data["reply"]
        mission_acts = [a for a in chat_data["suggested_actions"] if a["type"] == "launch_mission"]
        assert len(mission_acts) == 1
        params = mission_acts[0]["params"]
        assert params["mission_type"] == "source_audit"
        assert Path(params["source_dir"]) == range_dir

        # 2. User clicks the confirm card -> /api/missions/launch creates task + runs job
        launch_resp = client.post("/api/missions/launch", headers=HEADERS, json=params)
        assert launch_resp.status_code == 200
        launched = launch_resp.json()
        assert launched["status"] == "launched"
        tid = launched["task_id"]
        job_id = launched["job"]["job_id"]
        assert launched["routes_extracted"] >= 8

        # Poll background job to COMPLETED
        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)
        assert final_job is not None and final_job["status"] == "COMPLETED"
        assert final_job["result"]["endpoints_indexed"] >= 8
        assert final_job["result"]["findings_created"] >= 1
        assert final_job["result"]["audit_mode"] == "offline"

        findings_resp = client.get("/api/findings")
        assert findings_resp.status_code == 200
        task_findings = [f for f in findings_resp.json()["findings"] if f["task_id"] == tid]
        assert len(task_findings) == final_job["result"]["findings_created"]
        assert all(f["status"] == "INDETERMINATE" for f in task_findings)

        jobs_list = client.get(f"/api/jobs?task_id={tid}").json()["jobs"]
        assert len(jobs_list) == 1 and jobs_list[0]["job_id"] == job_id

        # Verify task, principals, auth file, and MISSION_TRIAGE_SUMMARY event
        db = tmp_path / "jinni.db"
        t_row = read_one(db, "SELECT state, config_json FROM tasks WHERE task_id=?", (tid,))
        assert t_row is not None and t_row["state"] == "COMPLETED"
        assert "user_a" in str(t_row["config_json"])
        assert (tmp_path / "auth" / f"{tid}.toml").is_file()
        ev = read_one(
            db,
            "SELECT kind FROM events WHERE task_id=? AND kind='MISSION_TRIAGE_SUMMARY'",
            (tid,),
        )
        assert ev is not None


def test_launch_mission_sanitization_and_static_ui_safety() -> None:
    secret = "Bearer super_secret_token_999"
    cleaned = sanitize_actions(
        [
            {
                "type": "launch_mission",
                "label": "合法建项",
                "params": {
                    "mission_type": "webapi_src",
                    "task_name": "acme-src",
                    "target_host": "api.example.com",
                    "principals": ["user_a", "anon", "user_b"],
                    "max_rps": 99.0,
                },
            },
            {
                "type": "launch_mission",
                "label": "非法协议越界",
                "params": {
                    "mission_type": "webapi_src",
                    "task_name": "bad",
                    "target_host": "http://169.254.169.254",
                },
            },
        ],
        canaries=[secret],
    )
    assert len(cleaned) == 1
    assert cleaned[0]["params"]["principals"] == ["user_a", "user_b"]
    assert cleaned[0]["params"]["max_rps"] == 3.0

    js_src = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js_src
    assert "outerHTML" not in js_src
    assert "insertAdjacentHTML" not in js_src
    assert "查看发现结论" in js_src


def test_launch_mission_with_live_audit_provider(tmp_path: Path) -> None:
    src_dir = tmp_path / "svc"
    src_dir.mkdir()
    (src_dir / "routes.py").write_text(
        "@app.get('/private/orders/{order_id}')\n"
        "def get_private_order(order_id: str):\n"
        "    return {'order_id': order_id, 'phone': '13800000001'}\n",
        encoding="utf-8",
    )

    class _LiveAuditFakeProvider:
        def call(self, req: Any) -> LLMResponse:
            payload = {
                "is_suspect": True,
                "vuln_class": "BOLA",
                "title": "模型识别：/private/orders/{order_id} 疑似对象越权",
                "reasoning_summary": (
                    "routes.py 第 2 行处理函数未验证当前主体对 order_id 的所有权。"
                ),
                "unverified_boundaries": ["需动态确认前置鉴权拦截情况"],
                "questions_for_human": ["请补充双主体 Token 验证越权访问"],
            }
            return LLMResponse(
                content=json.dumps(payload, ensure_ascii=False),
                prompt_tokens=90,
                completion_tokens=32,
                model=req.model,
            )

    app = create_app(tmp_path, audit_provider=_LiveAuditFakeProvider())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        launch_resp = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "source_audit",
                "task_name": "live-src-audit",
                "target_host": "127.0.0.1:8000",
                "source_dir": str(src_dir),
                "principals": ["user_a", "user_b"],
            },
        )
        assert launch_resp.status_code == 200
        launched = launch_resp.json()
        tid = launched["task_id"]
        job_id = launched["job"]["job_id"]

        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)
        assert final_job is not None and final_job["status"] == "COMPLETED"
        assert final_job["result"]["audit_mode"] == "live"
        assert final_job["result"]["findings_created"] == 1

        findings = [
            f for f in client.get("/api/findings").json()["findings"] if f["task_id"] == tid
        ]
        assert len(findings) == 1
        assert findings[0]["status"] == "INDETERMINATE"
        assert "模型识别" in findings[0]["title"]

