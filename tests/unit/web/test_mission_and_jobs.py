"""Tests for v2.4.0 Slice 1: JobManager and Agent launch_mission flow."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import Outcome
from jinni.contracts.llm import LLMResponse
from jinni.ledger.cas import Cas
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


def test_task_readiness_and_run_trial_job_lifecycle(tmp_path: Path) -> None:
    src_dir = tmp_path / "svc"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "@app.get('/api/v1/orders/{order_id}')\n"
        "def read_order(order_id: str):\n"
        "    return {'order_id': order_id, 'phone': '13800000001'}\n",
        encoding="utf-8",
    )
    calls: list[dict[str, Any]] = []

    def fake_trial_runner(
        task_id: str, auth_file: Path, *, scheme: str, llm_mode: str
    ) -> dict[str, Any]:
        calls.append(
            {
                "task_id": task_id,
                "auth_exists": auth_file.is_file(),
                "scheme": scheme,
                "llm_mode": llm_mode,
            }
        )
        return {
            "status": "completed",
            "llm_calls": 2,
            "http_requests": 4,
            "run_result": {"finding_ids": ["fnd_mock_001"]},
        }

    app = create_app(tmp_path, trial_runner=fake_trial_runner)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. Fresh task without auth file & assets -> readiness False & run-trial rejected (400)
        created = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "webapi-target", "allowed_hosts": ["api.example.com"]},
        )
        assert created.status_code == 200
        tid = created.json()["task_id"]

        r0 = client.get(f"/api/tasks/{tid}/readiness")
        assert r0.status_code == 200
        r0_data = r0.json()
        assert r0_data["ready"] is False
        assert any("授权" in item for item in r0_data["missing_items"])
        assert any("端点资产" in item for item in r0_data["missing_items"])

        bad_run = client.post(f"/api/tasks/{tid}/run-trial", headers=HEADERS, json={})
        assert bad_run.status_code == 400

        # 2. Configure authorization + import source routes -> readiness True & run-trial executes
        auth_resp = client.post(
            f"/api/tasks/{tid}/authorize",
            headers=HEADERS,
            json={
                "program_name": "acme-src",
                "authorized_by": "sec@acme.test",
                "valid_days": 7,
                "max_rps": 2.0,
            },
        )
        assert auth_resp.status_code == 200

        imp_resp = client.post(
            f"/api/tasks/{tid}/import-source",
            headers=HEADERS,
            json={"source_dir": str(src_dir), "host": "api.example.com"},
        )
        assert imp_resp.status_code == 200
        assert imp_resp.json()["routes_extracted"] == 1

        r1 = client.get(f"/api/tasks/{tid}/readiness")
        assert r1.status_code == 200
        assert r1.json()["ready"] is True
        assert r1.json()["endpoint_count"] == 1

        run_resp = client.post(
            f"/api/tasks/{tid}/run-trial",
            headers=HEADERS,
            json={"scheme": "https", "llm_mode": "fake"},
        )
        assert run_resp.status_code == 200
        job_id = run_resp.json()["job"]["job_id"]

        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)

        assert final_job is not None and final_job["status"] == "COMPLETED"
        assert final_job["result"]["findings_created"] == 1
        assert final_job["result"]["llm_calls"] == 2
        assert final_job["result"]["http_requests"] == 4
        assert len(calls) == 1 and calls[0]["auth_exists"] is True

        ev = read_one(
            tmp_path / "jinni.db",
            "SELECT kind FROM events WHERE task_id=? AND kind='TRIAL_JOB_SUMMARY'",
            (tid,),
        )
        assert ev is not None


def test_chat_proposes_run_trial_and_ui_jobs_panel_safety(tmp_path: Path) -> None:
    cleaned = sanitize_actions(
        [
            {
                "type": "run_trial",
                "label": "合法试跑",
                "params": {"task_id": "tsk_123", "scheme": "http"},
            },
            {
                "type": "run_trial",
                "label": "非法协议",
                "params": {"task_id": "tsk_123", "scheme": "ftp"},
            },
        ]
    )
    assert len(cleaned) == 1
    assert cleaned[0]["params"] == {"task_id": "tsk_123", "scheme": "http"}

    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    with TestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        launched = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "webapi_src",
                "task_name": "chat-readiness-test",
                "target_host": "127.0.0.1:8000",
                "source_dir": str(range_dir),
            },
        ).json()
        tid = launched["task_id"]

        chat_resp = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"task_id": tid, "message": "检查就绪状态并启动托管试跑"},
        )
        assert chat_resp.status_code == 200
        acts = chat_resp.json()["suggested_actions"]
        run_acts = [a for a in acts if a["type"] == "run_trial"]
        assert len(run_acts) == 1
        assert run_acts[0]["params"]["task_id"] == tid

    html_src = (STATIC / "index.html").read_text(encoding="utf-8")
    js_src = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert 'id="jobs-panel"' in html_src
    assert "scheduleJobsAutoRefresh" in js_src
    assert "innerHTML" not in js_src
    assert "outerHTML" not in js_src
    assert "insertAdjacentHTML" not in js_src


def test_launch_mission_autonomous_react_agent_end_to_end(tmp_path: Path) -> None:
    src_dir = tmp_path / "svc_react"
    src_dir.mkdir()
    (src_dir / "service.py").write_text(
        "def assert_owner(owner, user):\n    return owner == user\n", encoding="utf-8"
    )
    (src_dir / "api.py").write_text(
        "@app.get('/v1/accounts/{account_id}')\n"
        "def read_account(account_id: str):\n"
        "    return {'account_id': account_id, 'iban': 'DE89370400440532013000'}\n",
        encoding="utf-8",
    )

    class _MultiTurnAuditProvider:
        def __init__(self) -> None:
            self.step = 0

        def call(self, req: Any) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                body = {
                    "thought": "先查看服务层辅助文件结构",
                    "action": "get_file_summary",
                    "args": {"rel_path": "service.py"},
                }
            else:
                body = {
                    "thought": "确认 api.py 未调用 assert_owner，收敛输出候选线索",
                    "action": "finish",
                    "summary": "发现 /v1/accounts/{id} 未见属主与认证校验。",
                    "findings": [
                        {
                            "method": "GET",
                            "path_template": "/v1/accounts/{id}",
                            "rel_path": "api.py",
                            "line": 2,
                            "vuln_class": "BOLA",
                            "title": "ReAct 自主定位：/v1/accounts/{id} 疑似对象越权",
                            "reasoning_summary": (
                                "api.py:2 未见鉴权且 service.py 属主函数未被引用。"
                            ),
                            "unverified_boundaries": ["需动态确认前置鉴权拦截情况"],
                            "questions_for_human": ["请补充双主体 Token 核实对象级访问隔离"],
                        }
                    ],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=80,
                completion_tokens=30,
                model=req.model,
            )

    app = create_app(tmp_path, audit_provider=_MultiTurnAuditProvider())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        launch_resp = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "source_audit",
                "task_name": "autonomous-react-e2e",
                "target_host": "127.0.0.1:8000",
                "source_dir": str(src_dir),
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
        assert final_job["result"]["audit_mode"] == "autonomous_live"
        assert final_job["result"]["agent_turns"] == 2
        assert final_job["result"]["tool_calls"] == 1
        assert final_job["result"]["findings_created"] == 1

        findings = [
            f for f in client.get("/api/findings").json()["findings"] if f["task_id"] == tid
        ]
        assert len(findings) == 1
        assert findings[0]["status"] == "INDETERMINATE"
        assert "ReAct 自主定位" in findings[0]["title"]

        steps = read_all(
            tmp_path / "jinni.db",
            "SELECT kind FROM events WHERE task_id=? AND kind='AGENT_STEP'",
            (tid,),
        )
        assert len(steps) == 2


def test_run_autonomous_webapi_endpoint_and_chat_action(tmp_path: Path) -> None:
    cleaned = sanitize_actions(
        [
            {
                "type": "run_autonomous",
                "label": "自主规划",
                "params": {"task_id": "tsk_abc", "scheme": "http"},
            },
            {
                "type": "run_autonomous",
                "label": "非法协议",
                "params": {"task_id": "tsk_abc", "scheme": "file"},
            },
        ]
    )
    assert len(cleaned) == 1
    assert cleaned[0]["params"] == {"task_id": "tsk_abc", "scheme": "http"}

    src_dir = tmp_path / "webapi_repo"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "@app.get('/api/v1/profile/{user_id}')\n"
        "def get_profile(user_id: str):\n"
        "    return {'user_id': user_id, 'phone': '13811112222'}\n",
        encoding="utf-8",
    )

    cas = Cas(tmp_path / "blobs")
    idgen = UlidIdGen(SystemClock())

    class _FakeEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            sha = cas.put(b'{"user_id":"101","owner":"user_a"}')
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=200,
                response_headers_sanitized={"content-type": "application/json"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=3,
                attempt=1,
            )

    class _DynamicAgentProvider:
        def __init__(self) -> None:
            self.step = 0
            self.target_eid = ""

        def call(self, req: Any) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                body = {"thought": "列出端点", "action": "list_endpoints", "args": {}}
            elif self.step == 2:
                obs_txt = str(req.messages[-1]["content"])
                # Parse endpoint_node_id dynamically from list_endpoints tool observation
                marker = obs_txt.split("返回结果：\n", 1)[-1]
                eps = json.loads(marker)["endpoints"]
                self.target_eid = str(eps[0]["endpoint_node_id"])
                body = {
                    "thought": "使用 anon 发一次只读探针确认是否存在未授权",
                    "action": "probe_readonly",
                    "args": {
                        "endpoint_node_id": self.target_eid,
                        "principal": "anon",
                        "path_params": {"id": "101"},
                    },
                }
            elif self.step == 3:
                body = {
                    "thought": "anon 访问成功返回 200，提出 UNAUTH 假设",
                    "action": "propose_hypothesis",
                    "args": {
                        "endpoint_node_id": self.target_eid,
                        "vuln_class": "UNAUTH",
                        "title": "自主 Web/API 探针：匿名可读 profile",
                        "rationale": "只读探针返回 200 及 owner=user_a 敏感体。",
                        "risk": "READ_ONLY",
                        "sample_id": "101",
                    },
                }
            else:
                body = {
                    "thought": "完成动态规划与假设提案",
                    "action": "finish",
                    "summary": "发现 1 个待实证 UNAUTH 假设。",
                    "next_steps": ["启动 Verifier 验证"],
                }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=70,
                completion_tokens=25,
                model=req.model,
            )

    app = create_app(
        tmp_path, audit_provider=_DynamicAgentProvider(), egress_override=_FakeEgress()
    )
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. Create task + import source routes
        t_resp = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "dyn-react", "allowed_hosts": ["api.example.com"]},
        )
        assert t_resp.status_code == 200
        tid = t_resp.json()["task_id"]

        # Without assets -> run-autonomous rejected 400
        bad_auto = client.post(f"/api/tasks/{tid}/run-autonomous", headers=HEADERS, json={})
        assert bad_auto.status_code == 400

        imp = client.post(
            f"/api/tasks/{tid}/import-source",
            headers=HEADERS,
            json={"source_dir": str(src_dir), "host": "api.example.com"},
        )
        assert imp.status_code == 200

        # 2. Chat suggests run_autonomous action card
        chat_resp = client.post(
            "/api/chat",
            headers=HEADERS,
            json={"task_id": tid, "message": "请启动自主规划挖掘探索越权"},
        )
        assert chat_resp.status_code == 200
        acts = chat_resp.json()["suggested_actions"]
        auto_acts = [a for a in acts if a["type"] == "run_autonomous"]
        assert len(auto_acts) == 1
        assert auto_acts[0]["params"]["task_id"] == tid

        # 3. Launch autonomous job and poll to COMPLETED
        run_resp = client.post(
            f"/api/tasks/{tid}/run-autonomous",
            headers=HEADERS,
            json={"scheme": "http", "max_turns": 6, "max_probes": 4},
        )
        assert run_resp.status_code == 200
        job_id = run_resp.json()["job"]["job_id"]

        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)

        assert final_job is not None and final_job["status"] == "COMPLETED"
        assert final_job["result"]["audit_mode"] == "autonomous_live"
        assert final_job["result"]["probes_sent"] == 1
        assert final_job["result"]["hypotheses_proposed"] == 1

        db = tmp_path / "jinni.db"
        assert read_one(
            db,
            "SELECT kind FROM events WHERE task_id=? AND kind='AUTONOMOUS_AGENT_SUMMARY'",
            (tid,),
        ) is not None
        assert len(
            read_all(db, "SELECT kind FROM events WHERE task_id=? AND kind='AGENT_STEP'", (tid,))
        ) == 4

        trace_resp = client.get(f"/api/tasks/{tid}/agent-trace")
        assert trace_resp.status_code == 200
        trace_data = trace_resp.json()
        assert trace_data["task_id"] == tid
        assert len(trace_data["steps"]) == 4
        assert trace_data["steps"][-1]["action"] == "finish"

    js_src = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert "runAutonomousFromChat" in js_src
    assert "openAgentTrace" in js_src
    assert "innerHTML" not in js_src
    assert "outerHTML" not in js_src
    assert "insertAdjacentHTML" not in js_src


def test_greybox_autonomous_mission_chains_source_and_webapi_with_coverage_api(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "grey_repo"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "@app.get('/public/health')\n"
        "def health():\n"
        "    return {'ok': True}\n\n"
        "@app.get('/api/v1/orders/{order_id}')\n"
        "def get_order(order_id: str):\n"
        "    return {'order_id': order_id, 'receiver_phone': '13800138000'}\n",
        encoding="utf-8",
    )

    cas = Cas(tmp_path / "blobs")
    idgen = UlidIdGen(SystemClock())

    class _ChainEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            if str(req.url).endswith("/1001"):
                code = 200
                body = b'{"order_id":"1001","owner":"user_a","receiver_phone":"13800138000"}'
            else:
                code = 404
                body = b'{"error":"not found"}'
            sha = cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=code,
                response_headers_sanitized={"content-type": "application/json"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _HybridChainProvider:
        def __init__(self) -> None:
            self.src_turn = 0
            self.web_turn = 0
            self.hyp_id = ""
            self.order_eid = ""
            self.web_saw_health_coverage = False

        def call(self, req: Any) -> LLMResponse:
            sys_prompt = str(req.messages[0]["content"])
            if "read_code_slice" in sys_prompt:
                self.src_turn += 1
                if self.src_turn == 1:
                    body = {
                        "thought": "源码阶段先标记 /public/health 为公开健康端点",
                        "action": "record_coverage",
                        "args": {
                            "asset_key": "GET 127.0.0.1:8000 /public/health",
                            "tried": "source_ast_review",
                            "result": "none",
                            "note": "仅返回 ok=True",
                        },
                    }
                else:
                    body = {
                        "thought": "输出 /api/v1/orders/{id} 静态源码疑似线索",
                        "action": "finish",
                        "summary": "发现 1 条待动态验证订单越权线索，已跳过公开接口。",
                        "findings": [
                            {
                                "method": "GET",
                                "path_template": "/api/v1/orders/{id}",
                                "rel_path": "app.py",
                                "line": 6,
                                "vuln_class": "BOLA",
                                "title": "白盒阶段：/api/v1/orders/{id} 缺鉴权线索",
                                "reasoning_summary": "app.py:6 返回 receiver_phone 且无属主校验。",
                                "unverified_boundaries": ["需动态差分实证"],
                                "questions_for_human": ["请补充动态四点差分验证"],
                            }
                        ],
                    }
            else:
                self.web_turn += 1
                if self.web_turn == 1:
                    ov = json.loads(str(req.messages[1]["content"]).split("\n", 1)[-1])
                    cov = ov.get("coverage_summary") or {}
                    if "GET 127.0.0.1:8000 /public/health" in (cov.get("by_asset") or {}):
                        self.web_saw_health_coverage = True
                    eps = ov["endpoints_preview"]["endpoints"]
                    self.order_eid = str(eps[0]["endpoint_node_id"])
                    body = {
                        "thought": "排序第一为高敏订单接口，立即建立 BOLA 待验证假设",
                        "action": "propose_hypothesis",
                        "args": {
                            "endpoint_node_id": self.order_eid,
                            "vuln_class": "BOLA",
                            "title": "黑盒接力：GET /api/v1/orders/{id} BOLA 实证",
                            "rationale": "继承白盒线索并调度独立 Verifier 实证",
                            "risk": "READ_ONLY",
                            "sample_id": "1001",
                        },
                    }
                elif self.web_turn == 2:
                    obs = json.loads(str(req.messages[-1]["content"]).split("返回结果：\n", 1)[-1])
                    self.hyp_id = str(obs["hypothesis_id"])
                    body = {
                        "thought": "调用独立 Verifier 完成四点差分实证",
                        "action": "verify_hypothesis",
                        "args": {"hypothesis_id": self.hyp_id},
                    }
                else:
                    body = {
                        "thought": "白到黑融合验证已完成",
                        "action": "finish",
                        "summary": "白盒标记误报后黑盒自动验证 CONFIRMED。",
                        "next_steps": [],
                    }
            return LLMResponse(
                content=json.dumps(body, ensure_ascii=False),
                prompt_tokens=70,
                completion_tokens=25,
                model=req.model,
            )

    prov = _HybridChainProvider()
    app = create_app(tmp_path, audit_provider=prov, egress_override=_ChainEgress())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        launch_resp = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "greybox_autonomous",
                "task_name": "greybox-chain-e2e",
                "target_host": "127.0.0.1:8000",
                "source_dir": str(src_dir),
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
        r = final_job["result"]
        assert r["audit_mode"] == "autonomous_live"
        assert r["source_audit_mode"] == "autonomous_live"
        assert r["verifications_run"] == 1
        assert r["confirmed_count"] == 1
        assert prov.web_saw_health_coverage is True

        cov_resp = client.get(f"/api/tasks/{tid}/coverage")
        assert cov_resp.status_code == 200
        cov_data = cov_resp.json()
        assert cov_data["total_notes"] >= 2
        order_cov = cov_data["by_asset"]["GET 127.0.0.1:8000 /api/v1/orders/{id}"]
        assert order_cov["result"] == "verified"

        findings = [
            f for f in client.get("/api/findings").json()["findings"] if f["task_id"] == tid
        ]
        assert any(f["status"] == "CONFIRMED" for f in findings)





