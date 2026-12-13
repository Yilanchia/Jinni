"""End-to-end integration tests for v3.2.0 Slice 3 Free-Agent API & CLI wiring."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import Outcome
from jinni.contracts.llm import LLMResponse
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_one
from jinni.web.chat import sanitize_actions
from jinni.web.workbench import create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


def test_workbench_launch_free_autonomous_sandbox_and_get_free_report(tmp_path: Path) -> None:
    cas = Cas(tmp_path / "blobs")
    idgen = UlidIdGen(SystemClock())

    class _SpaTrapEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            url = str(req.url)
            if url.endswith("/.git"):
                code, loc, body = 301, "https://target.test/.git/", b""
            elif url.endswith("/.git/"):
                code, loc, body = 200, None, b"ctfshow{e2e_free_agent_ok}"
            else:
                code, loc, body = 200, None, b"welcome banner"
            sha = cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=code,
                redirect_location=loc,
                response_headers_sanitized={"content-type": "text/html"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _Provider:
        def __init__(self) -> None:
            self.turn = 0
            self.ev_id = ""

        def call(self, req: Any) -> LLMResponse:
            self.turn += 1
            if self.turn == 1:
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "t1",
                            "function": {
                                "name": "batch_probe",
                                "arguments": json.dumps(
                                    {"path_set_id": "common_dirs_and_leaks", "max_items": 5}
                                ),
                            },
                        },
                    ),
                )
            if self.turn == 2:
                anoms = json.loads(str(req.messages[-1]["content"]))["result"]["anomalies"]
                self.ev_id = next(a["evidence_id"] for a in anoms if a["path"] == "/.git/")
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "t2",
                            "function": {
                                "name": "record_finding",
                                "arguments": json.dumps(
                                    {
                                        "title": "/.git/ 目录暴露 Flag",
                                        "category": "info_disclosure",
                                        "severity_model": "high",
                                        "claim": "GET /.git/ 直接输出 flag",
                                        "evidence": [
                                            {
                                                "evidence_id": self.ev_id,
                                                "quote": "ctfshow{e2e_free_agent_ok}",
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                    ),
                )
            fid = json.loads(str(req.messages[-1]["content"]))["result"]["finding_id"]
            return LLMResponse(
                content="",
                tool_calls=(
                    {
                        "id": "t3",
                        "function": {
                            "name": "deliver_report",
                            "arguments": json.dumps(
                                {
                                    "outcome": "ISSUES_FOUND",
                                    "summary": "发现 /.git 301 重定向并确认 /.git/ 敏感暴露。",
                                    "finding_ids": [fid],
                                }
                            ),
                        },
                    },
                ),
            )

    # Chat sanitize_actions supports free_autonomous + policy_profile
    cleaned = sanitize_actions(
        [
            {
                "type": "launch_mission",
                "label": "启动自由托管",
                "params": {
                    "mission_type": "free_autonomous",
                    "policy_profile": "sandbox_full",
                    "task_name": "free-web7",
                    "target_host": "https://target.test/",
                    "principals": [],
                },
            }
        ]
    )
    assert cleaned[0]["params"]["mission_type"] == "free_autonomous"
    assert cleaned[0]["params"]["policy_profile"] == "sandbox_full"
    assert cleaned[0]["params"]["principals"] == []

    app = create_app(tmp_path, audit_provider=_Provider(), egress_override=_SpaTrapEgress())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        assert client.get("/api/tasks/tsk_NONE/free-report").status_code == 404

        launch = client.post("/api/missions/launch", headers=HEADERS, json=cleaned[0]["params"])
        assert launch.status_code == 200
        tid = launch.json()["task_id"]
        job_id = launch.json()["job"]["job_id"]

        final_job = None
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}").json()
            if jr["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                final_job = jr
                break
            time.sleep(0.05)

        assert final_job is not None and final_job["status"] == "COMPLETED"
        res = final_job["result"]
        assert res["mission_type"] == "free_autonomous"
        assert res["outcome"] == "ISSUES_FOUND"
        assert res["headline"]["verified_count"] == 1

        rep_resp = client.get(f"/api/tasks/{tid}/free-report")
        assert rep_resp.status_code == 200
        rep = rep_resp.json()["report"]
        assert rep["findings"][0]["evidence"][0]["url"] == "https://target.test/.git/"
        assert "curl -sS -i -X GET" in rep["findings"][0]["repro"][0]["curl"]


def test_workbench_launch_free_autonomous_production_strict_blocks_post(tmp_path: Path) -> None:
    cas = Cas(tmp_path / "blobs")
    idgen = UlidIdGen(SystemClock())

    class _DummyEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            sha = cas.put(b"ok")
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=200,
                response_headers_sanitized={"content-type": "text/plain"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=1,
                attempt=1,
            )

    class _StrictProvider:
        def __init__(self) -> None:
            self.step = 0

        def call(self, req: Any) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "p1",
                            "function": {
                                "name": "http_request",
                                "arguments": json.dumps(
                                    {"method": "POST", "url": "/submit", "purpose": "试发写请求"}
                                ),
                            },
                        },
                    ),
                )
            return LLMResponse(
                content="",
                tool_calls=(
                    {
                        "id": "p2",
                        "function": {
                            "name": "deliver_report",
                            "arguments": json.dumps(
                                {
                                    "outcome": "BLOCKED_NEEDS_INPUT",
                                    "summary": "production_strict 禁止 POST 请求。",
                                    "blocker": {
                                        "code": "POLICY_DENIED",
                                        "detail": "POST 被策略档位拒绝",
                                        "needed_input": "请授权放行写请求或改用 sandbox_full",
                                    },
                                }
                            ),
                        },
                    },
                ),
            )

    app = create_app(tmp_path, audit_provider=_StrictProvider(), egress_override=_DummyEgress())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        bad = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "free_autonomous",
                "policy_profile": "invalid_prof",
                "task_name": "bad-prof",
                "target_host": "target.test",
            },
        )
        assert bad.status_code == 400

        launch = client.post(
            "/api/missions/launch",
            headers=HEADERS,
            json={
                "mission_type": "free_autonomous",
                "policy_profile": "production_strict",
                "task_name": "strict-web",
                "target_host": "target.test",
                "principals": [],
            },
        )
        assert launch.status_code == 200
        tid = launch.json()["task_id"]
        job_id = launch.json()["job"]["job_id"]
        for _ in range(60):
            jr = client.get(f"/api/jobs/{job_id}").json()
            if jr["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(0.05)

        t_row = read_one(tmp_path / "jinni.db", "SELECT state FROM tasks WHERE task_id=?", (tid,))
        assert t_row is not None and t_row["state"] == "PAUSED"
        rep = client.get(f"/api/tasks/{tid}/free-report").json()["report"]
        assert rep["outcome"] == "BLOCKED_NEEDS_INPUT"
        assert rep["blocker"]["code"] == "POLICY_DENIED"


def test_cli_run_command_executes_free_agent_and_outputs_json(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    captured: dict[str, Any] = {}

    def _fake_run_free_agent(db_path: Any, **kwargs: Any) -> dict[str, Any]:
        captured["db_path"] = Path(db_path)
        captured["policy_profile"] = kwargs["policy_profile"]
        captured["target_host"] = kwargs["target_host"]
        captured["egress"] = kwargs["egress"]
        return {
            "outcome": "ISSUES_FOUND",
            "outcome_source": "model",
            "headline": {"has_findings": True, "verified_count": 1, "blocked": False},
            "summary": "cli mock delivered",
        }

    monkeypatch.setattr("jinni.kernel.free_agent.run_free_agent", _fake_run_free_agent)
    data_dir = tmp_path / "cli_data"
    rc = cli.main(
        [
            "run",
            "https://api.example.com",
            "--profile",
            "sandbox_full",
            "--focus",
            "测目录泄露",
            "--data-dir",
            str(data_dir),
            "--config",
            str(tmp_path / "missing.toml"),
            "--json",
        ]
    )
    assert rc == cli.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["outcome"] == "ISSUES_FOUND"
    assert captured["policy_profile"] == "sandbox_full"
    assert captured["target_host"] == "api.example.com"
    # sandbox_full 模式下网关放行写审批检查，production_strict 才挂载 LedgerApprovalVerifier
    assert captured["egress"]._approval_verifier is None
    t_row = read_one(data_dir / "jinni.db", "SELECT state FROM tasks LIMIT 1")
    assert t_row is not None and t_row["state"] == "COMPLETED"
