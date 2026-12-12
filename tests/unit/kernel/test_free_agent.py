"""Unit tests for v3.2.0 Slice 2 model-led Free-Agent loop."""

from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome
from jinni.contracts.ledger import BudgetLimits
from jinni.contracts.llm import LLMResponse
from jinni.kernel.free_agent import run_free_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.llm.router import LLMOutputTruncated
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig


def _init_free_task(
    tmp_path: Path,
    *,
    host: str = "web7.test",
    principals: PrincipalsConfig | None = None,
) -> tuple[Path, Path, str, ScopeConfig, PrincipalsConfig]:
    db = tmp_path / "jinni.db"
    cas_dir = tmp_path / "blobs"
    init_db(db)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    now = clock.now_ms()
    scope = ScopeConfig(allowed_hosts=(host,), allowed_ports=(443, 80))
    p_cfg = principals or PrincipalsConfig(principals=())

    with Writer(db) as writer:

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,'RUNNING',?,?,?,?)",
                (
                    tid,
                    "free-agent-test",
                    json.dumps(scope.model_dump()),
                    json.dumps({"principals": p_cfg.model_dump(mode="json")}),
                    now,
                    now,
                ),
            )
            budget.create(
                conn,
                budget_id=idgen.new_id("bud"),
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=BudgetLimits(
                    max_steps=400,
                    max_prompt_tokens=200_000,
                    max_completion_tokens=40_000,
                    max_http_requests=300,
                ),
            )

        writer.run(_tx)
    return db, cas_dir, tid, scope, p_cfg


def test_free_agent_web7_soft404_301_discovery_and_verified_delivery(tmp_path: Path) -> None:
    db, cas_dir, tid, scope, p_cfg = _init_free_task(tmp_path)
    cas = Cas(cas_dir)
    idgen = UlidIdGen(SystemClock())

    class _Web7Egress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            url = str(req.url)
            if url.endswith("/.git"):
                code = 301
                loc = "https://web7.test/.git/"
                body = b""
                headers = {"location": loc, "content-type": "text/html"}
            elif url.endswith("/.git/"):
                code = 200
                loc = None
                body = b"ctfshow{b3a78220-b651-43e6-b932-05299f39fb45}"
                headers = {"content-type": "text/html"}
            else:
                code = 200
                loc = None
                body = b"web7:where is flag?"
                headers = {"content-type": "text/html"}
            sha = cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=code,
                redirect_location=loc,
                response_headers_sanitized=headers,
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    class _Web7Provider:
        def __init__(self) -> None:
            self.turn = 0
            self.git_dir_ev = ""
            self.finding_id = ""
            self.saw_301_highlight = False

        def call(self, req: Any) -> LLMResponse:
            self.turn += 1
            if self.turn == 1:
                tc = {
                    "id": "c1",
                    "type": "function",
                    "function": {
                        "name": "batch_probe",
                        "arguments": json.dumps(
                            {"path_set_id": "common_dirs_and_leaks", "max_items": 10}
                        ),
                    },
                }
                return LLMResponse(
                    content="", tool_calls=(tc,), prompt_tokens=50, completion_tokens=20
                )
            if self.turn == 2:
                last = json.loads(str(req.messages[-1]["content"]))
                anoms = last["result"]["anomalies"]
                for a in anoms:
                    if a["path"] == "/.git" and a.get("redirect_to_dir"):
                        self.saw_301_highlight = True
                    if a["path"] == "/.git/":
                        self.git_dir_ev = a["evidence_id"]
                tc_notes = {
                    "id": "c2a",
                    "type": "function",
                    "function": {
                        "name": "update_notes",
                        "arguments": json.dumps(
                            {
                                "ops": [
                                    {
                                        "op": "upsert",
                                        "section": "redirects",
                                        "key": "git-dir",
                                        "text": "/.git 返回 301 -> /.git/，突破软404",
                                        "evidence_ids": [self.git_dir_ev],
                                    }
                                ]
                            }
                        ),
                    },
                }
                tc_find = {
                    "id": "c2b",
                    "type": "function",
                    "function": {
                        "name": "record_finding",
                        "arguments": json.dumps(
                            {
                                "title": "/.git/ 目录暴露并返回 Flag",
                                "category": "info_disclosure",
                                "severity_model": "high",
                                "claim": "GET /.git/ 突破站点软404并直接返回敏感标识",
                                "evidence": [
                                    {
                                        "evidence_id": self.git_dir_ev,
                                        "quote": "ctfshow{b3a78220-b651-43e6-b932-05299f39fb45}",
                                    }
                                ],
                                "repro_evidence_ids": [self.git_dir_ev],
                                "confidence": "confirmed",
                            }
                        ),
                    },
                }
                return LLMResponse(
                    content="",
                    tool_calls=(tc_notes, tc_find),
                    prompt_tokens=80,
                    completion_tokens=30,
                )
            if self.turn == 3:
                last_find = json.loads(str(req.messages[-1]["content"]))
                self.finding_id = last_find["result"]["finding_id"]
                assert last_find["result"]["verification"]["status"] == "verified"
                tc = {
                    "id": "c3",
                    "type": "function",
                    "function": {
                        "name": "deliver_report",
                        "arguments": json.dumps(
                            {
                                "outcome": "ISSUES_FOUND",
                                "summary": "发现 /.git 301 重定向并确认 /.git/ 敏感信息暴露。",
                                "finding_ids": [self.finding_id],
                            }
                        ),
                    },
                }
                return LLMResponse(
                    content="", tool_calls=(tc,), prompt_tokens=40, completion_tokens=15
                )
            raise AssertionError("unexpected extra turn")

    prov = _Web7Provider()
    report = run_free_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        target_host="web7.test",
        scope=scope,
        principals=p_cfg,
        egress=_Web7Egress(),
        provider_override=prov,
        policy_profile="sandbox_full",
        scheme="https",
    )
    assert prov.saw_301_highlight is True
    assert report["outcome"] == "ISSUES_FOUND"
    assert report["outcome_source"] == "model"
    assert report["headline"]["has_findings"] is True
    assert report["headline"]["verified_count"] == 1
    ev_fact = report["findings"][0]["evidence"][0]
    assert ev_fact["url"] == "https://web7.test/.git/"
    assert ev_fact["status"] == 200
    assert ev_fact["quote_verified"] is True
    expected_curl = "curl -sS -i -X GET 'https://web7.test/.git/'"
    assert expected_curl in report["findings"][0]["repro"][0]["curl"]

    events = read_all(
        db, "SELECT payload FROM events WHERE task_id=? AND kind='FREE_AGENT_REPORT'", (tid,)
    )
    assert len(events) == 1


def test_free_agent_policy_profiles_sandbox_vs_production_strict(tmp_path: Path) -> None:
    class _PostEvalEgress:
        def __init__(self, cas: Cas, idgen: UlidIdGen) -> None:
            self.cas = cas
            self.idgen = idgen
            self.reqs: list[ExecuteRequest] = []

        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            self.reqs.append(req)
            if req.method == "POST":
                assert req.action_risk is ActionRisk.STATE_MUTATING
                raw = base64.b64decode(req.body_b64 or "").decode("utf-8", errors="replace")
                body = b"flag{eval_ok}" if "good_payload" in raw else b"nope"
            else:
                body = b"home"
            sha = self.cas.put(body)
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=200,
                response_headers_sanitized={"content-type": "text/plain"},
                evidence_id=self.idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=2,
                attempt=1,
            )

    # 1) sandbox_full：先 local_transform 校验，再发 POST，最后交付 ISSUES_FOUND
    db1, cas1, tid1, scope1, p1 = _init_free_task(tmp_path / "sb", host="ctf.test")
    eg1 = _PostEvalEgress(Cas(cas1), UlidIdGen(SystemClock()))

    class _SandboxProvider:
        def __init__(self) -> None:
            self.step = 0
            self.post_ev = ""

        def call(self, req: Any) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "s1",
                            "function": {
                                "name": "local_transform",
                                "arguments": json.dumps(
                                    {
                                        "op": "regex_test",
                                        "literal": "good_payload",
                                        "args": {"pattern": r"[0-9]"},
                                    }
                                ),
                            },
                        },
                    ),
                )
            if self.step == 2:
                check = json.loads(str(req.messages[-1]["content"]))
                assert check["result"]["matched"] is False
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "s2",
                            "function": {
                                "name": "http_request",
                                "arguments": json.dumps(
                                    {
                                        "method": "POST",
                                        "url": "/eval.php",
                                        "body": {"kind": "form", "value": {"c": "good_payload"}},
                                        "purpose": "发送已通过本地字符集检查的 POST 载荷",
                                    }
                                ),
                            },
                        },
                    ),
                )
            if self.step == 3:
                self.post_ev = json.loads(str(req.messages[-1]["content"]))["evidence_id"]
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "s3",
                            "function": {
                                "name": "record_finding",
                                "arguments": json.dumps(
                                    {
                                        "title": "POST /eval.php 代码执行验证成功",
                                        "category": "code_exec",
                                        "severity_model": "critical",
                                        "claim": "POST good_payload 返回 flag",
                                        "evidence": [
                                            {"evidence_id": self.post_ev, "quote": "flag{eval_ok}"}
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
                        "id": "s4",
                        "function": {
                            "name": "deliver_report",
                            "arguments": json.dumps(
                                {
                                    "outcome": "ISSUES_FOUND",
                                    "summary": "sandbox_full 下完成 POST 验证并交付。",
                                    "finding_ids": [fid],
                                }
                            ),
                        },
                    },
                ),
            )

    r_sb = run_free_agent(
        db1,
        cas_dir=cas1,
        task_id=tid1,
        target_host="ctf.test",
        scope=scope1,
        principals=p1,
        egress=eg1,
        provider_override=_SandboxProvider(),
        policy_profile="sandbox_full",
        scheme="https",
    )
    assert r_sb["outcome"] == "ISSUES_FOUND"
    assert any(r.method == "POST" for r in eg1.reqs)

    # 2) production_strict：同一主循环拒绝 POST，提示后模型直接交付 BLOCKED_NEEDS_INPUT
    db2, cas2, tid2, scope2, p2 = _init_free_task(
        tmp_path / "pr",
        host="ctf.test",
        principals=PrincipalsConfig(principals=(PrincipalEntry(principal="user_a"),)),
    )
    eg2 = _PostEvalEgress(Cas(cas2), UlidIdGen(SystemClock()))

    class _ProdStrictProvider:
        def __init__(self) -> None:
            self.step = 0

        def call(self, req: Any) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                assert req.tools is not None
                http_tool = next(
                    t["function"] for t in req.tools if t["function"]["name"] == "http_request"
                )
                assert http_tool["parameters"]["properties"]["method"]["enum"] == [
                    "GET",
                    "HEAD",
                    "OPTIONS",
                ]
                assert "body" not in http_tool["parameters"]["properties"]
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "p1",
                            "function": {
                                "name": "http_request",
                                "arguments": json.dumps(
                                    {"method": "POST", "url": "/eval.php", "purpose": "试发写请求"}
                                ),
                            },
                        },
                    ),
                )
            denied_msg = json.loads(str(req.messages[-1]["content"]))
            assert denied_msg["error"]["code"] == "POLICY_DENIED"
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
                                    "summary": "production_strict 策略禁止未审批 POST 请求。",
                                    "blocker": {
                                        "code": "POLICY_DENIED",
                                        "detail": (
                                            "需要对 /eval.php 发起 POST 验证但当前档位禁止写方法"
                                        ),
                                        "needed_input": "请批准写操作或切换至授权测试档位",
                                    },
                                }
                            ),
                        },
                    },
                ),
            )

    r_pr = run_free_agent(
        db2,
        cas_dir=cas2,
        task_id=tid2,
        target_host="ctf.test",
        scope=scope2,
        principals=p2,
        egress=eg2,
        provider_override=_ProdStrictProvider(),
        policy_profile="production_strict",
        scheme="https",
    )
    assert r_pr["outcome"] == "BLOCKED_NEEDS_INPUT"
    assert r_pr["blocker"]["code"] == "POLICY_DENIED"
    assert all(r.method == "GET" for r in eg2.reqs)


def test_free_agent_truncation_ladder_hallucination_block_and_forced_delivery(
    tmp_path: Path,
) -> None:
    db, cas_dir, tid, scope, p_cfg = _init_free_task(tmp_path, host="app.test")
    cas = Cas(cas_dir)
    idgen = UlidIdGen(SystemClock())

    class _AppEgress:
        def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
            sha = cas.put(b'{"status":"forbidden"}')
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.OK,
                status_code=403,
                response_headers_sanitized={"content-type": "application/json"},
                evidence_id=idgen.new_id("ev"),
                evidence_sha256=sha,
                elapsed_ms=1,
                attempt=1,
            )

    class _FlakyHallucinatingProvider:
        def __init__(self) -> None:
            self.calls = 0
            self.ev_id = ""
            self.saw_retry_none = False
            self.saw_hallucination_rejected = False
            self.saw_dup_suppressed = False

        def call(self, req: Any) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                raise LLMOutputTruncated("thinking ate all tokens")
            if self.calls == 2:
                if req.extra_body.get("reasoning_effort") == "none":
                    self.saw_retry_none = True
                return LLMResponse(
                    content=json.dumps(
                        {
                            "tool_calls": [
                                {
                                    "name": "http_request",
                                    "arguments": {
                                        "method": "GET",
                                        "url": "/secret",
                                        "purpose": "访问受保护端点",
                                    },
                                }
                            ]
                        }
                    )
                )
            if self.calls == 3:
                self.ev_id = json.loads(str(req.messages[-1]["content"]))["evidence_id"]
                return LLMResponse(
                    content="",
                    tool_calls=(
                        {
                            "id": "f_bad",
                            "function": {
                                "name": "record_finding",
                                "arguments": json.dumps(
                                    {
                                        "title": "声称拿到了密码",
                                        "category": "auth",
                                        "claim": "返回了 200 及 admin_password",
                                        "evidence": [
                                            {
                                                "evidence_id": self.ev_id,
                                                "quote": "admin_password=123",
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                    ),
                )
            last = json.loads(str(req.messages[-1]["content"]))
            ver_st = last.get("result", {}).get("verification", {}).get("status")
            if ver_st in ("partial", "failed"):
                self.saw_hallucination_rejected = True
            if (last.get("error") or {}).get("code") == "DUPLICATE_SUPPRESSED":
                self.saw_dup_suppressed = True
            # 重复打同一 URL 触发重复抑制并最终因 stall 强制兜底交付
            return LLMResponse(
                content="",
                tool_calls=(
                    {
                        "id": f"dup_{self.calls}",
                        "function": {
                            "name": "http_request",
                            "arguments": {
                                "method": "GET",
                                "url": "/secret",
                                "purpose": "重复试探同一路径",
                            },
                        },
                    },
                ),
            )

    prov = _FlakyHallucinatingProvider()
    rep = run_free_agent(
        db,
        cas_dir=cas_dir,
        task_id=tid,
        target_host="app.test",
        scope=scope,
        principals=p_cfg,
        egress=_AppEgress(),
        provider_override=prov,
        policy_profile="sandbox_full",
        scheme="https",
    )
    assert prov.saw_retry_none is True
    assert prov.saw_hallucination_rejected is True
    assert prov.saw_dup_suppressed is True
    assert rep["outcome"] == "BLOCKED_NEEDS_INPUT"
    assert rep["outcome_source"] == "harness_forced"
    assert rep["blocker"]["code"] == "STALLED"
    assert rep["budget"]["llm_retries"] >= 1
    assert rep["budget"]["duplicates_suppressed"] >= 1
    assert len(rep["findings"]) == 0
    assert len(rep["unverified_leads"]) == 1
