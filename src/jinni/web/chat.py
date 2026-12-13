"""工作台安全研究副驾驶（Copilot Chat）：只读脱敏上下文 + 受控动作建议 + 离线/DeepSeek 双模式。"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from jinni.common.config import RuntimeConfig
from jinni.common.json_util import strip_json_fence
from jinni.contracts.finding import FindingRecord
from jinni.contracts.llm import LLMRouterError, LLMTransientError
from jinni.kernel.supervisor import list_resumable_hypotheses
from jinni.ledger.reader import read_all, read_one
from jinni.llm.router import OpenAICompatibleProvider, ProviderRequest
from jinni.packs.source_audit import extract_source_route_hints
from jinni.packs.webapi.site_recon import normalize_target_url
from jinni.report.render import CredentialLeakError, assert_no_credentials

ALLOWED_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "switch_view",
        "run_range",
        "run_eval",
        "resume_task",
        "export_finding",
        "create_task",
        "launch_mission",
        "run_trial",
        "run_autonomous",
    }
)
ALLOWED_VIEWS: frozenset[str] = frozenset(
    {"overview", "findings", "inbox", "evaluation", "chat", "wizard"}
)

_CHAT_SYSTEM_PROMPT = (
    "你是 Jinni 本地安全研究控制台的智能副驾驶（Copilot），使用自然、专业、简洁的简体中文回答。\n"
    "你只能基于用户消息与随附的脱敏结构化上下文回答，遵守以下铁律：\n"
    "1. 绝不编造未在上下文中出现的端点、漏洞状态或证据；"
    "未经独立 Verifier 实证不得宣称 CONFIRMED。\n"
    "2. 绝不索要、打印或复述任何明文 Token、Cookie、密码或 API Key；"
    "若需配置凭据，引导前往「SRC 引导向导」或 `jinni vault set`。\n"
    "3. 若建议用户执行工作台操作，仅可使用以下白名单 action type：\n"
    '   - "switch_view": params={"view": "overview"|"findings"|"inbox"|"evaluation"|"wizard"}\n'
    '   - "run_range": params={}\n'
    '   - "run_eval": params={}\n'
    '   - "resume_task": params={"task_id": "<task_id>"}\n'
    '   - "export_finding": params={"task_id": "<task_id>", '
    '"finding_id": "<finding_id>", "format": "md"|"json"}\n'
    '   - "create_task": params={"name": "<name>", "allowed_hosts": ["host1"]}\n'
    '   - "launch_mission": '
    'params={"mission_type": "free_autonomous"|"source_audit"|"webapi_src"|"greybox_autonomous", '
    '"policy_profile": "sandbox_full"|"production_strict", '
    '"task_name": "<name>", "target_host": "<host_or_url>", "scheme": "https"|"http", '
    '"source_dir": "<optional path>", "focus_hint": "<用户重点关注模块或场景，可选>", '
    '"principals": [] (无登录/匿名靶标传空列表，多账号越权测传 ["user_a", "user_b"]), '
    '"shared_tenancy": "NO"|"UNKNOWN"|"YES", '
    '"program_name": "<name>", "authorized_by": "local-operator", "max_rps": 3.0}\n'
    '   - "run_trial": params={"task_id": "<task_id>", "scheme": "https"|"http"}\n'
    '   - "run_autonomous": params={"task_id": "<task_id>", "scheme": "https"|"http"}\n'
    "当用户提到授权在线网址（可直接附带 https://... 或域名）要求测试、扫描、找洞、拿 flag 或托管"
    "且无本地源码目录时，默认务必生成 `mission_type=\"free_autonomous\"` + "
    "`policy_profile=\"sandbox_full\"`（模型全主导自主循环，支持目录字典、表单 POST 与会话保持）；"
    "若用户明确要求线上生产只读 SRC 合规审计，设 `policy_profile=\"production_strict\"`；"
    "仅在提供了本地源码目录时使用 `source_audit` 或 `greybox_autonomous`。\n"
    "输出篇幅要求：回复务必重点先行、精炼易读（通常控制在 400 字以内，条理分明地列 2~4 条要点），"
    "切忌大段铺陈导致输出被截断；所有 JSON 键必须完整闭合。\n"
    "请严格输出单个 JSON 对象（不要加多余前缀）：\n"
    '{"reply": "<简体中文回复，支持清晰分点>", '
    '"suggested_actions": [{"type": "...", "label": "<按钮中文名>", "params": {...}}]}'
)


def build_chat_context(
    db_path: Path,
    *,
    task_id: str | None = None,
    finding_id: str | None = None,
) -> dict[str, Any]:
    """从 SQLite 只读装配严格脱敏的上下文摘要（绝不包含原始 HTTP 报文或凭据）。"""
    tasks = [
        dict(r)
        for r in read_all(
            db_path,
            "SELECT task_id, name, state, scope_json, config_json, created_at"
            " FROM tasks ORDER BY created_at DESC LIMIT 20",
        )
    ]
    active_task = None
    if task_id:
        active_task = next((t for t in tasks if t["task_id"] == task_id), None)
    if active_task is None and tasks:
        active_task = tasks[0]

    active_tid: str | None = str(active_task["task_id"]) if active_task else None
    scope_summary: dict[str, Any] = {}
    principals_summary: dict[str, Any] = {"shared_tenancy": "UNKNOWN", "principals": []}
    budget_summary: dict[str, Any] | None = None
    endpoints: list[str] = []
    endpoint_total = 0
    resumables: list[dict[str, Any]] = []
    findings_summary: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    selected_finding: dict[str, Any] | None = None

    if active_task is not None and active_tid is not None:
        try:
            parsed_scope = json.loads(str(active_task.get("scope_json") or "{}"))
            if isinstance(parsed_scope, dict):
                scope_summary = {
                    "allowed_hosts": list(parsed_scope.get("allowed_hosts") or []),
                    "allowed_ports": list(parsed_scope.get("allowed_ports") or []),
                }
        except ValueError:
            scope_summary = {}

        try:
            parsed_cfg = json.loads(str(active_task.get("config_json") or "{}"))
            p_cfg = parsed_cfg.get("principals") if isinstance(parsed_cfg, dict) else None
            if isinstance(p_cfg, dict):
                principals_summary = {
                    "shared_tenancy": str(p_cfg.get("shared_tenancy") or "UNKNOWN"),
                    "principals": [
                        {
                            "principal": str(item.get("principal") or ""),
                            "role": str(item.get("role") or ""),
                        }
                        for item in (p_cfg.get("principals") or [])
                        if isinstance(item, dict)
                    ],
                }
        except ValueError:
            pass

        b_row = read_one(
            db_path,
            "SELECT max_steps, used_steps, max_prompt_tokens, used_prompt_tokens,"
            " max_completion_tokens, used_completion_tokens, max_http_requests, used_http_requests"
            " FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
            (active_tid, active_tid),
        )
        if b_row is not None:
            budget_summary = dict(b_row)

        ep_cnt = read_one(
            db_path,
            "SELECT COUNT(*) FROM ekg_nodes WHERE task_id=? AND type='Endpoint'",
            (active_tid,),
        )
        endpoint_total = int(ep_cnt[0]) if ep_cnt else 0
        endpoints = [
            str(r["canonical_key"])
            for r in read_all(
                db_path,
                "SELECT canonical_key FROM ekg_nodes"
                " WHERE task_id=? AND type='Endpoint' ORDER BY canonical_key ASC LIMIT 15",
                (active_tid,),
            )
        ]

        resumables = [
            {
                "hypothesis_id": item["hypothesis_id"],
                "vuln_class": item["vuln_class"],
                "title": item["title"],
                "reason_code": item["reason_code"],
                "resume_epoch": item["resume_epoch"],
            }
            for item in list_resumable_hypotheses(db_path, active_tid)
        ]

        for row in read_all(
            db_path,
            "SELECT finding_id, hypothesis_id, status, record_json"
            " FROM findings WHERE task_id=? ORDER BY created_at DESC LIMIT 30",
            (active_tid,),
        ):
            rec = FindingRecord.model_validate_json(str(row["record_json"]))
            st = rec.status.value
            status_counts[st] = status_counts.get(st, 0) + 1
            entry = {
                "finding_id": rec.finding_id,
                "hypothesis_id": str(row["hypothesis_id"]),
                "status": st,
                "vuln_class": rec.vuln_class.value,
                "title": rec.title,
                "target": rec.target,
                "reason_codes": [r.value for r in rec.reason_codes],
                "questions_for_human": list(rec.questions_for_human),
                "unverified_boundaries": list(rec.unverified_boundaries),
                "evidence_count": len(rec.evidence_chain),
            }
            findings_summary.append(entry)
            if finding_id and rec.finding_id == finding_id:
                selected_finding = {
                    **entry,
                    "reasoning_summary": rec.reasoning_summary,
                    "evidence_chain": [
                        {
                            "role": ev.role.value,
                            "principal": ev.principal,
                            "locator": ev.artifact_locator,
                            "summary": ev.summary,
                        }
                        for ev in rec.evidence_chain
                    ],
                }

    if finding_id and selected_finding is None:
        row = read_one(
            db_path,
            "SELECT task_id, hypothesis_id, record_json FROM findings WHERE finding_id=?",
            (finding_id,),
        )
        if row is not None:
            rec = FindingRecord.model_validate_json(str(row["record_json"]))
            selected_finding = {
                "finding_id": rec.finding_id,
                "task_id": str(row["task_id"]),
                "hypothesis_id": str(row["hypothesis_id"]),
                "status": rec.status.value,
                "vuln_class": rec.vuln_class.value,
                "title": rec.title,
                "target": rec.target,
                "reason_codes": [r.value for r in rec.reason_codes],
                "reasoning_summary": rec.reasoning_summary,
                "questions_for_human": list(rec.questions_for_human),
                "unverified_boundaries": list(rec.unverified_boundaries),
                "evidence_chain": [
                    {
                        "role": ev.role.value,
                        "principal": ev.principal,
                        "locator": ev.artifact_locator,
                        "summary": ev.summary,
                    }
                    for ev in rec.evidence_chain
                ],
            }

    return {
        "tasks": [
            {"task_id": str(t["task_id"]), "name": str(t["name"]), "state": str(t["state"])}
            for t in tasks
        ],
        "active_task": (
            {
                "task_id": active_tid,
                "name": str(active_task["name"]),
                "state": str(active_task["state"]),
                "scope": scope_summary,
                "principals": principals_summary,
                "budget": budget_summary,
                "endpoint_total": endpoint_total,
                "endpoints_sample": endpoints,
                "has_auth_file": (db_path.parent / "auth" / f"{active_tid}.toml").is_file(),
            }
            if active_task is not None
            else None
        ),
        "status_counts": status_counts,
        "findings": findings_summary,
        "selected_finding": selected_finding,
        "resumable_hypotheses": resumables,
    }


def _sanitize_param_value(val: Any) -> Any:
    if isinstance(val, str):
        return val.strip()[:200]
    if isinstance(val, (int, float, bool)) or val is None:
        return val
    if isinstance(val, list):
        return [str(x).strip()[:160] for x in val[:10] if isinstance(x, str) and x.strip()]
    return None


def sanitize_actions(
    raw_actions: Any, *, canaries: Sequence[str] = ()
) -> list[dict[str, Any]]:
    """严格白名单过滤动作卡，拦截未授权动作类型与潜在凭据泄露。"""
    if not isinstance(raw_actions, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in raw_actions[:4]:
        if not isinstance(item, dict):
            continue
        atype = str(item.get("type") or "").strip()
        label = str(item.get("label") or "").strip()[:80]
        if atype not in ALLOWED_ACTION_TYPES or not label:
            continue
        raw_params = item.get("params") if isinstance(item.get("params"), dict) else {}
        params: dict[str, Any] = {}
        if atype == "switch_view":
            view = str(raw_params.get("view") or "").strip()
            if view not in ALLOWED_VIEWS:
                continue
            params["view"] = view
        elif atype == "resume_task":
            tid = str(raw_params.get("task_id") or "").strip()[:64]
            if not tid:
                continue
            params["task_id"] = tid
        elif atype in ("run_trial", "run_autonomous"):
            tid = str(raw_params.get("task_id") or "").strip()[:64]
            scheme = str(raw_params.get("scheme") or "https").strip().lower()
            if not tid or scheme not in ("https", "http"):
                continue
            params.update({"task_id": tid, "scheme": scheme})
        elif atype == "export_finding":
            tid = str(raw_params.get("task_id") or "").strip()[:64]
            fid = str(raw_params.get("finding_id") or "").strip()[:64]
            fmt = str(raw_params.get("format") or "md").strip().lower()
            if not tid or not fid or fmt not in ("md", "json"):
                continue
            params.update({"task_id": tid, "finding_id": fid, "format": fmt})
        elif atype == "create_task":
            name = str(raw_params.get("name") or "").strip()[:120]
            hosts = _sanitize_param_value(raw_params.get("allowed_hosts"))
            if not name or not isinstance(hosts, list) or not hosts:
                continue
            params.update({"name": name, "allowed_hosts": hosts})
        elif atype == "launch_mission":
            mtype = str(raw_params.get("mission_type") or "").strip()
            tname = str(raw_params.get("task_name") or "").strip()[:120]
            raw_target = str(raw_params.get("target_host") or "").strip()
            if mtype not in (
                "source_audit",
                "webapi_src",
                "greybox_autonomous",
                "free_autonomous",
            ) or not tname:
                continue
            p_prof = str(raw_params.get("policy_profile") or "sandbox_full").strip().lower()
            if p_prof not in ("sandbox_full", "production_strict"):
                p_prof = "sandbox_full"
            try:
                norm_scheme, thost, _ = normalize_target_url(raw_target)
            except ValueError:
                continue
            explicit_scheme = str(raw_params.get("scheme") or "").strip().lower()
            scheme = explicit_scheme if explicit_scheme in ("https", "http") else norm_scheme
            raw_src = raw_params.get("source_dir")
            sdir = (
                str(raw_src).strip()[:300]
                if isinstance(raw_src, str) and raw_src.strip()
                else ""
            )
            focus_hint = str(raw_params.get("focus_hint") or "").strip()[:400]
            raw_prin = raw_params.get("principals")
            if isinstance(raw_prin, list):
                prins = [
                    str(p).strip().lower()[:40]
                    for p in raw_prin[:10]
                    if isinstance(p, str)
                    and p.strip()
                    and p.strip().lower() != "anon"
                    and re.fullmatch(r"[a-z0-9_-]{1,40}", p.strip().lower())
                ]
            else:
                prins = ["user_a", "user_b"]
            shared = str(raw_params.get("shared_tenancy") or "NO").strip().upper()
            if shared not in ("NO", "UNKNOWN", "YES"):
                shared = "NO"
            prog = str(raw_params.get("program_name") or tname).strip()[:120]
            auth_by = str(raw_params.get("authorized_by") or "local-operator").strip()[:120]
            try:
                rps = float(raw_params.get("max_rps", 3.0))
            except (TypeError, ValueError):
                rps = 3.0
            if not 0.1 <= rps <= 5.0:
                rps = 3.0
            params.update(
                {
                    "mission_type": mtype,
                    "policy_profile": p_prof,
                    "task_name": tname,
                    "target_host": thost,
                    "scheme": scheme,
                    "source_dir": sdir,
                    "focus_hint": focus_hint,
                    "principals": prins,
                    "shared_tenancy": shared,
                    "program_name": prog,
                    "authorized_by": auth_by,
                    "max_rps": rps,
                }
            )
        else:
            for k, v in list(raw_params.items())[:4]:
                sv = _sanitize_param_value(v)
                if sv is not None:
                    params[str(k)[:40]] = sv

        assert_no_credentials(
            json.dumps({"label": label, "params": params}, ensure_ascii=False),
            canaries=canaries,
        )
        cleaned.append({"type": atype, "label": label, "params": params})
    return cleaned


_WIN_PATH_RE = re.compile(r"([A-Za-z]:[/\\][^\s,，。；;\"']+)")
_REL_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.:/-])((?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+)")
_FULL_URL_RE = re.compile(r"(https?://[^\s,，。；;\"'<>()]+)", re.IGNORECASE)
_HOST_TOKEN_RE = re.compile(
    r"(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+(?::\d{1,5})?)",
    re.IGNORECASE,
)


def _detect_mission_intent(message: str) -> dict[str, Any] | None:
    q = message.strip()
    ql = q.lower()
    if not any(
        kw in ql
        for kw in (
            "建项",
            "立项",
            "建立",
            "托管",
            "审计",
            "挖掘",
            "开挖",
            "帮我测",
            "测测",
            "测一下",
            "测试",
            "扫描",
            "帮我看看",
            "检查一下",
            "分析一下",
            "打一下",
            "帮我打",
            "跑一下",
            "找洞",
            "漏洞",
            "flag",
        )
    ):
        return None

    source_dir = ""
    for pat in (_WIN_PATH_RE, _REL_PATH_RE):
        for match in pat.finditer(q):
            cand = match.group(1).rstrip("/\\")
            if Path(cand).is_dir():
                source_dir = cand
                break
        if source_dir:
            break

    target_host = ""
    scheme = ""
    for m_url in _FULL_URL_RE.finditer(q):
        try:
            s_url, h_url, _ = normalize_target_url(m_url.group(1))
        except ValueError:
            continue
        scheme = s_url
        target_host = h_url
        break

    if not target_host:
        for m in _HOST_TOKEN_RE.finditer(q):
            cand_host = m.group(1).lower()
            if cand_host.endswith(
                (".py", ".js", ".ts", ".json", ".har", ".yaml", ".yml", ".toml")
            ):
                continue
            try:
                s_host, h_host, _ = normalize_target_url(cand_host)
            except ValueError:
                continue
            scheme = s_host
            target_host = h_host
            break

    if not source_dir and not target_host:
        return None

    if source_dir and target_host and scheme:
        mission_type = "greybox_autonomous"
    elif source_dir:
        mission_type = "source_audit"
    else:
        mission_type = "free_autonomous"

    if not target_host:
        scheme = "http"
        target_host = "127.0.0.1"
    base_label = (Path(source_dir).name if source_dir else target_host).lower()
    slug = re.sub(r"[^a-z0-9-]+", "-", base_label).strip("-")
    task_name = f"mission-{slug or 'src'}"[:64]

    route_count = 0
    missing_auth = 0
    if source_dir:
        with contextlib.suppress(Exception):
            hints = extract_source_route_hints(source_dir)
            route_count = len(hints)
            missing_auth = sum(1 for h in hints if h.missing_auth_hint)

    focus_hint = re.sub(r"\s+", " ", q).strip()[:240]
    return {
        "mission_type": mission_type,
        "task_name": task_name,
        "target_host": target_host,
        "scheme": scheme,
        "source_dir": source_dir,
        "focus_hint": focus_hint,
        "route_count": route_count,
        "missing_auth": missing_auth,
    }


def deterministic_copilot_reply(message: str, ctx: dict[str, Any]) -> dict[str, Any]:
    """零额度离线研究副驾驶：基于脱敏图谱/账本状态提供可操作中文建议。"""
    q = message.strip().lower()
    active = ctx.get("active_task")
    tid = active["task_id"] if isinstance(active, dict) else None
    findings = ctx.get("findings") or []
    counts = ctx.get("status_counts") or {}
    resumables = ctx.get("resumable_hypotheses") or []
    selected = ctx.get("selected_finding")

    mission = _detect_mission_intent(message)
    if mission is not None:
        mtype = mission["mission_type"]
        default_prins = ["user_a", "user_b"] if mtype == "source_audit" else []
        lines = [
            "已为你生成**《立项与托管计划单》**（点击下方按钮授权后将自动建项并启动后台托管）：",
            f"- 作业模式：`{mtype}`"
            + (" · 档位：`sandbox_full`" if mtype == "free_autonomous" else "")
            + f" · 任务名称：`{mission['task_name']}`",
            f"- 授权 Scope：`{mission['scheme']}://{mission['target_host']}`"
            + (
                " · 测试主体：`user_a, user_b`（`shared_tenancy=NO`）"
                if default_prins
                else " · 会话模式：匿名起步（支持表单登录自动保持 `session`）"
            ),
        ]
        if mission["source_dir"]:
            lines.append(
                f"- 本地代码库预扫描：`{mission['source_dir']}`"
                f"（发现 **{mission['route_count']}** 条路由线索，"
                f"其中 **{mission['missing_auth']}** 条疑似缺少鉴权）"
            )
        if mtype == "free_autonomous":
            lines.append(
                "- 自主执行引擎：由大模型主导探测战术，集成高频目录字典、301 信号高亮、"
                "表单 POST 与网关会话 Cookie 保持（`max_rps=3.0`）。"
            )
        elif mtype in ("webapi_src", "greybox_autonomous"):
            lines.append(
                "- 自动资产发现：建项后将先对首页/robots/OpenAPI/JS 自动做域内只读发现。"
            )
        if mtype != "free_autonomous":
            lines.append("- 安全边界：严格限速 `max_rps=3.0`，所有写操作强制挂起待人工审批。")
        return {
            "reply": "\n".join(lines),
            "suggested_actions": [
                {
                    "type": "launch_mission",
                    "label": "确认授权并一键建项托管",
                    "params": {
                        "mission_type": mtype,
                        "policy_profile": "sandbox_full",
                        "task_name": mission["task_name"],
                        "target_host": mission["target_host"],
                        "scheme": mission["scheme"],
                        "source_dir": mission["source_dir"],
                        "focus_hint": mission["focus_hint"],
                        "principals": default_prins,
                        "shared_tenancy": "NO",
                        "program_name": mission["task_name"],
                        "authorized_by": "local-operator",
                        "max_rps": 3.0,
                    },
                },
                {
                    "type": "switch_view",
                    "label": "去「SRC 引导向导」微调参数",
                    "params": {"view": "wizard"},
                },
            ],
            "mode": "offline",
        }

    if selected and any(
        kw in q
        for kw in ("这条", "当前", "漏洞", "结论", "证据", "为什么", "解释", "原因", "问题")
    ):
        rc_text = ", ".join(selected["reason_codes"]) or "无"
        parts = [
            f"当前选中结论 **{selected['title']}**（`{selected['finding_id']}`）：",
            f"- 裁决状态：`{selected['status']}` · 类别：`{selected['vuln_class']}`"
            f" · 原因码：`{rc_text}`",
        ]
        if selected.get("reasoning_summary"):
            parts.append(f"- 推理摘要：{selected['reasoning_summary']}")
        if selected.get("questions_for_human"):
            parts.append("- 待人工确认：" + "；".join(selected["questions_for_human"]))
        if selected.get("unverified_boundaries"):
            parts.append("- 未验证边界：" + "；".join(selected["unverified_boundaries"]))
        actions: list[dict[str, Any]] = []
        if selected["status"] == "CONFIRMED" and tid:
            actions.append(
                {
                    "type": "export_finding",
                    "label": "导出脱敏 SRC 报告 (.md)",
                    "params": {
                        "task_id": tid,
                        "finding_id": selected["finding_id"],
                        "format": "md",
                    },
                }
            )
        elif selected["status"] in ("NEEDS_HUMAN_INPUT", "UNKNOWN"):
            actions.append(
                {
                    "type": "switch_view",
                    "label": "前往「待人工裁决」处理",
                    "params": {"view": "inbox"},
                }
            )
        return {"reply": "\n".join(parts), "suggested_actions": actions, "mode": "offline"}

    if any(kw in q for kw in ("续跑", "过期", "csrf", "resume", "凭据", "session", "token")):
        if resumables and tid:
            lines = [
                f"当前任务 `{tid}` 有 **{len(resumables)}** 个因会话/CSRF 挂起的可续跑假设：",
            ]
            for item in resumables[:5]:
                lines.append(
                    f"- `{item['hypothesis_id']}` · {item['title']}"
                    f"（`{item['reason_code']}`，epoch={item['resume_epoch']}）"
                )
            lines.append(
                "更新 SessionVault 凭据后，点击下方按钮即可仅重测这些受阻假设，不重复消耗前期预算。"
            )
            return {
                "reply": "\n".join(lines),
                "suggested_actions": [
                    {
                        "type": "resume_task",
                        "label": "检查 / 续跑受阻假设",
                        "params": {"task_id": tid},
                    },
                    {
                        "type": "switch_view",
                        "label": "去「SRC 引导向导」更新凭据",
                        "params": {"view": "wizard"},
                    },
                ],
                "mode": "offline",
            }
        return {
            "reply": (
                "当前任务暂无因 `SESSION_EXPIRED` 或 `CSRF_DETECTED` 挂起的假设。\n"
                "若你要为新目标配置或轮换测试账号凭据，"
                "可在「SRC 引导向导」第 2 步直接加密写入 SessionVault。"
            ),
            "suggested_actions": [
                {
                    "type": "switch_view",
                    "label": "打开「SRC 引导向导」",
                    "params": {"view": "wizard"},
                }
            ],
            "mode": "offline",
        }

    if any(
        kw in q for kw in ("自主规划", "自主挖掘", "智能探索", "深度渗透", "autonomous")
    ):
        if active is not None and tid is not None and int(active.get("endpoint_total", 0) or 0) > 0:
            ep_total = int(active.get("endpoint_total", 0) or 0)
            return {
                "reply": (
                    f"任务 **{active['name']}**（`{tid}`）已纳管 **{ep_total}** 个端点，"
                    "可启动多轮自主 ReAct 智能体进行规划、只读越权对比探针与假设提案"
                    "（写操作与 CONFIRMED 裁决依然严格受控）。"
                ),
                "suggested_actions": [
                    {
                        "type": "run_autonomous",
                        "label": "启动自主规划挖掘（ReAct）",
                        "params": {"task_id": tid, "scheme": "https"},
                    },
                    {
                        "type": "switch_view",
                        "label": "前往任务与作业中心",
                        "params": {"view": "overview"},
                    },
                ],
                "mode": "offline",
            }
        return {
            "reply": (
                "启动自主规划挖掘前，请先创建任务并导入至少 1 份端点资产"
                "（OpenAPI / HAR / Recon / 本地源码）。"
            ),
            "suggested_actions": [
                {
                    "type": "switch_view",
                    "label": "前往「任务与账本」导入资产",
                    "params": {"view": "overview"},
                }
            ],
            "mode": "offline",
        }

    if any(
        kw in q
        for kw in ("就绪", "试跑", "托管挖掘", "开始挖掘", "开挖", "readiness", "run_trial")
    ):
        if active is None or tid is None:
            return {
                "reply": (
                    "当前尚无任务可供就绪检查。请先在「SRC 引导向导」创建授权任务，"
                    "或直接在对话中告诉我目标域名/本地代码库路径由我生成立项计划。"
                ),
                "suggested_actions": [
                    {
                        "type": "switch_view",
                        "label": "前往「SRC 引导向导」",
                        "params": {"view": "wizard"},
                    }
                ],
                "mode": "offline",
            }
        has_auth = bool(active.get("has_auth_file"))
        ep_total = int(active.get("endpoint_total", 0) or 0)
        missing: list[str] = []
        if not has_auth:
            missing.append("书面授权凭据档（请在向导 Step 1 生成）")
        if ep_total <= 0:
            missing.append("端点资产（请导入 HAR/OpenAPI/Recon/源码）")
        if not missing:
            return {
                "reply": (
                    f"任务 **{active['name']}**（`{tid}`）基础材料已就绪：\n"
                    f"- 书面授权凭据档：已配置 · 纳管端点数：**{ep_total}**\n"
                    "- 点击下方按钮将先经后端与网关自检（含 `gateway_url` 校验），"
                    "通过后即入队执行托管试跑。"
                ),
                "suggested_actions": [
                    {
                        "type": "run_trial",
                        "label": "启动 Web/API 托管挖掘",
                        "params": {"task_id": tid, "scheme": "https"},
                    },
                    {
                        "type": "switch_view",
                        "label": "前往任务与作业中心",
                        "params": {"view": "overview"},
                    },
                ],
                "mode": "offline",
            }
        return {
            "reply": (
                f"任务 **{active['name']}**（`{tid}`）尚未满足试跑条件，还缺少：\n"
                + "\n".join(f"- {item}" for item in missing)
            ),
            "suggested_actions": [
                {
                    "type": "switch_view",
                    "label": "前往「SRC 引导向导」补齐",
                    "params": {"view": "wizard"},
                },
                {
                    "type": "switch_view",
                    "label": "前往「任务与账本」导入资产",
                    "params": {"view": "overview"},
                },
            ],
            "mode": "offline",
        }

    if any(kw in q for kw in ("怎么", "向导", "开始", "导入", "授权", "新建", "src", "流程")):
        return {
            "reply": (
                "建议按以下 4 步完成一次授权 SRC 实测闭环：\n"
                "1. 在「SRC 引导向导」创建任务，填写授权域名、角色矩阵（`user_a` / `user_b`）"
                "与授权有效期；\n"
                "2. 在第 2 步将测试账号 Cookie/Token 加密写入 `SessionVault`"
                "（不入数据库、不在对话中回显）；\n"
                "3. 导入脱敏 `.har` / OpenAPI / Recon / JS 或本地灰盒源码目录；\n"
                "4. 运行黄金集门禁与执行试跑，在「结论与溯源」一键导出脱敏 SRC 报告。"
            ),
            "suggested_actions": [
                {
                    "type": "switch_view",
                    "label": "前往「SRC 引导向导」",
                    "params": {"view": "wizard"},
                },
                {"type": "run_eval", "label": "运行黄金集门禁自检", "params": {}},
            ],
            "mode": "offline",
        }

    if any(kw in q for kw in ("靶场", "评测", "range", "eval", "演练")):
        return {
            "reply": (
                "你可以直接在当前控制台体验 0 额度本地 7 场景靶场"
                "（覆盖 BOLA、共享租户陷阱、未授权、软 404、GraphQL、CSRF、WAF 429）"
                "或黄金集门禁评测。"
            ),
            "suggested_actions": [
                {"type": "run_range", "label": "运行 7 场景本地靶场", "params": {}},
                {"type": "run_eval", "label": "运行黄金集评测", "params": {}},
            ],
            "mode": "offline",
        }

    if active is None:
        return {
            "reply": (
                "当前账本暂无任务。你可以先前往「SRC 引导向导」新建授权任务，"
                "或一键运行本地 7 场景靶场快速体验。"
            ),
            "suggested_actions": [
                {
                    "type": "switch_view",
                    "label": "打开「SRC 引导向导」",
                    "params": {"view": "wizard"},
                },
                {"type": "run_range", "label": "运行 7 场景本地靶场", "params": {}},
            ],
            "mode": "offline",
        }

    confirmed_list = [f for f in findings if f["status"] == "CONFIRMED"]
    human_list = [f for f in findings if f["status"] in ("NEEDS_HUMAN_INPUT", "UNKNOWN")]
    budget = active.get("budget") or {}
    hosts_str = ", ".join((active.get("scope") or {}).get("allowed_hosts") or []) or "未限定"
    lines = [
        f"当前任务 **{active['name']}**（`{tid}` · 状态 `{active['state']}`）：",
        f"- 纳管端点数：{active.get('endpoint_total', 0)} · 授权域名：{hosts_str}",
        f"- 结论分布：已实证 `{counts.get('CONFIRMED', 0)}`"
        f" · 待人工 `{counts.get('NEEDS_HUMAN_INPUT', 0)}`"
        f" · 不可判定 `{counts.get('INDETERMINATE', 0)}`"
        f" · 已撤回 `{counts.get('RETRACTED', 0)}`",
    ]
    if budget:
        used_s, max_s = budget.get("used_steps", 0), budget.get("max_steps", 0)
        used_h, max_h = budget.get("used_http_requests", 0), budget.get("max_http_requests", 0)
        lines.append(f"- 预算消耗：步数 `{used_s}/{max_s}` · HTTP `{used_h}/{max_h}`")
    if human_list:
        lines.append(f"- 优先关注：`{human_list[0]['title']}` 需要人工确认边界问题。")
    elif confirmed_list:
        lines.append(
            f"- 已实证高价值发现：`{confirmed_list[0]['title']}`，可直接导出脱敏 SRC 报告。"
        )

    actions = []
    if confirmed_list and tid:
        actions.append(
            {
                "type": "export_finding",
                "label": "导出首条已实证报告 (.md)",
                "params": {
                    "task_id": tid,
                    "finding_id": confirmed_list[0]["finding_id"],
                    "format": "md",
                },
            }
        )
    if human_list:
        actions.append(
            {"type": "switch_view", "label": "处理待人工裁决队列", "params": {"view": "inbox"}}
        )
    if resumables and tid:
        actions.append(
            {
                "type": "resume_task",
                "label": f"续跑 {len(resumables)} 个受阻假设",
                "params": {"task_id": tid},
            }
        )
    if not actions:
        actions.append(
            {"type": "switch_view", "label": "打开「SRC 引导向导」", "params": {"view": "wizard"}}
        )
    return {"reply": "\n".join(lines), "suggested_actions": actions, "mode": "offline"}


_PARTIAL_REPLY_RE = re.compile(r'"reply"\s*:\s*"((?:\\.|[^"\\])*)', re.DOTALL)


def _extract_partial_reply(raw_text: str) -> str | None:
    """当 LLM 因 token 上限导致 JSON 未闭合时，安全提取并反转义 reply 文本。"""
    stripped = strip_json_fence(raw_text).strip()
    m = _PARTIAL_REPLY_RE.search(stripped)
    if not m:
        return None
    escaped_body = m.group(1)
    # 去掉尾部残留的半个反斜杠转义符
    if escaped_body.endswith("\\") and not escaped_body.endswith("\\\\"):
        escaped_body = escaped_body[:-1]
    try:
        decoded = json.loads('"' + escaped_body + '"')
    except json.JSONDecodeError:
        decoded = (
            escaped_body.replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace('\\"', '"')
            .replace("\\\\", "\\")
        )
    text = str(decoded).strip()
    return text or None


def handle_chat_turn(
    db_path: Path,
    message: str,
    *,
    task_id: str | None = None,
    finding_id: str | None = None,
    history: Sequence[dict[str, str]] = (),
    runtime_config: RuntimeConfig | None = None,
    canaries: Sequence[str] = (),
    provider_override: Any = None,
) -> dict[str, Any]:
    """执行单轮工作台研究副驾驶对话（含凭据扫描、受控动作白名单与离线降级）。"""
    clean_msg = message.strip()
    if not clean_msg or len(clean_msg) > 4000:
        raise ValueError("Chat message must be 1..4000 characters")

    extra_secrets = [s for s in canaries if s]
    if runtime_config is not None:
        for key_val in (runtime_config.llm.extractor.api_key, runtime_config.llm.worker.api_key):
            if key_val:
                extra_secrets.append(key_val)
    all_canaries = tuple(dict.fromkeys(extra_secrets))

    assert_no_credentials(clean_msg, canaries=all_canaries)
    ctx = build_chat_context(db_path, task_id=task_id, finding_id=finding_id)
    assert_no_credentials(json.dumps(ctx, ensure_ascii=False), canaries=all_canaries)

    use_live = provider_override is not None or (
        runtime_config is not None
        and runtime_config.llm.mode == "openai_compatible"
        and bool(runtime_config.llm.worker.api_key)
    )
    if not use_live:
        return deterministic_copilot_reply(clean_msg, ctx)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _CHAT_SYSTEM_PROMPT},
        {
            "role": "system",
            "content": "当前脱敏上下文：" + json.dumps(ctx, ensure_ascii=False),
        },
    ]
    for turn in list(history)[-6:]:
        role = str(turn.get("role") or "")
        content = str(turn.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            assert_no_credentials(content, canaries=all_canaries)
            messages.append({"role": role, "content": content[:1500]})
    messages.append({"role": "user", "content": clean_msg})

    model_name = (
        runtime_config.llm.worker.model
        if runtime_config is not None
        else "jinni-chat-copilot"
    )
    req = ProviderRequest(
        model=model_name,
        tier="WORKER",
        messages=tuple(messages),
        tools=(),
        temperature=0.2,
        max_tokens=3072,
    )

    try:
        if provider_override is not None:
            resp = provider_override.call(req)
        else:
            assert runtime_config is not None
            worker_cfg = runtime_config.llm.worker
            with OpenAICompatibleProvider(
                base_url=worker_cfg.base_url,
                api_key=worker_cfg.api_key,
                timeout_s=45.0,
            ) as prov:
                resp = prov.call(req)

        raw_text = (resp.content or "").strip()
        if not raw_text:
            raise ValueError("empty LLM response")
        assert_no_credentials(raw_text, canaries=all_canaries)
        stripped = strip_json_fence(raw_text)
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None

        hit_length = str(getattr(resp, "finish_reason", "") or "").lower() == "length"
        if isinstance(parsed, dict) and isinstance(parsed.get("reply"), str):
            reply_text = parsed["reply"].strip()
            if not reply_text:
                raise ValueError("empty reply field")
            if hit_length:
                reply_text = reply_text + "\n\n（内容较长已自动精简，如需展开某一项请直接追问）"
            assert_no_credentials(reply_text, canaries=all_canaries)
            actions = sanitize_actions(parsed.get("suggested_actions"), canaries=all_canaries)
            return {"reply": reply_text, "suggested_actions": actions, "mode": "live"}

        partial_reply = _extract_partial_reply(raw_text)
        if partial_reply is not None:
            assert_no_credentials(partial_reply, canaries=all_canaries)
            if hit_length or len(raw_text) > 500:
                partial_reply = (
                    partial_reply + "\n\n（内容较长已自动收尾，如需继续展开请直接追问）"
                )
            return {"reply": partial_reply, "suggested_actions": [], "mode": "live"}

        # 若模型偶发未按 JSON 包裹直接输出文本，经安全扫描后依然可用
        plain_text = raw_text[:4000]
        if hit_length:
            plain_text = plain_text + "\n\n（内容较长已自动收尾，如需继续展开请直接追问）"
        return {"reply": plain_text, "suggested_actions": [], "mode": "live"}
    except (LLMRouterError, LLMTransientError, CredentialLeakError, ValueError, OSError):
        fallback = deterministic_copilot_reply(clean_msg, ctx)
        fallback["mode"] = "offline_fallback"
        fallback["reply"] = (
            "（在线模型暂不可用，已切换为本地确定性研究助手）\n\n" + fallback["reply"]
        )
        return fallback
