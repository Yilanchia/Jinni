"""工作台安全研究副驾驶（Copilot Chat）：只读脱敏上下文 + 受控动作建议 + 离线/DeepSeek 双模式。"""

from __future__ import annotations

import json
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
from jinni.report.render import CredentialLeakError, assert_no_credentials

ALLOWED_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "switch_view",
        "run_range",
        "run_eval",
        "resume_task",
        "export_finding",
        "create_task",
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


def deterministic_copilot_reply(message: str, ctx: dict[str, Any]) -> dict[str, Any]:
    """零额度离线研究副驾驶：基于脱敏图谱/账本状态提供可操作中文建议。"""
    q = message.strip().lower()
    active = ctx.get("active_task")
    tid = active["task_id"] if isinstance(active, dict) else None
    findings = ctx.get("findings") or []
    counts = ctx.get("status_counts") or {}
    resumables = ctx.get("resumable_hypotheses") or []
    selected = ctx.get("selected_finding")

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
        max_tokens=1024,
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
                timeout_s=20.0,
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

        if isinstance(parsed, dict) and isinstance(parsed.get("reply"), str):
            reply_text = parsed["reply"].strip()
            if not reply_text:
                raise ValueError("empty reply field")
            assert_no_credentials(reply_text, canaries=all_canaries)
            actions = sanitize_actions(parsed.get("suggested_actions"), canaries=all_canaries)
            return {"reply": reply_text, "suggested_actions": actions, "mode": "live"}

        # 若模型偶发未按 JSON 包裹直接输出文本，经安全扫描后依然可用
        return {"reply": raw_text[:4000], "suggested_actions": [], "mode": "live"}
    except (LLMRouterError, LLMTransientError, CredentialLeakError, ValueError, OSError):
        fallback = deterministic_copilot_reply(clean_msg, ctx)
        fallback["mode"] = "offline_fallback"
        fallback["reply"] = (
            "（在线模型暂不可用，已切换为本地确定性研究助手）\n\n" + fallback["reply"]
        )
        return fallback
