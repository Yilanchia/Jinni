"""纯源码 AI 深度审计 Worker（v2.4.0 Slice 2）。

在隔离本地源码目录上执行：
1. L0 目录与符号索引 + 高风险路由排序；
2. L2 安全行号切片 + SQLite `ekg_nodes` 端点匹配；
3. 在线 LLM（OpenAI 兼容 / 自定义 Provider）或离线确定性双模式研判；
4. 同事务落盘 PTG 状态（`PROPOSED -> INVESTIGATING -> INDETERMINATE`）与 `findings`。

安全铁律：
- 纯静态源码审计**永不**宣称 `CONFIRMED`，统一以 `INDETERMINATE` + `MISSING_REPLAY` 落盘；
- 所有送入模型、模型返回及落盘内容均经 `assert_no_credentials` 扫描；
- 尊重 `JobHandle` 协同取消检查点 `check_cancelled()`。
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.errors import SpanOutOfRange
from jinni.common.idgen import UlidIdGen
from jinni.common.json_util import strip_json_fence
from jinni.contracts.artifact import MAX_SPAN_LINES
from jinni.contracts.enums import FindingStatus, HypothesisStatus, ReasonCode, VulnClass
from jinni.contracts.finding import CostMetrics, FindingRecord
from jinni.contracts.ledger import BudgetCharge
from jinni.contracts.llm import LLMRouterError, LLMTransientError
from jinni.graph.ptg import create_hypothesis, transition_hypothesis
from jinni.kernel.agent_loop import run_autonomous_source_agent
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.errors import BudgetNotFound
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.llm.router import OpenAICompatibleProvider, ProviderRequest
from jinni.packs.source_audit import (
    SourceAuditError,
    SourceAuditPack,
    SourceRouteHint,
    extract_source_route_hints,
)
from jinni.report.render import CredentialLeakError, assert_no_credentials

_STATIC_BOUNDARY = "static_source_audit_only: 静态源码深度审计候选线索，未经动态四点差分回放实证"
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_OWNER_CHECK_RE = re.compile(
    r"(?:owner|user_id|tenant|current_user|principal)\s*(?:==|!=|in\b)",
    re.IGNORECASE,
)

_SOURCE_AUDIT_SYSTEM_PROMPT = (
    "你是 Jinni 本地代码安全审计引擎，负责对单条 API 端点及局部源码切片进行越权/未授权风险研判。\n"
    "请严格遵守以下规则：\n"
    "1. 只依据给定路由元数据与代码切片判断，绝不编造未出现的代码逻辑或凭据。\n"
    "2. 静态源码无法替代动态四点差分回放验证，严禁宣称 CONFIRMED。\n"
    "3. 仅输出单个合法 JSON 对象，结构如下：\n"
    '{"is_suspect": true|false, "vuln_class": "BOLA"|"BFLA"|"UNAUTH", '
    '"title": "<简洁中文标题>", "reasoning_summary": "<简体中文分析依据，引用文件与行号>", '
    '"unverified_boundaries": ["<待验证边界>"], '
    '"questions_for_human": ["<需人工或动态测试核实的问题>"]}'
)


def _priority_key(hint: SourceRouteHint) -> tuple[int, int, int, str, str]:
    has_id = "{id" in hint.path_template or bool(hint.id_param_name)
    has_sensitive = bool(hint.sensitive_field_pointers)
    return (
        0 if hint.missing_auth_hint else 1,
        0 if has_id else 1,
        0 if has_sensitive else 1,
        hint.rel_path,
        hint.path_template,
    )


def _load_endpoint_map(db_path: Path, task_id: str) -> list[tuple[str, str]]:
    rows = read_all(
        db_path,
        "SELECT node_id, canonical_key FROM ekg_nodes WHERE task_id=? AND type='Endpoint'",
        (task_id,),
    )
    return [(str(r["node_id"]), str(r["canonical_key"])) for r in rows]


def _match_endpoint_node(
    endpoints: list[tuple[str, str]],
    hint: SourceRouteHint,
    target_host: str,
) -> tuple[str, str] | None:
    method = hint.method.upper()
    clean_host = target_host.strip().lower()
    exact_keys = (
        f"{method} {clean_host} {hint.path_template}",
        f"{method} {clean_host}{hint.path_template}",
    )
    for key in exact_keys:
        for node_id, canonical_key in endpoints:
            if canonical_key == key:
                return node_id, canonical_key

    prefix = f"{method} "
    suffix = f" {hint.path_template}"
    for node_id, canonical_key in endpoints:
        if canonical_key.startswith(prefix) and (
            canonical_key.endswith(suffix) or canonical_key.endswith(hint.path_template)
        ):
            return node_id, canonical_key
    return None


def _coerce_vuln_class(raw: Any) -> VulnClass:
    text = str(raw or "").strip().upper()
    for member in VulnClass:
        if member.value == text:
            return member
    return VulnClass.BOLA


def _deterministic_source_analyze(hint: SourceRouteHint, snippet: str) -> dict[str, Any]:
    """离线确定性静态审计规则，永远保守产出候选线索。"""
    method = hint.method.upper()
    has_id = "{id" in hint.path_template or bool(hint.id_param_name)
    ptr_note = (
        f"；涉及返回字段指针 {', '.join(hint.sensitive_field_pointers[:5])}"
        if hint.sensitive_field_pointers
        else ""
    )
    loc = f"{hint.rel_path}:{hint.line} (`{hint.handler_name}`)"

    if hint.missing_auth_hint:
        if has_id:
            vclass = VulnClass.BOLA
            risk_label = "疑似缺少鉴权且含对象标识参数（BOLA/UNAUTH 候选）"
        elif "admin" in hint.path_template.lower() or method in _WRITE_METHODS:
            vclass = VulnClass.BFLA
            risk_label = "疑似缺少功能级鉴权（BFLA 候选）"
        else:
            vclass = VulnClass.UNAUTH
            risk_label = "疑似未强制鉴权访问（UNAUTH 候选）"
        return {
            "is_suspect": True,
            "vuln_class": vclass.value,
            "title": f"[{vclass.value}] {method} {hint.path_template} {risk_label}",
            "reasoning_summary": (
                f"静态源码审计发现 {loc} 在 {method} {hint.path_template} 未检测到显式鉴权守卫"
                f"{ptr_note}，需补充动态基线回放确认。"
            ),
            "unverified_boundaries": [
                _STATIC_BOUNDARY,
                "gateway_or_middleware_auth: 需确认是否存在全局中间件/网关前置鉴权",
            ],
            "questions_for_human": [
                f"请确认 {method} {hint.path_template} 是否受上层中间件鉴权保护，"
                "并配置双主体凭据进行四点差分回放。"
            ],
        }

    if has_id and not _OWNER_CHECK_RE.search(snippet):
        return {
            "is_suspect": True,
            "vuln_class": VulnClass.BOLA.value,
            "title": f"[BOLA] {method} {hint.path_template} 局部切片未见明确属主校验",
            "reasoning_summary": (
                f"静态源码审计发现 {loc} 包含路径对象参数（{hint.id_param_name or 'id'}）"
                f"{ptr_note}，且局部切片内未匹配到显式属主比较逻辑，建议人工/动态复核越权边界。"
            ),
            "unverified_boundaries": [
                _STATIC_BOUNDARY,
                "callee_ownership_check: 属主校验可能位于被调用服务层或数据库查询条件中",
            ],
            "questions_for_human": [
                f"请核实 {hint.handler_name} 内部或下游服务是否校验了请求主体对"
                f" `{hint.id_param_name or 'id'}` 的所有权。"
            ],
        }

    return {
        "is_suspect": False,
        "vuln_class": VulnClass.BOLA.value,
        "title": f"{method} {hint.path_template}",
        "reasoning_summary": f"{loc} 检测到鉴权守卫或属主校验线索，暂未列为优先风险。",
        "unverified_boundaries": [_STATIC_BOUNDARY],
        "questions_for_human": [],
    }


def _charge_task_llm_budget(
    db_path: Path,
    task_id: str,
    *,
    prompt_tokens: int,
    completion_tokens: int,
    reason: str,
) -> None:
    try:
        with Writer(db_path) as writer:
            now = SystemClock().now_ms()

            def _txn(conn: Any) -> None:
                owners = [(BudgetLevel.TASK, task_id)]
                budget.charge(
                    conn,
                    task_id,
                    owners,
                    BudgetCharge(
                        d_steps=1,
                        d_prompt_tokens=max(0, int(prompt_tokens)),
                        d_completion_tokens=max(0, int(completion_tokens)),
                        d_http_requests=0,
                        reason=reason,  # type: ignore[arg-type]
                    ),
                    intent_id=None,
                    ts=now,
                    allow_overshoot_record=True,
                )

            writer.run(_txn, name="source_audit_llm_charge")
    except BudgetNotFound:
        return


def _analyze_with_llm(
    db_path: Path,
    *,
    task_id: str,
    hint: SourceRouteHint,
    snippet: str,
    runtime_config: RuntimeConfig | None,
    provider_override: Any,
    canaries: tuple[str, ...],
) -> tuple[dict[str, Any], int, int, int, bool]:
    """返回 (parsed_result, llm_calls, prompt_tokens, completion_tokens, used_fallback)。"""
    user_payload = {
        "method": hint.method.upper(),
        "path_template": hint.path_template,
        "rel_path": hint.rel_path,
        "line": hint.line,
        "handler_name": hint.handler_name,
        "auth_decorators": list(hint.auth_decorators),
        "missing_auth_hint": hint.missing_auth_hint,
        "sensitive_field_pointers": list(hint.sensitive_field_pointers),
        "code_slice": snippet[:4000],
    }
    user_content = json.dumps(user_payload, ensure_ascii=False)
    assert_no_credentials(_SOURCE_AUDIT_SYSTEM_PROMPT, canaries=canaries)
    assert_no_credentials(user_content, canaries=canaries)

    model_name = (
        runtime_config.llm.worker.model
        if runtime_config is not None and runtime_config.llm.worker.model
        else "jinni-source-auditor"
    )
    req = ProviderRequest(
        model=model_name,
        tier="WORKER",
        messages=(
            {"role": "system", "content": _SOURCE_AUDIT_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ),
        tools=(),
        temperature=0.1,
        max_tokens=900,
    )

    p_tok = 0
    c_tok = 0
    called = 0
    try:
        if provider_override is not None:
            resp = provider_override.call(req)
        else:
            assert runtime_config is not None
            wcfg = runtime_config.llm.worker
            with OpenAICompatibleProvider(
                base_url=wcfg.base_url,
                api_key=wcfg.api_key,
                timeout_s=25.0,
            ) as prov:
                resp = prov.call(req)
        called = 1
        p_tok = int(getattr(resp, "prompt_tokens", 0) or 0)
        c_tok = int(getattr(resp, "completion_tokens", 0) or 0)

        raw_text = (getattr(resp, "content", "") or "").strip()
        if not raw_text:
            raise ValueError("empty LLM response")
        assert_no_credentials(raw_text, canaries=canaries)
        parsed = json.loads(strip_json_fence(raw_text))
        if not isinstance(parsed, dict) or "is_suspect" not in parsed:
            raise ValueError("invalid source audit JSON payload")

        _charge_task_llm_budget(
            db_path,
            task_id,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            reason="OK",
        )
        return parsed, called, p_tok, c_tok, False
    except (
        LLMRouterError,
        LLMTransientError,
        CredentialLeakError,
        ValueError,
        TypeError,
        OSError,
    ):
        if called:
            _charge_task_llm_budget(
                db_path,
                task_id,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                reason="FAILED",
            )
        return _deterministic_source_analyze(hint, snippet), called, p_tok, c_tok, True


def _normalize_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        s = str(item or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def _persist_indeterminate_finding(
    db: Path,
    *,
    task_id: str,
    ep_node_id: str,
    canonical_target: str,
    vuln_class: VulnClass,
    title: str,
    reasoning_summary: str,
    unverified_boundaries: list[str],
    questions_for_human: list[str],
    detail: dict[str, Any],
    llm_calls: int,
    prompt_tokens: int,
    completion_tokens: int,
    all_canaries: tuple[str, ...],
    clock: SystemClock,
    idgen: UlidIdGen,
) -> str | None:
    boundaries = [_STATIC_BOUNDARY]
    for b in unverified_boundaries:
        s = str(b or "").strip()
        if s and s != _STATIC_BOUNDARY and s not in boundaries:
            boundaries.append(s)

    questions = [str(q or "").strip() for q in questions_for_human if str(q or "").strip()]
    if not questions:
        questions = [
            f"请确认 {canonical_target} 的鉴权与属主校验逻辑，并补充动态回放验证。"
        ]

    assert_no_credentials(title, canaries=all_canaries)
    assert_no_credentials(reasoning_summary, canaries=all_canaries)
    for item in boundaries:
        assert_no_credentials(item, canaries=all_canaries)
    for q in questions:
        assert_no_credentials(q, canaries=all_canaries)

    now = clock.now_ms()
    fid = idgen.new_id("fnd")
    hid = idgen.new_id("hyp")
    record = FindingRecord(
        finding_id=fid,
        status=FindingStatus.INDETERMINATE,
        title=title[:180],
        vuln_class=vuln_class,
        target=canonical_target,
        evidence_chain=(),
        reason_codes=(ReasonCode.MISSING_REPLAY,),
        reasoning_summary=reasoning_summary[:1000],
        unverified_boundaries=tuple(boundaries[:8]),
        questions_for_human=tuple(questions[:6]),
        cost_metrics=CostMetrics(
            llm_calls=max(0, int(llm_calls)),
            prompt_tokens=max(0, int(prompt_tokens)),
            completion_tokens=max(0, int(completion_tokens)),
            http_requests_sent=0,
        ),
    )
    record_json = record.model_dump_json()
    assert_no_credentials(record_json, canaries=all_canaries)

    with Writer(db) as writer:

        def _persist_txn(conn: Any) -> str | None:
            inserted_hid = create_hypothesis(
                conn,
                hypothesis_id=hid,
                task_id=task_id,
                vuln_class=vuln_class,
                target_endpoint_node=ep_node_id,
                title=record.title,
                detail=detail,
                created_at=now,
            )
            if inserted_hid is None:
                return None
            transition_hypothesis(
                conn,
                hypothesis_id=inserted_hid,
                to_status=HypothesisStatus.INVESTIGATING,
                reason_code="SOURCE_AUDIT_START",
                ts=now,
            )
            transition_hypothesis(
                conn,
                hypothesis_id=inserted_hid,
                to_status=HypothesisStatus.INDETERMINATE,
                reason_code=ReasonCode.MISSING_REPLAY,
                ts=now,
            )
            conn.execute(
                "INSERT INTO findings"
                "(finding_id, task_id, hypothesis_id, status, record_json, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (
                    fid,
                    task_id,
                    inserted_hid,
                    FindingStatus.INDETERMINATE.value,
                    record_json,
                    now,
                ),
            )
            return fid

        return writer.run(_persist_txn, name="source_audit_persist_finding")


def _match_raw_finding_endpoint(
    endpoints: list[tuple[str, str]],
    raw_item: dict[str, Any],
    hints: Sequence[SourceRouteHint],
    target_host: str,
) -> tuple[str, str] | None:
    method = str(raw_item.get("method") or "GET").strip().upper()
    path_t = str(raw_item.get("path_template") or "").strip()
    clean_host = target_host.strip().lower()
    if path_t:
        for key in (f"{method} {clean_host} {path_t}", f"{method} {clean_host}{path_t}"):
            for node_id, canonical_key in endpoints:
                if canonical_key == key:
                    return node_id, canonical_key
        prefix = f"{method} "
        suffix = f" {path_t}"
        for node_id, canonical_key in endpoints:
            if canonical_key.startswith(prefix) and (
                canonical_key.endswith(suffix) or canonical_key.endswith(path_t)
            ):
                return node_id, canonical_key
        for node_id, canonical_key in endpoints:
            if canonical_key.endswith(suffix) or canonical_key.endswith(path_t):
                return node_id, canonical_key
    rel_path = str(raw_item.get("rel_path") or "").strip().replace("\\", "/")
    if rel_path:
        for h in hints:
            if h.rel_path == rel_path:
                m = _match_endpoint_node(endpoints, h, target_host)
                if m is not None:
                    return m
    return None


def run_source_audit_mission(
    db_path: Path | str,
    *,
    task_id: str,
    source_dir: Path | str,
    target_host: str,
    hints: Sequence[SourceRouteHint] | None = None,
    runtime_config: RuntimeConfig | None = None,
    provider_override: Any = None,
    canaries: Sequence[str] = (),
    max_candidates: int = 8,
    autonomous: bool = True,
    max_turns: int = 10,
    on_progress: Callable[[str, int, str], None] | None = None,
    check_cancelled: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """对本地源码目录执行 L0 索引、L2 切片、AI/确定性双模式研判并落盘 INDETERMINATE 线索。"""
    db = Path(db_path)

    def _cancelled() -> None:
        if check_cancelled is not None:
            check_cancelled()

    def _progress(stage: str, pct: int, msg: str) -> None:
        if on_progress is not None:
            on_progress(stage, pct, msg)

    _cancelled()
    _progress("source_l0", 35, "扫描源码目录构建 L0 符号索引")
    pack = SourceAuditPack(source_dir)
    l0 = pack.build_l0()
    file_lines = {entry.rel_path: entry.total_lines for entry in l0.files}

    all_hints = list(hints) if hints is not None else list(extract_source_route_hints(source_dir))
    sorted_hints = sorted(all_hints, key=_priority_key)[: max(1, int(max_candidates))]

    endpoints = _load_endpoint_map(db, task_id)

    extra_secrets = [s for s in canaries if s]
    if runtime_config is not None:
        for key_val in (runtime_config.llm.extractor.api_key, runtime_config.llm.worker.api_key):
            if key_val:
                extra_secrets.append(key_val)
    all_canaries = tuple(dict.fromkeys(extra_secrets))

    use_live = provider_override is not None or (
        runtime_config is not None
        and runtime_config.llm.mode == "openai_compatible"
        and bool(runtime_config.llm.worker.api_key)
    )
    audit_mode = "live" if use_live else "offline"

    llm_calls_total = 0
    prompt_tokens_total = 0
    completion_tokens_total = 0
    candidates_analyzed = 0
    agent_turns = 0
    tool_calls = 0
    finding_ids: list[str] = []

    clock = SystemClock()
    idgen = UlidIdGen(clock)

    legacy_first: dict[str, Any] | None = None
    if use_live and autonomous:
        agent_res = run_autonomous_source_agent(
            db,
            task_id=task_id,
            source_dir=source_dir,
            target_host=target_host,
            hints=all_hints,
            runtime_config=runtime_config,
            provider_override=provider_override,
            canaries=all_canaries,
            max_turns=max_turns,
            max_findings=max_candidates,
            on_progress=on_progress,
            check_cancelled=check_cancelled,
        )
        llm_calls_total += int(agent_res["llm_calls"])
        prompt_tokens_total += int(agent_res["prompt_tokens"])
        completion_tokens_total += int(agent_res["completion_tokens"])
        agent_turns = int(agent_res["agent_turns"])
        tool_calls = int(agent_res["tool_calls"])

        if agent_res["completed_autonomously"]:
            raw_list = agent_res["raw_findings"]
            for raw_item in raw_list:
                matched = _match_raw_finding_endpoint(endpoints, raw_item, all_hints, target_host)
                if matched is None:
                    continue
                ep_node_id, canonical_target = matched
                vclass = _coerce_vuln_class(raw_item.get("vuln_class"))
                method_s = str(raw_item.get("method") or "GET").strip().upper()
                path_s = str(raw_item.get("path_template") or canonical_target).strip()
                title = str(raw_item.get("title") or "").strip() or (
                    f"[{vclass.value}] {method_s} {path_s} 自主源码调查疑似风险"
                )
                reasoning = (
                    str(raw_item.get("reasoning_summary") or "").strip()
                    or "自主 ReAct 源码调查识别到候选越权/未授权线索。"
                )
                created_fid = _persist_indeterminate_finding(
                    db,
                    task_id=task_id,
                    ep_node_id=ep_node_id,
                    canonical_target=canonical_target,
                    vuln_class=vclass,
                    title=title,
                    reasoning_summary=reasoning,
                    unverified_boundaries=_normalize_str_list(
                        raw_item.get("unverified_boundaries")
                    ),
                    questions_for_human=_normalize_str_list(
                        raw_item.get("questions_for_human")
                    ),
                    detail={
                        "source": "autonomous_react_agent",
                        "rel_path": str(raw_item.get("rel_path") or ""),
                        "line": int(raw_item.get("line") or 1),
                        "audit_mode": "autonomous_live",
                        "agent_turns": agent_turns,
                        "tool_calls": tool_calls,
                    },
                    llm_calls=llm_calls_total,
                    prompt_tokens=prompt_tokens_total,
                    completion_tokens=completion_tokens_total,
                    all_canaries=all_canaries,
                    clock=clock,
                    idgen=idgen,
                )
                if created_fid is not None:
                    finding_ids.append(created_fid)
            return {
                "files_indexed": l0.total_files,
                "symbols_indexed": l0.total_symbols,
                "candidates_analyzed": max(len(raw_list), tool_calls, 1),
                "findings_created": len(finding_ids),
                "finding_ids": finding_ids,
                "audit_mode": "autonomous_live",
                "agent_turns": agent_turns,
                "tool_calls": tool_calls,
                "agent_summary": agent_res.get("agent_summary", ""),
                "llm_calls": llm_calls_total,
                "prompt_tokens": prompt_tokens_total,
                "completion_tokens": completion_tokens_total,
            }

        if agent_res["legacy_protocol"]:
            legacy_first = agent_res["legacy_first_response"]
        elif agent_res["used_fallback"]:
            audit_mode = "offline_fallback"
            use_live = False

    total = len(sorted_hints)
    for idx, hint in enumerate(sorted_hints):
        _cancelled()
        pct = 40 + int(((idx + 1) / max(1, total)) * 48)
        _progress(
            "source_deep_audit",
            pct,
            f"深度审计 ({idx + 1}/{max(1, total)}): {hint.method.upper()} {hint.path_template}",
        )

        total_lines = file_lines.get(hint.rel_path, 0)
        snippet = ""
        if total_lines > 0:
            start_line = max(1, hint.line - 5)
            end_line = min(total_lines, hint.line + 45, start_line + MAX_SPAN_LINES - 1)
            try:
                slice_res = pack.read_l2(hint.rel_path, start_line, end_line)
                snippet = slice_res.text
            except (SpanOutOfRange, SourceAuditError):
                snippet = ""

        candidates_analyzed += 1

        if idx == 0 and legacy_first is not None:
            analysis = legacy_first["parsed"]
            calls = 1
            p_tok = int(legacy_first["prompt_tokens"])
            c_tok = int(legacy_first["completion_tokens"])
            legacy_first = None
        elif use_live:
            analysis, calls, p_tok, c_tok, fell_back = _analyze_with_llm(
                db,
                task_id=task_id,
                hint=hint,
                snippet=snippet,
                runtime_config=runtime_config,
                provider_override=provider_override,
                canaries=all_canaries,
            )
            llm_calls_total += calls
            prompt_tokens_total += p_tok
            completion_tokens_total += c_tok
            if fell_back and audit_mode == "live":
                audit_mode = "offline_fallback"
        else:
            analysis = _deterministic_source_analyze(hint, snippet)
            calls, p_tok, c_tok = 0, 0, 0

        if not bool(analysis.get("is_suspect")):
            continue

        matched = _match_endpoint_node(endpoints, hint, target_host)
        if matched is None:
            continue
        ep_node_id, canonical_target = matched

        vclass = _coerce_vuln_class(analysis.get("vuln_class"))
        title = str(analysis.get("title") or "").strip()[:180] or (
            f"[{vclass.value}] {hint.method.upper()} {hint.path_template} 静态源码疑似风险"
        )
        reasoning = str(analysis.get("reasoning_summary") or "").strip()[:1000] or (
            f"静态源码审计在 {hint.rel_path}:{hint.line} 发现候选越权/未授权线索。"
        )
        created_fid = _persist_indeterminate_finding(
            db,
            task_id=task_id,
            ep_node_id=ep_node_id,
            canonical_target=canonical_target,
            vuln_class=vclass,
            title=title,
            reasoning_summary=reasoning,
            unverified_boundaries=_normalize_str_list(analysis.get("unverified_boundaries")),
            questions_for_human=_normalize_str_list(analysis.get("questions_for_human")),
            detail={
                "source": "source_audit_worker",
                "rel_path": hint.rel_path,
                "line": hint.line,
                "handler": hint.handler_name,
                "audit_mode": audit_mode,
            },
            llm_calls=calls,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            all_canaries=all_canaries,
            clock=clock,
            idgen=idgen,
        )
        if created_fid is not None:
            finding_ids.append(created_fid)

    return {
        "files_indexed": l0.total_files,
        "symbols_indexed": l0.total_symbols,
        "candidates_analyzed": candidates_analyzed,
        "findings_created": len(finding_ids),
        "finding_ids": finding_ids,
        "audit_mode": audit_mode,
        "agent_turns": agent_turns,
        "tool_calls": tool_calls,
        "llm_calls": llm_calls_total,
        "prompt_tokens": prompt_tokens_total,
        "completion_tokens": completion_tokens_total,
    }
