"""有界自主 ReAct 源码调查智能体引擎（v2.5.0 Slice 2）。

允许智能体围绕本地授权源码自主规划多轮取证步骤：
- `list_files` / `list_routes`：全局感知目录结构与提取出的端点路由；
- `get_file_summary`：按需读取单文件 L1 导入、符号与路由注解；
- `read_code_slice`：按需跨文件读取 L2 安全行号切片（追踪鉴权中间件与业务属主校验）；
- `search_symbol`：跨文件检索函数/装饰器/属主校验符号调用链；
- `finish`：收敛输出高信号 `INDETERMINATE` 候选发现或主动排除误报。

安全铁律：
- 严格通过 `SourceAuditPack` + `resolve_safe_path` 访问源码，拦截 `../` 与符号链接逃逸；
- 静态分析永不宣称 `CONFIRMED`；
- 每轮 Prompt、工具观察结果、`AGENT_STEP` 审计流水均经 `assert_no_credentials` 扫描；
- 每轮扣减 `TASK` 预算并响应 `JobHandle` 协同取消信号。
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.errors import SpanOutOfRange
from jinni.common.json_util import strip_json_fence
from jinni.contracts.artifact import MAX_SPAN_LINES
from jinni.contracts.ledger import BudgetCharge
from jinni.contracts.llm import LLMRouterError, LLMTransientError
from jinni.kernel.coverage import query_coverage, record_coverage_note
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.errors import BudgetNotFound
from jinni.ledger.writer import Writer
from jinni.llm.router import OpenAICompatibleProvider, ProviderRequest
from jinni.packs.source_audit import (
    PathTraversalError,
    SourceAuditError,
    SourceAuditPack,
    SourceRouteHint,
    SymlinkEscapeError,
    extract_source_route_hints,
    resolve_safe_path,
)
from jinni.report.render import CredentialLeakError, assert_no_credentials

_ALLOWED_AGENT_ACTIONS: frozenset[str] = frozenset(
    {
        "list_files",
        "list_routes",
        "get_file_summary",
        "read_code_slice",
        "search_symbol",
        "record_coverage",
        "get_coverage",
        "finish",
    }
)

_AGENT_SYSTEM_PROMPT = (
    "你是 Jinni 本地授权安全研究平台的自主源码调查智能体，"
    "采用 ReAct（思考 -> 工具取证 -> 观察 -> 收敛）"
    "工作模式对授权代码库进行越权/未授权（BOLA/BFLA/UNAUTH）深度审计。\n"
    "可用只读工具如下（单轮只能调用 1 个工具，或调用 finish 结束调查）：\n"
    '1. "list_files": {"prefix": "<可选相对目录前缀>", "limit": 40}\n'
    '2. "list_routes": {"limit": 40}\n'
    '3. "get_file_summary": {"rel_path": "<相对文件路径>"}\n'
    '4. "read_code_slice": {"rel_path": "<相对文件路径>", "start_line": 1, "end_line": 80}\n'
    '5. "search_symbol": {"query": "<符号或关键字>", "limit": 20}\n'
    '6. "record_coverage": {"asset_key": "<路由/文件标识>", "tried": "<尝试摘要>", '
    '"result": "observed"|"lead"|"none"|"skip", "evidence_ref": "<可选>", "note": "<可选>"}\n'
    '7. "get_coverage": {"asset_filter": "<可选过滤>", "limit": 30}\n'
    '8. "finish": {"summary": "<全局中文审计摘要>", "findings": [{'
    '"method": "GET", "path_template": "/...", "rel_path": "<文件路径>", "line": 1, '
    '"vuln_class": "BOLA"|"BFLA"|"UNAUTH", "title": "<简洁中文标题>", '
    '"reasoning_summary": "<结合跨文件切片与行号的依据>", '
    '"unverified_boundaries": ["<待动态确认边界>"], '
    '"questions_for_human": ["<需人工/动态复核问题>"]}]}\n\n'
    "严格铁律：\n"
    "- 请主动跨文件追踪路由调用的鉴权装饰器、中间件或 Service 属主校验逻辑，"
    "确认安全后主动排除误报。\n"
    "- 静态源码审计绝不可宣称 CONFIRMED；绝不编造未读取过的文件、行号或凭据。\n"
    "- 每一轮严格只输出单个合法 JSON 对象：\n"
    '  工具调用轮：{"thought": "<本轮分析与下一步意图>", "action": "<tool_name>", "args": {...}}\n'
    '  或结束轮：{"thought": "<最终收敛结论>", '
    '"action": "finish", "summary": "...", "findings": [...]}'
)


class SourceToolbox:
    """严格限定在授权源码根目录内的沙箱只读调查工具箱。"""

    def __init__(
        self,
        source_dir: Path | str,
        *,
        hints: Sequence[SourceRouteHint] | None = None,
    ) -> None:
        self._pack = SourceAuditPack(source_dir)
        self._root = self._pack._require_root(source_dir)
        self._l0 = self._pack.build_l0(self._root)
        self._file_lines = {entry.rel_path: entry.total_lines for entry in self._l0.files}
        self._hints: tuple[SourceRouteHint, ...] = (
            tuple(hints) if hints is not None else tuple(extract_source_route_hints(self._root))
        )

    @property
    def total_files(self) -> int:
        return self._l0.total_files

    @property
    def total_symbols(self) -> int:
        return self._l0.total_symbols

    @property
    def hints(self) -> tuple[SourceRouteHint, ...]:
        return self._hints

    def list_files(self, *, prefix: str = "", limit: int = 40) -> dict[str, Any]:
        clean_prefix = str(prefix or "").replace("\\", "/").lstrip("/")
        cap = max(1, min(80, int(limit)))
        matched = [
            {
                "rel_path": entry.rel_path,
                "language": entry.language,
                "total_lines": entry.total_lines,
                "symbol_count": len(entry.symbols),
            }
            for entry in self._l0.files
            if not clean_prefix or entry.rel_path.startswith(clean_prefix)
        ]
        return {"total_matched": len(matched), "files": matched[:cap]}

    def list_routes(self, *, limit: int = 40) -> dict[str, Any]:
        cap = max(1, min(80, int(limit)))
        items = [
            {
                "method": h.method.upper(),
                "path_template": h.path_template,
                "rel_path": h.rel_path,
                "line": h.line,
                "handler_name": h.handler_name,
                "auth_decorators": list(h.auth_decorators),
                "missing_auth_hint": h.missing_auth_hint,
                "sensitive_field_pointers": list(h.sensitive_field_pointers[:6]),
            }
            for h in self._hints[:cap]
        ]
        return {"total_routes": len(self._hints), "routes": items}

    def get_file_summary(self, *, rel_path: str) -> dict[str, Any]:
        summary = self._pack.slice_l1(rel_path)
        return {
            "rel_path": summary.rel_path,
            "language": summary.language,
            "total_lines": summary.total_lines,
            "imports": list(summary.imports[:40]),
            "routes": list(summary.routes[:40]),
            "symbols": [
                {
                    "name": sym.name,
                    "kind": sym.kind,
                    "start_line": sym.start_line,
                    "end_line": sym.end_line,
                    "signature": sym.signature,
                }
                for sym in summary.symbols[:60]
            ],
        }

    def read_code_slice(
        self, *, rel_path: str, start_line: int = 1, end_line: int = 80
    ) -> dict[str, Any]:
        summary = self._pack.slice_l1(rel_path)
        total = max(1, summary.total_lines)
        start = max(1, min(total, int(start_line)))
        max_span = min(79, MAX_SPAN_LINES - 1)
        end = min(total, max(start, int(end_line)), start + max_span)
        sliced = self._pack.read_l2(summary.rel_path, start, end)
        return {
            "rel_path": sliced.rel_path,
            "start_line": sliced.start_line,
            "end_line": sliced.end_line,
            "total_lines": sliced.total_lines,
            "has_more": sliced.has_more,
            "text": sliced.text[:4000],
        }

    def search_symbol(self, *, query: str, limit: int = 20) -> dict[str, Any]:
        needle = str(query or "").strip()
        if not needle or len(needle) > 120:
            raise ValueError("query must be 1..120 non-empty characters")
        needle_low = needle.lower()
        cap = max(1, min(40, int(limit)))
        hits: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()

        for entry in self._l0.files:
            for sym in entry.symbols:
                if needle_low in sym.name.lower():
                    key = (entry.rel_path, sym.start_line)
                    if key not in seen:
                        seen.add(key)
                        hits.append(
                            {
                                "rel_path": entry.rel_path,
                                "line": sym.start_line,
                                "kind": f"symbol:{sym.kind}",
                                "preview": f"{sym.name}{sym.signature}"[:140],
                            }
                        )
                        if len(hits) >= cap:
                            return {"query": needle, "hits": hits}

        for entry in self._l0.files:
            if entry.size_bytes > self._pack.max_file_bytes:
                continue
            target = resolve_safe_path(self._root, entry.rel_path)
            raw = target.read_bytes()
            if b"\x00" in raw:
                continue
            for idx, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
                if needle_low in line.lower():
                    key = (entry.rel_path, idx)
                    if key not in seen:
                        seen.add(key)
                        hits.append(
                            {
                                "rel_path": entry.rel_path,
                                "line": idx,
                                "kind": "text",
                                "preview": line.strip()[:140],
                            }
                        )
                        if len(hits) >= cap:
                            return {"query": needle, "hits": hits}
        return {"query": needle, "hits": hits}

    def dispatch(self, action: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if action == "list_files":
                return self.list_files(
                    prefix=str(args.get("prefix") or ""),
                    limit=int(args.get("limit", 40)),
                )
            if action == "list_routes":
                return self.list_routes(limit=int(args.get("limit", 40)))
            if action == "get_file_summary":
                rel = str(args.get("rel_path") or "").strip()
                if not rel:
                    raise ValueError("rel_path is required")
                return self.get_file_summary(rel_path=rel)
            if action == "read_code_slice":
                rel = str(args.get("rel_path") or "").strip()
                if not rel:
                    raise ValueError("rel_path is required")
                return self.read_code_slice(
                    rel_path=rel,
                    start_line=int(args.get("start_line", 1)),
                    end_line=int(args.get("end_line", 80)),
                )
            if action == "search_symbol":
                return self.search_symbol(
                    query=str(args.get("query") or ""),
                    limit=int(args.get("limit", 20)),
                )
            raise ValueError(f"unsupported action: {action!r}")
        except (
            PathTraversalError,
            SymlinkEscapeError,
            SourceAuditError,
            SpanOutOfRange,
            FileNotFoundError,
            ValueError,
            TypeError,
            KeyError,
            OSError,
        ) as exc:
            return {"error": f"{type(exc).__name__}: {str(exc)[:180]}"}


def _charge_agent_budget(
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
                budget.charge(
                    conn,
                    task_id,
                    [(BudgetLevel.TASK, task_id)],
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

            writer.run(_txn, name="agent_react_charge")
    except BudgetNotFound:
        return


def _record_agent_step(
    db_path: Path,
    task_id: str,
    *,
    payload: dict[str, Any],
    canaries: tuple[str, ...],
) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    assert_no_credentials(encoded, canaries=canaries)
    now = SystemClock().now_ms()
    with contextlib.suppress(Exception), Writer(db_path) as writer:
        writer.run(
            lambda conn: conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (task_id, now, "AGENT_STEP", task_id, encoded),
            ),
            name="agent_react_step",
        )


def _window_messages(messages: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    if len(messages) <= 14:
        return tuple(messages)
    return tuple([messages[0], messages[1], *messages[-12:]])


def run_autonomous_source_agent(
    db_path: Path | str,
    *,
    task_id: str,
    source_dir: Path | str,
    target_host: str,
    hints: Sequence[SourceRouteHint] | None = None,
    runtime_config: RuntimeConfig | None = None,
    provider_override: Any = None,
    canaries: Sequence[str] = (),
    max_turns: int = 10,
    max_findings: int = 8,
    on_progress: Callable[[str, int, str], None] | None = None,
    check_cancelled: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """运行多轮自主 ReAct 源码调查，收敛高信号候选漏洞线索。"""
    db = Path(db_path)

    def _cancelled() -> None:
        if check_cancelled is not None:
            check_cancelled()

    def _progress(stage: str, pct: int, msg: str) -> None:
        if on_progress is not None:
            on_progress(stage, pct, msg)

    _cancelled()
    toolbox = SourceToolbox(source_dir, hints=hints)

    extra_secrets = [s for s in canaries if s]
    if runtime_config is not None:
        for key_val in (runtime_config.llm.extractor.api_key, runtime_config.llm.worker.api_key):
            if key_val:
                extra_secrets.append(key_val)
    all_canaries = tuple(dict.fromkeys(extra_secrets))

    model_name = (
        runtime_config.llm.worker.model
        if runtime_config is not None and runtime_config.llm.worker.model
        else "jinni-autonomous-auditor"
    )

    overview_payload = {
        "target_host": target_host,
        "total_files": toolbox.total_files,
        "total_symbols": toolbox.total_symbols,
        "routes_preview": toolbox.list_routes(limit=15),
        "files_preview": toolbox.list_files(limit=20),
        "coverage_summary": query_coverage(db, task_id, limit=15),
    }
    overview_text = json.dumps(overview_payload, ensure_ascii=False)
    assert_no_credentials(_AGENT_SYSTEM_PROMPT, canaries=all_canaries)
    assert_no_credentials(overview_text, canaries=all_canaries)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _AGENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "请对以下本地授权代码库展开自主多轮安全调查。\n"
                "初始概览如下，请自行规划需要深挖的路由与跨文件调用链：\n"
                f"{overview_text}"
            ),
        },
    ]

    llm_calls = 0
    prompt_tokens = 0
    completion_tokens = 0
    agent_turns = 0
    tool_calls = 0
    parse_failures = 0
    completed_autonomously = False
    used_fallback = False
    trace: list[dict[str, Any]] = []
    raw_findings: list[dict[str, Any]] = []
    agent_summary = ""

    turn_budget = max(1, int(max_turns))
    for turn in range(1, turn_budget + 1):
        _cancelled()
        pct = 40 + int((turn / turn_budget) * 45)
        _progress("agent_react", pct, f"自主规划调查第 {turn}/{turn_budget} 轮")

        windowed = _window_messages(messages)
        for msg in windowed:
            assert_no_credentials(str(msg.get("content") or ""), canaries=all_canaries)

        req = ProviderRequest(
            model=model_name,
            tier="WORKER",
            messages=windowed,
            tools=(),
            temperature=0.1,
            max_tokens=1200,
        )

        called_this_turn = False
        p_tok = 0
        c_tok = 0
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
            called_this_turn = True
            llm_calls += 1
            agent_turns += 1
            p_tok = int(getattr(resp, "prompt_tokens", 0) or 0)
            c_tok = int(getattr(resp, "completion_tokens", 0) or 0)
            prompt_tokens += p_tok
            completion_tokens += c_tok

            raw_text = (getattr(resp, "content", "") or "").strip()
            if not raw_text:
                raise ValueError("empty LLM response")
            assert_no_credentials(raw_text, canaries=all_canaries)
            parsed = json.loads(strip_json_fence(raw_text))
            if not isinstance(parsed, dict):
                raise ValueError("response is not a JSON object")
        except CredentialLeakError:
            if called_this_turn:
                _charge_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            used_fallback = True
            break
        except (LLMRouterError, LLMTransientError, OSError):
            if called_this_turn:
                _charge_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            used_fallback = True
            break
        except (ValueError, TypeError):
            if called_this_turn:
                _charge_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            parse_failures += 1
            if parse_failures >= 2:
                used_fallback = True
                break
            messages.append({"role": "assistant", "content": "{}"})
            messages.append(
                {
                    "role": "user",
                    "content": "输出不是合法 JSON 对象，请严格按 schema 输出单个 JSON 对象。",
                }
            )
            continue

        # 兼容单次静态研判协议（首轮含 is_suspect 且不含 action）
        if turn == 1 and "is_suspect" in parsed and "action" not in parsed:
            _charge_agent_budget(
                db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="OK"
            )
            return {
                "completed_autonomously": False,
                "used_fallback": False,
                "legacy_protocol": True,
                "legacy_first_response": {
                    "parsed": parsed,
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                },
                "agent_turns": 0,
                "tool_calls": 0,
                "trace": [],
                "raw_findings": [],
                "agent_summary": "",
                "files_indexed": toolbox.total_files,
                "symbols_indexed": toolbox.total_symbols,
                "llm_calls": llm_calls,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            }

        action = str(parsed.get("action") or "").strip()
        if action not in _ALLOWED_AGENT_ACTIONS:
            _charge_agent_budget(
                db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
            )
            parse_failures += 1
            if parse_failures >= 2:
                used_fallback = True
                break
            messages.append({"role": "assistant", "content": raw_text[:600]})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"未知 action={action!r}；仅可使用 list_files / list_routes / "
                        "get_file_summary / read_code_slice / search_symbol / "
                        "record_coverage / get_coverage / finish。"
                    ),
                }
            )
            continue

        parse_failures = 0
        _charge_agent_budget(
            db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="OK"
        )
        thought = str(parsed.get("thought") or "").strip()[:300]

        if action == "finish":
            cand_list = parsed.get("findings")
            if isinstance(cand_list, list):
                raw_findings = [item for item in cand_list if isinstance(item, dict)][
                    : max(1, int(max_findings))
                ]
            agent_summary = str(parsed.get("summary") or thought).strip()[:500]
            step_rec = {
                "turn": turn,
                "thought": thought[:240],
                "action": "finish",
                "args": {"findings_count": len(raw_findings)},
                "observation_preview": agent_summary[:200],
            }
            try:
                _record_agent_step(db, task_id, payload=step_rec, canaries=all_canaries)
            except CredentialLeakError:
                used_fallback = True
                break
            trace.append(step_rec)
            completed_autonomously = True
            break

        args = parsed.get("args") if isinstance(parsed.get("args"), dict) else {}
        try:
            if action == "record_coverage":
                obs = record_coverage_note(
                    db,
                    task_id=task_id,
                    asset_key=str(args.get("asset_key") or ""),
                    tried=str(args.get("tried") or ""),
                    result=str(args.get("result") or "observed"),
                    evidence_ref=str(args.get("evidence_ref") or ""),
                    note=str(args.get("note") or ""),
                    source="agent",
                    canaries=all_canaries,
                )
            elif action == "get_coverage":
                obs = query_coverage(
                    db,
                    task_id,
                    asset_filter=str(args.get("asset_filter") or ""),
                    limit=int(args.get("limit", 30)),
                )
            else:
                obs = toolbox.dispatch(action, args)
            obs_json = json.dumps(obs, ensure_ascii=False)
            assert_no_credentials(obs_json, canaries=all_canaries)
        except CredentialLeakError:
            used_fallback = True
            break
        except (ValueError, TypeError) as exc:
            obs = {"error": f"{type(exc).__name__}: {str(exc)[:180]}"}
            obs_json = json.dumps(obs, ensure_ascii=False)

        tool_calls += 1
        step_rec = {
            "turn": turn,
            "thought": thought[:240],
            "action": action,
            "args": {str(k)[:40]: str(v)[:120] for k, v in list(args.items())[:5]},
            "observation_preview": obs_json[:200],
        }
        try:
            _record_agent_step(db, task_id, payload=step_rec, canaries=all_canaries)
        except CredentialLeakError:
            used_fallback = True
            break
        trace.append(step_rec)

        messages.append({"role": "assistant", "content": raw_text[:1000]})
        messages.append(
            {
                "role": "user",
                "content": f"工具 `{action}` 返回结果：\n{obs_json[:4500]}",
            }
        )

    if not completed_autonomously and not used_fallback:
        used_fallback = True

    return {
        "completed_autonomously": completed_autonomously,
        "used_fallback": used_fallback,
        "legacy_protocol": False,
        "legacy_first_response": None,
        "agent_turns": agent_turns,
        "tool_calls": tool_calls,
        "trace": trace,
        "raw_findings": raw_findings,
        "agent_summary": agent_summary,
        "files_indexed": toolbox.total_files,
        "symbols_indexed": toolbox.total_symbols,
        "llm_calls": llm_calls,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
    }
