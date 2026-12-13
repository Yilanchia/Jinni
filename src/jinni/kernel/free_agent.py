"""模型全主导单主循环（Free-Agent Loop v3.2.0 Slice 2）。

设计要点：
1. 代码只守硬边界（target_host Scope、CAS 脱敏、预算/限速、PolicyEngine PEP、事实回填校验），
   探测战术与收尾交付全部交由模型通过 7 把原子工具主导；
2. 每轮通过 [S][P][I][N][F][O][R] 确定性重建消息历史，杜绝孤立 tool_call_id 触发上游 400；
3. 预留交付轮（delivery_reserved_turns=2）与降级阶梯（L0->L4），绝不把熄火或卡死伪装为成功；
4. 交付事实字段（URL / 状态码 / 脱敏 curl / 覆盖率）一律由 Harness 从账本回填，杜绝幻觉。
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import secrets
import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urljoin, urlsplit

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.common.json_util import strip_json_fence
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import (
    FORBIDDEN_REQUEST_HEADERS,
    READ_ONLY_HTTP_METHODS,
    ApprovalRef,
    EgressPort,
    ExecuteReceipt,
    ExecuteRequest,
)
from jinni.contracts.enums import ActionRisk, ActionType, ArtifactKind, Outcome, PolicyBlock, Trust
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.contracts.llm import LLMRouterError, LLMTransientError
from jinni.gateway.server import compute_http_request_digest
from jinni.kernel.orchestrator import _load_body_from_cas, register_artifact
from jinni.kernel.tool_arsenal import (
    PROBE_PLACEHOLDER,
    ArsenalError,
    BlindBlocked,
    BlindBudgetExhausted,
    BlindExtractor,
    OracleSpec,
    lint_many,
    merge_form_fields,
    parse_forms,
    render_probe,
)
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.errors import BudgetNotFound
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_one
from jinni.ledger.writer import Writer
from jinni.llm.router import LLMOutputTruncated, OpenAICompatibleProvider, ProviderRequest
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.local_tools import local_transform, read_redacted_text
from jinni.packs.webapi.passive_checks import sanitize_custom_headers
from jinni.packs.webapi.policy_profile import PolicyEngine, get_policy_profile
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.response_fp import (
    BUILTIN_PATH_SETS,
    BatchProbeBaseline,
    BatchProbeSample,
    ResponseFingerprint,
    aggregate_batch_probe_results,
    compute_response_fingerprint,
    is_baseline_equivalent,
)
from jinni.report.render import assert_no_credentials

_ALLOWED_OUTCOMES: frozenset[str] = frozenset(
    {"ISSUES_FOUND", "BLOCKED_NEEDS_INPUT", "NO_ISSUES_EXHAUSTED"}
)
_BLOCKER_CODES: frozenset[str] = frozenset(
    {
        "AUTH_REQUIRED",
        "SCOPE_REDIRECT_OUT",
        "POLICY_DENIED",
        "APPROVAL_REQUIRED",
        "UPSTREAM_RATE_LIMITED",
        "TARGET_UNREACHABLE",
        "MODEL_OUTPUT_EXHAUSTED",
        "MODEL_REFUSED",
        "STALLED",
        "AMBIGUOUS_TARGET",
    }
)
_NOTE_SECTIONS: frozenset[str] = frozenset(
    {"hypotheses", "confirmed", "excluded", "redirects", "blockers", "next_steps"}
)
_MAX_PARALLEL_CALLS = 4
_MAX_NOTES_TOTAL_CHARS = 7_500
_MAX_STALL_TURNS = 5
_WS_COLLAPSE_RE = re.compile(r"\s+")
_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass(frozen=True)
class _ExchangeRecord:
    evidence_id: str
    artifact_id: str | None
    sha256: str | None
    method: str
    url: str
    path: str
    auth_profile: str
    status: int | None
    outcome: str
    location: str | None
    fingerprint: ResponseFingerprint | None
    is_baseline: bool
    body_preview: str
    byte_size: int
    timing_ms: int
    error_class: str = ""
    block_reason: str = ""
    session_cookie_captured: bool = False

    @property
    def is_http_exchange(self) -> bool:
        return self.outcome in (Outcome.OK.value, Outcome.UPSTREAM_ERROR.value) and (
            self.status is not None
        )


@dataclass
class _RecordedFinding:
    finding_id: str
    title: str
    category: str
    severity_model: str
    claim: str
    evidence: list[dict[str, Any]]
    repro_evidence_ids: list[str]
    confidence: str
    verification: dict[str, Any]


@dataclass(frozen=True)
class _ToolCallSpec:
    call_id: str
    name: str
    arguments: dict[str, Any] | None = None
    parse_error: str = ""


@dataclass(frozen=True)
class _TurnRecord:
    turn: int
    assistant_content: str
    calls: tuple[_ToolCallSpec, ...]
    results: tuple[tuple[str, str], ...]
    stub_summary: str


@dataclass
class _RunContextState:
    run_id: str
    task_id: str
    target_host: str
    scheme: str
    focus_hint: str
    scope: ScopeConfig
    principals: PrincipalsConfig
    policy: PolicyEngine
    baseline: BatchProbeBaseline | None = None
    exchanges: dict[str, _ExchangeRecord] = field(default_factory=dict)
    exchange_order: list[str] = field(default_factory=list)
    repeat_cache: dict[str, str] = field(default_factory=dict)
    notes: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    findings: dict[str, _RecordedFinding] = field(default_factory=dict)
    finding_order: list[str] = field(default_factory=list)
    turns: list[_TurnRecord] = field(default_factory=list)
    requests_used: int = 0
    duplicates_suppressed: int = 0
    stall_turns: int = 0
    llm_calls: int = 0
    llm_retries: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    status_histogram: dict[str, int] = field(default_factory=dict)
    unique_endpoints: set[str] = field(default_factory=set)
    seen_fps: set[str] = field(default_factory=set)
    baseline_equivalent_count: int = 0
    policy_denied_counts: dict[str, int] = field(default_factory=dict)
    session_gen: int = 0
    endpoint_baselines: dict[str, _ExchangeRecord] = field(default_factory=dict)
    delivered_report: dict[str, Any] | None = None


def _next_step_seq(db_path: Path, task_id: str) -> int:
    row = read_one(
        db_path,
        "SELECT COALESCE(MAX(step_seq), 0) + 1 AS next_seq FROM step_intents WHERE task_id=?",
        (task_id,),
    )
    return int(row["next_seq"]) if row is not None else 1


def _budget_phase(turn: int, max_turns: int, reserved: int) -> str:
    turns_left = max(0, max_turns - turn + 1)
    if turns_left <= reserved:
        return "must_deliver"
    ratio = turn / max(1, max_turns)
    if ratio >= 0.8:
        return "warn_80"
    if ratio >= 0.5:
        return "warn_50"
    return "normal"


def _budget_block(
    *,
    turn: int,
    max_turns: int,
    reserved: int,
    requests_used: int,
    max_requests: int,
) -> dict[str, Any]:
    return {
        "turn": turn,
        "turns_left": max(0, max_turns - turn),
        "delivery_reserved_turns": reserved,
        "requests_used": requests_used,
        "requests_left": max(0, max_requests - requests_used),
        "phase": _budget_phase(turn, max_turns, reserved),
    }


def _extract_json_block(text: str) -> Any:
    raw = str(text or "").strip()
    if not raw:
        return None
    fenced = re.search(r"```json\s*(\{.*?\})\s*```", raw, re.DOTALL | re.IGNORECASE)
    if fenced:
        return json.loads(fenced.group(1))
    return json.loads(strip_json_fence(raw))


def _default_extra_body(model_name: str, base_url: str = "") -> dict[str, Any]:
    if "deepseek" in f"{model_name} {base_url}".lower():
        return {"reasoning_effort": "none"}
    return {}


def _build_body_shape(body: str, content_type: str) -> dict[str, Any]:
    title_m = _HTML_TITLE_RE.search(body[:8192])
    html_title = _WS_COLLAPSE_RE.sub(" ", title_m.group(1)).strip()[:120] if title_m else None
    json_keys: list[str] | None = None
    stripped = body.lstrip()
    if stripped.startswith("{") or "json" in content_type.lower():
        with contextlib.suppress(ValueError, TypeError):
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                json_keys = sorted(str(k)[:40] for k in parsed)[:20]
    return {
        "html_title": html_title,
        "json_top_keys": json_keys,
        "line_count": len(body.splitlines()) if body else 0,
    }


def _compute_diff_vs_baseline(
    ex: _ExchangeRecord,
    ep_base: _ExchangeRecord | None,
    host_base: BatchProbeBaseline | None,
) -> dict[str, Any]:
    """计算当前响应相对于同端点首跳或主机软404基线的结构化差分。"""
    if ep_base is not None:
        status_changed = ex.status != ep_base.status
        len_delta = ex.byte_size - ep_base.byte_size
        body_changed = bool(
            (ex.fingerprint and ep_base.fingerprint and ex.fingerprint.fp != ep_base.fingerprint.fp)
            or (ex.sha256 and ep_base.sha256 and ex.sha256 != ep_base.sha256)
        )
        elapsed_delta_ms = ex.timing_ms - ep_base.timing_ms
        if status_changed:
            kind = "boolean_status"
        elif body_changed:
            kind = "boolean_body"
        elif len_delta != 0:
            kind = "boolean_length"
        elif abs(elapsed_delta_ms) >= 1500:
            kind = "time_delta"
        else:
            kind = "none"
        return {
            "compared_to": "endpoint_first",
            "baseline_status": ep_base.status,
            "status_changed": status_changed,
            "len_delta": len_delta,
            "body_changed": body_changed,
            "elapsed_delta_ms": elapsed_delta_ms,
            "kind": kind,
        }

    if host_base is not None:
        status_changed = ex.status != host_base.status
        body_changed = not ex.is_baseline
        kind = (
            "boolean_status"
            if status_changed
            else ("boolean_body" if body_changed else "none")
        )
        return {
            "compared_to": "host_baseline",
            "baseline_status": host_base.status,
            "status_changed": status_changed,
            "len_delta": 0,
            "body_changed": body_changed,
            "elapsed_delta_ms": 0,
            "kind": kind,
        }

    return {
        "compared_to": "none",
        "baseline_status": None,
        "status_changed": False,
        "len_delta": 0,
        "body_changed": False,
        "elapsed_delta_ms": 0,
        "kind": "none",
    }


def _format_sanitized_curl(ex: _ExchangeRecord) -> str:
    cmd = f"curl -sS -i -X {ex.method} '{ex.url}'"
    if ex.auth_profile and ex.auth_profile != "anon":
        cmd += f" -H 'Authorization: <auth_profile:{ex.auth_profile}>'"
    return cmd


class FreeAgentToolbox:
    """7 把原子工具的执行与账本校验器。"""

    def __init__(
        self,
        db_path: Path,
        cas: Cas,
        *,
        state: _RunContextState,
        egress: EgressPort | None,
        canaries: tuple[str, ...],
        check_cancelled: Callable[[], None] | None = None,
    ) -> None:
        self._db = db_path
        self._cas = cas
        self._state = state
        self._egress = egress
        self._canaries = canaries
        self._check_cancelled = check_cancelled
        self._clock = SystemClock()
        self._idgen = UlidIdGen(self._clock)
        # blind_extract 的断点续抽状态：expression -> {start_pos, known_length}
        self._blind_resume: dict[str, dict[str, int]] = {}
        # 已抽到的片段：expression -> 已拼好的字符串
        self._blind_chunks: dict[str, str] = {}

    def _scan(self, value: Any) -> None:
        if isinstance(value, str):
            assert_no_credentials(value, canaries=self._canaries)
        elif isinstance(value, dict):
            for k, v in value.items():
                self._scan(k)
                self._scan(v)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._scan(item)

    def _envelope(
        self,
        *,
        call_id: str,
        turn: int,
        ok: bool,
        evidence_id: str | None = None,
        result: dict[str, Any] | None = None,
        warnings: list[str] | None = None,
        error: dict[str, Any] | None = None,
        novelty: str = "new",
    ) -> dict[str, Any]:
        p = self._state.policy.profile
        return {
            "ok": ok,
            "tool_call_id": call_id,
            "evidence_id": evidence_id,
            "result": result or {},
            "warnings": warnings or [],
            "error": error,
            "budget": _budget_block(
                turn=turn,
                max_turns=p.max_turns,
                reserved=p.delivery_reserved_turns,
                requests_used=self._state.requests_used,
                max_requests=p.max_requests,
            ),
            "loop_signals": {
                "novelty": novelty,
                "stall_turns": self._state.stall_turns,
            },
        }

    def _error_envelope(
        self,
        *,
        call_id: str,
        turn: int,
        code: str,
        message: str,
        hint: str = "",
        retryable: bool = False,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        return self._envelope(
            call_id=call_id,
            turn=turn,
            ok=False,
            evidence_id=evidence_id,
            error={
                "code": code,
                "message": message[:320],
                "retryable": retryable,
                "hint": hint[:240],
            },
            novelty="none",
        )

    def render_tool_schemas(self, *, must_deliver: bool) -> tuple[dict[str, Any], ...]:
        """按策略档位与剩余预算动态渲染 OpenAI Function Tool Schemas。"""
        prof = self._state.policy.profile
        requests_left = prof.max_requests - self._state.requests_used
        deliver_schema: dict[str, Any] = {
            "type": "function",
            "function": {
                "name": "deliver_report",
                "description": (
                    "结束自主诊断并交付最终结果（必须单独调用，事实字段由框架从账本回填）。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "outcome": {
                            "type": "string",
                            "enum": sorted(_ALLOWED_OUTCOMES),
                        },
                        "summary": {"type": "string"},
                        "finding_ids": {"type": "array", "items": {"type": "string"}},
                        "blocker": {
                            "type": "object",
                            "properties": {
                                "code": {"type": "string", "enum": sorted(_BLOCKER_CODES)},
                                "detail": {"type": "string"},
                                "evidence_ids": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "needed_input": {"type": "string"},
                            },
                            "required": ["code", "detail", "needed_input"],
                        },
                        "not_tested": {"type": "array", "items": {"type": "string"}},
                        "next_actions": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "actor": {"type": "string"},
                                    "action": {"type": "string"},
                                    "reason": {"type": "string"},
                                },
                            },
                        },
                    },
                    "required": ["outcome", "summary"],
                },
            },
        }
        if must_deliver:
            return (deliver_schema,)

        tools: list[dict[str, Any]] = []
        if requests_left > 0 and self._egress is not None:
            http_props: dict[str, Any] = {
                "method": {"type": "string", "enum": list(prof.allowed_methods)},
                "url": {"type": "string"},
                "query": {"type": "object"},
                "headers": {"type": "object"},
                "auth_profile": {"type": ["string", "null"]},
                "follow_redirects": {"type": "boolean"},
                "purpose": {"type": "string"},
            }
            if prof.allow_request_body:
                http_props["body"] = {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": ["none", "json", "form", "raw", "artifact_ref"],
                        },
                        "value": {},
                        "artifact_id": {"type": "string"},
                        "range": {"type": "object"},
                    },
                }
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": "http_request",
                        "description": (
                            "在授权目标域名内发起 HTTP 请求，默认不跟随重定向；"
                            "设 follow_redirects=true 时逐跳重校 Scope（最多 5 跳），"
                            "观测结果包含结构化 diff_vs_baseline 基线差分。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": http_props,
                            "required": ["method", "url", "purpose"],
                        },
                    },
                }
            )
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": "batch_probe",
                        "description": (
                            "按预置字典 path_set_id 或已观测证据中的路径批量探测并聚合同指纹软404，"
                            "高亮 301 目录跳转与差异响应。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "path_set_id": {
                                    "type": "string",
                                    "enum": sorted(BUILTIN_PATH_SETS),
                                },
                                "discovered_items": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "path": {"type": "string"},
                                            "from_evidence": {"type": "string"},
                                        },
                                        "required": ["path", "from_evidence"],
                                    },
                                },
                                "auth_profile": {"type": ["string", "null"]},
                                "max_items": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": prof.max_batch_items,
                                },
                            },
                        },
                    },
                }
            )
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": "blind_extract",
                        "description": (
                            "布尔/时间盲注抽取器：给定注入点模板与 oracle 判据，"
                            "自动用二分法抽出 SQL 表达式的值（如 database()、"
                            "(select password from users limit 1)），每字符最多 7 次请求。"
                            "使用前先用 1=1 / 1=2 标定 oracle 能否区分真假。"
                            "预算不足时返回 resume 字段，按其中的 start_pos/known_length 续抽。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string", "enum": list(prof.allowed_methods)},
                                "url": {"type": "string"},
                                "auth_profile": {"type": ["string", "null"]},
                                "inject": {
                                    "type": "object",
                                    "properties": {
                                        "location": {
                                            "type": "string",
                                            "enum": ["query", "form", "header", "raw_body"],
                                        },
                                        "field": {"type": "string"},
                                        "template": {
                                            "type": "string",
                                            "description": (
                                                "含 {{probe}} 占位符的载荷模板，"
                                                "如 admin'/**/and/**/({{probe}})#"
                                            ),
                                        },
                                        "fixed_fields": {"type": "object"},
                                        "headers": {"type": "object"},
                                        "space_token": {"type": "string"},
                                        "raw_body_template": {"type": "string"},
                                    },
                                    "required": ["location", "template"],
                                },
                                "oracle": {
                                    "type": "object",
                                    "properties": {
                                        "kind": {
                                            "type": "string",
                                            "enum": [
                                                "boolean_status",
                                                "boolean_body",
                                                "time_delta",
                                            ],
                                        },
                                        "true_status": {
                                            "type": "array",
                                            "items": {"type": "integer"},
                                        },
                                        "true_body_regex": {"type": ["string", "null"]},
                                        "time_threshold_ms": {"type": "integer"},
                                    },
                                },
                                "queries": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "label": {"type": "string"},
                                            "expr": {"type": "string"},
                                            "max_len": {"type": "integer"},
                                            "start_pos": {"type": "integer"},
                                            "known_length": {"type": "integer"},
                                        },
                                        "required": ["expr"],
                                    },
                                },
                                "charset": {
                                    "type": "object",
                                    "properties": {
                                        "min": {"type": "integer"},
                                        "max": {"type": "integer"},
                                    },
                                },
                                "max_requests": {"type": "integer"},
                            },
                            "required": ["method", "url", "inject", "oracle", "queries"],
                        },
                    },
                }
            )
            if "POST" in prof.allowed_methods and prof.allow_request_body:
                tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": "submit_form",
                            "description": (
                                "抓取页面 → 解析 form 的 action/method/字段（含隐藏字段）→ "
                                "按给定字段覆盖后提交，自动携带会话 Cookie 且可跟随跳转。"
                                "登录、注册、搜索类表单直接用它，不要手写 http_request。"
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "url": {"type": "string"},
                                    "form_index": {"type": "integer"},
                                    "fields": {"type": "object"},
                                    "auth_profile": {"type": ["string", "null"]},
                                    "follow_redirects": {"type": "boolean"},
                                    "purpose": {"type": "string"},
                                },
                                "required": ["url", "purpose"],
                            },
                        },
                    }
                )

        tools.extend(
            [
                {
                    "type": "function",
                    "function": {
                        "name": "read_artifact",
                        "description": (
                            "按 lines / bytes / grep 模式分页精读脱敏后的 CAS 响应文本。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "artifact_id": {"type": "string"},
                                "mode": {"type": "string", "enum": ["lines", "bytes", "grep"]},
                                "start": {"type": "integer"},
                                "limit": {"type": "integer"},
                                "pattern": {"type": ["string", "null"]},
                                "context_lines": {"type": "integer"},
                            },
                            "required": ["artifact_id"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "local_transform",
                        "description": (
                            "纯本地无网校验与变换（regex_test/length/b64_*/url_*/"
                            "json_*/jwt_decode/text_diff/hash），支持 artifact_id 引用。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "op": {
                                    "type": "string",
                                    "enum": [
                                        "regex_test",
                                        "length",
                                        "b64_decode",
                                        "b64_encode",
                                        "url_decode",
                                        "url_encode",
                                        "json_parse",
                                        "json_path",
                                        "jwt_decode",
                                        "text_diff",
                                        "hash",
                                    ],
                                },
                                "literal": {"type": ["string", "null"]},
                                "artifact_id": {"type": ["string", "null"]},
                                "range": {"type": ["object", "null"]},
                                "right_literal": {"type": ["string", "null"]},
                                "right_artifact_id": {"type": ["string", "null"]},
                                "right_range": {"type": ["object", "null"]},
                                "args": {"type": "object"},
                            },
                            "required": ["op"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "payload_lint",
                        "description": (
                            "在发包前本地校验载荷是否满足题面约束（长度上限/下限、禁止正则、"
                            "必需正则、允许字符集），逐字符报告违规位置；批量候选会直接给出可用清单。"
                            "遇到『长度≤84』『黑名单禁用字母数字』这类约束时先过一遍，再发请求。"
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "candidates": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "literal": {"type": "string"},
                                "constraints": {
                                    "type": "object",
                                    "properties": {
                                        "max_length": {"type": "integer"},
                                        "min_length": {"type": "integer"},
                                        "forbidden_regex": {"type": "string"},
                                        "required_regex": {"type": "string"},
                                        "allowed_chars_regex": {"type": "string"},
                                    },
                                },
                                "limit": {"type": "integer"},
                            },
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "update_notes",
                        "description": "维护结构化工作记忆（上下文压缩时始终保留）。",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "ops": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "op": {"type": "string", "enum": ["upsert", "delete"]},
                                            "section": {
                                                "type": "string",
                                                "enum": sorted(_NOTE_SECTIONS),
                                            },
                                            "key": {"type": "string"},
                                            "text": {"type": "string"},
                                            "evidence_ids": {
                                                "type": "array",
                                                "items": {"type": "string"},
                                            },
                                        },
                                        "required": ["op", "key"],
                                    },
                                }
                            },
                            "required": ["ops"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "record_finding",
                        "description": "提交单条发现并立即按账本与 CAS 脱敏正文校验证据引用。",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "finding_id": {"type": ["string", "null"]},
                                "title": {"type": "string"},
                                "category": {"type": "string"},
                                "severity_model": {
                                    "type": "string",
                                    "enum": ["critical", "high", "medium", "low", "info"],
                                },
                                "claim": {"type": "string"},
                                "evidence": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "evidence_id": {"type": "string"},
                                            "quote": {"type": ["string", "null"]},
                                        },
                                        "required": ["evidence_id"],
                                    },
                                },
                                "repro_evidence_ids": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "confidence": {
                                    "type": "string",
                                    "enum": ["confirmed", "likely", "lead"],
                                },
                            },
                            "required": ["title", "category", "claim", "evidence"],
                        },
                    },
                },
                deliver_schema,
            ]
        )
        return tuple(tools)

    def _load_artifact_text_by_ref(self, artifact_id: str) -> str:
        ref = str(artifact_id or "").strip()
        if not ref:
            raise ValueError("artifact_id is required")
        if ref.startswith("sha256:"):
            sha = ref.split(":", 1)[1].strip().lower()
            return self._cas.get(sha).decode("utf-8", errors="replace")
        if re.fullmatch(r"[0-9a-f]{64}", ref.lower()):
            return self._cas.get(ref.lower()).decode("utf-8", errors="replace")
        row = read_one(
            self._db,
            "SELECT sha256 FROM artifacts WHERE task_id=? AND artifact_id=?",
            (self._state.task_id, ref),
        )
        if row is not None and row["sha256"]:
            return self._cas.get(str(row["sha256"])).decode("utf-8", errors="replace")
        raise ValueError(f"artifact not found in task CAS: {artifact_id!r}")

    def _resolve_principal(self, raw_principal: Any) -> str:
        name = str(raw_principal or "anon").strip().lower() or "anon"
        allowed = {"anon", "session", *(p.principal for p in self._state.principals.principals)}
        if name not in allowed:
            raise ValueError(f"unknown auth_profile {name!r}; allowed: {sorted(allowed)}")
        return name

    def _normalize_target_url(self, raw_url: str, query: dict[str, Any] | None) -> tuple[str, str]:
        cand = str(raw_url or "").strip()
        if not cand:
            raise ValueError("url is required")
        if cand.startswith("/"):
            cand = f"{self._state.scheme}://{self._state.target_host}{cand}"
        elif "://" not in cand:
            cand = f"{self._state.scheme}://{self._state.target_host}/{cand}"
        u = urlsplit(cand)
        if u.scheme.lower() not in ("http", "https") or not u.hostname:
            raise ValueError(f"invalid URL: {raw_url!r}")
        if u.username or u.password:
            raise ValueError("userinfo is forbidden in URL")
        port = u.port or (443 if u.scheme.lower() == "https" else 80)
        if not self._state.scope.is_host_allowed(u.hostname.lower(), port):
            raise PermissionError(f"target host out of authorized scope: {u.hostname}:{port}")

        path = u.path or "/"
        base = f"{u.scheme.lower()}://{u.netloc}{path}"
        if u.query:
            base = f"{base}?{u.query}"
        if query:
            clean_q = sorted(
                (str(k)[:50], str(v)[:200]) for k, v in query.items() if k and v is not None
            )
            if clean_q:
                sep = "&" if "?" in base else "?"
                base = base + sep + urlencode(clean_q)
        return base, path

    def _encode_body(self, body_arg: Any) -> tuple[str | None, dict[str, str]]:
        if body_arg is None or not isinstance(body_arg, dict):
            return None, {}
        kind = str(body_arg.get("kind") or "none").strip().lower()
        if kind == "none":
            return None, {}
        if kind == "json":
            raw_bytes = json.dumps(body_arg.get("value"), ensure_ascii=False).encode("utf-8")
            return base64.b64encode(raw_bytes).decode("ascii"), {
                "content-type": "application/json"
            }
        if kind == "form":
            val = body_arg.get("value")
            if isinstance(val, dict):
                raw_str = urlencode([(str(k), str(v)) for k, v in val.items()])
            else:
                raw_str = str(val or "")
            return base64.b64encode(raw_str.encode("utf-8")).decode("ascii"), {
                "content-type": "application/x-www-form-urlencoded"
            }
        if kind == "raw":
            raw_str = str(body_arg.get("value") or "")
            return base64.b64encode(raw_str.encode("utf-8")).decode("ascii"), {}
        if kind == "artifact_ref":
            art_text = self._load_artifact_text_by_ref(str(body_arg.get("artifact_id") or ""))
            from jinni.packs.webapi.local_tools import slice_text_range

            sliced = slice_text_range(
                art_text,
                body_arg.get("range") if isinstance(body_arg.get("range"), dict) else None,
            )
            return base64.b64encode(sliced.encode("utf-8")).decode("ascii"), {}
        raise ValueError(f"unsupported body.kind: {kind!r}")

    def _send_http_via_egress(
        self,
        *,
        method: str,
        url: str,
        path: str,
        auth_profile: str,
        headers: dict[str, str],
        body_b64: str | None,
        is_baseline_probe: bool = False,
    ) -> tuple[_ExchangeRecord, str | None]:
        assert self._egress is not None
        if self._check_cancelled is not None:
            self._check_cancelled()

        # 精确重复检测（基准探测除外；session 主体随 session_gen 刷新缓存键）
        body_hash = hashlib.sha256((body_b64 or "").encode("ascii")).hexdigest()[:16]
        sess_tag = self._state.session_gen if auth_profile == "session" else 0
        repeat_key = hashlib.sha256(
            f"{method}|{url}|{auth_profile}|{sess_tag}|{body_hash}".encode()
        ).hexdigest()[:24]
        if not is_baseline_probe and repeat_key in self._state.repeat_cache:
            prev_eid = self._state.repeat_cache[repeat_key]
            self._state.duplicates_suppressed += 1
            return self._state.exchanges[prev_eid], prev_eid

        with Writer(self._db) as writer:
            intents = IntentStore(writer, self._clock, self._cas)
            seq = _next_step_seq(self._db, self._state.task_id)
            intent_id = self._idgen.new_id("int")

            action_risk = (
                ActionRisk.READ_ONLY
                if method in READ_ONLY_HTTP_METHODS
                else ActionRisk.STATE_MUTATING
            )
            approval = (
                ApprovalRef(approval_id=f"apr_sandbox_{self._state.task_id}")
                if (
                    action_risk is ActionRisk.STATE_MUTATING
                    and self._state.policy.profile.name == "sandbox_full"
                )
                else None
            )
            # 对显式 GraphQL query POST 在不满足 sandbox 时也可兼容
            req_model = ExecuteRequest(
                task_id=self._state.task_id,
                intent_id=intent_id,
                idempotency_key="pending",
                method=method,  # type: ignore[arg-type]
                url=url,  # type: ignore[arg-type]
                headers=headers,
                body_b64=body_b64,
                principal=auth_profile,
                action_risk=action_risk,
                approval=approval,
            )
            digest = compute_http_request_digest(
                method=req_model.method,
                url=str(req_model.url),
                principal=req_model.principal,
                body_b64=req_model.body_b64,
            )
            op_key = f"free_http:{self._state.task_id}:seq{seq}:{digest[:12]}"
            exec_req = req_model.model_copy(update={"idempotency_key": op_key})
            intent = StepIntent(
                intent_id=intent_id,
                task_id=self._state.task_id,
                step_seq=seq,
                action_type=ActionType.HTTP_EXECUTE,
                action_risk=action_risk,
                idempotency_key=f"free_http:{self._state.task_id}:seq{seq}",
                request_digest=digest,
            )
            has_budget = (
                read_one(
                    self._db,
                    "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
                    (self._state.task_id, self._state.task_id),
                )
                is not None
            )
            precheck = (
                BudgetCharge(d_steps=1, d_http_requests=1, reason="OK")
                if has_budget
                else None
            )
            begin_res = intents.begin(intent, precheck_charge=precheck)
            if begin_res.budget_outcome is not None and not begin_res.budget_outcome.ok:
                raise RuntimeError("BUDGET_EXHAUSTED")

            intents.mark_sent(intent_id)
            exec_rcp: ExecuteReceipt = self._egress.execute(exec_req)
            art_sha: str | None = exec_rcp.evidence_sha256
            art_ref: str | None = f"sha256:{art_sha}" if art_sha else None
            byte_size = 0
            art_id_db: str | None = None
            if art_sha is not None:
                raw_bytes = self._cas.get(art_sha)
                byte_size = len(raw_bytes)
                ct_hdr = str(
                    exec_rcp.response_headers_sanitized.get("content-type") or "text/plain"
                ).split(";", 1)[0].strip() or "text/plain"
                art_model = Artifact(
                    artifact_id=self._idgen.new_id("art"),
                    kind=ArtifactKind.HTTP_RAW,
                    trust=Trust.UNTRUSTED_EXTERNAL,
                    sha256=art_sha,
                    size_bytes=byte_size,
                    media_type=ct_hdr[:80],
                    parent_id=None,
                    sanitized=True,
                )
                art_id_db = register_artifact(
                    writer, self._clock, task_id=self._state.task_id, artifact=art_model
                )

            egress_charges = bool(getattr(self._egress, "has_budget_recorder", False))
            d_http = 0 if egress_charges else max(1, exec_rcp.attempt)
            charge_reason = "OK" if exec_rcp.outcome is Outcome.OK else "FAILED"
            charge = (
                BudgetCharge(
                    d_steps=1,
                    d_http_requests=d_http,
                    reason=charge_reason,  # type: ignore[arg-type]
                )
                if has_budget
                else None
            )
            step_rcp = StepReceipt(
                receipt_id=self._idgen.new_id("rcp"),
                intent_id=intent_id,
                outcome=exec_rcp.outcome,
                evidence_artifact_id=art_id_db,
                summary={
                    "status_code": exec_rcp.status_code,
                    "evidence_id": exec_rcp.evidence_id,
                    "principal": auth_profile,
                    "attempt": exec_rcp.attempt,
                },
            )
            intents.commit(
                step_rcp,
                (),
                charge=charge,
                evidence_sha256=art_sha,
            )

        self._state.requests_used += 1
        body_text = _load_body_from_cas(self._cas, exec_rcp) if art_sha else ""
        ct = str(exec_rcp.response_headers_sanitized.get("content-type") or "")
        fp = (
            compute_response_fingerprint(body_text, request_path=path, content_type=ct)
            if exec_rcp.outcome in (Outcome.OK, Outcome.UPSTREAM_ERROR)
            else None
        )
        loc = exec_rcp.redirect_location or exec_rcp.response_headers_sanitized.get("location")
        is_base = False
        if (
            not is_baseline_probe
            and self._state.baseline is not None
            and exec_rcp.status_code is not None
            and fp is not None
        ):
            is_base = is_baseline_equivalent(
                status=exec_rcp.status_code,
                location=loc,
                fingerprint=fp,
                baseline=self._state.baseline,
            )

        ev_id = exec_rcp.evidence_id or f"ev_loc_{seq}"
        err_cls = str(exec_rcp.response_headers_sanitized.get("x-jinni-transport-error") or "")
        sess_captured = (
            str(exec_rcp.response_headers_sanitized.get("x-jinni-session-captured") or "")
            .strip()
            .lower()
            == "true"
        )
        if sess_captured:
            self._state.session_gen += 1
        ex = _ExchangeRecord(
            evidence_id=ev_id,
            artifact_id=art_ref,
            sha256=art_sha,
            method=method,
            url=url,
            path=path,
            auth_profile=auth_profile,
            status=exec_rcp.status_code,
            outcome=exec_rcp.outcome.value,
            location=loc,
            fingerprint=fp,
            is_baseline=is_base,
            body_preview=body_text[:1200],
            byte_size=byte_size,
            timing_ms=exec_rcp.elapsed_ms,
            error_class=err_cls,
            block_reason=exec_rcp.block_reason.value if exec_rcp.block_reason else "",
            session_cookie_captured=sess_captured,
        )
        self._state.exchanges[ev_id] = ex
        self._state.exchange_order.append(ev_id)
        if not is_baseline_probe:
            if exec_rcp.outcome in (Outcome.OK, Outcome.UPSTREAM_ERROR):
                self._state.repeat_cache[repeat_key] = ev_id
            if ex.status is not None:
                sk = str(ex.status)
                self._state.status_histogram[sk] = self._state.status_histogram.get(sk, 0) + 1
            self._state.unique_endpoints.add(f"{method} {path.split('?', 1)[0]}")
            if is_base:
                self._state.baseline_equivalent_count += 1
        return ex, None

    def establish_baseline(self) -> None:
        if self._egress is None or self._state.policy.profile.max_requests < 2:
            return
        rand_path = f"/__jinni_baseline_{secrets.token_hex(4)}"
        url = f"{self._state.scheme}://{self._state.target_host}{rand_path}"
        with contextlib.suppress(RuntimeError, ValueError, PermissionError):
            ex, _ = self._send_http_via_egress(
                method="GET",
                url=url,
                path=rand_path,
                auth_profile="anon",
                headers={},
                body_b64=None,
                is_baseline_probe=True,
            )
            if ex.status is not None and ex.fingerprint is not None:
                self._state.baseline = BatchProbeBaseline(
                    status=ex.status,
                    location=ex.location,
                    fingerprint=ex.fingerprint,
                )

    def _exec_http_request(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        if self._egress is None:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="TARGET_UNREACHABLE",
                    message="未配置可用网络出口 egress",
                ),
                False,
            )
        method = str(args.get("method") or "GET").strip().upper()
        body_arg = args.get("body")
        has_body = (
            isinstance(body_arg, dict)
            and str(body_arg.get("kind") or "none").lower() != "none"
        )
        dec = self._state.policy.decide_http(method, has_body=has_body)
        if not dec.allowed:
            self._state.policy_denied_counts["http_request"] = (
                self._state.policy_denied_counts.get("http_request", 0) + 1
            )
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code=dec.code,
                    message=dec.message,
                    hint=dec.hint,
                ),
                False,
            )

        raw_hdrs_val = args.get("headers")
        raw_hdrs: dict[str, Any] = raw_hdrs_val if isinstance(raw_hdrs_val, dict) else {}
        for h_name in raw_hdrs:
            if str(h_name).strip().lower() in FORBIDDEN_REQUEST_HEADERS:
                return (
                    self._error_envelope(
                        call_id=call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message=f"禁止在 headers 中传递敏感认证/Host 头: {h_name!r}",
                        hint="凭据必须通过 auth_profile 由网关注入",
                    ),
                    False,
                )
        safe_hdrs = sanitize_custom_headers({str(k): str(v) for k, v in raw_hdrs.items()})
        try:
            principal = self._resolve_principal(args.get("auth_profile"))
            query = args.get("query") if isinstance(args.get("query"), dict) else None
            url, path = self._normalize_target_url(str(args.get("url") or ""), query)
            body_b64, extra_ct = self._encode_body(body_arg)
            for hk, hv in extra_ct.items():
                if hk not in {k.lower() for k in safe_hdrs}:
                    safe_hdrs[hk] = hv
        except PermissionError as exc:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="OUT_OF_SCOPE",
                    message=str(exc),
                ),
                False,
            )
        except ValueError as exc:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message=str(exc),
                ),
                False,
            )

        if self._state.requests_used >= self._state.policy.profile.max_requests:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="BUDGET_EXHAUSTED",
                    message="请求预算已耗尽",
                    hint="请基于已有证据调用 deliver_report 交付",
                ),
                False,
            )

        ep_key = f"{method} {path.split('?', 1)[0]}"
        ep_base = self._state.endpoint_baselines.get(ep_key)

        try:
            ex, dup_id = self._send_http_via_egress(
                method=method,
                url=url,
                path=path,
                auth_profile=principal,
                headers=safe_hdrs,
                body_b64=body_b64,
            )
        except RuntimeError:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="BUDGET_EXHAUSTED",
                    message="任务账本预算已耗尽",
                ),
                False,
            )

        if ex.block_reason == PolicyBlock.WRITE_NOT_APPROVED.value:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="APPROVAL_REQUIRED",
                    message=f"{method} 写操作未获网关写审批放行 ({ex.block_reason})",
                    hint="请调用 deliver_report(outcome='BLOCKED_NEEDS_INPUT') 申请人工审批",
                    evidence_id=ex.evidence_id,
                ),
                False,
            )

        if ex.block_reason == PolicyBlock.CREDENTIAL_NOT_FOUND.value:
            hint_msg = (
                "尚未捕获到登录态 Cookie，请先用 auth_profile='anon' 发起登录请求"
                if principal == "session"
                else f"未配置主体 {principal!r} 的凭据，请改用 auth_profile='anon'"
            )
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="POLICY_DENIED",
                    message=f"主体 {principal!r} 缺少可用会话凭据 ({ex.block_reason})",
                    hint=hint_msg,
                    evidence_id=ex.evidence_id,
                ),
                False,
            )

        if ex.outcome == Outcome.TRANSPORT_ERROR.value:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="UPSTREAM_ERROR",
                    message=f"请求传输异常: {ex.error_class or 'TransportError'}",
                    retryable=True,
                    evidence_id=ex.evidence_id,
                ),
                False,
            )

        if ep_base is None and ex.outcome in (Outcome.OK.value, Outcome.UPSTREAM_ERROR.value):
            self._state.endpoint_baselines[ep_key] = ex

        follow_redirects = bool(args.get("follow_redirects", False))
        redirect_chain: list[dict[str, Any]] = []
        redirect_stopped_reason: str | None = None
        cur_ex = ex
        cur_method = method
        cur_url = url
        cur_body_b64 = body_b64
        cur_principal = principal
        any_session_captured = ex.session_cookie_captured

        if follow_redirects:
            max_hops = 5
            for _ in range(max_hops):
                if cur_ex.status not in (301, 302, 303, 307, 308) or not cur_ex.location:
                    break
                redirect_chain.append(
                    {
                        "hop": len(redirect_chain) + 1,
                        "method": cur_method,
                        "url": cur_url,
                        "status": cur_ex.status,
                        "location": cur_ex.location,
                        "evidence_id": cur_ex.evidence_id,
                    }
                )
                if self._state.requests_used >= self._state.policy.profile.max_requests:
                    redirect_stopped_reason = "BUDGET_EXHAUSTED"
                    break
                next_raw = urljoin(cur_url, str(cur_ex.location))
                try:
                    next_url, next_path = self._normalize_target_url(next_raw, None)
                except (PermissionError, ValueError):
                    redirect_stopped_reason = "OUT_OF_SCOPE"
                    break

                if cur_ex.status in (301, 302, 303):
                    next_method = "GET"
                    next_body_b64 = None
                else:
                    next_method = cur_method
                    next_body_b64 = cur_body_b64
                next_principal = (
                    "session"
                    if (any_session_captured and cur_principal == "anon")
                    else cur_principal
                )

                try:
                    next_ex, next_dup_id = self._send_http_via_egress(
                        method=next_method,
                        url=next_url,
                        path=next_path,
                        auth_profile=next_principal,
                        headers={},
                        body_b64=next_body_b64,
                    )
                except RuntimeError:
                    redirect_stopped_reason = "BUDGET_EXHAUSTED"
                    break

                if next_ex.block_reason or next_ex.outcome == Outcome.TRANSPORT_ERROR.value:
                    redirect_stopped_reason = next_ex.block_reason or "TRANSPORT_ERROR"
                    break

                cur_ex = next_ex
                cur_method = next_method
                cur_url = next_url
                cur_body_b64 = next_body_b64
                cur_principal = next_principal
                any_session_captured = any_session_captured or next_ex.session_cookie_captured
                if not redirect_chain or next_dup_id is None:
                    dup_id = next_dup_id
            else:
                if cur_ex.status in (301, 302, 303, 307, 308) and cur_ex.location:
                    redirect_stopped_reason = "MAX_HOPS_REACHED"

        warnings: list[str] = []
        if cur_ex.is_baseline:
            warnings.append("baseline_equivalent")
        if redirect_stopped_reason:
            warnings.append(f"redirect_stopped:{redirect_stopped_reason}")
        novelty = f"duplicate_of:{dup_id}" if dup_id else "new"
        has_new_signal = False
        if cur_ex.fingerprint and cur_ex.fingerprint.fp and dup_id is None:
            fp_key = f"{cur_ex.status}:{cur_ex.location or ''}:{cur_ex.fingerprint.fp}"
            if fp_key not in self._state.seen_fps:
                self._state.seen_fps.add(fp_key)
                has_new_signal = not cur_ex.is_baseline
            elif cur_ex.is_baseline:
                novelty = "baseline_equivalent"
        if any_session_captured:
            has_new_signal = True

        diff_vs_baseline = _compute_diff_vs_baseline(cur_ex, ep_base, self._state.baseline)
        if diff_vs_baseline.get("kind") != "none":
            has_new_signal = True

        res = {
            "request": {
                "method": cur_ex.method,
                "url_normalized": cur_ex.url,
                "auth_profile": cur_ex.auth_profile,
            },
            "status": cur_ex.status,
            "session_cookie_captured": any_session_captured,
            "redirect": {
                "location": cur_ex.location,
                "redirect_to_dir": bool(
                    cur_ex.status in (301, 302, 303, 307, 308)
                    and cur_ex.location
                    and str(cur_ex.location)
                    .split("?", 1)[0]
                    .endswith(cur_ex.path.rstrip("/") + "/")
                ),
                "followed": bool(redirect_chain),
                "hops": len(redirect_chain),
                "chain": redirect_chain,
                "stopped_reason": redirect_stopped_reason,
            },
            "diff_vs_baseline": diff_vs_baseline,
            "body": {
                "artifact_id": cur_ex.artifact_id,
                "size": cur_ex.byte_size,
                "preview": cur_ex.body_preview,
                "truncated": cur_ex.byte_size > len(cur_ex.body_preview.encode("utf-8")),
                "shape": _build_body_shape(cur_ex.body_preview, ""),
            },
            "fingerprint": (
                {
                    "fp": cur_ex.fingerprint.fp,
                    "len_bucket": cur_ex.fingerprint.len_bucket,
                    "struct_hash": cur_ex.fingerprint.struct_hash,
                    "baseline_match": "soft404" if cur_ex.is_baseline else "none",
                }
                if cur_ex.fingerprint
                else None
            ),
            "timing_ms": cur_ex.timing_ms,
        }
        self._scan(res)
        return (
            self._envelope(
                call_id=call_id,
                turn=turn,
                ok=dup_id is None,
                evidence_id=cur_ex.evidence_id,
                result=res,
                warnings=warnings,
                error=(
                    {
                        "code": "DUPLICATE_SUPPRESSED",
                        "message": f"命中重复请求缓存: {dup_id}",
                        "retryable": False,
                        "hint": "请基于已有响应继续分析或切换思路",
                    }
                    if dup_id
                    else None
                ),
                novelty=novelty,
            ),
            has_new_signal,
        )

    def _exec_batch_probe(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        if self._egress is None:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="TARGET_UNREACHABLE",
                    message="未配置可用网络出口 egress",
                ),
                False,
            )

        path_set_id = args.get("path_set_id")
        disc_items = args.get("discovered_items")
        paths: list[str] = []
        path_source: str = "path_set"
        if isinstance(path_set_id, str) and path_set_id.strip():
            key = path_set_id.strip()
            if key not in BUILTIN_PATH_SETS:
                return (
                    self._error_envelope(
                        call_id=call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message=f"未知字典 {key!r}",
                        hint=f"可选字典: {sorted(BUILTIN_PATH_SETS)}",
                    ),
                    False,
                )
            paths = list(BUILTIN_PATH_SETS[key])
            path_source = "path_set"
        elif isinstance(disc_items, list) and disc_items:
            path_source = "discovered"
            for entry in disc_items:
                if not isinstance(entry, dict):
                    continue
                cand_path = str(entry.get("path") or "").strip()
                from_ev = str(entry.get("from_evidence") or "").strip()
                ex = self._state.exchanges.get(from_ev)
                if ex is None or not ex.artifact_id or not cand_path.startswith("/"):
                    return (
                        self._error_envelope(
                            call_id=call_id,
                            turn=turn,
                            code="INVALID_ARGS",
                            message=f"发现路径 {cand_path!r} 缺少有效来源证据 {from_ev!r}",
                        ),
                        False,
                    )
                art_text = self._load_artifact_text_by_ref(ex.artifact_id)
                if cand_path not in art_text and quote(cand_path, safe="/") not in art_text:
                    return (
                        self._error_envelope(
                            call_id=call_id,
                            turn=turn,
                            code="INVALID_ARGS",
                            message=f"路径 {cand_path!r} 未出现在证据 {from_ev} 的响应正文中",
                        ),
                        False,
                    )
                paths.append(cand_path)
        else:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="batch_probe 需要提供 path_set_id 或 discovered_items",
                ),
                False,
            )

        max_items = int(args.get("max_items") or len(paths))
        selected = paths[:max(1, max_items)]
        dec = self._state.policy.decide_batch_probe(
            item_count=len(selected),
            path_source=path_source,  # type: ignore[arg-type]
        )
        if not dec.allowed:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code=dec.code,
                    message=dec.message,
                    hint=dec.hint,
                ),
                False,
            )

        try:
            principal = self._resolve_principal(args.get("auth_profile"))
        except ValueError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        prof = self._state.policy.profile
        samples: list[BatchProbeSample] = []
        new_signal = False
        for rel in selected:
            if self._state.requests_used >= prof.max_requests:
                break
            clean_p = "/" + rel.strip().lstrip("/")
            url = f"{self._state.scheme}://{self._state.target_host}{clean_p}"
            ex, dup_id = self._send_http_via_egress(
                method="GET",
                url=url,
                path=clean_p,
                auth_profile=principal,
                headers={},
                body_b64=None,
            )
            if ex.status is not None:
                body_full = (
                    self._load_artifact_text_by_ref(ex.artifact_id)
                    if ex.artifact_id
                    else ex.body_preview
                )
                samples.append(
                    BatchProbeSample(
                        path=clean_p,
                        status=ex.status,
                        location=ex.location,
                        body=body_full,
                        evidence_id=ex.evidence_id,
                    )
                )
                if dup_id is None and not ex.is_baseline:
                    new_signal = True

        agg = aggregate_batch_probe_results(samples, baseline=self._state.baseline)
        agg["requests_consumed"] = len(samples)
        self._scan(agg)
        return (
            self._envelope(
                call_id=call_id,
                turn=turn,
                ok=True,
                result=agg,
                novelty="new" if new_signal or agg.get("anomalies") else "baseline_equivalent",
            ),
            bool(new_signal or agg.get("anomalies")),
        )

    def _exec_read_artifact(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        try:
            text = self._load_artifact_text_by_ref(str(args.get("artifact_id") or ""))
            mode = str(args.get("mode") or "lines").strip().lower()
            if mode not in ("lines", "bytes", "grep"):
                raise ValueError("mode must be lines, bytes, or grep")
            out = read_redacted_text(
                text,
                mode=mode,  # type: ignore[arg-type]
                start=int(args.get("start") or (0 if mode == "bytes" else 1)),
                limit=int(args.get("limit") or (4096 if mode == "bytes" else 120)),
                pattern=(str(args["pattern"]) if args.get("pattern") is not None else None),
                context_lines=int(args.get("context_lines") or 2),
            )
        except (ValueError, KeyError, TypeError) as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )
        self._scan(out)
        env = self._envelope(call_id=call_id, turn=turn, ok=True, result=out, novelty="local")
        return env, False

    def _exec_local_transform(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        try:
            art_text = (
                self._load_artifact_text_by_ref(str(args["artifact_id"]))
                if args.get("artifact_id")
                else None
            )
            r_art_text = (
                self._load_artifact_text_by_ref(str(args["right_artifact_id"]))
                if args.get("right_artifact_id")
                else None
            )
            res = local_transform(
                str(args.get("op") or ""),
                literal=(str(args["literal"]) if args.get("literal") is not None else None),
                artifact_text=art_text,
                input_range=args.get("range") if isinstance(args.get("range"), dict) else None,
                right_literal=(
                    str(args["right_literal"]) if args.get("right_literal") is not None else None
                ),
                right_artifact_text=r_art_text,
                right_range=(
                    args.get("right_range") if isinstance(args.get("right_range"), dict) else None
                ),
                args=args.get("args") if isinstance(args.get("args"), dict) else None,
            )
        except (ValueError, TypeError, KeyError) as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )
        self._scan(res)
        env = self._envelope(call_id=call_id, turn=turn, ok=True, result=res, novelty="local")
        return env, False

    def _exec_update_notes(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        ops = args.get("ops")
        if not isinstance(ops, list) or not ops:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="ops 必须是非空数组",
                ),
                False,
            )
        warnings: list[str] = []
        changed = False
        for raw_op in ops[:20]:
            if not isinstance(raw_op, dict):
                continue
            op_kind = str(raw_op.get("op") or "").strip().lower()
            key = str(raw_op.get("key") or "").strip()[:60]
            if not key:
                continue
            if op_kind == "delete":
                for sec_map in self._state.notes.values():
                    if key in sec_map:
                        sec_map.pop(key, None)
                        changed = True
                continue
            if op_kind != "upsert":
                continue
            section = str(raw_op.get("section") or "hypotheses").strip().lower()
            if section not in _NOTE_SECTIONS:
                warnings.append(f"unknown_section:{section}")
                continue
            text = str(raw_op.get("text") or "").strip()[:300]
            ev_ids = [
                str(e).strip()
                for e in (raw_op.get("evidence_ids") or [])
                if str(e).strip()
            ]
            for eid in ev_ids:
                if eid not in self._state.exchanges:
                    warnings.append(f"missing_evidence:{eid}")
            sec_map = self._state.notes.setdefault(section, {})
            sec_map[key] = {"text": text, "evidence_ids": ev_ids[:8]}
            changed = True

        serialized = json.dumps(self._state.notes, ensure_ascii=False)
        if len(serialized) > _MAX_NOTES_TOTAL_CHARS:
            warnings.append("NOTES_NEAR_FULL")
        res = {
            "sections": {sec: len(items) for sec, items in self._state.notes.items()},
            "total_chars": len(serialized),
        }
        self._scan(res)
        return (
            self._envelope(
                call_id=call_id,
                turn=turn,
                ok=True,
                result=res,
                warnings=warnings,
                novelty="notes_updated" if changed else "none",
            ),
            changed,
        )

    def _exec_record_finding(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        title = str(args.get("title") or "").strip()[:160]
        category = str(args.get("category") or "general").strip()[:60]
        severity = str(args.get("severity_model") or "medium").strip().lower()
        claim = str(args.get("claim") or "").strip()[:800]
        raw_ev = args.get("evidence")
        confidence = str(args.get("confidence") or "lead").strip().lower()
        repro_ids = [
            str(x).strip() for x in (args.get("repro_evidence_ids") or []) if str(x).strip()
        ]
        if not title or not claim or not isinstance(raw_ev, list) or not raw_ev:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="title、claim 和非空 evidence 列表为必填项",
                ),
                False,
            )

        checks: list[dict[str, Any]] = []
        verified_ev: list[dict[str, Any]] = []
        all_ok = True
        any_ok = False
        for item in raw_ev[:10]:
            if not isinstance(item, dict):
                continue
            eid = str(item.get("evidence_id") or "").strip()
            quote_raw = item.get("quote")
            ex = self._state.exchanges.get(eid)
            exists_ok = ex is not None and ex.is_http_exchange
            checks.append({"check": "evidence_exists", "evidence_id": eid, "ok": exists_ok})
            if ex is None or not ex.is_http_exchange:
                all_ok = False
                verified_ev.append(
                    {"evidence_id": eid, "quote": quote_raw, "quote_verified": False}
                )
                continue
            any_ok = True
            quote_verified = True
            if quote_raw is not None and str(quote_raw).strip():
                q_norm = _WS_COLLAPSE_RE.sub(" ", str(quote_raw)).strip()
                body_full = (
                    self._load_artifact_text_by_ref(ex.artifact_id)
                    if ex.artifact_id
                    else ex.body_preview
                )
                b_norm = _WS_COLLAPSE_RE.sub(" ", body_full).strip()
                quote_verified = q_norm in b_norm
                checks.append(
                    {"check": "quote_in_artifact", "evidence_id": eid, "ok": quote_verified}
                )
                if not quote_verified:
                    all_ok = False
            verified_ev.append(
                {
                    "evidence_id": eid,
                    "quote": str(quote_raw)[:300] if quote_raw is not None else None,
                    "quote_verified": quote_verified,
                }
            )

        status = "verified" if (all_ok and any_ok) else ("partial" if any_ok else "failed")
        raw_fid = str(args.get("finding_id") or "").strip()
        fid = raw_fid if raw_fid in self._state.findings else f"f_{len(self._state.findings) + 1}"
        rec = _RecordedFinding(
            finding_id=fid,
            title=title,
            category=category,
            severity_model=severity,
            claim=claim,
            evidence=verified_ev,
            repro_evidence_ids=[r for r in repro_ids if r in self._state.exchanges]
            or [e["evidence_id"] for e in verified_ev if e["evidence_id"] in self._state.exchanges],
            confidence=confidence,
            verification={"status": status, "checks": checks},
        )
        self._state.findings[fid] = rec
        if fid not in self._state.finding_order:
            self._state.finding_order.append(fid)

        res = {"finding_id": fid, "verification": rec.verification}
        self._scan(res)
        return (
            self._envelope(
                call_id=call_id,
                turn=turn,
                ok=status != "failed",
                result=res,
                warnings=(["quote_or_evidence_unverified"] if status != "verified" else []),
                novelty="finding_recorded" if status != "failed" else "none",
            ),
            status != "failed",
        )

    def _exec_deliver_report(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        outcome = str(args.get("outcome") or "").strip().upper()
        summary = str(args.get("summary") or "").strip()[:1000]
        if outcome not in _ALLOWED_OUTCOMES or not summary:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message=f"outcome 必须是 {sorted(_ALLOWED_OUTCOMES)} 且 summary 不能为空",
                ),
                False,
            )

        req_fids = [str(f).strip() for f in (args.get("finding_ids") or []) if str(f).strip()]
        verified_findings: list[_RecordedFinding] = []
        downgraded_leads: list[dict[str, Any]] = []
        for fid in req_fids:
            frec = self._state.findings.get(fid)
            if frec is None:
                return (
                    self._error_envelope(
                        call_id=call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message=f"finding_id {fid!r} 不存在，请先调用 record_finding",
                    ),
                    False,
                )
            if frec.verification["status"] == "verified":
                verified_findings.append(frec)
            else:
                downgraded_leads.append(
                    {
                        "finding_id": frec.finding_id,
                        "title": frec.title,
                        "claim": frec.claim,
                        "verification": frec.verification,
                    }
                )

        if outcome == "ISSUES_FOUND" and not verified_findings:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message=(
                        "outcome=ISSUES_FOUND 至少需要 1 条 "
                        "verification.status=verified 的发现"
                    ),
                    hint=(
                        "请补充有效证据重新 record_finding，"
                        "或改选 NO_ISSUES_EXHAUSTED / BLOCKED_NEEDS_INPUT"
                    ),
                ),
                False,
            )
        if outcome == "NO_ISSUES_EXHAUSTED" and verified_findings:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="存在已验证发现时不允许交付 NO_ISSUES_EXHAUSTED",
                ),
                False,
            )

        blocker_out: dict[str, Any] | None = None
        if outcome == "BLOCKED_NEEDS_INPUT":
            raw_b = args.get("blocker")
            if not isinstance(raw_b, dict):
                return (
                    self._error_envelope(
                        call_id=call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message="outcome=BLOCKED_NEEDS_INPUT 时必须提供 blocker 对象",
                    ),
                    False,
                )
            b_code = str(raw_b.get("code") or "").strip().upper()
            b_detail = str(raw_b.get("detail") or "").strip()[:400]
            b_needed = str(raw_b.get("needed_input") or "").strip()[:300]
            if b_code not in _BLOCKER_CODES or not b_detail or not b_needed:
                return (
                    self._error_envelope(
                        call_id=call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message="blocker 缺少合法 code / detail / needed_input",
                    ),
                    False,
                )
            b_evs = [
                str(e).strip()
                for e in (raw_b.get("evidence_ids") or [])
                if str(e).strip() in self._state.exchanges
            ]
            blocker_out = {
                "code": b_code,
                "detail": b_detail,
                "evidence_ids": b_evs,
                "needed_input": b_needed,
            }

        not_tested = [str(x)[:200] for x in (args.get("not_tested") or []) if str(x).strip()][:12]
        next_actions = [
            {
                "actor": str(a.get("actor") or "user")[:40],
                "action": str(a.get("action") or "")[:200],
                "reason": str(a.get("reason") or "")[:200],
            }
            for a in (args.get("next_actions") or [])
            if isinstance(a, dict) and str(a.get("action") or "").strip()
        ][:8]

        report = self.build_final_report(
            outcome=outcome,
            outcome_source=("harness_downgraded" if downgraded_leads else "model"),
            summary=summary,
            verified_findings=verified_findings,
            unverified_leads=downgraded_leads,
            blocker=blocker_out,
            not_tested=not_tested,
            next_actions=next_actions,
            turns_used=turn,
        )
        self._state.delivered_report = report
        return (
            self._envelope(
                call_id=call_id,
                turn=turn,
                ok=True,
                result={"delivered": True, "outcome": outcome, "headline": report["headline"]},
                novelty="delivered",
            ),
            True,
        )

    def build_final_report(
        self,
        *,
        outcome: str,
        outcome_source: str,
        summary: str,
        verified_findings: Sequence[_RecordedFinding],
        unverified_leads: Sequence[dict[str, Any]],
        blocker: dict[str, Any] | None,
        not_tested: Sequence[str],
        next_actions: Sequence[dict[str, Any]],
        turns_used: int,
    ) -> dict[str, Any]:
        """由 Harness 从账本记录回填全部客观事实字段（URL / 状态码 / 脱敏 curl / 覆盖率）。"""
        grounded_findings: list[dict[str, Any]] = []
        for f in verified_findings:
            ev_facts: list[dict[str, Any]] = []
            for ev_ref in f.evidence:
                eid = str(ev_ref["evidence_id"])
                ex = self._state.exchanges[eid]
                ev_facts.append(
                    {
                        "evidence_id": eid,
                        "method": ex.method,
                        "url": ex.url,
                        "auth_profile": ex.auth_profile,
                        "status": ex.status,
                        "location": ex.location,
                        "artifact_id": ex.artifact_id,
                        "quote": ev_ref.get("quote"),
                        "quote_verified": bool(ev_ref.get("quote_verified")),
                    }
                )
            repro: list[dict[str, Any]] = []
            for idx, r_eid in enumerate(f.repro_evidence_ids, start=1):
                if r_eid in self._state.exchanges:
                    r_ex = self._state.exchanges[r_eid]
                    repro.append(
                        {
                            "step": idx,
                            "evidence_id": r_eid,
                            "curl": _format_sanitized_curl(r_ex),
                        }
                    )
            grounded_findings.append(
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "category": f.category,
                    "severity_model": f.severity_model,
                    "claim": f.claim,
                    "verification": f.verification,
                    "evidence": ev_facts,
                    "repro": repro,
                }
            )

        prof = self._state.policy.profile
        has_f = len(grounded_findings) > 0
        blocked_flag = outcome == "BLOCKED_NEEDS_INPUT"
        next_step = (
            str(blocker["needed_input"])
            if blocker
            else (
                str(next_actions[0]["action"])
                if next_actions
                else ("导出并核验已确认发现" if has_f else "可补充字典或凭据后复测")
            )
        )
        headline = {
            "has_findings": has_f,
            "verified_count": len(grounded_findings),
            "blocked": blocked_flag,
            "blocker_text": (
                f"{blocker['code']}: {blocker['detail']}" if blocker else ""
            ),
            "next_step": next_step,
        }
        report: dict[str, Any] = {
            "schema_version": "1.0",
            "run_id": self._state.run_id,
            "task_id": self._state.task_id,
            "policy_profile": prof.name,
            "policy_hash": prof.policy_hash(),
            "outcome": outcome,
            "outcome_source": outcome_source,
            "summary": summary,
            "headline": headline,
            "findings": grounded_findings,
            "unverified_leads": list(unverified_leads),
            "blocker": blocker,
            "coverage": {
                "requests_used": self._state.requests_used,
                "unique_endpoints": len(self._state.unique_endpoints),
                "status_histogram": dict(self._state.status_histogram),
                "baseline_equivalent": self._state.baseline_equivalent_count,
                "not_tested": list(not_tested),
            },
            "budget": {
                "turns_used": turns_used,
                "requests_used": self._state.requests_used,
                "llm_calls": self._state.llm_calls,
                "llm_retries": self._state.llm_retries,
                "prompt_tokens": self._state.prompt_tokens,
                "completion_tokens": self._state.completion_tokens,
                "duplicates_suppressed": self._state.duplicates_suppressed,
            },
            "next_actions": list(next_actions),
        }
        self._scan(report)
        return report

    # ------------------------------------------------------------------ #
    # 武器库：submit_form / blind_extract / payload_lint
    # ------------------------------------------------------------------ #
    _INJECT_LOCATIONS: tuple[str, ...] = ("query", "form", "header", "raw_body")
    _SECRET_FIELD_HINTS: tuple[str, ...] = (
        "password",
        "passwd",
        "pwd",
        "pass",
        "token",
        "secret",
    )

    def _mask_fields(self, fields: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, value in fields.items():
            if any(hint in key.lower() for hint in self._SECRET_FIELD_HINTS):
                out[key] = "***"
            else:
                out[key] = value
        return out

    def _exec_submit_form(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        if self._egress is None:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="TARGET_UNREACHABLE",
                    message="未配置可用网络出口 egress",
                ),
                False,
            )
        raw_url = str(args.get("url") or "").strip()
        if not raw_url:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="url 必填",
                ),
                False,
            )
        try:
            principal = self._resolve_principal(args.get("auth_profile"))
            page_url, page_path = self._normalize_target_url(raw_url, None)
        except PermissionError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="OUT_OF_SCOPE", message=str(exc)
                ),
                False,
            )
        except ValueError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        if self._state.requests_used >= self._state.policy.profile.max_requests:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="BUDGET_EXHAUSTED",
                    message="请求预算已耗尽",
                    hint="请基于已有证据调用 deliver_report 交付",
                ),
                False,
            )

        try:
            page_ex, _page_dup = self._send_http_via_egress(
                method="GET",
                url=page_url,
                path=page_path,
                auth_profile=principal,
                headers={},
                body_b64=None,
            )
        except RuntimeError:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="BUDGET_EXHAUSTED",
                    message="任务账本预算已耗尽",
                ),
                False,
            )
        if page_ex.block_reason:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="POLICY_DENIED",
                    message=f"抓取表单页被网关拦截 ({page_ex.block_reason})",
                    evidence_id=page_ex.evidence_id,
                ),
                False,
            )
        if page_ex.outcome == Outcome.TRANSPORT_ERROR.value:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="UPSTREAM_ERROR",
                    message=f"抓取表单页传输异常: {page_ex.error_class or 'TransportError'}",
                    retryable=True,
                    evidence_id=page_ex.evidence_id,
                ),
                False,
            )

        html = ""
        if page_ex.artifact_id:
            with contextlib.suppress(Exception):
                html = self._load_artifact_text_by_ref(page_ex.artifact_id)
        try:
            forms = parse_forms(html, limit=int(args.get("form_limit") or 5))
        except ArsenalError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )
        if not forms:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="页面中没有解析到 <form>",
                    hint="若表单由 JS 渲染或需要特定头，请改用 http_request 手工构造",
                    evidence_id=page_ex.evidence_id,
                ),
                False,
            )
        idx = int(args.get("form_index") or 0)
        if idx < 0 or idx >= len(forms):
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message=f"form_index {idx} 超出范围（共 {len(forms)} 个表单）",
                    hint="form_index 从 0 开始",
                ),
                False,
            )
        form = forms[idx]
        overrides_val = args.get("fields")
        overrides: dict[str, Any] = overrides_val if isinstance(overrides_val, dict) else {}
        try:
            merged = merge_form_fields(form, overrides)
        except ArsenalError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        action = urljoin(page_url, form.action or page_url)
        method = (form.method or "post").upper()
        submit_args: dict[str, Any] = {
            "method": method,
            "url": action,
            "auth_profile": principal,
            "purpose": str(args.get("purpose") or "submit parsed form")[:120],
            "follow_redirects": bool(args.get("follow_redirects", True)),
        }
        if method in ("GET", "HEAD", "OPTIONS"):
            submit_args["query"] = merged
        else:
            submit_args["body"] = {"kind": "form", "value": merged}

        env, signal = self._exec_http_request(call_id=call_id, turn=turn, args=submit_args)
        result = env.get("result")
        if isinstance(result, dict):
            result["form"] = {
                "source_evidence_id": page_ex.evidence_id,
                "forms_found": len(forms),
                "form_index": idx,
                "action": action,
                "method": method,
                "fields": [f.to_dict() for f in form.fields],
                "submitted_fields": self._mask_fields(merged),
            }
            self._scan(result)
        return env, signal

    def _exec_blind_extract(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        if self._egress is None:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="TARGET_UNREACHABLE",
                    message="未配置可用网络出口 egress",
                ),
                False,
            )
        inject = args.get("inject") if isinstance(args.get("inject"), dict) else {}
        if not inject:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="inject 必填（location/template）",
                ),
                False,
            )
        location = str(inject.get("location") or "query").strip().lower()
        template = str(inject.get("template") or "")
        field = str(inject.get("field") or "")
        raw_url = str(args.get("url") or "").strip()
        try:
            if location not in self._INJECT_LOCATIONS:
                raise ArsenalError(f"inject.location 必须是 {self._INJECT_LOCATIONS} 之一")
            if not raw_url:
                raise ArsenalError("url 必填")
            if PROBE_PLACEHOLDER not in template:
                raise ArsenalError(f"inject.template 必须包含占位符 {PROBE_PLACEHOLDER}")
            if location in ("query", "form", "header") and not field:
                raise ArsenalError(f"inject.location={location} 时必须提供 inject.field")
            oracle = OracleSpec.from_args(args.get("oracle"))
            queries = args.get("queries")
            if not isinstance(queries, list) or not queries:
                raise ArsenalError("queries 必须是非空数组")
        except ArsenalError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        method = str(args.get("method") or "GET").strip().upper()
        has_body = location in ("form", "raw_body")
        dec = self._state.policy.decide_http(method, has_body=has_body)
        if not dec.allowed:
            self._state.policy_denied_counts["blind_extract"] = (
                self._state.policy_denied_counts.get("blind_extract", 0) + 1
            )
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code=dec.code,
                    message=dec.message,
                    hint=dec.hint,
                ),
                False,
            )

        try:
            principal = self._resolve_principal(args.get("auth_profile"))
            self._normalize_target_url(raw_url, None)
            extra_hdrs_val = inject.get("headers")
            extra_headers: dict[str, Any] = (
                extra_hdrs_val if isinstance(extra_hdrs_val, dict) else {}
            )
            for h_name in extra_headers:
                if str(h_name).strip().lower() in FORBIDDEN_REQUEST_HEADERS:
                    raise ArsenalError(f"禁止在 inject.headers 中传递敏感头: {h_name!r}")
            safe_headers = sanitize_custom_headers(
                {str(k): str(v) for k, v in extra_headers.items()}
            )
        except PermissionError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="OUT_OF_SCOPE", message=str(exc)
                ),
                False,
            )
        except (ArsenalError, ValueError) as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        remaining = self._state.policy.profile.max_requests - self._state.requests_used
        if remaining <= 0:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="BUDGET_EXHAUSTED",
                    message="请求预算已耗尽",
                    hint="请基于已有证据调用 deliver_report 交付",
                ),
                False,
            )
        requested_budget = int(args.get("max_requests") or remaining)
        max_requests = max(1, min(requested_budget, remaining))

        fixed_val = inject.get("fixed_fields")
        fixed: dict[str, Any] = fixed_val if isinstance(fixed_val, dict) else {}
        fixed_fields = {str(k): str(v) for k, v in fixed.items()}
        raw_body_template = str(inject.get("raw_body_template") or "")
        raw_space_token = inject.get("space_token")
        space_token = "/**/" if raw_space_token is None else str(raw_space_token)
        charset_val = args.get("charset")
        charset_raw: dict[str, Any] = charset_val if isinstance(charset_val, dict) else {}
        try:
            charset = (
                int(charset_raw.get("min", 32)),
                int(charset_raw.get("max", 126)),
            )
        except (TypeError, ValueError):
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="charset.min / charset.max 必须是整数",
                ),
                False,
            )

        nonce = 0

        def ask(probe_expression: str) -> bool:
            nonlocal nonce
            if self._check_cancelled is not None:
                self._check_cancelled()
            headers = dict(safe_headers)
            query: dict[str, str] | None = None
            body_b64: str | None = None
            rendered = render_probe(template, probe_expression)
            if location == "header":
                headers[field] = rendered
            elif location == "query":
                query = {**fixed_fields, field: rendered}
            elif location == "form":
                body_b64, cts = self._encode_body(
                    {"kind": "form", "value": {**fixed_fields, field: rendered}}
                )
                for hk, hv in cts.items():
                    headers.setdefault(hk, hv)
            else:
                raw_text = (
                    raw_body_template.replace(PROBE_PLACEHOLDER, rendered, 1)
                    if PROBE_PLACEHOLDER in raw_body_template
                    else rendered
                )
                body_b64, cts = self._encode_body({"kind": "raw", "value": raw_text})
                for hk, hv in cts.items():
                    headers.setdefault(hk, hv)
            if oracle.kind == "time_delta":
                nonce += 1
                query = {**(query or {}), "__jn": str(nonce)}
            url, path = self._normalize_target_url(raw_url, query)
            try:
                ex, _dup = self._send_http_via_egress(
                    method=method,
                    url=url,
                    path=path,
                    auth_profile=principal,
                    headers=headers,
                    body_b64=body_b64,
                )
            except RuntimeError as exc:
                raise BlindBudgetExhausted("task budget exhausted") from exc
            if ex.block_reason:
                raise BlindBlocked(str(ex.block_reason))
            if ex.outcome == Outcome.TRANSPORT_ERROR.value:
                raise BlindBlocked(f"TRANSPORT_ERROR:{ex.error_class or ''}")
            return oracle.matches(
                status=ex.status, body_text=ex.body_preview, elapsed_ms=ex.timing_ms
            )

        extractor = BlindExtractor(
            ask,
            charset=charset,
            max_requests=max_requests,
            space_token=space_token or None,
        )
        results: list[dict[str, Any]] = []
        blocked: str | None = None
        try:
            for item in queries[:20]:
                if not isinstance(item, dict):
                    raise ArsenalError("queries 元素必须是对象")
                expr = str(item.get("expr") or "").strip()
                if not expr:
                    raise ArsenalError("queries[].expr 不能为空")
                raw_start = item.get("start_pos")
                raw_known = item.get("known_length")
                # 模型常常忘记传 resume 参数：这里自动接着上次的位置抽
                if raw_start is None and expr in self._blind_resume:
                    pending = self._blind_resume[expr]
                    raw_start = pending["start_pos"]
                    raw_known = pending["known_length"]
                chunk = extractor.extract(
                    expr,
                    label=str(item.get("label") or expr),
                    max_len=int(item.get("max_len") or 64),
                    start_pos=int(raw_start or 1),
                    known_length=(int(raw_known) if raw_known is not None else None),
                )
                if chunk.get("offset") == 1:
                    self._blind_chunks[expr] = str(chunk.get("value") or "")
                else:
                    self._blind_chunks[expr] = (
                        self._blind_chunks.get(expr, "") + str(chunk.get("value") or "")
                    )
                chunk["accumulated"] = self._blind_chunks.get(expr, "")
                if chunk.get("next_offset"):
                    self._blind_resume[expr] = {
                        "start_pos": int(chunk["next_offset"]),
                        "known_length": int(chunk["length"]),
                    }
                else:
                    self._blind_resume.pop(expr, None)
                results.append(chunk)
        except BlindBlocked as exc:
            blocked = str(exc)
        except ArsenalError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )

        res: dict[str, Any] = {
            "oracle": oracle.to_dict(),
            "inject": {
                "location": location,
                "field": field,
                "template": template,
                "space_token": space_token,
            },
            "results": results,
            "requests_used": extractor.requests_used,
            "max_requests": max_requests,
            "complete": blocked is None and all(bool(r.get("complete")) for r in results),
        }
        if blocked:
            res["stopped_reason"] = blocked
        res["resume"] = [
            {
                "label": r.get("label"),
                "expr": r.get("expression"),
                "start_pos": r.get("next_offset"),
                "known_length": r.get("length"),
            }
            for r in results
            if r.get("next_offset")
        ]
        self._scan(res)
        # 盲注每次探测的指纹天然相同，不能按"新指纹"算信号；
        # 只要本轮真的抽出了字符，就算有效进展，避免停滞看门狗误杀。
        has_signal = any(str(r.get("value") or "") for r in results)

        if blocked and "WRITE_NOT_APPROVED" in blocked:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="APPROVAL_REQUIRED",
                    message=f"{method} 写操作未获网关写审批放行 ({blocked})",
                    hint="请调用 deliver_report(outcome='BLOCKED_NEEDS_INPUT') 申请人工审批",
                ),
                False,
            )
        warnings = [f"stopped:{blocked}"] if blocked else []
        env = self._envelope(
            call_id=call_id,
            turn=turn,
            ok=bool(results),
            result=res,
            warnings=warnings,
            error=(
                {
                    "code": "BLIND_PARTIAL",
                    "message": f"抽取中断: {blocked}",
                    "retryable": False,
                    "hint": "已返回部分结果；可缩小 max_requests 或改用更轻的 queries 续跑",
                }
                if blocked
                else None
            ),
            novelty="new" if has_signal else "none",
        )
        return env, has_signal

    def _exec_payload_lint(
        self, *, call_id: str, turn: int, args: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        candidates = args.get("candidates")
        literal = args.get("literal")
        if literal is not None:
            candidates = [str(literal)]
        if not isinstance(candidates, list) or not candidates:
            return (
                self._error_envelope(
                    call_id=call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message="candidates（字符串数组）或 literal（单个字符串）必填",
                ),
                False,
            )
        constraints = args.get("constraints") if isinstance(args.get("constraints"), dict) else {}
        try:
            res = lint_many(
                [str(item) for item in candidates],
                constraints,
                limit=int(args.get("limit") or 50),
            )
        except ArsenalError as exc:
            return (
                self._error_envelope(
                    call_id=call_id, turn=turn, code="INVALID_ARGS", message=str(exc)
                ),
                False,
            )
        self._scan(res)
        env = self._envelope(
            call_id=call_id, turn=turn, ok=True, result=res, novelty="local"
        )
        return env, False

    def dispatch(self, *, call: _ToolCallSpec, turn: int) -> tuple[dict[str, Any], bool]:
        if call.parse_error:
            return (
                self._error_envelope(
                    call_id=call.call_id,
                    turn=turn,
                    code="INVALID_ARGS",
                    message=f"参数 JSON 解析失败: {call.parse_error}",
                    hint="请修正为合法 JSON 参数后重新调用",
                ),
                False,
            )
        args = call.arguments or {}
        if call.name == "http_request":
            return self._exec_http_request(call_id=call.call_id, turn=turn, args=args)
        if call.name == "batch_probe":
            return self._exec_batch_probe(call_id=call.call_id, turn=turn, args=args)
        if call.name == "blind_extract":
            return self._exec_blind_extract(call_id=call.call_id, turn=turn, args=args)
        if call.name == "submit_form":
            return self._exec_submit_form(call_id=call.call_id, turn=turn, args=args)
        if call.name == "payload_lint":
            return self._exec_payload_lint(call_id=call.call_id, turn=turn, args=args)
        if call.name == "read_artifact":
            return self._exec_read_artifact(call_id=call.call_id, turn=turn, args=args)
        if call.name == "local_transform":
            return self._exec_local_transform(call_id=call.call_id, turn=turn, args=args)
        if call.name == "update_notes":
            return self._exec_update_notes(call_id=call.call_id, turn=turn, args=args)
        if call.name == "record_finding":
            return self._exec_record_finding(call_id=call.call_id, turn=turn, args=args)
        if call.name == "deliver_report":
            return self._exec_deliver_report(call_id=call.call_id, turn=turn, args=args)
        return (
            self._error_envelope(
                call_id=call.call_id,
                turn=turn,
                code="INVALID_ARGS",
                message=f"未知工具名: {call.name!r}",
            ),
            False,
        )


class FreeAgentContextBuilder:
    """按 [S][P][I][N][F][O][R] 分层确定性重建消息列表（杜绝孤立 tool 消息 400）。"""

    def __init__(self, state: _RunContextState) -> None:
        self._state = state

    def _build_system_prompt(self) -> str:
        policy_line = self._state.policy.summarize_for_prompt()
        return (
            "你是 Jinni 自主授权安全与 Web/API 诊断主脑。"
            "你完全主导探测顺序、线索深挖、载荷校验与最终交付。\n"
            f"{policy_line}\n"
            "核心规则：\n"
            "1. 每轮只能通过工具推进，最多并行 4 个调用；"
            "deliver_report 必须单独调用且只能基于 record_finding 核验通过的发现。\n"
            "2. 未知路径探测优先使用 batch_probe（支持 common_dirs_and_leaks / api_common 字典），"
            "重点关注 301/302 目录跳转（如 /.git -> /.git/）及与软404基线不同的响应。\n"
            "3. 发现登录/提交表单可直接用 http_request(method='POST', body={'kind':'form', ...}) "
            "提交；若返回 session_cookie_captured=true，后续请求受保护页面（如 redirect.location）"
            "传 auth_profile='session' 即可自动携带网关捕获的 Cookie。\n"
            "4. 需要构造/检验字符黑名单或编解码时使用 local_transform；"
            "大正文用 read_artifact 精读。\n"
            "5. 将关键结论与排除面写入 update_notes 避免上下文压缩遗忘；"
            "卡住缺凭据或写审批时如实交付 BLOCKED_NEEDS_INPUT。\n"
            "6. 遇到登录/注册/搜索表单优先用 submit_form（自动解析字段与隐藏项、自动带会话）；"
            "出现 SQL/条件分支语义（302 vs 200、正文二态、响应耗时二态）时，"
            "先用 http_request 发 1=1 / 1=2 标定 oracle，再用 blind_extract 二分抽取，"
            "不要逐字节手工发包。\n"
            "7. 题面给出长度上限或字符黑名单时，先用 payload_lint 本地判死再发包，"
            "不要发送明知会被过滤器拦下的载荷。"
        )

    def _build_pinned_line(self, turn: int) -> str:
        prof = self._state.policy.profile
        base_desc = (
            f"status={self._state.baseline.status}, fp={self._state.baseline.fingerprint.fp}"
            if self._state.baseline
            else "none"
        )
        prins = [p.principal for p in self._state.principals.principals]
        phase = _budget_phase(turn, prof.max_turns, prof.delivery_reserved_turns)
        hint_part = f" | 重点={self._state.focus_hint}" if self._state.focus_hint else ""
        return (
            f"[目标] {self._state.scheme}://{self._state.target_host} | "
            f"principals={prins or ['anon_only']} | 基线=({base_desc}) | "
            f"预算=turn {turn}/{prof.max_turns}, "
            f"req {self._state.requests_used}/{prof.max_requests}, "
            f"phase={phase}{hint_part}"
        )

    def _build_observation_index(self) -> str:
        lines: list[str] = []
        base_paths: list[str] = []
        for eid in self._state.exchange_order:
            ex = self._state.exchanges[eid]
            if ex.is_baseline:
                if len(base_paths) < 12:
                    base_paths.append(ex.path)
                continue
            fp_str = ex.fingerprint.fp if ex.fingerprint else "-"
            loc_str = f" -> {ex.location}" if ex.location else ""
            err_str = f" ERR:{ex.error_class}" if ex.error_class else ""
            lines.append(
                f"{ex.evidence_id} {ex.method} {ex.path} [{ex.auth_profile}] -> "
                f"{ex.status}{loc_str} {ex.byte_size}B {fp_str}{err_str}"
            )
        if self._state.baseline_equivalent_count > 0:
            lines.append(
                f"[折叠] {self._state.baseline_equivalent_count} 条与基线等价: "
                + " ".join(base_paths)
            )
        if not lines:
            return "(暂无网络观测记录)"
        return "\n".join(lines[-80:])

    def build_messages(
        self,
        *,
        turn: int,
        keep_recent: int = 4,
        text_mode: bool = False,
        extra_nudge: str = "",
    ) -> tuple[dict[str, Any], ...]:
        msgs: list[dict[str, Any]] = [{"role": "system", "content": self._build_system_prompt()}]
        state_sections = [
            self._build_pinned_line(turn),
            "### [I] 观测索引\n" + self._build_observation_index(),
            "### [N] Working Notes\n" + json.dumps(self._state.notes, ensure_ascii=False),
        ]
        if self._state.finding_order:
            f_lines = [
                f"- {fid}: [{self._state.findings[fid].verification['status']}] "
                f"{self._state.findings[fid].title}"
                for fid in self._state.finding_order
            ]
            state_sections.append("### [F] 已登记发现\n" + "\n".join(f_lines))

        split_idx = max(0, len(self._state.turns) - max(1, keep_recent))
        older = self._state.turns[:split_idx]
        recent = self._state.turns[split_idx:]
        if older:
            state_sections.append(
                "### [O] 早期轮次存根\n" + "\n".join(t.stub_summary for t in older[-24:])
            )
        if extra_nudge:
            state_sections.append(f"### [状态提示]\n{extra_nudge}")

        msgs.append({"role": "user", "content": "\n\n".join(state_sections)})

        for trec in recent:
            if not text_mode and trec.calls:
                msgs.append(
                    {
                        "role": "assistant",
                        "content": trec.assistant_content or "",
                        "tool_calls": [
                            {
                                "id": c.call_id,
                                "type": "function",
                                "function": {
                                    "name": c.name,
                                    "arguments": json.dumps(c.arguments or {}, ensure_ascii=False),
                                },
                            }
                            for c in trec.calls
                        ],
                    }
                )
                for call_id, res_json in trec.results:
                    msgs.append({"role": "tool", "tool_call_id": call_id, "content": res_json})
            else:
                call_desc = json.dumps(
                    {
                        "tool_calls": [
                            {"name": c.name, "arguments": c.arguments or {}} for c in trec.calls
                        ]
                    },
                    ensure_ascii=False,
                )
                msgs.append({"role": "assistant", "content": call_desc})
                joined_res = "\n".join(f"[{cid}] {rjson}" for cid, rjson in trec.results)
                msgs.append({"role": "user", "content": f"工具返回结果：\n{joined_res}"})

        if text_mode:
            json_fmt = '{"tool_calls":[{"name":"...","arguments":{...}}]}'
            msgs.append({"role": "user", "content": f"请严格输出单个 JSON 对象：{json_fmt}"})
        return tuple(msgs)


def _parse_provider_response(resp: Any, *, turn: int) -> tuple[str, list[_ToolCallSpec], str]:
    """返回 (assistant_text, calls, mode_status: ok|text_only|invalid_json)。"""
    raw_tc = getattr(resp, "tool_calls", ()) or ()
    text = str(getattr(resp, "content", "") or "").strip()
    if raw_tc:
        parsed_calls: list[_ToolCallSpec] = []
        for idx, tc in enumerate(raw_tc):
            if not isinstance(tc, dict):
                continue
            cid = str(tc.get("id") or f"call_t{turn}_{idx}")
            fn_val = tc.get("function")
            fn: dict[str, Any] = fn_val if isinstance(fn_val, dict) else tc
            name = str(fn.get("name") or "").strip()
            raw_args = fn.get("arguments")
            if isinstance(raw_args, dict):
                parsed_calls.append(_ToolCallSpec(call_id=cid, name=name, arguments=raw_args))
            elif isinstance(raw_args, str):
                try:
                    loaded = json.loads(raw_args) if raw_args.strip() else {}
                    if not isinstance(loaded, dict):
                        raise ValueError("arguments must be a JSON object")
                    parsed_calls.append(_ToolCallSpec(call_id=cid, name=name, arguments=loaded))
                except (ValueError, TypeError) as exc:
                    parsed_calls.append(
                        _ToolCallSpec(call_id=cid, name=name, parse_error=str(exc))
                    )
            else:
                parsed_calls.append(
                    _ToolCallSpec(call_id=cid, name=name, parse_error="arguments missing")
                )
        if parsed_calls:
            return text, parsed_calls, "ok"

    if not text:
        return "", [], "empty"

    try:
        obj = _extract_json_block(text)
    except (ValueError, TypeError):
        return text, [], "text_only"

    if isinstance(obj, dict):
        if isinstance(obj.get("tool_calls"), list) and obj["tool_calls"]:
            fb_calls: list[_ToolCallSpec] = []
            for idx, item in enumerate(obj["tool_calls"]):
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                args = item.get("arguments")
                cid = f"call_t{turn}_{idx}"
                if isinstance(args, dict):
                    fb_calls.append(_ToolCallSpec(call_id=cid, name=name, arguments=args))
                else:
                    fb_calls.append(
                        _ToolCallSpec(
                            call_id=cid, name=name, parse_error="arguments must be object"
                        )
                    )
            if fb_calls:
                return "", fb_calls, "ok"
        if isinstance(obj.get("name"), str) and isinstance(obj.get("arguments"), dict):
            return (
                "",
                [
                    _ToolCallSpec(
                        call_id=f"call_t{turn}_0",
                        name=obj["name"].strip(),
                        arguments=obj["arguments"],
                    )
                ],
                "ok",
            )
    return text, [], "text_only"


def run_free_agent(
    db_path: Path | str,
    *,
    cas_dir: Path | str,
    task_id: str,
    target_host: str,
    scope: ScopeConfig,
    principals: PrincipalsConfig,
    egress: EgressPort | None,
    runtime_config: RuntimeConfig | None = None,
    provider_override: Any = None,
    policy_profile: str = "sandbox_full",
    scheme: str = "https",
    focus_hint: str = "",
    canaries: Sequence[str] = (),
    on_progress: Callable[[str, int, str], None] | None = None,
    check_cancelled: Callable[[], None] | None = None,
    drain_hints: Callable[[], Sequence[str]] | None = None,
) -> dict[str, Any]:
    """运行模型全主导单主循环并返回账本回填的最终交付单 JSON。"""
    db = Path(db_path)
    cas = Cas(cas_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    all_canaries = tuple(dict.fromkeys(s for s in canaries if s))
    clean_focus = str(focus_hint or "").strip()[:400]
    if clean_focus:
        assert_no_credentials(clean_focus, canaries=all_canaries)

    profile = get_policy_profile(policy_profile)
    policy = PolicyEngine(profile)
    state = _RunContextState(
        run_id=f"run_{idgen.new_id('art').split('_', 1)[1]}",
        task_id=task_id,
        target_host=target_host,
        scheme=scheme if scheme in ("https", "http") else "https",
        focus_hint=clean_focus,
        scope=scope,
        principals=principals,
        policy=policy,
    )
    toolbox = FreeAgentToolbox(
        db,
        cas,
        state=state,
        egress=egress,
        canaries=all_canaries,
        check_cancelled=check_cancelled,
    )
    ctx_builder = FreeAgentContextBuilder(state)
    toolbox.establish_baseline()

    model_name = (
        runtime_config.llm.worker.model
        if runtime_config is not None and runtime_config.llm.worker.model
        else "jinni-free-strategist"
    )
    base_url = runtime_config.llm.worker.base_url if runtime_config is not None else ""

    def _call_llm(req: ProviderRequest) -> Any:
        if provider_override is not None:
            return provider_override.call(req)
        if (
            runtime_config is None
            or runtime_config.llm.mode != "openai_compatible"
            or not runtime_config.llm.worker.api_key
        ):
            raise LLMRouterError("LLM 未配置在线模型 Key（请检查 jinni.toml 或环境变量）")
        wcfg = runtime_config.llm.worker
        with OpenAICompatibleProvider(
            base_url=wcfg.base_url,
            api_key=wcfg.api_key,
            timeout_s=60.0,
        ) as prov:
            return prov.call(req)

    def _record_llm_usage(resp: Any, *, ok: bool) -> None:
        state.llm_calls += 1
        p_t = int(getattr(resp, "prompt_tokens", 0) or 0)
        c_t = int(getattr(resp, "completion_tokens", 0) or 0)
        state.prompt_tokens += p_t
        state.completion_tokens += c_t
        with contextlib.suppress(BudgetNotFound, sqlite3.Error), Writer(db) as writer:
            charge_obj = BudgetCharge(
                d_prompt_tokens=p_t,
                d_completion_tokens=c_t,
                d_steps=1,
                reason="OK" if ok else "FAILED",
            )
            writer.run(
                lambda conn: budget.charge(
                    conn,
                    task_id,
                    [(BudgetLevel.TASK, task_id)],
                    charge_obj,
                    intent_id=None,
                    ts=clock.now_ms(),
                    allow_overshoot_record=True,
                ),
                name="free_llm_budget",
            )

    def _finalize(
        *,
        outcome: str,
        outcome_source: str,
        summary: str,
        blocker: dict[str, Any] | None,
        turns_used: int,
    ) -> dict[str, Any]:
        verified = [
            state.findings[fid]
            for fid in state.finding_order
            if state.findings[fid].verification["status"] == "verified"
        ]
        leads = [
            {
                "finding_id": state.findings[fid].finding_id,
                "title": state.findings[fid].title,
                "claim": state.findings[fid].claim,
                "verification": state.findings[fid].verification,
            }
            for fid in state.finding_order
            if state.findings[fid].verification["status"] != "verified"
        ]
        final_outcome = outcome
        if verified and outcome != "ISSUES_FOUND":
            final_outcome = "ISSUES_FOUND"
        report = toolbox.build_final_report(
            outcome=final_outcome,
            outcome_source=outcome_source,
            summary=summary,
            verified_findings=verified,
            unverified_leads=leads,
            blocker=blocker,
            not_tested=[],
            next_actions=[],
            turns_used=turns_used,
        )
        assert_no_credentials(json.dumps(report, ensure_ascii=False), canaries=all_canaries)
        with Writer(db) as writer:
            writer.run(
                lambda conn: conn.execute(
                    "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                    (
                        task_id,
                        clock.now_ms(),
                        "FREE_AGENT_REPORT",
                        state.run_id,
                        json.dumps(report, ensure_ascii=False),
                    ),
                ),
                name="free_agent_report",
            )
        return report

    extra_nudge = ""
    sticky_ladder = 0
    cur_turn = 0
    try:
        for turn in range(1, profile.max_turns + 1):
            cur_turn = turn
            if check_cancelled is not None:
                check_cancelled()
            phase = _budget_phase(turn, profile.max_turns, profile.delivery_reserved_turns)
            must_deliver = phase == "must_deliver"
            if on_progress is not None:
                pct = 10 + int((turn / profile.max_turns) * 85)
                on_progress(
                    "free_agent",
                    pct,
                    f"自主诊断第 {turn}/{profile.max_turns} 轮 ({phase})",
                )

            if phase == "warn_50":
                extra_nudge = (
                    extra_nudge + " 已使用过半预算，请检查方向并收敛低价值路径。"
                ).strip()
            elif phase == "warn_80":
                extra_nudge = (
                    extra_nudge + " 预算接近上限，请尽快验证并准备 deliver_report。"
                ).strip()
            elif must_deliver:
                extra_nudge = "已进入预留交付轮次，请立即单独调用 deliver_report 提交最终结论。"

            if drain_hints is not None:
                user_hints = [str(h).strip() for h in drain_hints() if str(h).strip()]
                if user_hints:
                    assert_no_credentials(" ".join(user_hints), canaries=all_canaries)
                    hint_msg = "【用户实时追加提示】" + "；".join(user_hints)
                    extra_nudge = f"{extra_nudge} {hint_msg}".strip()

            tools_schema = toolbox.render_tool_schemas(must_deliver=must_deliver)
            ladder = sticky_ladder
            keep_recent = 2 if ladder >= 2 else 4
            text_mode = ladder >= 3

            assistant_text = ""
            calls: list[_ToolCallSpec] = []
            mode_status = "empty"
            last_err_label = ""
            exhausted_model = False

            for attempt in range(4):
                msgs = ctx_builder.build_messages(
                    turn=turn,
                    keep_recent=keep_recent,
                    text_mode=text_mode,
                    extra_nudge=extra_nudge,
                )
                self_text = json.dumps([m for m in msgs], ensure_ascii=False)
                assert_no_credentials(self_text, canaries=all_canaries)

                cur_extra = _default_extra_body(model_name, base_url)
                if ladder >= 1:
                    cur_extra["reasoning_effort"] = "none"
                req = ProviderRequest(
                    model=model_name,
                    tier="WORKER",
                    messages=msgs,
                    tools=() if text_mode else tools_schema,
                    temperature=0.2,
                    max_tokens=2400,
                    extra_body=cur_extra,
                )
                try:
                    resp = _call_llm(req)
                    _record_llm_usage(resp, ok=True)
                except LLMOutputTruncated:
                    state.llm_retries += 1
                    ladder = min(4, ladder + 1)
                    sticky_ladder = max(sticky_ladder, ladder)
                    keep_recent = 2 if ladder >= 2 else 4
                    text_mode = ladder >= 3
                    last_err_label = "LLMOutputTruncated"
                    if ladder >= 4:
                        exhausted_model = True
                        break
                    continue
                except (LLMRouterError, LLMTransientError, OSError) as exc:
                    last_err_label = f"{type(exc).__name__}:{str(exc)[:120]}"
                    if cur_extra and attempt == 0:
                        state.llm_retries += 1
                        try:
                            no_extra_req = ProviderRequest(
                                model=model_name,
                                tier="WORKER",
                                messages=msgs,
                                tools=() if text_mode else tools_schema,
                                temperature=0.2,
                                max_tokens=2400,
                            )
                            resp = _call_llm(no_extra_req)
                            _record_llm_usage(resp, ok=True)
                        except LLMOutputTruncated:
                            state.llm_retries += 1
                            ladder = min(4, ladder + 1)
                            continue
                        except (LLMRouterError, LLMTransientError, OSError):
                            exhausted_model = True
                            break
                    else:
                        exhausted_model = True
                        break

                assistant_text, calls, mode_status = _parse_provider_response(resp, turn=turn)
                if assistant_text:
                    assert_no_credentials(assistant_text, canaries=all_canaries)
                if mode_status == "ok":
                    break
                if mode_status == "empty":
                    state.llm_retries += 1
                    ladder = min(4, ladder + 1)
                    sticky_ladder = max(sticky_ladder, ladder)
                    keep_recent = 2 if ladder >= 2 else 4
                    text_mode = ladder >= 3
                    last_err_label = "EmptyModelResponse"
                    if ladder >= 4:
                        exhausted_model = True
                        break
                    continue
                # text_only：不再当有效推进，注入提示一次重试；仍纯文本则计停滞
                if attempt == 0:
                    state.llm_retries += 1
                    extra_nudge = "本循环只能通过工具调用推进；若需结束请调用 deliver_report。"
                    continue
                break

            if exhausted_model:
                return _finalize(
                    outcome="BLOCKED_NEEDS_INPUT",
                    outcome_source="harness_forced",
                    summary=(
                        f"模型在第 {turn} 轮耗尽重试仍无法稳定产出结构化工具调用"
                        f"（{last_err_label}）。"
                    ),
                    blocker={
                        "code": "MODEL_OUTPUT_EXHAUSTED",
                        "detail": last_err_label or "LLM output truncated or unavailable",
                        "evidence_ids": [],
                        "needed_input": "请检查模型参数或切换非推理/更高上下文容量模型后重跑。",
                    },
                    turns_used=turn,
                )

            if not calls:
                state.stall_turns += 1
                state.turns.append(
                    _TurnRecord(
                        turn=turn,
                        assistant_content=assistant_text[:300],
                        calls=(),
                        results=(),
                        stub_summary=f"T{turn}: TEXT_ONLY_NO_TOOL",
                    )
                )
                extra_nudge = "必须通过工具调用推进；连续纯文本输出将触发停滞强制交付。"
                if state.stall_turns >= _MAX_STALL_TURNS:
                    return _finalize(
                        outcome="BLOCKED_NEEDS_INPUT",
                        outcome_source="harness_forced",
                        summary="连续多轮无工具调用与新信号，运行框架已强制收尾交付。",
                        blocker={
                            "code": "STALLED",
                            "detail": f"stall_turns={state.stall_turns}",
                            "evidence_ids": [],
                            "needed_input": "请补充提示重点或更换模型继续诊断。",
                        },
                        turns_used=turn,
                    )
                continue

            # 规则校验：并行上限 4；deliver_report 必须独占调用
            has_deliver = any(c.name == "deliver_report" for c in calls)
            multi_with_deliver = has_deliver and len(calls) > 1
            results_pairs: list[tuple[str, str]] = []
            turn_had_novelty = False
            stubs: list[str] = []

            for idx, c in enumerate(calls):
                if idx >= _MAX_PARALLEL_CALLS:
                    res_env = toolbox._error_envelope(
                        call_id=c.call_id,
                        turn=turn,
                        code="PARALLEL_CAP",
                        message=f"单轮并行调用上限为 {_MAX_PARALLEL_CALLS}",
                    )
                    results_pairs.append((c.call_id, json.dumps(res_env, ensure_ascii=False)))
                    continue
                if multi_with_deliver and c.name == "deliver_report":
                    res_env = toolbox._error_envelope(
                        call_id=c.call_id,
                        turn=turn,
                        code="INVALID_ARGS",
                        message="deliver_report 必须单独调用，不能与其他工具同轮混调",
                    )
                    results_pairs.append((c.call_id, json.dumps(res_env, ensure_ascii=False)))
                    continue

                res_env, is_novel = toolbox.dispatch(call=c, turn=turn)
                if is_novel:
                    turn_had_novelty = True
                stubs.append(f"{c.name}({'ok' if res_env['ok'] else 'err'})")
                results_pairs.append((c.call_id, json.dumps(res_env, ensure_ascii=False)))

            if turn_had_novelty:
                state.stall_turns = 0
            else:
                state.stall_turns += 1

            state.turns.append(
                _TurnRecord(
                    turn=turn,
                    assistant_content=assistant_text[:300],
                    calls=tuple(calls),
                    results=tuple(results_pairs),
                    stub_summary=f"T{turn}: {', '.join(stubs[:4])}",
                )
            )

            if state.delivered_report is not None:
                assert_no_credentials(
                    json.dumps(state.delivered_report, ensure_ascii=False),
                    canaries=all_canaries,
                )
                with Writer(db) as writer:
                    writer.run(
                        lambda conn: conn.execute(
                            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                            (
                                task_id,
                                clock.now_ms(),
                                "FREE_AGENT_REPORT",
                                state.run_id,
                                json.dumps(state.delivered_report, ensure_ascii=False),
                            ),
                        ),
                        name="free_agent_report",
                    )
                return state.delivered_report

            if state.stall_turns >= _MAX_STALL_TURNS:
                return _finalize(
                    outcome="BLOCKED_NEEDS_INPUT",
                    outcome_source="harness_forced",
                    summary=(
                        f"连续 {state.stall_turns} 轮未产生新信号或有效更新，框架强制收敛交付。"
                    ),
                    blocker={
                        "code": "STALLED",
                        "detail": f"连续 {state.stall_turns} 轮无新增指纹、笔记或发现",
                        "evidence_ids": state.exchange_order[-3:],
                        "needed_input": "请补充更多路径线索、字典或账号凭据后复测。",
                    },
                    turns_used=turn,
                )
            if state.stall_turns == 3:
                extra_nudge = "连续 3 轮无新增有效信号，请更换路径、使用 batch_probe 或直接交付。"
            else:
                extra_nudge = ""
    except BaseException as exc:
        if (
            type(exc).__name__ == "JobCancelledError"
            and (state.exchanges or state.findings)
            and state.delivered_report is None
        ):
            with contextlib.suppress(Exception):
                _finalize(
                    outcome="BLOCKED_NEEDS_INPUT",
                    outcome_source="user_stopped",
                    summary="用户主动停止任务，已保留当前采集证据与发现",
                    blocker={
                        "code": "USER_STOPPED",
                        "detail": "用户在运行中停止并保留证据",
                        "evidence_ids": state.exchange_order[-5:],
                        "needed_input": "可基于已保留证据继续分析或重启任务",
                    },
                    turns_used=max(1, cur_turn),
                )
        raise

    # 用完所有轮次仍未主动交付 -> Harness 兜底收敛
    has_verified = any(
        state.findings[fid].verification["status"] == "verified"
        for fid in state.finding_order
    )
    return _finalize(
        outcome=("ISSUES_FOUND" if has_verified else "NO_ISSUES_EXHAUSTED"),
        outcome_source="harness_forced",
        summary=(
            "已达最大轮次由运行框架整理已核验发现并自动交付。"
            if has_verified
            else "已达最大轮次预算且未发现已证实异常，框架强制收尾交付。"
        ),
        blocker=None,
        turns_used=profile.max_turns,
    )
