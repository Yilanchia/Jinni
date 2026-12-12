"""M2-12: LLMRouter 三级成本路由、可插拔 Provider、退避重试与预算降级（§3.7 / §4.2）。

三级成本路由：
1. 确定性 0 Token：由调用方确定性代码与空 GraphDelta 短路实现（不调用本模块）。
2. 轻量模型槽位（`EXTRACTOR`）：L3 无工具权限污点提取（`tools=[]`）。
3. 主模型槽位（`WORKER` / `SUPERVISOR`）：L4 受限结构化推理。

可靠性与成本不变量：
- 429 / 5xx / 网络超时：抖动指数退避重试，每次尝试计入预算。
- 拒答 / 输出截断（`finish_reason="length"`）/ Schema 校验失败：最多自动重试 1 次（计入预算），
  仍失败则抛出 `LLMDegradedToHuman`（携带证据引用供调用方转 `NEEDS_HUMAN_INPUT`）。
- 任一层预算触顶立即抛出 `LLMBudgetExhausted`（供调用方转 `BUDGET_EXHAUSTED`），绝不死循环。
- 严格禁止引入 LangChain；真实云端/本地 API 通过轻量 `httpx` 调用 OpenAI 兼容接口。
"""

from __future__ import annotations

import json
import random
import sqlite3
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar, runtime_checkable

from jinni.common.clock import Clock
from jinni.common.errors import NotConfigured
from jinni.common.logging import get_logger
from jinni.contracts.ledger import BudgetCharge
from jinni.contracts.llm import (
    LLMBudgetExhausted,
    LLMDegradedToHuman,
    LLMResponse,
    LLMRouter,
    LLMRouterError,
    LLMTransientError,
    ModelTier,
    StructuredLLMRouter,
)
from jinni.ledger import budget
from jinni.ledger.errors import BudgetExceeded
from jinni.ledger.writer import Writer

_log = get_logger("llm.router")

T = TypeVar("T")

__all__ = [
    "FakeLLMProvider",
    "LLMBudgetExhausted",
    "LLMBudgetPrechecker",
    "LLMBudgetRecorder",
    "LLMDegradedToHuman",
    "LLMOutputTruncated",
    "LLMProvider",
    "LLMResponse",
    "LLMRouter",
    "LLMRouterError",
    "LLMTransientError",
    "ModelTier",
    "NullRouter",
    "OpenAICompatibleProvider",
    "ProviderRequest",
    "RouterConfig",
    "StructuredLLMRouter",
    "TieredLLMRouter",
    "make_llm_budget_recorder",
]


class LLMOutputTruncated(LLMRouterError):
    """The completion limit was reached before any visible content."""


@dataclass(frozen=True)
class ProviderRequest:
    """发往底层 LLMProvider 的规范化请求对象。"""

    model: str
    tier: ModelTier
    messages: tuple[dict[str, Any], ...]
    tools: tuple[dict[str, Any], ...] | None = None
    response_schema: dict[str, Any] | None = None
    temperature: float = 0.0
    max_tokens: int | None = None
    extra_body: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class LLMProvider(Protocol):
    """可插拔模型提供商接口。"""

    def call(self, req: ProviderRequest) -> LLMResponse: ...


class NullRouter:
    """M1 离线占位路由：任何调用均抛出 NotConfigured，确保 M1 零 LLM 调用。"""

    def complete(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        raise NotConfigured("LLMRouter is not configured in M1 offline mode")


@dataclass(frozen=True)
class RouterConfig:
    """三级模型路由与退避配置。"""

    extractor_model: str = "jinni-light-extractor"
    worker_model: str = "jinni-main-worker"
    supervisor_model: str = "jinni-main-supervisor"
    max_quality_retries: int = 1
    max_transient_retries: int = 3
    base_backoff_ms: int = 200
    max_backoff_ms: int = 5_000
    jitter_ratio: float = 0.25

    def model_for(self, tier: ModelTier) -> str:
        if tier == "EXTRACTOR":
            return self.extractor_model
        if tier == "WORKER":
            return self.worker_model
        return self.supervisor_model


LLMBudgetRecorder = Callable[[ModelTier, BudgetCharge], None]
LLMBudgetPrechecker = Callable[[ModelTier, BudgetCharge], None]


class _LedgerLLMBudgetRecorder:
    """支持前置预检与回执超额实扣（allow_overshoot_record=True）的 LLM 预算记录器。"""

    def __init__(
        self,
        writer: Writer,
        clock: Clock,
        task_id: str,
        *,
        hypothesis_id: str | None = None,
        worker_run_id: str | None = None,
        intent_id: str | None = None,
    ) -> None:
        self._writer = writer
        self._clock = clock
        self._task_id = task_id
        self._hypothesis_id = hypothesis_id
        self._worker_run_id = worker_run_id
        self._intent_id = intent_id

    def precheck(self, _tier: ModelTier, charge: BudgetCharge) -> None:
        """发包前预检：任一层已耗尽或余额不足则置位 exhausted=1 并抛 BudgetExceeded。"""

        def _cmd(conn: sqlite3.Connection) -> budget.ChargeOutcome:
            owners = budget.resolve_owners(
                conn,
                self._task_id,
                hypothesis_id=self._hypothesis_id,
                worker_run_id=self._worker_run_id,
            )
            if not owners:
                return budget.ChargeOutcome(ok=True)
            return budget.check_and_mark_exhausted(conn, self._task_id, owners, charge)

        outcome = self._writer.run(_cmd, name="llm.router.budget_precheck")
        outcome.raise_if_exceeded()

    def __call__(self, _tier: ModelTier, charge: BudgetCharge) -> None:
        ts = self._clock.now_ms()

        def _cmd(conn: sqlite3.Connection) -> budget.ChargeOutcome:
            owners = budget.resolve_owners(
                conn,
                self._task_id,
                hypothesis_id=self._hypothesis_id,
                worker_run_id=self._worker_run_id,
            )
            if not owners:
                return budget.ChargeOutcome(ok=True)
            return budget.charge(
                conn,
                self._task_id,
                owners,
                charge,
                intent_id=self._intent_id,
                ts=ts,
                allow_overshoot_record=True,
            )

        outcome = self._writer.run(_cmd, name="llm.router.budget_charge")
        outcome.raise_if_exceeded()


def make_llm_budget_recorder(
    writer: Writer,
    clock: Clock,
    task_id: str,
    *,
    hypothesis_id: str | None = None,
    worker_run_id: str | None = None,
    intent_id: str | None = None,
) -> LLMBudgetRecorder:
    """构造将每次 LLM 调用（含重试/截断/失败）记入 SQLite 三级预算的回调。"""
    return _LedgerLLMBudgetRecorder(
        writer,
        clock,
        task_id,
        hypothesis_id=hypothesis_id,
        worker_run_id=worker_run_id,
        intent_id=intent_id,
    )


class FakeLLMProvider:
    """测试用确定性脚本化 Provider：支持预置响应/异常队列或动态处理函数。"""

    def __init__(
        self,
        script: Sequence[LLMResponse | BaseException]
        | Callable[[ProviderRequest], LLMResponse] = (),
    ) -> None:
        self._handler: Callable[[ProviderRequest], LLMResponse] | None = (
            script if callable(script) else None
        )
        self._queue: list[LLMResponse | BaseException] = (
            [] if callable(script) else list(script)
        )
        self.calls: list[ProviderRequest] = []

    def call(self, req: ProviderRequest) -> LLMResponse:
        self.calls.append(req)
        if self._handler is not None:
            return self._handler(req)
        if not self._queue:
            raise LLMRouterError("FakeLLMProvider script exhausted")
        item = self._queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class OpenAICompatibleProvider:
    """基于 httpx 的轻量 OpenAI 兼容 Chat Completions Provider（无 LangChain）。"""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        timeout_s: float = 30.0,
        transport: Any = None,
    ) -> None:
        import httpx

        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._client = httpx.Client(
            base_url=self._base_url,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> OpenAICompatibleProvider:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def call(self, req: ProviderRequest) -> LLMResponse:
        import httpx

        payload: dict[str, Any] = {
            "model": req.model,
            "messages": list(req.messages),
            "temperature": req.temperature,
        }
        if req.max_tokens is not None:
            payload["max_tokens"] = req.max_tokens
        if req.tools is not None and len(req.tools) > 0:
            payload["tools"] = list(req.tools)
        if req.response_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "jinni_structured_output",
                    "strict": True,
                    "schema": req.response_schema,
                },
            }
        if req.extra_body:
            payload.update(req.extra_body)

        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            resp = self._client.post(
                "/chat/completions",
                json=payload,
                headers=headers,
                timeout=self._timeout_s,
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise LLMTransientError(f"transport error: {type(exc).__name__}") from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise LLMTransientError(
                f"upstream HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        if resp.status_code != 200:
            raise LLMRouterError(f"provider HTTP {resp.status_code}: {resp.text[:200]}")

        try:
            data = resp.json()
            choice = data["choices"][0]
            msg = choice["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMRouterError(f"malformed OpenAI-compatible response: {exc}") from exc

        if choice.get("finish_reason") == "length" and not str(msg.get("content") or "").strip():
            raise LLMOutputTruncated("completion limit reached without content")

        usage = data.get("usage") or {}
        raw_tc = msg.get("tool_calls") or []
        tool_calls = tuple(tc for tc in raw_tc if isinstance(tc, dict))
        return LLMResponse(
            content=str(msg.get("content") or ""),
            prompt_tokens=max(0, int(usage.get("prompt_tokens") or 0)),
            completion_tokens=max(0, int(usage.get("completion_tokens") or 0)),
            model=str(data.get("model") or req.model),
            finish_reason=str(choice.get("finish_reason") or "stop"),
            refusal=str(msg["refusal"]) if msg.get("refusal") is not None else None,
            tool_calls=tool_calls,
        )


def _validate_basic_schema(content: str, schema: dict[str, Any] | None) -> Any:
    """基础 JSON 解析与必填字段/类型校验。"""
    parsed = json.loads(content)
    if schema is None:
        return parsed
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(parsed, dict):
            raise ValueError("expected JSON object")
        for req_key in schema.get("required", ()):
            if req_key not in parsed:
                raise ValueError(f"missing required key: {req_key!r}")
        if schema.get("additionalProperties") is False and isinstance(
            schema.get("properties"), Mapping
        ):
            allowed = set(schema["properties"].keys())
            extra = set(parsed.keys()) - allowed
            if extra:
                raise ValueError(f"unexpected keys: {sorted(extra)}")
    elif expected_type == "array" and not isinstance(parsed, list):
        raise ValueError("expected JSON array")
    return parsed


class TieredLLMRouter:
    """M2-12 三级成本路由器：429/5xx 抖动退避 + 拒答/截断/Schema 最多重试 1 次 + 预算守卫。"""

    def __init__(
        self,
        provider: LLMProvider | Mapping[ModelTier, LLMProvider],
        *,
        config: RouterConfig | None = None,
        budget_recorder: LLMBudgetRecorder | None = None,
        budget_prechecker: LLMBudgetPrechecker | None = None,
        rng: random.Random | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._cfg = config or RouterConfig()
        if isinstance(provider, Mapping):
            self._providers: dict[ModelTier, LLMProvider] = dict(provider)
        else:
            self._providers = {
                "EXTRACTOR": provider,
                "WORKER": provider,
                "SUPERVISOR": provider,
            }
        self._budget_recorder = budget_recorder
        self._budget_prechecker = budget_prechecker or (
            budget_recorder.precheck
            if isinstance(budget_recorder, _LedgerLLMBudgetRecorder)
            else None
        )
        self._rng = rng or random.Random(20261205)
        self._sleep: Callable[[float], None] = sleep or time.sleep
        self.total_calls = 0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0

    def _provider_for(self, tier: ModelTier) -> LLMProvider:
        prov = self._providers.get(tier)
        if prov is None:
            raise NotConfigured(f"no LLMProvider configured for tier {tier!r}")
        return prov

    def _precheck(self, tier: ModelTier) -> None:
        if self._budget_prechecker is None:
            return
        try:
            self._budget_prechecker(tier, BudgetCharge(d_steps=1, reason="OK"))
        except BudgetExceeded as exc:
            raise LLMBudgetExhausted(str(exc)) from exc

    def _charge(self, tier: ModelTier, charge: BudgetCharge) -> None:
        if self._budget_recorder is None:
            return
        try:
            self._budget_recorder(tier, charge)
        except BudgetExceeded as exc:
            raise LLMBudgetExhausted(str(exc)) from exc

    def _compute_backoff_s(self, transient_attempt: int) -> float:
        base_ms = min(
            self._cfg.base_backoff_ms * (2 ** max(0, transient_attempt - 1)),
            self._cfg.max_backoff_ms,
        )
        if self._cfg.jitter_ratio > 0:
            delta = base_ms * self._cfg.jitter_ratio
            jittered_ms = max(0.0, base_ms + self._rng.uniform(-delta, delta))
        else:
            jittered_ms = float(base_ms)
        return jittered_ms / 1000.0

    def _call_with_transient_backoff(self, req: ProviderRequest) -> LLMResponse:
        prov = self._provider_for(req.tier)
        max_attempts = 1 + max(0, self._cfg.max_transient_retries)
        last_exc: LLMTransientError | None = None

        for t_attempt in range(1, max_attempts + 1):
            # 每次发起外部调用前强制预检预算，预算耗尽时零网络请求直接终止
            self._precheck(req.tier)
            self.total_calls += 1
            try:
                resp = prov.call(req)
                self.total_prompt_tokens += resp.prompt_tokens
                self.total_completion_tokens += resp.completion_tokens
                return resp
            except LLMTransientError as exc:
                last_exc = exc
                will_retry = t_attempt < max_attempts
                self._charge(
                    req.tier,
                    BudgetCharge(
                        d_steps=1,
                        reason="RETRY" if will_retry else "FAILED",
                    ),
                )
                if not will_retry:
                    break
                delay_s = self._compute_backoff_s(t_attempt)
                _log.warning(
                    "LLM transient error tier=%s status=%s attempt=%d/%d backoff=%.3fs",
                    req.tier,
                    exc.status_code,
                    t_attempt,
                    max_attempts,
                    delay_s,
                )
                if delay_s > 0:
                    self._sleep(delay_s)

        assert last_exc is not None
        raise LLMDegradedToHuman(
            "TRANSIENT_EXHAUSTED",
            attempts=max_attempts,
            last_error=str(last_exc),
        ) from last_exc

    def complete(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        _, resp = self.complete_structured(
            tier,
            messages,
            validator=(
                (lambda raw: _validate_basic_schema(raw, response_schema))
                if response_schema is not None
                else None
            ),
            tools=tools,
            response_schema=response_schema,
        )
        return resp

    def complete_structured(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        *,
        validator: Callable[[str], T] | None = None,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
        evidence_refs: Sequence[str] = (),
    ) -> tuple[T | None, LLMResponse]:
        """执行结构化推理：拒答/截断/Schema 失败最多重试 1 次，仍失败转 NEEDS_HUMAN_INPUT。"""
        # 强制安全红线：EXTRACTOR 槽位永远锁定 tools=[]
        effective_tools: tuple[dict[str, Any], ...] | None = (
            () if tier == "EXTRACTOR" else (tuple(tools) if tools is not None else None)
        )
        model = self._cfg.model_for(tier)
        max_q_attempts = 1 + max(0, self._cfg.max_quality_retries)
        cur_messages = list(messages)
        last_reason = "UNKNOWN"
        last_error = ""

        for q_attempt in range(1, max_q_attempts + 1):
            req = ProviderRequest(
                model=model,
                tier=tier,
                messages=tuple(cur_messages),
                tools=effective_tools,
                response_schema=response_schema,
            )
            try:
                resp = self._call_with_transient_backoff(req)
            except LLMDegradedToHuman as exc:
                raise LLMDegradedToHuman(
                    exc.reason,
                    evidence_refs=tuple(evidence_refs),
                    attempts=exc.attempts,
                    last_error=exc.last_error,
                ) from exc

            # 1. 拒答检测
            if resp.refusal is not None or not resp.content.strip():
                last_reason = "REFUSAL"
                last_error = resp.refusal or "empty model response"
                self._charge(
                    tier,
                    BudgetCharge(
                        d_steps=1,
                        d_prompt_tokens=resp.prompt_tokens,
                        d_completion_tokens=resp.completion_tokens,
                        reason="RETRY" if q_attempt < max_q_attempts else "FAILED",
                    ),
                )
            # 2. 截断检测
            elif resp.finish_reason == "length":
                last_reason = "TRUNCATED"
                last_error = "model output truncated (finish_reason=length)"
                self._charge(
                    tier,
                    BudgetCharge(
                        d_steps=1,
                        d_prompt_tokens=resp.prompt_tokens,
                        d_completion_tokens=resp.completion_tokens,
                        reason="TRUNCATED",
                    ),
                )
            # 3. 无权槽位若模型试图越权调用工具，直接视为非法输出拒绝
            elif tier == "EXTRACTOR" and len(resp.tool_calls) > 0:
                last_reason = "TOOL_CALL_FORBIDDEN"
                last_error = "unprivileged EXTRACTOR attempted tool_calls"
                self._charge(
                    tier,
                    BudgetCharge(
                        d_steps=1,
                        d_prompt_tokens=resp.prompt_tokens,
                        d_completion_tokens=resp.completion_tokens,
                        reason="RETRY" if q_attempt < max_q_attempts else "FAILED",
                    ),
                )
            else:
                # 4. Schema / 业务校验
                if validator is None:
                    self._charge(
                        tier,
                        BudgetCharge(
                            d_steps=1,
                            d_prompt_tokens=resp.prompt_tokens,
                            d_completion_tokens=resp.completion_tokens,
                            reason="OK" if q_attempt == 1 else "RETRY",
                        ),
                    )
                    return None, resp
                try:
                    parsed = validator(resp.content)
                except Exception as exc:
                    last_reason = "SCHEMA_VALIDATION_FAILED"
                    last_error = str(exc)
                    self._charge(
                        tier,
                        BudgetCharge(
                            d_steps=1,
                            d_prompt_tokens=resp.prompt_tokens,
                            d_completion_tokens=resp.completion_tokens,
                            reason="RETRY" if q_attempt < max_q_attempts else "FAILED",
                        ),
                    )
                else:
                    self._charge(
                        tier,
                        BudgetCharge(
                            d_steps=1,
                            d_prompt_tokens=resp.prompt_tokens,
                            d_completion_tokens=resp.completion_tokens,
                            reason="OK" if q_attempt == 1 else "RETRY",
                        ),
                    )
                    return parsed, resp

            if q_attempt < max_q_attempts:
                # 严禁将含不可信回显的 last_error 拼入 role="system"，仅传固定错误码枚举
                cur_messages = [
                    *cur_messages,
                    {
                        "role": "system",
                        "content": (
                            f"Previous output failed validation (error_code={last_reason}). "
                            "Return concise, strictly valid JSON matching the schema only."
                        ),
                    },
                ]

        raise LLMDegradedToHuman(
            last_reason,
            evidence_refs=tuple(evidence_refs),
            attempts=max_q_attempts,
            last_error=last_error,
        )
