"""LLM 路由纯协议与响应契约（§3.6c）。

将纯协议与错误/响应类型下沉至 contracts 层，彻底消除 packs/webapi/workers/
经由 jinni.llm.router 对 jinni.ledger 的传递依赖。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

from jinni.common.errors import JinniError
from jinni.contracts._base import ContractModel

ModelTier = Literal["EXTRACTOR", "WORKER", "SUPERVISOR"]
T = TypeVar("T")


class LLMRouterError(JinniError):
    """LLMRouter 通用错误。"""


class LLMTransientError(LLMRouterError):
    """429 / 5xx / 网络超时等可抖动退避重试的瞬态错误。"""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class LLMDegradedToHuman(LLMRouterError):
    """拒答、截断或 Schema 校验在重试 1 次后仍失败，降级为 NEEDS_HUMAN_INPUT。"""

    def __init__(
        self,
        reason: str,
        *,
        evidence_refs: tuple[str, ...] = (),
        attempts: int = 0,
        last_error: str = "",
    ) -> None:
        self.reason = reason
        self.evidence_refs = evidence_refs
        self.attempts = attempts
        self.last_error = last_error
        super().__init__(f"LLM degraded to NEEDS_HUMAN_INPUT ({reason}): {last_error}")


class LLMBudgetExhausted(LLMRouterError):
    """LLM 调用触发预算上限，应立即终止并转 BUDGET_EXHAUSTED。"""


class LLMResponse(ContractModel):
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    finish_reason: str = "stop"
    refusal: str | None = None
    tool_calls: tuple[dict[str, Any], ...] = ()


@runtime_checkable
class LLMRouter(Protocol):
    def complete(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse: ...


@runtime_checkable
class StructuredLLMRouter(LLMRouter, Protocol):
    def complete_structured(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
        validator: Callable[[str], T] | None = None,
        evidence_refs: Sequence[str] = (),
    ) -> tuple[T | None, LLMResponse]: ...
