"""信任标签传播、TaintedText 标注与 UnprivilegedExtractor Protocol（M1-14 / §3.7）。"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import Artifact, ExtractedFacts, SpanRef
from jinni.contracts.enums import Trust


def propagate_trust(*parent_trusts: Trust) -> Trust:
    """派生 Artifact 信任继承：取父级中更低者；无父级时保守视为 UNTRUSTED_EXTERNAL。"""
    if not parent_trusts:
        return Trust.UNTRUSTED_EXTERNAL
    if any(t == Trust.UNTRUSTED_EXTERNAL for t in parent_trusts):
        return Trust.UNTRUSTED_EXTERNAL
    return Trust.TRUSTED_LOCAL


class TaintedText(ContractModel):
    """不可信外部文本包装类型（UNTRUSTED_EXTERNAL），防止与受信文本混用。"""

    text: str
    trust: Trust = Trust.UNTRUSTED_EXTERNAL
    span: SpanRef


@runtime_checkable
class UnprivilegedExtractor(Protocol):
    """M2 无工具权限提取通道接口（M1 冻结签名）。"""

    def extract(self, artifact: Artifact, schema: dict[str, Any]) -> ExtractedFacts: ...


from jinni.materials.extractor import (  # noqa: E402
    FORBIDDEN_CONTROL_KEYS,
    ExtractionError,
    RestrictedUnprivilegedExtractor,
)

__all__ = [
    "ExtractionError",
    "FORBIDDEN_CONTROL_KEYS",
    "RestrictedUnprivilegedExtractor",
    "TaintedText",
    "UnprivilegedExtractor",
    "propagate_trust",
]
