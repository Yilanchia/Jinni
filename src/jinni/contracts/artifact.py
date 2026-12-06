"""Artifact / SpanRef / ExtractedFacts（§3.2）。"""

from __future__ import annotations

import math
import re
from typing import Literal, Self, cast

from pydantic import Field, model_validator

from jinni.common.errors import InvalidLocatorError, SpanOutOfRange
from jinni.contracts._base import ContractModel
from jinni.contracts.enums import ArtifactKind, Trust
from jinni.contracts.ids import ArtifactId, SpanArtifactId

MAX_SPAN_LINES = 400
MAX_SPAN_BYTES = 64 * 1024

SHA256_PATTERN = r"^[0-9a-f]{64}$"
_LOCATOR_SCHEME = "http_raw"
_LOCATOR_RE = re.compile(
    r"^http_raw://(?P<aid>[a-z]+_[0-9A-Z]+)#(?P<part>request|response|whole):"
    r"(?P<u1>[LB])(?P<start>\d+)-(?P<u2>[LB])(?P<end>\d+)$"
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")
_ENUM_VALUE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

_HASHABLE_KINDS = frozenset({ArtifactKind.HTTP_RAW, ArtifactKind.HAR})


class Artifact(ContractModel):
    artifact_id: ArtifactId
    kind: ArtifactKind
    trust: Trust
    sha256: str = Field(pattern=SHA256_PATTERN)  # 脱敏后内容哈希
    size_bytes: int = Field(ge=0)
    media_type: str = Field(min_length=1)
    parent_id: ArtifactId | None = None
    sanitized: bool

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        # HTTP_RAW / HAR 必须已脱敏才可入 CAS
        if self.kind in _HASHABLE_KINDS and not self.sanitized:
            raise ValueError(f"{self.kind} artifact must be sanitized before CAS")
        if self.parent_id is not None and self.parent_id == self.artifact_id:
            raise ValueError("artifact cannot be its own parent")
        return self


class SpanRef(ContractModel):
    """受限、可校验的证据指针。"""

    artifact_id: SpanArtifactId
    part: Literal["request", "response", "whole"] = "whole"
    unit: Literal["line", "byte"] = "line"
    start: int
    end: int

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        floor = 1 if self.unit == "line" else 0
        if self.start < floor:
            raise ValueError(f"start must be >= {floor} for unit={self.unit}")
        if self.end < self.start:
            raise ValueError("end must be >= start")
        limit = MAX_SPAN_LINES if self.unit == "line" else MAX_SPAN_BYTES
        if self.end - self.start > limit:
            raise SpanOutOfRange(f"span exceeds {limit} {self.unit}s")
        return self

    def to_locator(self) -> str:
        u = "L" if self.unit == "line" else "B"
        return f"{_LOCATOR_SCHEME}://{self.artifact_id}#{self.part}:{u}{self.start}-{u}{self.end}"

    @classmethod
    def parse_locator(cls, s: str) -> SpanRef:
        m = _LOCATOR_RE.match(s)
        if m is None or m["u1"] != m["u2"]:
            raise InvalidLocatorError(f"invalid locator: {s!r}")
        unit: Literal["line", "byte"] = "line" if m["u1"] == "L" else "byte"
        part = cast(Literal["request", "response", "whole"], m["part"])
        try:
            return cls(
                artifact_id=m["aid"],
                part=part,
                unit=unit,
                start=int(m["start"]),
                end=int(m["end"]),
            )
        except ValueError as exc:  # 含 pydantic ValidationError 与 SpanOutOfRange
            raise InvalidLocatorError(f"invalid locator: {s!r}: {exc}") from exc


class ExtractedFacts(ContractModel):
    """M2 污点提取通道的唯一出口类型：仅枚举/数值/布尔/SpanRef，禁止自由文本。"""

    flags: dict[str, bool] = Field(default_factory=dict)
    metrics: dict[str, float | int] = Field(default_factory=dict)
    enums: dict[str, str] = Field(default_factory=dict)
    spans: tuple[SpanRef, ...] = ()

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        for key in (*self.flags, *self.metrics, *self.enums):
            if not _IDENT_RE.match(key):
                raise ValueError(f"invalid fact key: {key!r}")
        for key, metric_val in self.metrics.items():
            if isinstance(metric_val, bool) or not math.isfinite(metric_val):
                raise ValueError(
                    f"metric {key!r} must be a finite number, got {metric_val!r}"
                )
        for val in self.enums.values():
            if not _ENUM_VALUE_RE.match(val):
                raise ValueError(f"enum value must be UPPER_SNAKE token, got {val!r}")
        return self
