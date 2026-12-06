"""FindingRecord 及其证据结构（§3.3）。"""

from __future__ import annotations

from typing import Self

from pydantic import Field, model_validator

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import (
    EvidenceRole,
    FindingStatus,
    ReasonCode,
    VulnClass,
)
from jinni.contracts.ids import EvidenceId, FindingId

SUMMARY_MAX_LEN = 280

ALL_FINDING_STATUSES: tuple[FindingStatus, ...] = tuple(FindingStatus)

_INDETERMINATE_REASONS = frozenset(
    {
        ReasonCode.CSRF_DETECTED,
        ReasonCode.NONCE_EXPIRED,
        ReasonCode.SESSION_EXPIRED,
        ReasonCode.GRAPHQL_PARTIAL_ERROR,
        ReasonCode.MISSING_REPLAY,
        ReasonCode.POSITIVE_BASELINE_FAILED,
        ReasonCode.NO_EVIDENCE_ID,
        ReasonCode.PUBLIC_DATA_ONLY,
    }
)


class EvidenceItem(ContractModel):
    role: EvidenceRole
    principal: str = Field(min_length=1)  # 逻辑代号，非凭据
    gateway_evidence_id: EvidenceId
    artifact_locator: str = Field(min_length=1)
    summary: str = Field(max_length=SUMMARY_MAX_LEN)

    @model_validator(mode="after")
    def _locator_valid(self) -> Self:
        from jinni.contracts.artifact import SpanRef

        SpanRef.parse_locator(self.artifact_locator)  # 非法即抛错
        return self


class CostMetrics(ContractModel):
    llm_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    http_requests_sent: int = Field(default=0, ge=0)


class FindingRecord(ContractModel):
    finding_id: FindingId
    status: FindingStatus
    allowed_statuses: tuple[FindingStatus, ...] = ALL_FINDING_STATUSES
    title: str = Field(min_length=1)
    vuln_class: VulnClass
    target: str = Field(min_length=1)  # canonical endpoint key
    evidence_chain: tuple[EvidenceItem, ...] = ()
    reason_codes: tuple[ReasonCode, ...] = ()
    reasoning_summary: str
    unverified_boundaries: tuple[str, ...] = ()
    questions_for_human: tuple[str, ...] = ()
    cost_metrics: CostMetrics = Field(default_factory=CostMetrics)

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if set(self.allowed_statuses) != set(FindingStatus) or len(self.allowed_statuses) != len(
            FindingStatus
        ):
            raise ValueError("allowed_statuses must be exactly the full FindingStatus set")

        roles = {e.role for e in self.evidence_chain}
        if self.status is FindingStatus.CONFIRMED:
            # I1
            if EvidenceRole.POSITIVE_BASELINE not in roles:
                raise ValueError("I1: CONFIRMED requires POSITIVE_BASELINE evidence")
            if EvidenceRole.NEGATIVE_BASELINE not in roles:
                raise ValueError("I1: CONFIRMED requires NEGATIVE_BASELINE evidence")
            if not roles & {EvidenceRole.CROSS_PRINCIPAL_REPLAY, EvidenceRole.ANON_REPLAY}:
                raise ValueError("I1: CONFIRMED requires CROSS_PRINCIPAL or ANON replay evidence")
            if self.questions_for_human:
                raise ValueError("I1: CONFIRMED must have empty questions_for_human")
        else:
            # I4：非 CONFIRMED 必须有边界说明（unverified_boundaries 或 reason_codes）
            if not self.unverified_boundaries and not self.reason_codes:
                raise ValueError(
                    "I4: non-CONFIRMED status requires unverified_boundaries or reason_codes"
                )

        if self.status is FindingStatus.NEEDS_HUMAN_INPUT and not self.questions_for_human:
            raise ValueError("I2: NEEDS_HUMAN_INPUT requires questions_for_human")  # I2

        if self.status is FindingStatus.INDETERMINATE and not (
            set(self.reason_codes) & _INDETERMINATE_REASONS
        ):
            raise ValueError(
                "I3: INDETERMINATE requires a valid indeterminate reason_code "
                "(CSRF_DETECTED/NONCE_EXPIRED/SESSION_EXPIRED/GRAPHQL_PARTIAL_ERROR/"
                "MISSING_REPLAY/POSITIVE_BASELINE_FAILED/NO_EVIDENCE_ID/PUBLIC_DATA_ONLY)"
            )
        return self
