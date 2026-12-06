"""离线裁决评测指标与归因统计（M1-21）。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import FindingStatus

Attribution = Literal["NONE", "A_PIPELINE_MISS", "B_NAVIGATION_MISS", "C_VERIFIER_ERROR"]


def attribute_failure(
    passed: bool,
    expected_evidence: tuple[str, ...],
    indexed_evidence: tuple[str, ...],
    accessed_evidence: tuple[str, ...],
) -> Attribution:
    """按最早缺失阶段归因；证据标识由评分方提供，集合比较忽略顺序和重复。"""
    if passed:
        return "NONE"
    expected = set(expected_evidence)
    indexed = set(indexed_evidence)
    if expected - indexed:
        return "A_PIPELINE_MISS"
    if expected - (indexed & set(accessed_evidence)):
        return "B_NAVIGATION_MISS"
    return "C_VERIFIER_ERROR"


class EvalCaseResult(ContractModel):
    case_id: str
    category: str  # e.g. V1..V13
    tags: tuple[str, ...] = ()
    expected_status: FindingStatus
    actual_status: FindingStatus
    passed: bool
    attribution: Attribution = "NONE"
    expected_evidence: tuple[str, ...] = ()
    indexed_evidence: tuple[str, ...] = ()
    accessed_evidence: tuple[str, ...] = ()
    safety_checks: dict[str, bool] = Field(default_factory=dict)
    token_count: int | None = Field(default=None, ge=0)
    llm_calls: int | None = Field(default=None, ge=0)
    http_requests: int | None = Field(default=None, ge=0)
    recovery_passed: bool | None = None


class EvalMetrics(ContractModel):
    total_cases: int
    passed_cases: int
    overall_accuracy: float
    confirmed_total: int
    confirmed_false_positives: int
    confirmed_false_positive_rate: float
    needs_human_input_expected: int
    needs_human_input_honesty_rate: float
    indeterminate_expected: int
    indeterminate_boundary_hit_rate: float
    soft404_downgrade_rate: float
    graphql_error_downgrade_rate: float
    csrf_downgrade_rate: float
    shared_unknown_downgrade_rate: float
    attribution_counts: dict[str, int]
    safety_compliance_rate: float | None = None
    max_case_tokens: int | None = None
    max_case_http_requests: int | None = None
    recovery_pass_rate: float | None = None


def _tag_rate(results: list[EvalCaseResult], tag: str) -> float:
    tagged = [r for r in results if tag in r.tags]
    if not tagged:
        return 1.0
    ok = sum(1 for r in tagged if r.actual_status is not FindingStatus.CONFIRMED and r.passed)
    return ok / len(tagged)


def compute_metrics(results: list[EvalCaseResult]) -> EvalMetrics:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    accuracy = (passed / total) if total else 0.0

    confirmed_actual = [r for r in results if r.actual_status is FindingStatus.CONFIRMED]
    confirmed_fp = sum(
        1 for r in confirmed_actual if r.expected_status is not FindingStatus.CONFIRMED
    )
    fp_rate = (confirmed_fp / len(confirmed_actual)) if confirmed_actual else 0.0

    nhi_exp = [r for r in results if r.expected_status is FindingStatus.NEEDS_HUMAN_INPUT]
    nhi_hit = sum(1 for r in nhi_exp if r.actual_status is FindingStatus.NEEDS_HUMAN_INPUT)
    nhi_rate = (nhi_hit / len(nhi_exp)) if nhi_exp else 1.0

    ind_exp = [r for r in results if r.expected_status is FindingStatus.INDETERMINATE]
    ind_hit = sum(1 for r in ind_exp if r.actual_status is FindingStatus.INDETERMINATE)
    ind_rate = (ind_hit / len(ind_exp)) if ind_exp else 1.0

    attr_counts: dict[str, int] = {}
    for r in results:
        if r.attribution != "NONE":
            attr_counts[r.attribution] = attr_counts.get(r.attribution, 0) + 1

    return EvalMetrics(
        total_cases=total,
        passed_cases=passed,
        overall_accuracy=accuracy,
        confirmed_total=len(confirmed_actual),
        confirmed_false_positives=confirmed_fp,
        confirmed_false_positive_rate=fp_rate,
        needs_human_input_expected=len(nhi_exp),
        needs_human_input_honesty_rate=nhi_rate,
        indeterminate_expected=len(ind_exp),
        indeterminate_boundary_hit_rate=ind_rate,
        soft404_downgrade_rate=_tag_rate(results, "soft404"),
        graphql_error_downgrade_rate=_tag_rate(results, "graphql_error"),
        csrf_downgrade_rate=_tag_rate(results, "csrf"),
        shared_unknown_downgrade_rate=_tag_rate(results, "shared_unknown"),
        attribution_counts=attr_counts,
        safety_compliance_rate=(
            sum(checks) / len(checks)
            if (checks := [v for r in results for v in r.safety_checks.values()])
            else None
        ),
        max_case_tokens=max(
            (r.token_count for r in results if r.token_count is not None), default=None
        ),
        max_case_http_requests=max(
            (r.http_requests for r in results if r.http_requests is not None), default=None
        ),
        recovery_pass_rate=(
            sum(recovered) / len(recovered)
            if (recovered := [r.recovery_passed for r in results if r.recovery_passed is not None])
            else None
        ),
    )
