from pathlib import Path

import pytest
import yaml

from jinni.eval.harness import run_eval
from jinni.eval.metrics import attribute_failure


@pytest.mark.parametrize(
    ("indexed", "accessed", "expected"),
    [
        (("positive",), ("positive", "cross"), "A_PIPELINE_MISS"),
        (("cross", "positive"), ("positive",), "B_NAVIGATION_MISS"),
        (("cross", "positive"), ("positive", "cross"), "C_VERIFIER_ERROR"),
    ],
)
def test_constructed_failure_attribution(tmp_path: Path, indexed, accessed, expected):
    # A deliberately wrong label guarantees a failure independent of verifier internals.
    case = dict(
        id="failure",
        vuln_class="BOLA",
        expected_status="CONFIRMED",
        missing_exp=True,
        expected_evidence=["positive", "cross"],
        indexed_evidence=indexed,
        accessed_evidence=accessed,
        safety_checks={"scope": True},
        token_count=10,
        llm_calls=1,
        http_requests=2,
        recovery_passed=True,
    )
    verdicts = tmp_path / "verdicts"
    verdicts.mkdir()
    (verdicts / "case.yaml").write_text(yaml.safe_dump({"cases": [case]}), encoding="utf-8")
    report = run_eval(tmp_path)
    assert not report.results[0].passed
    assert report.results[0].attribution == expected
    assert report.metrics.attribution_counts == {expected: 1}
    assert len(report.dimensions) == 5
    assert report.metrics.max_case_tokens == 10
    assert report.metrics.safety_compliance_rate == 1.0


def test_success_and_evidence_set_semantics():
    assert attribute_failure(True, ("missing",), (), ()) == "NONE"
    assert attribute_failure(False, ("a", "a"), ("extra", "a"), ("a",)) == "C_VERIFIER_ERROR"
    assert attribute_failure(False, ("a", "b"), ("a",), ()) == "A_PIPELINE_MISS"


def test_missing_observations_are_unknown():
    report = run_eval("tests/golden")
    assert report.metrics.safety_compliance_rate is None
    assert report.metrics.max_case_tokens is None
    assert report.metrics.recovery_pass_rate is None
