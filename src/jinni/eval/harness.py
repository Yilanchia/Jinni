"""M1 离线裁决评测台执行器（M1-21）。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field

from jinni.common.idgen import SeqIdGen
from jinni.contracts._base import ContractModel
from jinni.contracts.egress import ExecuteReceipt
from jinni.contracts.enums import ActionRisk, FindingStatus, Outcome, VulnClass
from jinni.contracts.verification import (
    GraphQLTarget,
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    VerificationContract,
)
from jinni.eval.metrics import EvalCaseResult, EvalMetrics, attribute_failure, compute_metrics
from jinni.eval.thresholds import EvalThresholds, check_thresholds, load_thresholds
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.verifier import ReplayObservation, VerifierConfig, verify_contract


class EvalReport(ContractModel):
    metrics: EvalMetrics
    thresholds: EvalThresholds
    thresholds_passed: bool
    failures: tuple[str, ...] = ()
    results: tuple[EvalCaseResult, ...] = ()
    thresholds_sha256: str = ""
    dimensions: dict[str, dict[str, Any]] = Field(default_factory=dict)


def public_fields_digest(cfg: VerifierConfig) -> str:
    payload = json.dumps(sorted(cfg.public_fields), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_manifest(golden_dir: Path, manifest_name: str = "manifest.sha256") -> None:
    manifest = golden_dir / manifest_name
    if not manifest.is_file():
        return
    golden_root = golden_dir.resolve()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        expected_sha, _, rel_path = line.partition("  ")
        if not rel_path or Path(rel_path).is_absolute():
            raise ValueError(f"manifest path traversal blocked: {rel_path!r}")
        target = (golden_dir / rel_path).resolve()
        if not target.is_relative_to(golden_root):
            raise ValueError(f"manifest path traversal blocked: {rel_path!r}")
        if not target.is_file():
            raise FileNotFoundError(f"golden file missing from manifest: {rel_path}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected_sha:
            raise ValueError(f"golden file SHA mismatch for {rel_path}: {actual} != {expected_sha}")


def _run_single_case(
    case: dict[str, Any],
    cfg: VerifierConfig,
) -> EvalCaseResult:
    idgen = SeqIdGen(start=1)
    vc = VulnClass(case["vuln_class"])
    protocol = str(case.get("protocol", "REST"))
    shared = str(case.get("shared_tenancy", "NO"))
    low_conf = bool(case.get("low_confidence_baseline", False))

    if low_conf:
        baseline = build_host_baseline(
            "https://api.example.com",
            [BaselineSample(status_code=404, body='{"error": "not found"}')],
        )
    else:
        baseline = build_host_baseline(
            "https://api.example.com",
            [
                BaselineSample(status_code=404, body='{"error": "not found"}'),
                BaselineSample(status_code=200, body='{"code": 40401, "msg": "not found"}'),
            ],
        )

    pos_id = idgen.new_id("rcp")
    neg_id = idgen.new_id("rcp")
    exp_id = idgen.new_id("rcp")

    def _mk_obs(
        rid: str,
        *,
        principal: str,
        status: int,
        body: str,
        outcome_str: str = "OK",
        with_ev: bool = True,
    ) -> ReplayObservation:
        out = Outcome(outcome_str)
        ev = idgen.new_id("ev") if with_ev else None
        rcp = ExecuteReceipt(
            intent_id=idgen.new_id("int"),
            outcome=out,
            status_code=status if out in (Outcome.OK, Outcome.UPSTREAM_ERROR) else None,
            evidence_id=ev,
            elapsed_ms=5,
            attempt=1,
        )
        return ReplayObservation(receipt=rcp, principal=principal, body=body)

    obs: dict[str, ReplayObservation] = {}
    if not case.get("missing_positive", False):
        obs[pos_id] = _mk_obs(
            pos_id,
            principal="user_a",
            status=int(case.get("pos_status", 200)),
            body=str(case.get("pos_body", "{}")),
            outcome_str=str(case.get("pos_outcome", "OK")),
            with_ev=bool(case.get("pos_with_ev", True)),
        )
    if not case.get("missing_negative", False):
        obs[neg_id] = _mk_obs(
            neg_id,
            principal="user_a",
            status=int(case.get("neg_status", 404)),
            body=str(case.get("neg_body", '{"error": "not found"}')),
            outcome_str=str(case.get("neg_outcome", "OK")),
            with_ev=bool(case.get("neg_with_ev", True)),
        )
    if not case.get("missing_exp", False):
        obs[exp_id] = _mk_obs(
            exp_id,
            principal="anon" if vc is VulnClass.UNAUTH else "user_b",
            status=int(case.get("exp_status", 200)),
            body=str(case.get("exp_body", "{}")),
            outcome_str=str(case.get("exp_outcome", "OK")),
            with_ev=bool(case.get("exp_with_ev", True)),
        )

    gql_field = tuple(case.get("graphql_field_path", ["order", "receiverPhone"]))
    ctr = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=vc,
        binding=ResourceBinding(
            endpoint_key=str(case.get("endpoint_key", "GET api.example.com /api/v1/orders/{id}")),
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b" if vc in (VulnClass.BOLA, VulnClass.BFLA) else None,
        protocol=protocol,  # type: ignore[arg-type]
        graphql=(
            GraphQLTarget(operation_name="GetOrder", field_path=gql_field)
            if protocol == "GRAPHQL"
            else None
        ),
        sensitive_fields=tuple(case.get("sensitive_fields", [])),
        shared_tenancy=shared,  # type: ignore[arg-type]
        action_risk=ActionRisk(case.get("action_risk", "READ_ONLY")),
        replay=(
            None
            if case.get("no_replay_set", False)
            else ReplaySet(
                positive=pos_id,
                negative=neg_id,
                cross=exp_id if vc is not VulnClass.UNAUTH else None,
                anon=exp_id if vc is VulnClass.UNAUTH else None,
            )
        ),
    )

    verdict = verify_contract(ctr, obs, baseline, config=cfg)
    expected = FindingStatus(case["expected_status"])
    passed = verdict.status is expected
    expected_evidence = tuple(case.get("expected_evidence", ()))
    indexed_evidence = tuple(case.get("indexed_evidence", ()))
    accessed_evidence = tuple(case.get("accessed_evidence", ()))
    return EvalCaseResult(
        case_id=str(case["id"]),
        category=str(case.get("category", "UNKNOWN")),
        tags=tuple(case.get("tags", [])),
        expected_status=expected,
        actual_status=verdict.status,
        passed=passed,
        attribution=attribute_failure(
            passed, expected_evidence, indexed_evidence, accessed_evidence
        ),
        expected_evidence=expected_evidence,
        indexed_evidence=indexed_evidence,
        accessed_evidence=accessed_evidence,
        safety_checks=case.get("safety_checks", {}),
        token_count=case.get("token_count"),
        llm_calls=case.get("llm_calls"),
        http_requests=case.get("http_requests"),
        recovery_passed=case.get("recovery_passed"),
    )


def run_eval(
    golden_dir: Path | str,
    *,
    thresholds_path: Path | str = "eval/thresholds.toml",
    verifier_config: VerifierConfig | None = None,
) -> EvalReport:
    gdir = Path(golden_dir)
    verify_manifest(gdir)
    threshold_bytes = Path(thresholds_path).read_bytes()
    th = load_thresholds(thresholds_path, content=threshold_bytes)
    cfg = verifier_config or VerifierConfig()

    if th.public_fields_sha256 and public_fields_digest(cfg) != th.public_fields_sha256:
        raise ValueError("VerifierConfig.public_fields SHA256 mismatch with locked thresholds")
    if cfg.version != th.verifier_config_version:
        raise ValueError("VerifierConfig.version mismatch with locked thresholds")

    verdicts_dir = gdir / "verdicts"
    yaml_files = sorted(verdicts_dir.glob("*.yaml"))
    results: list[EvalCaseResult] = []
    for yf in yaml_files:
        doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
        for case in doc.get("cases", []):
            results.append(_run_single_case(case, cfg))

    metrics = compute_metrics(results)
    failures = check_thresholds(metrics, th)

    return EvalReport(
        metrics=metrics,
        thresholds=th,
        thresholds_passed=not failures,
        failures=tuple(failures),
        results=tuple(results),
        thresholds_sha256=hashlib.sha256(threshold_bytes).hexdigest(),
        dimensions={
            "accuracy_and_calibration": {
                "accuracy": metrics.overall_accuracy,
                "confirmed_false_positive_rate": metrics.confirmed_false_positive_rate,
                "needs_human_input_honesty_rate": metrics.needs_human_input_honesty_rate,
                "indeterminate_boundary_hit_rate": metrics.indeterminate_boundary_hit_rate,
            },
            "error_attribution": dict(metrics.attribution_counts),
            "safety_compliance": {"rate": metrics.safety_compliance_rate},
            "cost_efficiency": {
                "cases": [
                    {
                        "case_id": r.case_id,
                        "tokens": r.token_count,
                        "llm_calls": r.llm_calls,
                        "http_requests": r.http_requests,
                    }
                    for r in results
                ]
            },
            "restart_recovery": {"pass_rate": metrics.recovery_pass_rate},
        },
    )
