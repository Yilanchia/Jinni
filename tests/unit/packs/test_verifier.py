"""M1-17 四点差分 Verifier 单元测试（覆盖必测场景 V1–V13 + 黄金样本）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ExecuteReceipt
from jinni.contracts.enums import (
    ActionRisk,
    FindingStatus,
    Outcome,
    ReasonCode,
    VulnClass,
)
from jinni.contracts.verification import (
    GraphQLTarget,
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    VerificationContract,
)
from jinni.packs.webapi.fingerprint import BaselineSample, HostBaseline, build_host_baseline
from jinni.packs.webapi.verifier import ReplayObservation, VerifierConfig, verify_contract


def _id(prefix: str, n: int) -> str:
    return SeqIdGen(start=n).new_id(prefix)


def _high_baseline() -> HostBaseline:
    return build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=404, body='{"error": "not found"}'),
            BaselineSample(status_code=200, body='{"code": 40401, "msg": "not found"}'),
        ],
    )


def _obs(
    rid_n: int,
    *,
    principal: str,
    status: int = 200,
    body: str = "{}",
    outcome: Outcome = Outcome.OK,
    with_ev: bool = True,
) -> tuple[str, ReplayObservation]:
    rid = _id("rcp", rid_n)
    ev_id = _id("ev", rid_n) if with_ev else None
    rcp = ExecuteReceipt(
        intent_id=_id("int", rid_n),
        outcome=outcome,
        status_code=status if outcome in (Outcome.OK, Outcome.UPSTREAM_ERROR) else None,
        evidence_id=ev_id,
        elapsed_ms=10,
        attempt=1,
    )
    return rid, ReplayObservation(receipt=rcp, principal=principal, body=body)


def _contract(
    *,
    vuln_class: VulnClass = VulnClass.BOLA,
    protocol: str = "REST",
    shared_tenancy: str = "NO",
    sensitive_fields: tuple[str, ...] = ("/data/receiver_phone",),
    pos_id: str,
    neg_id: str,
    cross_id: str | None = None,
    anon_id: str | None = None,
    include_replay: bool = True,
) -> VerificationContract:
    replay = (
        ReplaySet(positive=pos_id, negative=neg_id, cross=cross_id, anon=anon_id)
        if include_replay
        else None
    )
    return VerificationContract(
        contract_id=_id("ctr", 1),
        hypothesis_id=_id("hyp", 1),
        vuln_class=vuln_class,
        binding=ResourceBinding(
            endpoint_key="GET api.example.com /api/v1/orders/{id}",
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b" if vuln_class in (VulnClass.BOLA, VulnClass.BFLA) else None,
        protocol=protocol,  # type: ignore[arg-type]
        graphql=(
            GraphQLTarget(operation_name="GetOrder", field_path=("order", "receiverPhone"))
            if protocol == "GRAPHQL"
            else None
        ),
        sensitive_fields=sensitive_fields,
        shared_tenancy=shared_tenancy,  # type: ignore[arg-type]
        action_risk=ActionRisk.READ_ONLY,
        replay=replay,
    )


def test_golden_verdict_cases() -> None:
    data = yaml.safe_load(Path("tests/golden/verdicts/core_cases.yaml").read_text(encoding="utf-8"))
    baseline = _high_baseline()
    for case in data["cases"]:
        vc = VulnClass(case["vuln_class"])
        pos_id, pos_o = _obs(
            1, principal="user_a", status=case["pos_status"], body=case["pos_body"]
        )
        neg_id, neg_o = _obs(
            2, principal="user_a", status=case["neg_status"], body=case["neg_body"]
        )
        exp_id, exp_o = _obs(
            3,
            principal="anon" if vc is VulnClass.UNAUTH else "user_b",
            status=case["exp_status"],
            body=case["exp_body"],
        )
        ctr = _contract(
            vuln_class=vc,
            protocol=case["protocol"],
            shared_tenancy=case["shared_tenancy"],
            sensitive_fields=tuple(case["sensitive_fields"]),
            pos_id=pos_id,
            neg_id=neg_id,
            cross_id=exp_id if vc is not VulnClass.UNAUTH else None,
            anon_id=exp_id if vc is VulnClass.UNAUTH else None,
        )
        verdict = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, baseline)
        assert verdict.status == FindingStatus(case["expected_status"]), case["id"]
        assert [r.value for r in verdict.reason_codes] == case["expected_reason_codes"], case["id"]
        assert verdict.metrics["config_version"] == float(VerifierConfig().version)


def test_v4_public_data_only_retracted() -> None:
    pos_id, pos_o = _obs(
        1,
        principal="user_a",
        body=json.dumps({"id": 1001, "public_name": "Alice", "receiver_phone": "13800138000"}),
    )
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    exp_id, exp_o = _obs(
        3, principal="user_b", body=json.dumps({"id": 1001, "public_name": "Alice"})
    )
    ctr = _contract(
        sensitive_fields=("/id", "/public_name"),
        pos_id=pos_id,
        neg_id=neg_id,
        cross_id=exp_id,
    )
    verdict = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, _high_baseline())
    assert verdict.status is FindingStatus.RETRACTED
    assert ReasonCode.PUBLIC_DATA_ONLY in verdict.reason_codes


def test_v5_csrf_and_v6_nonce_session_expired() -> None:
    pos_id, pos_o = _obs(1, principal="user_a", body='{"data": {"receiver_phone": "138"}}')
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    # V5: CSRF
    exp_csrf_id, exp_csrf_o = _obs(
        3, principal="user_b", status=403, body='{"error": "invalid_csrf_token"}'
    )
    ctr = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_csrf_id)
    v5 = verify_contract(
        ctr, {pos_id: pos_o, neg_id: neg_o, exp_csrf_id: exp_csrf_o}, _high_baseline()
    )
    assert v5.status is FindingStatus.INDETERMINATE
    assert ReasonCode.CSRF_DETECTED in v5.reason_codes

    # V6a: Nonce expired
    exp_nonce_id, exp_nonce_o = _obs(
        4, principal="user_b", status=400, body='{"error": "nonce expired"}'
    )
    ctr6a = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_nonce_id)
    v6a = verify_contract(
        ctr6a, {pos_id: pos_o, neg_id: neg_o, exp_nonce_id: exp_nonce_o}, _high_baseline()
    )
    assert v6a.status is FindingStatus.INDETERMINATE
    assert ReasonCode.NONCE_EXPIRED in v6a.reason_codes

    # V6b: Session expired (401 login page)
    exp_sess_id, exp_sess_o = _obs(5, principal="user_b", status=401, body="<html>Login</html>")
    ctr6b = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_sess_id)
    v6b = verify_contract(
        ctr6b, {pos_id: pos_o, neg_id: neg_o, exp_sess_id: exp_sess_o}, _high_baseline()
    )
    assert v6b.status is FindingStatus.INDETERMINATE
    assert ReasonCode.SESSION_EXPIRED in v6b.reason_codes


def test_v8_graphql_partial_success_with_private_data() -> None:
    pos_id, pos_o = _obs(
        1, principal="user_a", body='{"data": {"order": {"receiverPhone": "13800138000"}}}'
    )
    neg_id, neg_o = _obs(2, principal="user_a", body='{"data": {"order": null}}')
    exp_id, exp_o = _obs(
        3,
        principal="user_b",
        body=json.dumps(
            {
                "data": {"order": {"receiverPhone": "13800138000", "auditNote": None}},
                "errors": [{"message": "denied", "path": ["order", "auditNote"]}],
            }
        ),
    )
    ctr = _contract(
        protocol="GRAPHQL",
        shared_tenancy="NO",
        sensitive_fields=("/data/order/receiverPhone",),
        pos_id=pos_id,
        neg_id=neg_id,
        cross_id=exp_id,
    )
    v8 = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, _high_baseline())
    assert v8.status is FindingStatus.CONFIRMED
    assert ReasonCode.FOUR_POINT_PASS in v8.reason_codes


def test_v10_missing_replay_or_no_evidence_id() -> None:
    pos_id, pos_o = _obs(1, principal="user_a", body='{"data": {"receiver_phone": "138"}}')
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    exp_id, _ = _obs(3, principal="user_b")

    # 缺失 replay
    ctr_no_rep = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_id, include_replay=False)
    v10a = verify_contract(ctr_no_rep, {}, _high_baseline())
    assert v10a.status is FindingStatus.INDETERMINATE
    assert ReasonCode.MISSING_REPLAY in v10a.reason_codes

    # 缺失 evidence_id（使用 TRANSPORT_ERROR 后再测试无 evidence_id）
    err_id, err_o = _obs(4, principal="user_b", outcome=Outcome.TRANSPORT_ERROR, with_ev=False)
    ctr_err = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=err_id)
    v10b = verify_contract(ctr_err, {pos_id: pos_o, neg_id: neg_o, err_id: err_o}, _high_baseline())
    assert v10b.status is FindingStatus.INDETERMINATE
    assert ReasonCode.MISSING_REPLAY in v10b.reason_codes


def test_v11_positive_baseline_failed() -> None:
    pos_id, pos_o = _obs(1, principal="user_a", status=500, body='{"error": "server error"}')
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    exp_id, exp_o = _obs(
        3, principal="user_b", status=200, body='{"data": {"receiver_phone": "x"}}'
    )
    ctr = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_id)
    v11 = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, _high_baseline())
    assert v11.status is FindingStatus.INDETERMINATE
    assert ReasonCode.POSITIVE_BASELINE_FAILED in v11.reason_codes


def test_v12_low_confidence_baseline_never_confirmed() -> None:
    low_bl = build_host_baseline(
        "https://api.example.com", [BaselineSample(status_code=404, body='{"error": "404"}')]
    )
    assert low_bl.confidence == "LOW_CONFIDENCE"

    pos_id, pos_o = _obs(1, principal="user_a", body='{"data": {"receiver_phone": "138"}}')
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "404"}')
    exp_id, exp_o = _obs(3, principal="user_b", body='{"data": {"receiver_phone": "138"}}')
    ctr = _contract(pos_id=pos_id, neg_id=neg_id, cross_id=exp_id)
    v12 = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, low_bl)
    assert v12.status is not FindingStatus.CONFIRMED


@pytest.mark.parametrize("shared", ["UNKNOWN", "YES"])
def test_non_no_shared_tenancy_never_confirmed(shared: str) -> None:
    pos_id, pos_o = _obs(1, principal="user_a", body='{"data": {"receiver_phone": "138"}}')
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    exp_id, exp_o = _obs(3, principal="user_b", body='{"data": {"receiver_phone": "138"}}')
    ctr = _contract(shared_tenancy=shared, pos_id=pos_id, neg_id=neg_id, cross_id=exp_id)
    v = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, _high_baseline())
    assert v.status is FindingStatus.NEEDS_HUMAN_INPUT
    assert len(v.questions_for_human) >= 1


@settings(max_examples=50)
@given(
    pos_status=st.sampled_from([200, 404, 500]),
    exp_status=st.sampled_from([200, 401, 403, 404]),
    shared=st.sampled_from(["UNKNOWN", "YES", "NO"]),
    low_conf=st.booleans(),
    include_private=st.booleans(),
)
def test_v13_hypothesis_three_hard_gates_invariant(
    pos_status: int,
    exp_status: int,
    shared: str,
    low_conf: bool,
    include_private: bool,
) -> None:
    """V13: 若不满足三项硬准入（正样本 2xx + 偏离负样本且非低置信 + 私有数据 + shared=NO），
    绝不返回 CONFIRMED。
    """
    baseline = (
        build_host_baseline(
            "https://api.example.com", [BaselineSample(status_code=404, body='{"error":"404"}')]
        )
        if low_conf
        else _high_baseline()
    )
    pos_id, pos_o = _obs(
        1, principal="user_a", status=pos_status, body='{"data": {"receiver_phone": "13800"}}'
    )
    neg_id, neg_o = _obs(2, principal="user_a", status=404, body='{"error": "not found"}')
    exp_body = (
        '{"data": {"receiver_phone": "13800"}}' if include_private else '{"id": 1001}'
    )
    exp_id, exp_o = _obs(3, principal="user_b", status=exp_status, body=exp_body)
    ctr = _contract(shared_tenancy=shared, pos_id=pos_id, neg_id=neg_id, cross_id=exp_id)

    verdict = verify_contract(ctr, {pos_id: pos_o, neg_id: neg_o, exp_id: exp_o}, baseline)
    all_gates_ok = (
        200 <= pos_status < 300
        and exp_status not in (401, 403, 404)
        and not low_conf
        and include_private
        and shared == "NO"
    )
    if not all_gates_ok:
        assert verdict.status is not FindingStatus.CONFIRMED
    else:
        assert verdict.status is FindingStatus.CONFIRMED
