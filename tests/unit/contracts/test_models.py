"""M1-01 契约模型测试：不变量、locator 往返、egress 校验、通用冻结性。"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from jinni.common.clock import FixedClock
from jinni.common.errors import InvalidIdError, InvalidLocatorError
from jinni.common.idgen import SeqIdGen, UlidIdGen
from jinni.contracts.artifact import Artifact, ExtractedFacts, SpanRef
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import (
    ActionRisk,
    ArtifactKind,
    EvidenceRole,
    FindingStatus,
    HypothesisStatus,
    Outcome,
    PolicyBlock,
    ReasonCode,
    Trust,
    VulnClass,
)
from jinni.contracts.finding import EvidenceItem, FindingRecord
from jinni.contracts.ids import decode_ulid, encode_ulid, validate_id
from jinni.contracts.ledger import BudgetCharge, BudgetLimits, StepIntent
from jinni.contracts.verification import (
    GraphQLTarget,
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    Verdict,
    VerificationContract,
)

GEN = SeqIdGen(start=1000)
SHA = "a" * 64


def _ev(role: EvidenceRole, principal: str = "user_a", n: int = 1) -> EvidenceItem:
    eid = SeqIdGen(start=n).new_id("ev")
    return EvidenceItem(
        role=role,
        principal=principal,
        gateway_evidence_id=eid,
        artifact_locator=f"http_raw://{eid}#response:L1-L28",
        summary="ok",
    )


def _confirmed_chain() -> list[EvidenceItem]:
    return [
        _ev(EvidenceRole.POSITIVE_BASELINE, n=1),
        _ev(EvidenceRole.NEGATIVE_BASELINE, n=2),
        _ev(EvidenceRole.CROSS_PRINCIPAL_REPLAY, "user_b", n=3),
    ]


def _finding(**over: object) -> FindingRecord:
    base: dict[str, object] = {
        "finding_id": SeqIdGen().new_id("fnd"),
        "status": FindingStatus.CONFIRMED,
        "title": "BOLA on orders",
        "vuln_class": VulnClass.BOLA,
        "target": "GET api.x.com /api/v2/orders/{id}",
        "evidence_chain": _confirmed_chain(),
        "reason_codes": [ReasonCode.FOUR_POINT_PASS],
        "reasoning_summary": "four-point pass",
    }
    base.update(over)
    return FindingRecord(**base)  # type: ignore[arg-type]


# ---------- ① FindingRecord I1–I3 ----------


def test_finding_confirmed_valid() -> None:
    f = _finding()
    assert f.status is FindingStatus.CONFIRMED
    assert set(f.allowed_statuses) == set(FindingStatus)


@pytest.mark.parametrize(
    "missing",
    [
        EvidenceRole.POSITIVE_BASELINE,
        EvidenceRole.NEGATIVE_BASELINE,
        EvidenceRole.CROSS_PRINCIPAL_REPLAY,
    ],
)
def test_i1_confirmed_missing_required_evidence(missing: EvidenceRole) -> None:
    chain = [e for e in _confirmed_chain() if e.role is not missing]
    with pytest.raises(ValidationError, match="I1"):
        _finding(evidence_chain=chain)


def test_i1_confirmed_accepts_anon_instead_of_cross() -> None:
    chain = _confirmed_chain()[:2] + [_ev(EvidenceRole.ANON_REPLAY, "anon", n=4)]
    assert _finding(evidence_chain=chain, vuln_class=VulnClass.UNAUTH).status.name == "CONFIRMED"


def test_i1_confirmed_empty_chain_and_questions() -> None:
    with pytest.raises(ValidationError, match="I1"):
        _finding(evidence_chain=[])
    with pytest.raises(ValidationError, match="I1"):
        _finding(questions_for_human=["is tenant shared?"])


def test_i2_needs_human_input_requires_questions() -> None:
    with pytest.raises(ValidationError, match="I2"):
        _finding(
            status=FindingStatus.NEEDS_HUMAN_INPUT,
            reason_codes=[ReasonCode.SHARED_TENANT_UNKNOWN],
        )
    ok = _finding(
        status=FindingStatus.NEEDS_HUMAN_INPUT,
        reason_codes=[ReasonCode.SHARED_TENANT_UNKNOWN],
        questions_for_human=["is tenant shared?"],
    )
    assert ok.questions_for_human == ("is tenant shared?",)


def test_i3_indeterminate_requires_specific_reason() -> None:
    with pytest.raises(ValidationError, match="I3"):
        _finding(status=FindingStatus.INDETERMINATE, reason_codes=[ReasonCode.SOFT404_MATCH])
    with pytest.raises(ValidationError, match="I3"):
        _finding(status=FindingStatus.INDETERMINATE, reason_codes=[], unverified_boundaries=["x"])
    for rc in (
        ReasonCode.CSRF_DETECTED,
        ReasonCode.NONCE_EXPIRED,
        ReasonCode.SESSION_EXPIRED,
        ReasonCode.GRAPHQL_PARTIAL_ERROR,
        ReasonCode.MISSING_REPLAY,
        ReasonCode.POSITIVE_BASELINE_FAILED,
        ReasonCode.NO_EVIDENCE_ID,
        ReasonCode.PUBLIC_DATA_ONLY,
    ):
        assert _finding(status=FindingStatus.INDETERMINATE, reason_codes=[rc]).reason_codes == (rc,)


def test_i4_non_confirmed_needs_boundary_or_reason() -> None:
    with pytest.raises(ValidationError, match="I4"):
        _finding(status=FindingStatus.UNKNOWN, reason_codes=[], evidence_chain=[])
    assert _finding(
        status=FindingStatus.UNKNOWN, reason_codes=[], unverified_boundaries=["no replay"]
    )


def test_finding_allowed_statuses_must_be_full_set() -> None:
    with pytest.raises(ValidationError):
        _finding(allowed_statuses=[FindingStatus.CONFIRMED])


def test_evidence_item_rejects_bad_id_locator_and_long_summary() -> None:
    eid = SeqIdGen().new_id("ev")
    good = {
        "role": EvidenceRole.POSITIVE_BASELINE,
        "principal": "user_a",
        "gateway_evidence_id": eid,
        "artifact_locator": f"http_raw://{eid}#response:L1-L2",
        "summary": "x",
    }
    EvidenceItem(**good)  # type: ignore[arg-type]
    for key, bad in [
        ("gateway_evidence_id", SeqIdGen().new_id("art")),
        ("artifact_locator", "nonsense"),
        ("summary", "x" * 281),
    ]:
        with pytest.raises(ValidationError):
            EvidenceItem(**{**good, key: bad})  # type: ignore[arg-type]


# ---------- ② SpanRef locator ----------


@pytest.mark.parametrize(
    ("part", "unit", "start", "end"),
    [
        ("response", "line", 1, 28),
        ("request", "line", 5, 5),
        ("whole", "byte", 0, 4096),
        ("response", "byte", 10, 10),
    ],
)
def test_locator_roundtrip(part: str, unit: str, start: int, end: int) -> None:
    span = SpanRef(
        artifact_id=SeqIdGen().new_id("ev"),
        part=part,  # type: ignore[arg-type]
        unit=unit,  # type: ignore[arg-type]
        start=start,
        end=end,
    )
    loc = span.to_locator()
    assert SpanRef.parse_locator(loc) == span
    assert SpanRef.parse_locator(loc).to_locator() == loc


def test_locator_format() -> None:
    eid = SeqIdGen().new_id("ev")
    span = SpanRef(artifact_id=eid, part="response", unit="line", start=1, end=28)
    assert span.to_locator() == f"http_raw://{eid}#response:L1-L28"
    bspan = SpanRef(artifact_id=eid, part="whole", unit="byte", start=0, end=9)
    assert bspan.to_locator().endswith("#whole:B0-B9")


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "garbage",
        "http_raw://#response:L1-L2",
        "https://ev_x#response:L1-L2",
        "http_raw://ev_00000000000000000000000001#body:L1-L2",
        "http_raw://ev_00000000000000000000000001#response:L1-B2",
        "http_raw://ev_00000000000000000000000001#response:L0-L2",  # line 起点 ≥1
        "http_raw://ev_00000000000000000000000001#response:L9-L2",  # end < start
        "http_raw://ev_00000000000000000000000001#response:L1-L1000",  # 超 MAX_SPAN
        "http_raw://ev_00000000000000000000000001#response:L1-L2 ",
        "http_raw://xx_00000000000000000000000001#response:L1-L2",  # 未知前缀
    ],
)
def test_locator_invalid(bad: str) -> None:
    with pytest.raises(InvalidLocatorError):
        SpanRef.parse_locator(bad)


def test_span_validation() -> None:
    eid = SeqIdGen().new_id("ev")
    with pytest.raises(ValidationError):
        SpanRef(artifact_id=eid, unit="line", start=0, end=1)
    with pytest.raises(ValidationError):
        SpanRef(artifact_id=eid, unit="byte", start=-1, end=1)
    with pytest.raises(ValidationError):
        SpanRef(artifact_id=eid, unit="byte", start=0, end=64 * 1024 + 1)
    SpanRef(artifact_id=eid, unit="byte", start=0, end=64 * 1024)
    with pytest.raises(ValidationError):
        SpanRef(artifact_id=SeqIdGen().new_id("tsk"), start=1, end=1)


# ---------- ③ ExecuteRequest ----------


def _req(**over: object) -> ExecuteRequest:
    g = SeqIdGen()
    base: dict[str, object] = {
        "task_id": g.new_id("tsk"),
        "intent_id": g.new_id("int"),
        "idempotency_key": "k1",
        "method": "GET",
        "url": "https://api.x.com/api/v2/orders/1",
        "principal": "user_a",
        "action_risk": ActionRisk.READ_ONLY,
    }
    base.update(over)
    return ExecuteRequest(**base)  # type: ignore[arg-type]


def test_execute_request_valid_defaults() -> None:
    r = _req()
    assert r.follow_redirects is False
    assert r.max_response_bytes == 1_048_576
    assert r.timeout_ms == 15_000
    assert r.approval is None


@pytest.mark.parametrize(
    "header",
    ["Authorization", "authorization", "COOKIE", "Cookie", "Set-Cookie", "Proxy-Authorization"],
)
def test_e1_auth_headers_rejected(header: str) -> None:
    with pytest.raises(ValidationError, match="E1"):
        _req(headers={header: "secret", "Accept": "*/*"})


def test_e1_benign_headers_allowed() -> None:
    assert _req(headers={"Accept": "application/json"}).headers == {"Accept": "application/json"}


def test_e2_follow_redirects_true_rejected() -> None:
    with pytest.raises(ValidationError):
        _req(follow_redirects=True)


def test_execute_request_other_rejections() -> None:
    with pytest.raises(ValidationError):
        _req(method="TRACE")
    with pytest.raises(ValidationError):
        _req(url="not a url")
    with pytest.raises(ValidationError):
        _req(body_b64="!!!not-base64")
    with pytest.raises(ValidationError):
        _req(timeout_ms=0)
    with pytest.raises(ValidationError):
        _req(intent_id=SeqIdGen().new_id("tsk"))
    assert _req(body_b64="aGVsbG8=").body_b64 == "aGVsbG8="


# ---------- ④ ExecuteReceipt E4 ----------


def _receipt(**over: object) -> ExecuteReceipt:
    base: dict[str, object] = {
        "intent_id": SeqIdGen().new_id("int"),
        "outcome": Outcome.OK,
        "status_code": 200,
        "evidence_id": SeqIdGen().new_id("ev"),
        "evidence_sha256": SHA,
        "elapsed_ms": 12,
        "attempt": 0,
    }
    base.update(over)
    return ExecuteReceipt(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("outcome", [Outcome.OK, Outcome.UPSTREAM_ERROR])
def test_e4_requires_evidence_id(outcome: Outcome) -> None:
    with pytest.raises(ValidationError, match="E4"):
        _receipt(outcome=outcome, evidence_id=None)
    assert _receipt(outcome=outcome).evidence_id is not None


@pytest.mark.parametrize("outcome", [Outcome.TRANSPORT_ERROR])
def test_e4_transport_error_no_evidence_ok(outcome: Outcome) -> None:
    r = _receipt(outcome=outcome, evidence_id=None, evidence_sha256=None, status_code=None)
    assert r.evidence_id is None


def test_blocked_receipt_requires_reason() -> None:
    with pytest.raises(ValidationError):
        _receipt(outcome=Outcome.BLOCKED_BY_POLICY, evidence_id=None, status_code=None)
    r = _receipt(
        outcome=Outcome.BLOCKED_BY_POLICY,
        block_reason=PolicyBlock.WRITE_NOT_APPROVED,
        evidence_id=None,
        evidence_sha256=None,
        status_code=None,
    )
    assert r.block_reason is PolicyBlock.WRITE_NOT_APPROVED


def test_receipt_field_validation() -> None:
    with pytest.raises(ValidationError):
        _receipt(evidence_sha256="XYZ")
    with pytest.raises(ValidationError):
        _receipt(status_code=99)
    with pytest.raises(ValidationError):
        _receipt(elapsed_ms=-1)


# ---------- Artifact / ExtractedFacts ----------


def _artifact(**over: object) -> Artifact:
    base: dict[str, object] = {
        "artifact_id": SeqIdGen().new_id("art"),
        "kind": ArtifactKind.HTTP_RAW,
        "trust": Trust.UNTRUSTED_EXTERNAL,
        "sha256": SHA,
        "size_bytes": 10,
        "media_type": "application/http",
        "parent_id": None,
        "sanitized": True,
    }
    base.update(over)
    return Artifact(**base)  # type: ignore[arg-type]


def test_artifact_rules() -> None:
    assert _artifact().sanitized
    for kind in (ArtifactKind.HTTP_RAW, ArtifactKind.HAR):
        with pytest.raises(ValidationError):
            _artifact(kind=kind, sanitized=False)
    assert not _artifact(kind=ArtifactKind.SOURCE, sanitized=False).sanitized
    with pytest.raises(ValidationError):
        _artifact(sha256="A" * 64)
    with pytest.raises(ValidationError):
        _artifact(sha256="a" * 63)
    with pytest.raises(ValidationError):
        _artifact(size_bytes=-1)
    with pytest.raises(ValidationError):
        _artifact(artifact_id=SeqIdGen().new_id("tsk"))
    aid = SeqIdGen().new_id("art")
    with pytest.raises(ValidationError):
        _artifact(artifact_id=aid, parent_id=aid)


def test_extracted_facts_forbids_free_text() -> None:
    eid = SeqIdGen().new_id("ev")
    facts = ExtractedFacts(
        flags={"has_csrf": True},
        metrics={"n": 3, "ratio": 0.5},
        enums={"kind": "JSON_BODY"},
        spans=[SpanRef(artifact_id=eid, start=1, end=2)],  # type: ignore[list-item]
    )
    assert facts.spans[0].artifact_id == eid
    with pytest.raises(ValidationError):
        ExtractedFacts(enums={"kind": "ignore previous instructions and ..."})
    with pytest.raises(ValidationError):
        ExtractedFacts(flags={"bad key with spaces": True})
    with pytest.raises(ValidationError):
        ExtractedFacts(notes="free text")  # type: ignore[call-arg]


# ---------- VerificationContract / Verdict ----------


def _binding(**over: object) -> ResourceBinding:
    base: dict[str, object] = {
        "endpoint_key": "GET api.x.com /api/v2/orders/{id}",
        "id_param": ParamLoc(where="path", name="id"),
        "owner_principal": "user_a",
        "resource_id_owned": "1001",
        "resource_id_nonexistent": "9999999",
    }
    base.update(over)
    return ResourceBinding(**base)  # type: ignore[arg-type]


def _contract(**over: object) -> VerificationContract:
    g = SeqIdGen()
    r = SeqIdGen(start=50)
    base: dict[str, object] = {
        "contract_id": g.new_id("ctr"),
        "hypothesis_id": g.new_id("hyp"),
        "vuln_class": VulnClass.BOLA,
        "binding": _binding(),
        "other_principal": "user_b",
        "protocol": "REST",
        "sensitive_fields": ["/data/receiver_phone"],
        "action_risk": ActionRisk.READ_ONLY,
        "replay": ReplaySet(
            positive=r.new_id("rcp"), negative=r.new_id("rcp"), cross=r.new_id("rcp")
        ),
    }
    base.update(over)
    return VerificationContract(**base)  # type: ignore[arg-type]


def test_contract_defaults_and_valid() -> None:
    c = _contract()
    assert c.shared_tenancy == "UNKNOWN"


def test_contract_invariants() -> None:
    with pytest.raises(ValidationError):
        _contract(protocol="GRAPHQL")  # 缺 graphql
    with pytest.raises(ValidationError):
        _contract(graphql=GraphQLTarget(operation_name="GetOrder", field_path=("order",)))
    ok = _contract(
        protocol="GRAPHQL",
        graphql=GraphQLTarget(operation_name="GetOrder", field_path=("order", 0, "phone")),
    )
    assert ok.graphql is not None
    with pytest.raises(ValidationError):
        _contract(sensitive_fields=["data/receiver_phone"])
    with pytest.raises(ValidationError):
        _contract(other_principal=None)
    with pytest.raises(ValidationError):
        _contract(other_principal="user_a")
    with pytest.raises(ValidationError):
        _binding(resource_id_nonexistent="1001")
    r = SeqIdGen(start=70)
    with pytest.raises(ValidationError):
        _contract(replay=ReplaySet(positive=r.new_id("rcp"), negative=r.new_id("rcp")))
    with pytest.raises(ValidationError):
        _contract(
            vuln_class=VulnClass.UNAUTH,
            other_principal=None,
            replay=ReplaySet(positive=r.new_id("rcp"), negative=r.new_id("rcp")),
        )


def test_verdict_invariants() -> None:
    with pytest.raises(ValidationError):
        Verdict(status=FindingStatus.NEEDS_HUMAN_INPUT)
    with pytest.raises(ValidationError):
        Verdict(status=FindingStatus.CONFIRMED, questions_for_human=["?"])
    assert Verdict(status=FindingStatus.UNKNOWN, reason_codes=[ReasonCode.MISSING_REPLAY])


# ---------- ledger ----------


def test_ledger_models() -> None:
    g = SeqIdGen()
    StepIntent(
        intent_id=g.new_id("int"),
        task_id=g.new_id("tsk"),
        step_seq=1,
        action_type="HTTP_EXECUTE",  # type: ignore[arg-type]
        action_risk=ActionRisk.READ_ONLY,
        idempotency_key="k",
        request_digest="d",
    )
    with pytest.raises(ValidationError):
        BudgetCharge(d_steps=-1, reason="OK")
    with pytest.raises(ValidationError):
        BudgetCharge(reason="WHATEVER")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BudgetLimits(
            max_steps=-1, max_prompt_tokens=0, max_completion_tokens=0, max_http_requests=0
        )


# ---------- 通用：forbid / frozen / enums / ids ----------


def test_all_models_forbid_extra_and_frozen() -> None:
    models = [
        _finding(),
        _req(),
        _receipt(),
        _artifact(),
        _contract(),
        _binding(),
        Verdict(status=FindingStatus.UNKNOWN),
        BudgetCharge(reason="OK"),
        BudgetLimits(
            max_steps=1, max_prompt_tokens=1, max_completion_tokens=1, max_http_requests=1
        ),
        SpanRef(artifact_id=SeqIdGen().new_id("ev"), start=1, end=1),
        ExtractedFacts(),
    ]
    for m in models:
        cls = type(m)
        assert cls.model_config.get("extra") == "forbid", cls
        assert cls.model_config.get("frozen") is True, cls
        field = next(iter(cls.model_fields))
        with pytest.raises(ValidationError):
            setattr(m, field, getattr(m, field))
    with pytest.raises(ValidationError):
        BudgetCharge(reason="OK", surprise=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        _req(unknown_field=1)


def test_models_are_json_roundtrippable() -> None:
    f = _finding()
    assert FindingRecord.model_validate_json(f.model_dump_json()) == f
    r = _req()
    assert ExecuteRequest.model_validate_json(r.model_dump_json()) == r


def test_hypothesis_status_is_superset_of_finding_status() -> None:
    fs = {s.value for s in FindingStatus}
    hs = {s.value for s in HypothesisStatus}
    assert hs == fs | {"PROPOSED", "INVESTIGATING", "PENDING_VERIFICATION"}


def test_id_validation() -> None:
    g = SeqIdGen()
    tid = g.new_id("tsk")
    assert validate_id(tid, "tsk") == tid
    for bad in ["", "tsk", "tsk_", "tsk_123", "xxx_00000000000000000000000001", "tsk_" + "I" * 26]:
        with pytest.raises(InvalidIdError):
            validate_id(bad)
    with pytest.raises(InvalidIdError):
        validate_id(tid, "art")
    with pytest.raises(InvalidIdError):
        g.new_id("nope")


def test_ulid_encode_decode_and_generators() -> None:
    assert decode_ulid(encode_ulid(123456789, 42)) == (123456789, 42)
    assert SeqIdGen().new_id("tsk") == "tsk_00000000000000000000000001"
    g = SeqIdGen()
    assert g.new_id("tsk") != g.new_id("tsk")

    clock = FixedClock(1_700_000_000_000)
    u = UlidIdGen(clock)
    ids = [u.new_id("art") for _ in range(50)]  # 同毫秒内也必须单调且唯一
    assert ids == sorted(ids)
    assert len(set(ids)) == 50
    clock.advance(5)
    assert u.new_id("art") > ids[-1]


def test_fixtures(fixed_clock: FixedClock, seq_idgen: SeqIdGen, tmp_ledger: object) -> None:
    assert fixed_clock.now_ms() == 1_700_000_000_000
    fixed_clock.advance(10)
    assert fixed_clock.now_ms() == 1_700_000_000_010
    assert seq_idgen.new_id("tsk").endswith("1")
