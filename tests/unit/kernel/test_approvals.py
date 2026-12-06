import datetime as dt
import json

import httpx
import pytest
from starlette.testclient import TestClient
from tests.conftest import TmpLedger

from jinni.common.clock import FixedClock, SystemClock
from jinni.common.idgen import SeqIdGen, UlidIdGen
from jinni.contracts.egress import ApprovalRef, ExecuteRequest
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import (
    ActionRisk,
    ActionType,
    FindingStatus,
    Outcome,
    PolicyBlock,
    ReasonCode,
    Trust,
    VulnClass,
)
from jinni.contracts.ledger import StepIntent
from jinni.contracts.verification import ParamLoc, ResourceBinding, VerificationContract
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.replay import ReplayEgress
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerApprovalVerifier,
    LedgerIntentVerifier,
    compute_http_request_digest,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.ekg import EkgStore
from jinni.kernel.approvals import get_approved_ref, grant_write_approval, list_write_approvals
from jinni.kernel.supervisor import Supervisor
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.llm.router import FakeLLMProvider, LLMResponse, TieredLLMRouter
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.verifier import verify_contract
from jinni.report.render import CredentialLeakError
from jinni.web.demo import seed_demo


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


class _AsgiTransport(httpx.BaseTransport):
    def __init__(self, tc: TestClient) -> None:
        self._tc = tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._tc.request(
            request.method,
            str(request.url.path),
            content=request.read(),
            headers=dict(request.headers),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
        )


def _seed_put_item_task(tmp_ledger: TmpLedger, *, path_template: str = "/api/items/{id}"):
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=50, http=20)
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep_key = f"PUT api.example.com {path_template}"
    param_key = f"{ep_key}::path:id"
    batch = EkgIngestBatch(
        nodes=(
            EkgNodeSpec(
                type="Endpoint",
                canonical_key=ep_key,
                attrs={
                    "method": "PUT",
                    "host": "api.example.com",
                    "path_template": path_template,
                    "protocol": "REST",
                    "status_codes": [200],
                    "response_field_pointers": ["/data/secret_note"],
                },
                trust=Trust.UNTRUSTED_EXTERNAL,
            ),
            EkgNodeSpec(
                type="Parameter",
                canonical_key=param_key,
                attrs={
                    "where": "path",
                    "name": "id",
                    "param_kind": "object_id",
                    "sample_values": ["101"],
                },
                trust=Trust.UNTRUSTED_EXTERNAL,
            ),
            EkgNodeSpec(
                type="Principal",
                canonical_key="user_a",
                attrs={"role": "member"},
                trust=Trust.TRUSTED_LOCAL,
            ),
        ),
        edges=(
            EkgEdgeSpec(
                src_type="Endpoint",
                src_key=ep_key,
                dst_type="Parameter",
                dst_key=param_key,
                rel="HAS_PARAM",
            ),
            EkgEdgeSpec(
                src_type="Principal",
                src_key="user_a",
                dst_type="Endpoint",
                dst_key=ep_key,
                rel="OBSERVED_AS",
            ),
        ),
    )
    _, delta = ekg.ingest(task_id, source_kind="HAR", batch=batch)
    ep_id = str(next(i["node_id"] for i in delta.added if i.get("type") == "Endpoint"))
    return task_id, delta, ep_id, ep_key


@pytest.fixture
def target(tmp_path):
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    hid = read_one(db, "SELECT node_id FROM ptg_nodes WHERE type='Hypothesis'")[0]
    with Writer(db) as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE ptg_nodes SET detail_json=? WHERE node_id=?",
                (
                    json.dumps(
                        {
                            "action_risk": "STATE_MUTATING",
                            "endpoint_key": "POST target.example /api/write",
                        }
                    ),
                    hid,
                ),
            )
        )
    return tmp_path, db, tid, hid


def test_grant_revoke(target):
    _, db, tid, hid = target
    clock = SystemClock()
    with Writer(db) as writer:
        ref = grant_write_approval(
            db,
            writer,
            clock,
            UlidIdGen(clock),
            task_id=tid,
            hypothesis_id=hid,
            reason="Controlled test",
            approved_by="human",
        )
        assert ref.approval_id.startswith("apr_")
        assert get_approved_ref(db, tid, hid) == ref
        assert list_write_approvals(db, tid) == [ref]
        writer.run(
            lambda c: c.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (tid, clock.now_ms(), "WRITE_APPROVAL_REVOKED", hid, ref.model_dump_json()),
            )
        )
    assert get_approved_ref(db, tid, hid) is None
    assert get_approved_ref(db, "other", hid) is None


@pytest.mark.parametrize(
    "task,reason,by", [("other", "ok", "human"), ("same", "", "human"), ("same", "ok", "")]
)
def test_rejections(target, task, reason, by):
    _, db, tid, hid = target
    clock = SystemClock()
    with Writer(db) as writer, pytest.raises(ValueError):
        grant_write_approval(
            db,
            writer,
            clock,
            UlidIdGen(clock),
            task_id=tid if task == "same" else task,
            hypothesis_id=hid,
            reason=reason,
            approved_by=by,
        )


def test_latest_and_cli(target, capsys):
    from jinni import cli

    root, db, tid, hid = target
    args = [
        "approve",
        tid,
        hid,
        "--by",
        "researcher",
        "--reason",
        "Reviewed",
        "--data-dir",
        str(root),
    ]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)["approval_id"]
    assert cli.main(args) == 0
    latest = json.loads(capsys.readouterr().out)["approval_id"]
    assert first != latest
    assert get_approved_ref(db, tid, hid).approval_id == latest
    with Writer(db) as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE ptg_nodes SET detail_json=? WHERE node_id=?",
                (
                    json.dumps(
                        {
                            "action_risk": "STATE_MUTATING",
                            "endpoint_key": "GET target.example /read",
                        }
                    ),
                    hid,
                ),
            )
        )
    assert cli.main(args) == 2


def test_write_verification_rejects_unapproved_and_revoked(tmp_ledger: TmpLedger):
    task_id, delta, ep_id, ep_key = _seed_put_item_task(tmp_ledger)
    principals = PrincipalsConfig(
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="v:a"),
            PrincipalEntry(principal="user_b", role="member", credential_ref="v:b"),
        ),
        shared_tenancy="NO",
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_id,
                                "endpoint_key": ep_key,
                                "vuln_class": "BOLA",
                                "priority": "HIGH",
                                "rationale": "mutating item update",
                            }
                        ]
                    }
                )
            )
        ]
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    egress = ReplayEgress(tmp_ledger.cas, SeqIdGen(500), stubs=[])
    delta_res = sup.run_delta(task_id, delta, egress=egress, principals=principals)
    assert delta_res.http_requests_sent == 0
    hid = delta_res.proposed_hypotheses[0]
    assert delta_res.verdicts[hid] is FindingStatus.INDETERMINATE

    # Unapproved write hypothesis must be rejected fail-closed with 0 HTTP requests
    with pytest.raises(ValueError, match="no active write approval"):
        sup.run_approved_write_hypothesis(task_id, hid, egress=egress, principals=principals)
    assert (
        read_all(tmp_ledger.db_path, "SELECT 1 FROM step_intents WHERE task_id=?", (task_id,))
        == []
    )

    # Revoked approval must also be rejected fail-closed with 0 HTTP requests
    ref = grant_write_approval(
        tmp_ledger.db_path,
        tmp_ledger.writer,
        tmp_ledger.clock,
        tmp_ledger.idgen,
        task_id=task_id,
        hypothesis_id=hid,
        reason="Test write verification",
        approved_by="sec-lead",
    )
    tmp_ledger.writer.run(
        lambda c: c.execute(
            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
            (
                task_id,
                tmp_ledger.clock.now_ms(),
                "WRITE_APPROVAL_REVOKED",
                hid,
                ref.model_dump_json(),
            ),
        )
    )
    with pytest.raises(ValueError, match="no active write approval"):
        sup.run_approved_write_hypothesis(task_id, hid, egress=egress, principals=principals)
    assert (
        read_all(tmp_ledger.db_path, "SELECT 1 FROM step_intents WHERE task_id=?", (task_id,))
        == []
    )

    # CLI verify-write also fails closed when no active approval exists
    from jinni import cli

    today = dt.datetime.now(dt.UTC).date()
    auth_file = tmp_ledger.root / "auth.toml"
    auth_file.write_text(
        f'program_name = "t"\nauthorized_by = "sec"\nauthorized = true\n'
        f'valid_from = "{(today - dt.timedelta(days=1)).isoformat()}"\n'
        f'valid_until = "{(today + dt.timedelta(days=7)).isoformat()}"\n'
        'allowed_hosts = ["api.example.com"]\nmax_rps = 3.0\n',
        encoding="utf-8",
    )
    cfg_file = tmp_ledger.root / "jinni.toml"
    cfg_file.write_text(
        f'data_dir = "{tmp_ledger.root.as_posix()}"\n'
        'gateway_url = "http://127.0.0.1:8787"\n[llm]\nmode = "fake"\n',
        encoding="utf-8",
    )
    tmp_ledger.writer.run(
        lambda c: c.execute(
            "UPDATE tasks SET scope_json=? WHERE task_id=?",
            ('{"allowed_hosts":["api.example.com"],"excluded_hosts":[]}', task_id),
        )
    )
    assert (
        cli.main(
            [
                "verify-write",
                task_id,
                hid,
                "--auth",
                str(auth_file),
                "--config",
                str(cfg_file),
                "--llm-mode",
                "fake",
                "--data-dir",
                str(tmp_ledger.root),
            ]
        )
        == 2
    )

    # Independent verifier remains fail-closed when write_approved=False
    contract = VerificationContract(
        contract_id=tmp_ledger.idgen.new_id("ctr"),
        hypothesis_id=hid,
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key=ep_key,
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="101",
            resource_id_nonexistent="99999999",
        ),
        other_principal="user_b",
        protocol="REST",
        action_risk=ActionRisk.STATE_MUTATING,
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [BaselineSample(status_code=404, body='{"error":"not found"}')] * 2,
    )
    v = verify_contract(contract, {}, baseline)
    assert v.status is FindingStatus.INDETERMINATE
    assert ReasonCode.WRITE_INTENT_UNKNOWN in v.reason_codes


def test_write_verification_end_to_end_via_gateway(tmp_ledger: TmpLedger):
    task_id, delta, ep_id, ep_key = _seed_put_item_task(tmp_ledger)
    principals = PrincipalsConfig(
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="v:a"),
            PrincipalEntry(principal="user_b", role="member", credential_ref="v:b"),
        ),
        shared_tenancy="NO",
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_id,
                                "endpoint_key": ep_key,
                                "vuln_class": "BOLA",
                                "priority": "HIGH",
                                "rationale": "mutating item update",
                            }
                        ]
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "BOLA",
                        "other_principal": "user_b",
                        "sensitive_fields": ["/data/secret_note"],
                        "graphql_field_path": [],
                    }
                )
            ),
        ]
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )

    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer A"},
    )
    vault.set_principal(
        "user_b",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer B"},
    )

    def upstream(request: httpx.Request) -> httpx.Response:
        hdrs = {"Content-Type": "application/json"}
        if str(request.url).endswith("/99999999"):
            return httpx.Response(404, headers=hdrs, text='{"code":404,"error":"not found"}')
        return httpx.Response(
            200,
            headers=hdrs,
            text='{"code":0,"data":{"id":"101","secret_note":"vip-only"}}',
        )

    engine = GatewayEngine(
        GatewayConfig(scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))),
        cas=tmp_ledger.cas,
        intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
        approval_verifier=LedgerApprovalVerifier(tmp_ledger.db_path),
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(900),
        transport_factory=lambda _ip: httpx.MockTransport(upstream),
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [BaselineSample(status_code=404, body='{"code":404,"error":"not found"}')] * 2,
    )

    with TestClient(create_gateway_app(engine)) as tc, HttpGatewayClient(
        "http://gateway.local", transport=_AsgiTransport(tc), clock=tmp_ledger.clock
    ) as client:
        res = sup.run_delta(task_id, delta, egress=client, principals=principals, baseline=baseline)
        hid = res.proposed_hypotheses[0]
        assert res.verdicts[hid] is FindingStatus.INDETERMINATE
        assert engine.upstream_call_count == 0

        grant_write_approval(
            tmp_ledger.db_path,
            tmp_ledger.writer,
            tmp_ledger.clock,
            tmp_ledger.idgen,
            task_id=task_id,
            hypothesis_id=hid,
            reason="Controlled PUT BOLA verification",
            approved_by="sec-lead",
        )
        status, fid = sup.run_approved_write_hypothesis(
            task_id, hid, egress=client, principals=principals, baseline=baseline
        )

    assert status is FindingStatus.CONFIRMED
    assert fid.startswith("fnd_")
    assert engine.upstream_call_count == 3

    intents = read_all(
        tmp_ledger.db_path,
        "SELECT action_risk, status FROM step_intents WHERE task_id=? AND hypothesis_id=?",
        (task_id, hid),
    )
    assert len(intents) == 3
    assert all(
        r["action_risk"] == "STATE_MUTATING" and r["status"] == "COMMITTED" for r in intents
    )

    transitions = [
        (r["from_status"], r["to_status"])
        for r in read_all(
            tmp_ledger.db_path,
            "SELECT from_status, to_status FROM hypothesis_transitions "
            "WHERE hypothesis_id=? ORDER BY tr_id",
            (hid,),
        )
    ]
    assert transitions == [
        ("PROPOSED", "INVESTIGATING"),
        ("INVESTIGATING", "INDETERMINATE"),
        ("INDETERMINATE", "INVESTIGATING"),
        ("INVESTIGATING", "PENDING_VERIFICATION"),
        ("PENDING_VERIFICATION", "CONFIRMED"),
    ]

    event_kinds = {
        r["kind"]
        for r in read_all(
            tmp_ledger.db_path,
            "SELECT kind FROM events WHERE task_id=? AND ref_id=?",
            (task_id, hid),
        )
    }
    expected_kinds = {
        "WRITE_APPROVAL_GRANTED",
        "WRITE_VERIFICATION_STARTED",
        "WRITE_VERIFICATION_COMPLETED",
    }
    assert expected_kinds <= event_kinds


def test_gateway_ledger_approval_verifier_rejects_invalid_and_revoked(tmp_ledger: TmpLedger):
    task_id, delta1, _, _ = _seed_put_item_task(tmp_ledger, path_template="/api/items/{id}")
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep2_key = "PUT api.example.com /api/notes/{id}"
    _, delta2 = ekg.ingest(
        task_id,
        source_kind="HAR",
        batch=EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key=ep2_key,
                    attrs={
                        "method": "PUT",
                        "host": "api.example.com",
                        "path_template": "/api/notes/{id}",
                    },
                    trust=Trust.UNTRUSTED_EXTERNAL,
                ),
            ),
            edges=(),
        ),
    )
    ep1_id = str(next(i["node_id"] for i in delta1.added if i.get("type") == "Endpoint"))
    ep2_id = str(next(i["node_id"] for i in delta2.added if i.get("type") == "Endpoint"))
    hid1 = tmp_ledger.idgen.new_id("hyp")
    hid2 = tmp_ledger.idgen.new_id("hyp")
    now = tmp_ledger.clock.now_ms()
    ins = (
        "INSERT INTO ptg_nodes(node_id,task_id,type,status,vuln_class,target_endpoint_node,"
        "title,detail_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)"
    )
    d1 = json.dumps(
        {
            "action_risk": "STATE_MUTATING",
            "endpoint_key": "PUT api.example.com /api/items/{id}",
        }
    )
    d2 = json.dumps({"action_risk": "STATE_MUTATING", "endpoint_key": ep2_key})
    tmp_ledger.writer.run(
        lambda c: (
            c.execute(
                ins,
                (hid1, task_id, "Hypothesis", "INDETERMINATE", "BOLA", ep1_id, "h1", d1, now, now),
            ),
            c.execute(
                ins,
                (hid2, task_id, "Hypothesis", "INDETERMINATE", "BOLA", ep2_id, "h2", d2, now, now),
            ),
        )
    )

    ref2_active = grant_write_approval(
        tmp_ledger.db_path,
        tmp_ledger.writer,
        tmp_ledger.clock,
        tmp_ledger.idgen,
        task_id=task_id,
        hypothesis_id=hid2,
        reason="approved h2",
        approved_by="sec",
    )
    ref1_revoked = grant_write_approval(
        tmp_ledger.db_path,
        tmp_ledger.writer,
        tmp_ledger.clock,
        tmp_ledger.idgen,
        task_id=task_id,
        hypothesis_id=hid1,
        reason="revoked h1",
        approved_by="sec",
    )
    tmp_ledger.writer.run(
        lambda c: c.execute(
            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
            (
                task_id,
                tmp_ledger.clock.now_ms(),
                "WRITE_APPROVAL_REVOKED",
                hid1,
                ref1_revoked.model_dump_json(),
            ),
        )
    )

    engine = GatewayEngine(
        GatewayConfig(scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))),
        cas=tmp_ledger.cas,
        intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
        approval_verifier=LedgerApprovalVerifier(tmp_ledger.db_path),
        resolver=_PublicResolver(),
        transport_factory=lambda _ip: httpx.MockTransport(
            lambda _r: httpx.Response(200, text="{}")
        ),
    )
    intents = IntentStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.cas)

    for idx, bad_ref in enumerate(
        (
            ApprovalRef(approval_id="apr_forged"),
            ref1_revoked,  # revoked
            ref2_active,   # active, but belongs to hid2 rather than hid1
        )
    ):
        iid = tmp_ledger.idgen.new_id("int")
        url = "https://api.example.com/api/items/101"
        digest = compute_http_request_digest(method="PUT", url=url, principal="anon")
        intents.begin(
            StepIntent(
                intent_id=iid,
                task_id=task_id,
                step_seq=idx + 1,
                action_type=ActionType.HTTP_EXECUTE,
                action_risk=ActionRisk.STATE_MUTATING,
                idempotency_key=f"bad:{idx}",
                request_digest=digest,
                hypothesis_id=hid1,
            )
        )
        intents.mark_sent(iid)
        rcp = engine.execute(
            ExecuteRequest(
                task_id=task_id,
                intent_id=iid,
                idempotency_key=f"gw:{idx}",
                method="PUT",
                url=url,  # type: ignore[arg-type]
                principal="anon",
                action_risk=ActionRisk.STATE_MUTATING,
                approval=bad_ref,
            )
        )
        assert rcp.outcome is Outcome.BLOCKED_BY_POLICY
        assert rcp.block_reason is PolicyBlock.WRITE_NOT_APPROVED
    assert engine.upstream_call_count == 0


def test_approved_post_body_id_and_write_payload_via_gateway(tmp_ledger: TmpLedger):
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=50, http=20)
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ep_key = "POST api.example.com /api/orders/update"
    param_key = f"{ep_key}::body:order_id"
    _, delta = ekg.ingest(
        task_id,
        source_kind="OPENAPI",
        batch=EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key=ep_key,
                    attrs={
                        "method": "POST",
                        "host": "api.example.com",
                        "path_template": "/api/orders/update",
                        "protocol": "REST",
                        "status_codes": [200],
                        "response_field_pointers": ["/data/receiver_phone"],
                    },
                    trust=Trust.TRUSTED_LOCAL,
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key=param_key,
                    attrs={
                        "where": "body",
                        "name": "order_id",
                        "param_kind": "object_id",
                        "sample_values": ["101"],
                        "sources": ["OPENAPI"],
                    },
                    trust=Trust.TRUSTED_LOCAL,
                ),
                EkgNodeSpec(
                    type="Principal",
                    canonical_key="user_a",
                    attrs={"role": "member"},
                    trust=Trust.TRUSTED_LOCAL,
                ),
            ),
            edges=(
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key=ep_key,
                    dst_type="Parameter",
                    dst_key=param_key,
                    rel="HAS_PARAM",
                ),
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="user_a",
                    dst_type="Endpoint",
                    dst_key=ep_key,
                    rel="OBSERVED_AS",
                ),
            ),
        ),
    )
    ep_id = str(next(i["node_id"] for i in delta.added if i.get("type") == "Endpoint"))
    principals = PrincipalsConfig(
        principals=(
            PrincipalEntry(principal="user_a", role="member", credential_ref="v:a"),
            PrincipalEntry(principal="user_b", role="member", credential_ref="v:b"),
        ),
        shared_tenancy="NO",
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_id,
                                "endpoint_key": ep_key,
                                "vuln_class": "BOLA",
                                "priority": "HIGH",
                                "rationale": "POST body order_id update",
                            }
                        ]
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "BOLA",
                        "other_principal": "user_b",
                        "sensitive_fields": ["/data/receiver_phone"],
                        "graphql_field_path": [],
                    }
                )
            ),
        ]
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer A"},
    )
    vault.set_principal(
        "user_b",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer B"},
    )

    seen_bodies: list[dict[str, object]] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.headers.get("content-type") == "application/json"
        body_obj = json.loads(request.read().decode("utf-8"))
        seen_bodies.append(body_obj)
        assert body_obj.get("note") == "jinni-probe"
        hdrs = {"Content-Type": "application/json"}
        if body_obj.get("order_id") == "99999999":
            return httpx.Response(404, headers=hdrs, text='{"code":404,"error":"not found"}')
        return httpx.Response(
            200,
            headers=hdrs,
            text='{"code":0,"data":{"id":"101","receiver_phone":"13800138000"}}',
        )

    engine = GatewayEngine(
        GatewayConfig(scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))),
        cas=tmp_ledger.cas,
        intent_verifier=LedgerIntentVerifier(tmp_ledger.db_path),
        approval_verifier=LedgerApprovalVerifier(tmp_ledger.db_path),
        vault=vault,
        resolver=_PublicResolver(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(950),
        transport_factory=lambda _ip: httpx.MockTransport(upstream),
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [BaselineSample(status_code=404, body='{"code":404,"error":"not found"}')] * 2,
    )

    with TestClient(create_gateway_app(engine)) as tc, HttpGatewayClient(
        "http://gateway.local", transport=_AsgiTransport(tc), clock=tmp_ledger.clock
    ) as client:
        res = sup.run_delta(task_id, delta, egress=client, principals=principals, baseline=baseline)
        hid = res.proposed_hypotheses[0]
        assert res.verdicts[hid] is FindingStatus.INDETERMINATE
        assert engine.upstream_call_count == 0

        grant_write_approval(
            tmp_ledger.db_path,
            tmp_ledger.writer,
            tmp_ledger.clock,
            tmp_ledger.idgen,
            task_id=task_id,
            hypothesis_id=hid,
            reason="Controlled POST body BOLA check",
            approved_by="sec-lead",
        )

        # Credential inside write_payload must fail closed before any PTG/HTTP side effect
        with pytest.raises(CredentialLeakError):
            sup.run_approved_write_hypothesis(
                task_id,
                hid,
                egress=client,
                principals=principals,
                baseline=baseline,
                write_payload={"token": "Bearer TOPSECRETTOKEN12345"},
            )
        assert engine.upstream_call_count == 0

        status, fid = sup.run_approved_write_hypothesis(
            task_id,
            hid,
            egress=client,
            principals=principals,
            baseline=baseline,
            write_payload={"note": "jinni-probe"},
        )

    assert status is FindingStatus.CONFIRMED
    assert fid.startswith("fnd_")
    assert engine.upstream_call_count == 3
    assert [b["order_id"] for b in seen_bodies] == ["101", "99999999", "101"]
