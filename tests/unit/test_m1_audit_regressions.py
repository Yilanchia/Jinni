"""M1 审计报告全量 P0（P0-1 ～ P0-5）与 P1（P1-1 ～ P1-6）负向/边界回归测试。"""

from __future__ import annotations

import base64
import gzip
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from jinni.common.errors import SpanOutOfRange
from jinni.common.idgen import SeqIdGen
from jinni.contracts.artifact import MAX_SPAN_BYTES, Artifact, SpanRef
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import (
    ActionRisk,
    ArtifactKind,
    FindingStatus,
    Outcome,
    Trust,
    VulnClass,
)
from jinni.contracts.ledger import BudgetCharge, StepReceipt
from jinni.contracts.verification import (
    GraphQLTarget,
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    VerificationContract,
)
from jinni.eval.harness import verify_manifest
from jinni.gateway.replay import ReplayEgress, ReplayStub
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import Orchestrator, register_artifact
from jinni.ledger import budget, recovery
from jinni.ledger.budget import BudgetLevel as BL
from jinni.ledger.cas import Cas
from jinni.ledger.errors import CasCorrupt, CasNotFound, IllegalTransition
from jinni.materials import read_l2
from jinni.packs.webapi.fingerprint import BaselineSample, HostBaseline, build_host_baseline
from jinni.packs.webapi.graphql import FieldOutcome, evaluate_graphql_response
from jinni.packs.webapi.har import ObservedExchange, parse_har_dict, parse_har_file
from jinni.packs.webapi.openapi import OpenApiError, parse_openapi_text
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.sanitize import sanitize_entry
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch
from jinni.packs.webapi.verifier import ReplayObservation, verify_contract
from jinni.report.render import CredentialLeakError, assert_no_credentials
from tests.conftest import TmpLedger


def _baseline() -> HostBaseline:
    return build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=404, body='{"error": "not found"}'),
            BaselineSample(status_code=200, body='{"code": 40401, "msg": "not found"}'),
        ],
    )


def _mk_obs(
    idgen: SeqIdGen,
    *,
    principal: str,
    status: int,
    body: str,
    outcome: Outcome = Outcome.OK,
) -> tuple[str, ReplayObservation]:
    rid = idgen.new_id("rcp")
    rcp = ExecuteReceipt(
        intent_id=idgen.new_id("int"),
        outcome=outcome,
        status_code=status,
        evidence_id=idgen.new_id("ev"),
        elapsed_ms=5,
        attempt=1,
    )
    return rid, ReplayObservation(receipt=rcp, principal=principal, body=body)


# =====================================================================
# P0-1：裁决器硬准入（强制实验组 Outcome.OK + 2xx；收紧空 sensitive_fields）
# =====================================================================


@pytest.mark.parametrize(
    ("exp_status", "exp_outcome"),
    [
        (500, Outcome.UPSTREAM_ERROR),
        (400, Outcome.OK),
        (405, Outcome.OK),
        (422, Outcome.OK),
        (429, Outcome.OK),
        (302, Outcome.OK),
    ],
)
def test_p0_1_verifier_rejects_non_2xx_or_upstream_error(
    exp_status: int, exp_outcome: Outcome
) -> None:
    idgen = SeqIdGen(start=1)
    pos_id, pos_obs = _mk_obs(
        idgen,
        principal="user_a",
        status=200,
        body='{"api_version": "2.0", "code": 0, "data": {"phone": "13800138000"}}',
    )
    neg_id, neg_obs = _mk_obs(
        idgen, principal="user_a", status=404, body='{"error": "not found"}'
    )
    exp_id, exp_obs = _mk_obs(
        idgen,
        principal="user_b",
        status=exp_status,
        outcome=exp_outcome,
        body='{"api_version": "2.0", "error": "rejected"}',
    )
    ctr = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key="GET api.example.com /api/v1/orders/{id}",
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b",
        protocol="REST",
        sensitive_fields=(),
        shared_tenancy="NO",
        action_risk=ActionRisk.READ_ONLY,
        replay=ReplaySet(positive=pos_id, negative=neg_id, cross=exp_id),
    )
    verdict = verify_contract(
        ctr, {pos_id: pos_obs, neg_id: neg_obs, exp_id: exp_obs}, _baseline()
    )
    assert verdict.status is not FindingStatus.CONFIRMED
    assert verdict.status is FindingStatus.INDETERMINATE


def test_p0_1_empty_sensitive_fields_blocks_envelope_echo_bool_and_downgrades_private() -> None:
    idgen = SeqIdGen(start=1)
    # 仅回显 order_id / 公共包络 api_version / 布尔 ok=false / 0 常量 -> 不得 CONFIRMED
    pos_id, pos_obs = _mk_obs(
        idgen,
        principal="user_a",
        status=200,
        body=(
            '{"api_version": "2.0", "order_id": "1001", "ok": false,'
            ' "zero": 0, "data": {"phone": "13800138000"}}'
        ),
    )
    neg_id, neg_obs = _mk_obs(
        idgen, principal="user_a", status=404, body='{"error": "not found"}'
    )
    exp_id, exp_obs = _mk_obs(
        idgen,
        principal="user_b",
        status=200,
        body='{"api_version": "2.0", "order_id": "1001", "ok": false, "zero": 0, "msg": "denied"}',
    )
    ctr = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key="GET api.example.com /api/v1/orders/{id}",
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b",
        protocol="REST",
        sensitive_fields=(),
        shared_tenancy="NO",
        action_risk=ActionRisk.READ_ONLY,
        replay=ReplaySet(positive=pos_id, negative=neg_id, cross=exp_id),
    )
    v1 = verify_contract(ctr, {pos_id: pos_obs, neg_id: neg_obs, exp_id: exp_obs}, _baseline())
    assert v1.status in (FindingStatus.RETRACTED, FindingStatus.INDETERMINATE)

    # 即使命中真实私有字段，未显式提供 sensitive_fields 时最高降级为 NEEDS_HUMAN_INPUT
    exp2_id, exp2_obs = _mk_obs(
        idgen,
        principal="user_b",
        status=200,
        body='{"api_version": "2.0", "data": {"phone": "13800138000"}}',
    )
    ctr2 = ctr.model_copy(
        update={"replay": ReplaySet(positive=pos_id, negative=neg_id, cross=exp2_id)}
    )
    v2 = verify_contract(ctr2, {pos_id: pos_obs, neg_id: neg_obs, exp2_id: exp2_obs}, _baseline())
    assert v2.status is FindingStatus.NEEDS_HUMAN_INPUT
    assert v2.questions_for_human


# =====================================================================
# P0-2：GraphQL 子路径报错、批量响应不吞错、掩码校验与编排全链路
# =====================================================================


def test_p0_2_graphql_descendant_error_batch_no_fallback_and_masked_value() -> None:
    target = GraphQLTarget(operation_name="GetOrder", field_path=("order",))
    # 1. 容器字段子路径报错 -> ERRORED（而非 OK）
    partial_err = {
        "data": {"order": {"id": "1001", "receiverPhone": None}},
        "errors": [
            {"path": ["order", "receiverPhone"], "extensions": {"code": "FORBIDDEN"}}
        ],
    }
    res = evaluate_graphql_response(partial_err, target)
    assert res.outcome is FieldOutcome.ERRORED
    assert res.auth_denied is True

    # 2. 批量响应中目标项 FORBIDDEN 且第 0 项为无关成功项 -> 不得回退第 0 项吞错
    batch_resp = [
        {"data": {"viewer": {"name": "bob"}}},
        {"data": None, "errors": [{"path": ["order"], "extensions": {"code": "FORBIDDEN"}}]},
    ]
    res_batch = evaluate_graphql_response(batch_resp, target)
    assert res_batch.outcome is FieldOutcome.ERRORED
    assert res_batch.auth_denied is True

    # 3. 目标字段值被掩码脱敏 -> verifier 判 RETRACTED
    idgen = SeqIdGen(start=1)
    leaf_target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "receiverPhone"))
    pos_id, pos_obs = _mk_obs(
        idgen,
        principal="user_a",
        status=200,
        body='{"data": {"order": {"id": "1001", "receiverPhone": "13800138000", "tag": "vip"}}}',
    )
    neg_id, neg_obs = _mk_obs(
        idgen, principal="user_a", status=200, body='{"data": {"order": null}}'
    )
    exp_id, exp_obs = _mk_obs(
        idgen,
        principal="user_b",
        status=200,
        body='{"data": {"order": {"id": "1001", "receiverPhone": "138****0000", "tag": "vip"}}}',
    )
    ctr = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key="POST api.example.com /graphql#op=GetOrder",
            id_param=ParamLoc(where="graphql_var", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b",
        protocol="GRAPHQL",
        graphql=leaf_target,
        sensitive_fields=("/data/order/tag",),
        shared_tenancy="NO",
        action_risk=ActionRisk.READ_ONLY,
        replay=ReplaySet(positive=pos_id, negative=neg_id, cross=exp_id),
    )
    verdict = verify_contract(
        ctr, {pos_id: pos_obs, neg_id: neg_obs, exp_id: exp_obs}, _baseline()
    )
    assert verdict.status is FindingStatus.RETRACTED


def test_p0_2_orchestrator_graphql_query_readonly_and_mutation_blocked(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BL.TASK, task_id, steps=20, http=20)
    exs = [
        ObservedExchange(
            har_entry_index=0,
            method="POST",
            url="https://api.example.com/graphql",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/graphql",
            request_body=json.dumps(
                {
                    "operationName": "GetOrder",
                    "query": "query GetOrder($id: ID!) { order(id: $id) { id receiverPhone } }",
                    "variables": {"id": "1001"},
                }
            ),
            status_code=200,
            response_body='{"data": {"order": {"id": "1001", "receiverPhone": "13800138000"}}}',
            principal="user_a",
        ),
        ObservedExchange(
            har_entry_index=1,
            method="POST",
            url="https://api.example.com/graphql",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/graphql",
            request_body=json.dumps(
                {
                    "operationName": "CancelOrder",
                    "query": "mutation CancelOrder($id: ID!) { cancelOrder(id: $id) { ok } }",
                    "variables": {"id": "1001"},
                }
            ),
            status_code=200,
            response_body='{"data": {"cancelOrder": {"ok": true}}}',
            principal="user_a",
        ),
    ]
    tpls = cluster_exchanges(exs)
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ekg.ingest(task_id, "HAR", templates_to_ekg_batch(tpls))

    orch = Orchestrator(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
    )
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", role="user", credential_ref="vault://a"),
            PrincipalEntry(principal="user_b", role="user", credential_ref="vault://b"),
        ),
    )
    hids = orch.hypothesize(task_id, principals=principals)
    assert len(hids) == 2

    rows = tmp_ledger.query(
        "SELECT node_id, detail_json FROM ptg_nodes WHERE task_id=? AND type='Hypothesis'",
        (task_id,),
    )
    by_op = {json.loads(r[1])["operation_name"]: (str(r[0]), json.loads(r[1])) for r in rows}
    assert by_op["GetOrder"][1]["action_risk"] == ActionRisk.READ_ONLY.value
    assert by_op["CancelOrder"][1]["action_risk"] == ActionRisk.STATE_MUTATING.value

    egress = ReplayEgress(
        tmp_ledger.cas,
        tmp_ledger.idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="POST",
                url="https://api.example.com/graphql",
                body_contains='"1001"',
                status_code=200,
                body='{"data": {"order": {"id": "1001", "receiverPhone": "13800138000"}}}',
            ),
            ReplayStub(
                principal="user_a",
                method="POST",
                url="https://api.example.com/graphql",
                body_contains='"99999999"',
                status_code=200,
                body='{"data": {"order": null}}',
            ),
            ReplayStub(
                principal="user_b",
                method="POST",
                url="https://api.example.com/graphql",
                body_contains='"1001"',
                status_code=200,
                body='{"data": {"order": {"id": "1001", "receiverPhone": "13800138000"}}}',
            ),
        ],
    )
    v_query = orch.run_verification(
        task_id,
        by_op["GetOrder"][0],
        egress=egress,
        principals=principals,
        baseline=_baseline(),
        sensitive_fields=("/data/order/receiverPhone",),
    )
    assert v_query.status is FindingStatus.CONFIRMED
    assert egress.call_count == 3

    # mutation 仍被拦下不发包
    v_mut = orch.run_verification(
        task_id, by_op["CancelOrder"][0], egress=egress, principals=principals
    )
    assert v_mut.status is FindingStatus.INDETERMINATE
    assert egress.call_count == 3


# =====================================================================
# P0-3 & P1-3：脱敏穿透、Base64/URL/JSON 递归/截断文本 & render 大小写
# =====================================================================


def test_p0_3_and_p1_3_sanitize_hardening_and_render_case_insensitive() -> None:
    canary_b64_bad = "CANARY_INVALID_B64_SECRET_999"
    canary_mime = "CANARY_MIME_WRAP_TOKEN_888"
    canary_frag = "CANARY_FRAGMENT_ACCESS_777"
    canary_loc = "CANARY_LOCATION_KEY_666"
    canary_redir = "CANARY_REDIRECT_URL_555"
    canary_arr = "CANARY_JSON_ARRAY_TOK_444"
    canary_nested = "CANARY_JSON_NESTED_SEC_333"
    canary_trunc = "CANARY_TRUNCATED_JSON_222"

    mime_wrapped_b64 = base64.b64encode(
        json.dumps({"token": canary_mime}).encode("utf-8")
    ).decode("ascii")
    mime_wrapped_b64 = mime_wrapped_b64[:12] + "\r\n " + mime_wrapped_b64[12:]

    entry: dict[str, Any] = {
        "request": {
            "method": "POST",
            "url": f"https://sso.example.com/cb#access_token={canary_frag}&state=ok",
            "headers": [
                {"name": "Referer", "value": f"https://sso.example.com/login?api_key={canary_loc}"}
            ],
            "postData": {
                "mimeType": "application/json",
                "text": json.dumps(
                    {
                        "tokens": [canary_arr],
                        "secret": {"value": canary_nested},
                    }
                ),
            },
        },
        "response": {
            "status": 302,
            "redirectURL": f"https://app.example.com/home?token={canary_redir}",
            "headers": [
                {"name": "Location", "value": f"https://app.example.com/cb?token={canary_loc}"},
                {
                    "name": "Content-Location",
                    "value": f"https://app.example.com/doc?secret={canary_loc}",
                },
            ],
            "content": {
                "mimeType": "application/json",
                "encoding": "base64",
                "text": mime_wrapped_b64,
            },
        },
    }
    san, _ = sanitize_entry(entry)
    assert san is not None
    dumped = json.dumps(san)
    for c in (canary_mime, canary_frag, canary_loc, canary_redir, canary_arr, canary_nested):
        assert c not in dumped
    # 确认 MIME 折行 Base64 已成功解码脱敏而非清空
    decoded_resp = base64.b64decode(san["response"]["content"]["text"]).decode("utf-8")
    assert "«REDACTED:" in decoded_resp

    # 非法 Base64（误标 encoding: base64 的明文）必须清空，har.py 也不得回退放行
    bad_b64_har = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://api.example.com/x"},
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "encoding": "base64",
                            "text": f'{{"password": "{canary_b64_bad}"}}',
                        },
                    },
                }
            ]
        }
    }
    har_res = parse_har_dict(bad_b64_har)
    assert len(har_res.exchanges) == 1
    assert canary_b64_bad not in har_res.exchanges[0].response_body
    assert har_res.exchanges[0].response_body == ""

    # 截断半截 JSON 与 NDJSON 敏感键值对兜底
    trunc_entry = {
        "request": {"method": "GET", "url": "https://api.example.com/nd"},
        "response": {
            "status": 200,
            "content": {
                "mimeType": "application/json",
                "text": f'{{"ok": true}}\n{{"password": "{canary_trunc}", "broken": ',
            },
        },
    }
    san_trunc, _ = sanitize_entry(trunc_entry)
    assert san_trunc is not None
    assert canary_trunc not in san_trunc["response"]["content"]["text"]

    # render.py 大小写不敏感金丝雀检测（小写 bearer / Basic）
    with pytest.raises(CredentialLeakError):
        assert_no_credentials("header: bearer abcdefgh12345678")
    with pytest.raises(CredentialLeakError):
        assert_no_credentials("Authorization: Basic dXNlcjpwYXNzMTIzNA==")


# =====================================================================
# P0-4 & P1-6：发包前预算预检、触顶实扣、UNKNOWN 拦截、CAS 必校验与自愈
# =====================================================================


def test_p0_4_budget_precheck_blocks_before_egress_and_unknown_guard(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    # max_http_requests = 0 -> 发包前直接拦截，egress.call_count 必须为 0
    tmp_ledger.add_budget(task_id, BL.TASK, task_id, steps=10, http=0)
    exs = [
        ObservedExchange(
            har_entry_index=0,
            method="GET",
            url="https://api.example.com/api/v1/orders/1001",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/api/v1/orders/1001",
            status_code=200,
            response_body='{"data": {"phone": "13800138000"}}',
            principal="user_a",
        )
    ]
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ekg.ingest(task_id, "HAR", templates_to_ekg_batch(cluster_exchanges(exs)))
    orch = Orchestrator(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
    )
    hids = orch.hypothesize(task_id)
    assert len(hids) == 1
    egress = ReplayEgress(tmp_ledger.cas, tmp_ledger.idgen)
    v = orch.run_verification(task_id, hids[0], egress=egress)
    assert v.status is FindingStatus.BUDGET_EXHAUSTED
    assert egress.call_count == 0
    # 终态 BUDGET_EXHAUSTED 不可重入验证
    with pytest.raises(IllegalTransition):
        orch.run_verification(task_id, hids[0], egress=egress)
    assert egress.call_count == 0


def test_p0_4_and_p1_6_unknown_recovery_blocks_reentry_and_findings_exit_4(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BL.TASK, task_id, steps=10, http=10)
    exs = [
        ObservedExchange(
            har_entry_index=0,
            method="GET",
            url="https://api.example.com/api/v1/orders/1001",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/api/v1/orders/1001",
            status_code=200,
            response_body='{"data": {"phone": "13800138000"}}',
            principal="user_a",
        )
    ]
    ekg = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    ekg.ingest(task_id, "HAR", templates_to_ekg_batch(cluster_exchanges(exs)))
    orch = Orchestrator(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
    )
    hids = orch.hypothesize(task_id)
    hid = hids[0]

    # 模拟写操作在 SENT 后崩溃 -> recovery 熔断为 UNKNOWN 并物化 findings
    write_intent = tmp_ledger.new_intent(
        task_id, risk=ActionRisk.STATE_MUTATING, hypothesis_id=hid, key="mut-crash"
    )
    tmp_ledger.intents.begin(write_intent)
    tmp_ledger.intents.mark_sent(write_intent.intent_id)

    rep = recovery.run(tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, task_id=task_id)
    assert write_intent.intent_id in rep.unknown_intents
    assert hid in rep.hypotheses_unknown

    # 1. ptg.has_active_or_retracted 阻止对 UNKNOWN 端点重复立项
    assert orch.hypothesize(task_id) == []

    # 2. run_verification 入口严格拦截 UNKNOWN 假设，不发包
    egress = ReplayEgress(tmp_ledger.cas, tmp_ledger.idgen)
    with pytest.raises(IllegalTransition):
        orch.run_verification(task_id, hid, egress=egress)
    assert egress.call_count == 0

    # 3. jinni findings 返回退出码 4
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "jinni.cli",
            "findings",
            task_id,
            "--data-dir",
            str(tmp_ledger.db_path.parent),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert r.returncode == 4, r.stderr
    assert '"UNKNOWN"' in r.stdout


def test_p1_6_intent_commit_cas_required_and_cas_put_self_heal_and_overshoot_charge(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BL.TASK, task_id, steps=1, http=1)

    # 1. Cas.put 对同字节数损坏文件覆盖自愈
    payload = b"hello-jinni-cas"
    sha = tmp_ledger.cas.put(payload)
    blob_path = tmp_ledger.cas.path_for(sha)
    blob_path.write_bytes(b"X" * len(payload))
    assert not tmp_ledger.cas.verify(sha)
    tmp_ledger.cas.put(payload)
    assert tmp_ledger.cas.verify(sha)
    assert tmp_ledger.cas.get(sha) == payload

    # 2. IntentStore.commit 在 evidence_artifact_id 非空但省略 evidence_sha256 时仍必校验 CAS
    art = Artifact(
        artifact_id=tmp_ledger.idgen.new_id("art"),
        kind=ArtifactKind.HTTP_RAW,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=sha,
        size_bytes=len(payload),
        media_type="application/json",
        sanitized=True,
    )
    art_id = register_artifact(tmp_ledger.writer, tmp_ledger.clock, task_id=task_id, artifact=art)
    # 篡改 CAS 文件 -> 省略 evidence_sha256 也必须抛出 CasCorrupt
    blob_path.write_bytes(b"Y" * len(payload))
    intent = tmp_ledger.new_intent(task_id, key="k-cas-check")
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)
    rcp = StepReceipt(
        receipt_id=tmp_ledger.idgen.new_id("rcp"),
        intent_id=intent.intent_id,
        outcome=Outcome.OK,
        evidence_artifact_id=art_id,
        summary={"status_code": 200},
    )
    with pytest.raises(CasCorrupt):
        tmp_ledger.intents.commit(rcp)

    # 删除 CAS 文件 -> 必须抛出 CasNotFound
    tmp_ledger.cas.remove(sha)
    with pytest.raises(CasNotFound):
        tmp_ledger.intents.commit(rcp)

    # 自愈后提交，且传入超限 charge（d_http_requests=2 > max=1）-> 触顶实扣写入 ledger
    tmp_ledger.cas.put(payload)
    c_res = tmp_ledger.intents.commit(
        rcp, charge=BudgetCharge(d_steps=1, d_http_requests=2, reason="FAILED")
    )
    assert c_res.budget_outcome is not None and not c_res.budget_outcome.ok
    st = tmp_ledger.writer.run(lambda c: budget.get_state(c, task_id, BL.TASK, task_id))
    assert st.exhausted is True
    assert st.used_http_requests == 2
    ledger_rows = tmp_ledger.query("SELECT reason, d_http_requests FROM budget_ledger")
    assert ledger_rows == [("FAILED", 2)]


# =====================================================================
# P0-5 & P1-4：OpenAPI DAG 炸弹/深层响应/YAML 锚点、read_l2 隔离与 64KiB、Gzip/HAR/Manifest
# =====================================================================


def test_p0_5_and_p1_4_openapi_dag_bomb_deep_response_and_yaml_anchor_bomb() -> None:
    # 1. 7 层 16 叉无环 $ref DAG 金字塔 -> 触发 max_expanded_nodes 防 OOM
    schemas: dict[str, Any] = {"L7": {"type": "string"}}
    for lvl in range(6, 0, -1):
        schemas[f"L{lvl}"] = {
            "type": "object",
            "properties": {
                f"f{i}": {"$ref": f"#/components/schemas/L{lvl + 1}"} for i in range(16)
            },
        }
    dag_doc = {
        "openapi": "3.0.3",
        "paths": {
            "/bomb": {
                "get": {
                    "parameters": [
                        {"name": "p", "in": "query", "schema": {"$ref": "#/components/schemas/L1"}}
                    ]
                }
            }
        },
        "components": {"schemas": schemas},
    }
    with pytest.raises(OpenApiError, match="max expanded nodes"):
        parse_openapi_text(json.dumps(dag_doc), max_expanded_nodes=500)

    # 2. 不含 $ref 但 responses 嵌套 25 层的标准 OpenAPI 3.x -> 正常解析不误报 CircularRefError
    deep_resp: dict[str, Any] = {"type": "string"}
    for i in range(25):
        deep_resp = {"type": "object", "properties": {f"lvl_{i}": deep_resp}}
    deep_doc = {
        "openapi": "3.0.3",
        "paths": {
            "/users/{user_id}": {
                "get": {
                    "parameters": [{"name": "user_id", "in": "path", "schema": {"type": "string"}}],
                    "responses": {"200": {"content": {"application/json": {"schema": deep_resp}}}},
                }
            }
        },
    }
    res = parse_openapi_text(json.dumps(deep_doc))
    assert any(n.type == "Endpoint" for n in res.batch.nodes)

    # 3. YAML Anchor Bomb -> 被 _BoundedSafeLoader 展开节点上限拦截
    yaml_bomb = (
        "openapi: '3.0.3'\n"
        "a: &a ['x','x','x','x','x','x','x','x','x','x']\n"
        "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
        "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
        "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\n"
        "e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\n"
        "f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n"
        "paths:\n  /x:\n    get:\n      summary: ok\n"
    )
    with pytest.raises(OpenApiError, match="YAML"):
        parse_openapi_text(yaml_bomb)


def test_p1_4_read_l2_task_isolation_span_bytes_limit_gzip_har_and_manifest(
    tmp_ledger: TmpLedger, tmp_path: Path
) -> None:
    t1 = tmp_ledger.add_task()
    t2 = tmp_ledger.add_task()

    # 1. read_l2 task_id 隔离
    data_t1 = b'{"secret": "task1_only"}\n'
    sha1 = tmp_ledger.cas.put(data_t1)
    art1 = Artifact(
        artifact_id=tmp_ledger.idgen.new_id("art"),
        kind=ArtifactKind.HTTP_RAW,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=sha1,
        size_bytes=len(data_t1),
        media_type="application/json",
        sanitized=True,
    )
    aid1 = register_artifact(tmp_ledger.writer, tmp_ledger.clock, task_id=t1, artifact=art1)
    span1 = SpanRef(artifact_id=aid1, part="whole", unit="line", start=1, end=1)
    res_ok = read_l2.read(tmp_ledger.db_path, tmp_ledger.cas, span1, task_id=t1)
    assert res_ok.tainted is not None and "task1_only" in res_ok.tainted.text
    with pytest.raises(KeyError):
        read_l2.read(tmp_ledger.db_path, tmp_ledger.cas, span1, task_id=t2)

    # 2. 单行超过 MAX_SPAN_BYTES (64 KiB) -> 抛 SpanOutOfRange
    huge_line = b"a" * (MAX_SPAN_BYTES + 1024)
    sha_huge = tmp_ledger.cas.put(huge_line)
    art_huge = Artifact(
        artifact_id=tmp_ledger.idgen.new_id("art"),
        kind=ArtifactKind.SOURCE,
        trust=Trust.TRUSTED_LOCAL,
        sha256=sha_huge,
        size_bytes=len(huge_line),
        media_type="text/plain",
        sanitized=False,
    )
    aid_huge = register_artifact(
        tmp_ledger.writer, tmp_ledger.clock, task_id=t1, artifact=art_huge
    )
    with pytest.raises(SpanOutOfRange):
        read_l2.read(
            tmp_ledger.db_path,
            tmp_ledger.cas,
            SpanRef(artifact_id=aid_huge, part="whole", unit="line", start=1, end=1),
            task_id=t1,
        )

    # 3. Gzip Bomb 被限流拦截并整条丢弃
    bomb_raw = gzip.compress(b"A" * (17 * 1024 * 1024))
    bomb_entry = {
        "request": {"method": "GET", "url": "https://api.example.com/gz"},
        "response": {
            "status": 200,
            "content": {
                "mimeType": "text/plain",
                "encoding": "base64",
                "text": base64.b64encode(bomb_raw).decode("ascii"),
            },
        },
    }
    san_bomb, san_rep = sanitize_entry(bomb_entry)
    assert san_bomb is None and san_rep.dropped_entries == 1

    # 4. 超大 HAR 文件体积限制
    har_file = tmp_path / "big.har"
    har_file.write_text('{"log": {"entries": []}}', encoding="utf-8")
    with pytest.raises(ValueError, match="max_file_bytes"):
        parse_har_file(har_file, max_file_bytes=4)

    # 5. manifest.sha256 路径穿越校验
    gdir = tmp_path / "golden_evil"
    gdir.mkdir()
    (gdir / "manifest.sha256").write_text("0" * 64 + "  ../../etc/passwd\n", encoding="utf-8")
    with pytest.raises(ValueError, match="path traversal"):
        verify_manifest(gdir)


# =====================================================================
# P1-1、P1-2 & P1-5：分层依赖、契约校验、CLI 制品登记、Windows 锁重试与 JINNI_DATA_DIR
# =====================================================================


def test_p1_1_packs_does_not_transitively_import_ledger() -> None:
    code = (
        "import sys; "
        "import jinni.packs.base, jinni.packs.webapi.openapi, jinni.packs.webapi.template; "
        "loaded = [m for m in sys.modules "
        "if m == 'jinni.ledger' or m.startswith('jinni.ledger.')]; "
        "assert not loaded, f'packs transitively imported ledger: {loaded}'"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr


def test_p1_2_replay_set_distinct_principal_match_and_execute_request_e5() -> None:
    idgen = SeqIdGen(start=1)
    r1 = idgen.new_id("rcp")
    r2 = idgen.new_id("rcp")

    # ReplaySet 槽位重复 receipt_id 拒绝
    with pytest.raises(ValidationError, match="distinct"):
        ReplaySet(positive=r1, negative=r2, cross=r1)

    # verify_contract 主体不一致拒绝 CONFIRMED
    pos_id, pos_obs = _mk_obs(
        idgen, principal="user_a", status=200, body='{"data": {"phone": "13800138000"}}'
    )
    neg_id, neg_obs = _mk_obs(
        idgen, principal="user_a", status=404, body='{"error": "not found"}'
    )
    # 冒充 cross 但实际主体是 user_a
    fake_cross_id, fake_cross_obs = _mk_obs(
        idgen, principal="user_a", status=200, body='{"data": {"phone": "13800138000"}}'
    )
    ctr = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key="GET api.example.com /api/v1/orders/{id}",
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="999999",
        ),
        other_principal="user_b",
        protocol="REST",
        sensitive_fields=("/data/phone",),
        shared_tenancy="NO",
        action_risk=ActionRisk.READ_ONLY,
        replay=ReplaySet(positive=pos_id, negative=neg_id, cross=fake_cross_id),
    )
    v = verify_contract(
        ctr,
        {pos_id: pos_obs, neg_id: neg_obs, fake_cross_id: fake_cross_obs},
        _baseline(),
    )
    assert v.status is FindingStatus.INDETERMINATE

    # ExecuteRequest E5：REST POST/DELETE 标 READ_ONLY 拒绝；GraphQL query POST 标 READ_ONLY 放行
    for m in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(ValidationError, match="E5"):
            ExecuteRequest(
                task_id=idgen.new_id("tsk"),
                intent_id=idgen.new_id("int"),
                idempotency_key=f"k-{m}",
                method=m,  # type: ignore[arg-type]
                url="https://api.example.com/items",  # type: ignore[arg-type]
                principal="user_a",
                action_risk=ActionRisk.READ_ONLY,
            )

    gql_body = base64.b64encode(
        json.dumps({"query": "query GetOrder { order { id } }"}).encode("utf-8")
    ).decode("ascii")
    ok_gql = ExecuteRequest(
        task_id=idgen.new_id("tsk"),
        intent_id=idgen.new_id("int"),
        idempotency_key="k-gql-q",
        method="POST",
        url="https://api.example.com/graphql",  # type: ignore[arg-type]
        body_b64=gql_body,
        principal="user_a",
        action_risk=ActionRisk.READ_ONLY,
    )
    assert ok_gql.action_risk is ActionRisk.READ_ONLY


def test_p1_5_cas_replace_retry_and_cli_env_data_dir_and_artifact_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. CAS _replace 短暂 PermissionError 重试成功
    cas = Cas(tmp_path / "blobs")
    orig_replace = os.replace
    calls = {"n": 0}

    def _flaky_replace(src: Any, dst: Any) -> None:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise PermissionError("simulated defender lock")
        orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", _flaky_replace)
    sha = cas.put(b"retry-ok")
    assert calls["n"] == 3
    assert cas.verify(sha)

    # 2. JINNI_DATA_DIR 默认回退 + import openapi (含 GraphQL SDL) 登记 artifacts 表
    data_dir = tmp_path / "env_data"
    env = {**os.environ, "JINNI_DATA_DIR": str(data_dir)}
    r_init = subprocess.run(
        [sys.executable, "-m", "jinni.cli", "init"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert r_init.returncode == 0, r_init.stderr

    scope_f = tmp_path / "scope.toml"
    scope_f.write_text('allowed_hosts = ["api.example.com"]\n', encoding="utf-8")
    budget_f = tmp_path / "budget.toml"
    budget_f.write_text("max_steps = 10\nmax_http_requests = 10\n", encoding="utf-8")
    r_tc = subprocess.run(
        [
            sys.executable,
            "-m",
            "jinni.cli",
            "task",
            "create",
            "--name",
            "sdl-test",
            "--scope",
            str(scope_f),
            "--budget",
            str(budget_f),
        ],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert r_tc.returncode == 0, r_tc.stderr
    tid = json.loads(r_tc.stdout)["task_id"]

    sdl_f = tmp_path / "schema.graphql"
    sdl_f.write_text("type Query { order(id: ID!): String }\n", encoding="utf-8")
    r_sdl = subprocess.run(
        [sys.executable, "-m", "jinni.cli", "import", "openapi", tid, str(sdl_f)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert r_sdl.returncode == 0, r_sdl.stderr
    sdl_out = json.loads(r_sdl.stdout)
    assert sdl_out["is_graphql_sdl"] is True
    assert sdl_out["artifact_id"].startswith("art_")
