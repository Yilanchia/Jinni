"""M1-19 确定性编排器单元测试。"""

from __future__ import annotations

import json

from tests.conftest import TmpLedger

from jinni.contracts.enums import FindingStatus, Trust
from jinni.contracts.finding import FindingRecord
from jinni.gateway.replay import ReplayEgress, ReplayStub
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import Orchestrator, load_host_baseline
from jinni.ledger.budget import BudgetLevel
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.har import ObservedExchange
from jinni.packs.webapi.openapi import parse_openapi_text
from jinni.packs.webapi.principals import parse_principals_toml
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch


def test_orchestrator_end_to_end_bola_and_state_mutating(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    # 导入 HAR（含 GET READ_ONLY 与 DELETE STATE_MUTATING）
    exs = [
        ObservedExchange(
            har_entry_index=0,
            method="GET",
            url="https://api.example.com/api/v2/orders/1001",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/api/v2/orders/1001",
            status_code=200,
            principal="user_a",
        ),
        ObservedExchange(
            har_entry_index=1,
            method="DELETE",
            url="https://api.example.com/api/v2/orders/1001",
            scheme="https",
            host="api.example.com",
            port=443,
            path="/api/v2/orders/1001",
            status_code=204,
            principal="user_a",
        ),
    ]
    store.ingest(task_id, "HAR", templates_to_ekg_batch(cluster_exchanges(exs)))

    # 叠加上 OpenAPI 语义参数名 orderId
    oa = parse_openapi_text(
        """
openapi: "3.0.3"
servers:
  - url: https://api.example.com
paths:
  /api/v2/orders/{orderId}:
    get:
      parameters:
        - name: orderId
          in: path
          schema:
            type: string
""",
        trust=Trust.TRUSTED_LOCAL,
    )
    store.ingest(task_id, "OPENAPI", oa.batch)

    principals = parse_principals_toml(
        """
shared_tenancy = "NO"
[[principals]]
principal = "user_a"
credential_ref = "vault://user_a"
[[principals]]
principal = "user_b"
credential_ref = "vault://user_b"
"""
    )

    orch = Orchestrator(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
    )
    hyp_ids = orch.hypothesize(task_id, rule="authz_diff", principals=principals)
    assert len(hyp_ids) == 2

    # 校验优先选中 OpenAPI 语义参数名 orderId
    detail_rows = tmp_ledger.query(
        "SELECT node_id, detail_json FROM ptg_nodes WHERE task_id=? ORDER BY node_id",
        (task_id,),
    )
    get_hyp_id = ""
    del_hyp_id = ""
    for nid, djson in detail_rows:
        d = json.loads(str(djson))
        if d["method"] == "GET":
            assert d["id_param"] == {"where": "path", "name": "orderId"}
            assert d["resource_id_owned"] == "1001"
            get_hyp_id = str(nid)
        else:
            assert d["id_param"] == {"where": "path", "name": "id"}
            del_hyp_id = str(nid)

    egress = ReplayEgress(
        tmp_ledger.cas,
        tmp_ledger.idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/api/v2/orders/1001",
                status_code=200,
                body=json.dumps({"data": {"id": 1001, "receiver_phone": "13800138000"}}),
            ),
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/api/v2/orders/99999999",
                status_code=404,
                body='{"error": "not found"}',
            ),
            ReplayStub(
                principal="user_b",
                method="GET",
                url="https://api.example.com/api/v2/orders/1001",
                status_code=200,
                body=json.dumps({"data": {"id": 1001, "receiver_phone": "13800138000"}}),
            ),
        ],
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=404, body='{"error": "not found"}'),
            BaselineSample(status_code=200, body='{"code": 40401}'),
        ],
    )

    v_get = orch.run_verification(
        task_id,
        get_hyp_id,
        egress=egress,
        principals=principals,
        baseline=baseline,
        sensitive_fields=("/data/receiver_phone",),
    )
    assert v_get.status is FindingStatus.CONFIRMED
    assert egress.call_count == 3

    # STATE_MUTATING 不发任何请求（call_count 仍为 3）
    v_del = orch.run_verification(task_id, del_hyp_id, egress=egress, principals=principals)
    assert v_del.status is FindingStatus.INDETERMINATE
    assert egress.call_count == 3

    # HostBaseline 已落入 host_baselines 表
    persisted_bl = load_host_baseline(tmp_ledger.db_path, task_id, "https://api.example.com")
    assert persisted_bl is not None
    assert persisted_bl.confidence == "HIGH"

    # FindingRecord 已落盘且通过契约校验
    f_rows = tmp_ledger.query("SELECT record_json FROM findings WHERE task_id=?", (task_id,))
    assert len(f_rows) == 2
    for (rjson,) in f_rows:
        FindingRecord.model_validate_json(str(rjson))


def test_orchestrator_budget_exhausted(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=1, http=1)
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    store.ingest(
        task_id,
        "HAR",
        templates_to_ekg_batch(
            cluster_exchanges(
                [
                    ObservedExchange(
                        har_entry_index=0,
                        method="GET",
                        url="https://api.example.com/api/v1/orders/1001",
                        scheme="https",
                        host="api.example.com",
                        port=443,
                        path="/api/v1/orders/1001",
                        status_code=200,
                        principal="user_a",
                    )
                ]
            )
        ),
    )
    orch = Orchestrator(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
    )
    hids = orch.hypothesize(task_id)
    assert len(hids) == 1
    egress = ReplayEgress(
        tmp_ledger.cas,
        tmp_ledger.idgen,
        stubs=[
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/api/v1/orders/1001",
                status_code=200,
                body='{"id": 1001}',
            )
        ],
    )
    verdict = orch.run_verification(task_id, hids[0], egress=egress)
    assert verdict.status is FindingStatus.BUDGET_EXHAUSTED
