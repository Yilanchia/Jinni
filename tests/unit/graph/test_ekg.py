"""M1-12 EKG 与快照增量差分单元测试。"""

from __future__ import annotations

import json

import pytest
from tests.conftest import TmpLedger

from jinni.graph.ekg import EkgStore, make_node_id
from jinni.ledger.errors import FaultInjected
from jinni.ledger.faults import ENV_VAR, reset_hits
from jinni.packs.webapi.har import ObservedExchange
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch


def _ex(
    path: str,
    *,
    method: str = "GET",
    query: tuple[tuple[str, str], ...] = (),
    resp_body: str = "",
    status: int = 200,
    principal: str = "user_a",
    idx: int = 0,
) -> ObservedExchange:
    return ObservedExchange(
        har_entry_index=idx,
        method=method,
        url=f"https://api.example.com{path}",
        scheme="https",
        host="api.example.com",
        port=443,
        path=path,
        query_params=query,
        response_body=resp_body,
        status_code=status,
        principal=principal,
    )


def test_deterministic_node_id() -> None:
    nid1 = make_node_id("Endpoint", "GET api.example.com /api/v1/orders/{id}", task_id="tsk_1")
    nid2 = make_node_id("Endpoint", "GET api.example.com /api/v1/orders/{id}", task_id="tsk_1")
    nid_other = make_node_id("Endpoint", "GET api.example.com /api/v1/orders/{id}", task_id="tsk_2")
    assert nid1 == nid2
    assert nid1 != nid_other
    assert nid1.startswith("Endpoint:")
    assert len(nid1.split(":")[1]) == 16


def test_idempotent_reimport_and_empty_delta(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    tpls = cluster_exchanges([_ex("/api/v1/orders/101")])
    batch = templates_to_ekg_batch(tpls)

    _, delta1 = store.ingest(task_id, "HAR", batch)
    assert delta1.is_empty is False
    assert len(delta1.added) >= 1

    nodes_after_1 = tmp_ledger.query("SELECT COUNT(*) FROM ekg_nodes WHERE task_id=?", (task_id,))[
        0
    ][0]
    edges_after_1 = tmp_ledger.query("SELECT COUNT(*) FROM ekg_edges WHERE task_id=?", (task_id,))[
        0
    ][0]

    # 同一批再次导入：节点/边数不变，delta 为空
    _, delta2 = store.ingest(task_id, "HAR", batch)
    assert delta2.is_empty is True
    assert delta2.added == ()
    assert delta2.changed == ()

    nodes_after_2 = tmp_ledger.query("SELECT COUNT(*) FROM ekg_nodes WHERE task_id=?", (task_id,))[
        0
    ][0]
    edges_after_2 = tmp_ledger.query("SELECT COUNT(*) FROM ekg_edges WHERE task_id=?", (task_id,))[
        0
    ][0]
    assert nodes_after_2 == nodes_after_1
    assert edges_after_2 == edges_after_1


def test_added_endpoint_and_param_signature_change_delta(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    b1 = templates_to_ekg_batch(cluster_exchanges([_ex("/api/v1/orders/101")]))
    store.ingest(task_id, "HAR", b1)

    # 追加新端点
    b2 = templates_to_ekg_batch(
        cluster_exchanges([_ex("/api/v1/orders/101"), _ex("/api/v1/users/me", idx=1)])
    )
    _, d2 = store.ingest(task_id, "HAR", b2)
    assert d2.is_empty is False
    assert any(
        item.get("canonical_key") == "GET api.example.com /api/v1/users/me" for item in d2.added
    )

    # 参数签名变化：已有端点新增 query 参数
    b3 = templates_to_ekg_batch(
        cluster_exchanges(
            [
                _ex("/api/v1/orders/101", query=(("include", "items"),)),
                _ex("/api/v1/users/me", idx=1),
            ]
        )
    )
    _, d3 = store.ingest(task_id, "HAR", b3)
    assert d3.is_empty is False
    assert any(
        item.get("canonical_key") == "GET api.example.com /api/v1/orders/{id}"
        for item in d3.changed
    )


def test_owns_edge_only_for_provable_creation(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    exs = [
        # POST 201 返回新建资源 id -> 写 OWNS
        _ex(
            "/api/v1/orders",
            method="POST",
            status=201,
            resp_body=json.dumps({"order_id": "ord_999"}),
            principal="user_a",
            idx=0,
        ),
        # GET 200 不证明创建 -> 不写 OWNS
        _ex(
            "/api/v1/orders/100",
            method="GET",
            status=200,
            resp_body=json.dumps({"order_id": "100"}),
            principal="user_b",
            idx=1,
        ),
    ]
    store.ingest(task_id, "HAR", templates_to_ekg_batch(cluster_exchanges(exs)))
    owns_rows = tmp_ledger.query(
        "SELECT src, dst FROM ekg_edges WHERE task_id=? AND rel='OWNS'", (task_id,)
    )
    assert len(owns_rows) == 1
    assert owns_rows[0][0] == make_node_id("Principal", "user_a", task_id=task_id)


def test_batch_failure_rolls_back_atomically(
    tmp_ledger: TmpLedger, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    batch = templates_to_ekg_batch(cluster_exchanges([_ex("/api/v1/orders/101")]))

    reset_hits()
    monkeypatch.setenv(ENV_VAR, "during_import_batch:raise")
    with pytest.raises(FaultInjected):
        store.ingest(task_id, "HAR", batch)
    monkeypatch.delenv(ENV_VAR, raising=False)

    assert tmp_ledger.query("SELECT COUNT(*) FROM snapshots WHERE task_id=?", (task_id,))[0][0] == 0
    assert tmp_ledger.query("SELECT COUNT(*) FROM ekg_nodes WHERE task_id=?", (task_id,))[0][0] == 0
    assert tmp_ledger.query("SELECT COUNT(*) FROM ekg_edges WHERE task_id=?", (task_id,))[0][0] == 0
    assert (
        tmp_ledger.query("SELECT COUNT(*) FROM graph_deltas WHERE task_id=?", (task_id,))[0][0] == 0
    )
