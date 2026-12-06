"""M1-19 PTG 状态机单元测试。"""

from __future__ import annotations

import sqlite3

import pytest
from tests.conftest import TmpLedger

from jinni.contracts.enums import HypothesisStatus, ReasonCode, Trust, VulnClass
from jinni.graph.ekg import EkgIngestBatch, EkgNodeSpec, EkgStore, make_node_id
from jinni.graph.ptg import (
    ALLOWED_HYPOTHESIS_TRANSITIONS,
    PtgStore,
    check_transition,
    transition_hypothesis,
)
from jinni.ledger.errors import IllegalTransition

H = HypothesisStatus


def test_ptg_transition_matrix_exhaustive() -> None:
    for frm in H:
        allowed = ALLOWED_HYPOTHESIS_TRANSITIONS[frm]
        for to in H:
            if to in allowed:
                check_transition(frm, to)
            elif frm is H.INDETERMINATE and to is H.INVESTIGATING:
                with pytest.raises(IllegalTransition):
                    check_transition(frm, to, refresh_credentials=False)
                check_transition(frm, to, refresh_credentials=True)
            else:
                with pytest.raises(IllegalTransition):
                    check_transition(frm, to)


def _seed_endpoint(ledger: TmpLedger, task_id: str, key: str) -> str:
    store = EkgStore(ledger.writer, ledger.clock, ledger.idgen)
    store.ingest(
        task_id,
        "HAR",
        EkgIngestBatch(
            nodes=(EkgNodeSpec(type="Endpoint", canonical_key=key, trust=Trust.TRUSTED_LOCAL),)
        ),
    )
    return make_node_id("Endpoint", key, task_id=task_id)


def test_terminal_protection_and_anti_reentry(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    ep_id = _seed_endpoint(tmp_ledger, task_id, "GET api.example.com /api/v1/orders/{id}")
    ptg = PtgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    hid = ptg.create(
        task_id=task_id,
        vuln_class=VulnClass.BOLA,
        target_endpoint_node=ep_id,
        title="BOLA test",
    )
    assert hid is not None

    # 防重入：活跃假设不重复创建
    assert (
        ptg.create(
            task_id=task_id,
            vuln_class=VulnClass.BOLA,
            target_endpoint_node=ep_id,
            title="dup",
        )
        is None
    )

    ptg.transition(hid, H.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
    ptg.transition(hid, H.RETRACTED, ReasonCode.SOFT404_MATCH)

    # 终态保护
    with pytest.raises(IllegalTransition):
        ptg.transition(hid, H.CONFIRMED, ReasonCode.FOUR_POINT_PASS)

    # 已 RETRACTED 的 (端点, 类别) 不可重复立项
    assert (
        ptg.create(
            task_id=task_id,
            vuln_class=VulnClass.BOLA,
            target_endpoint_node=ep_id,
            title="re-propose",
        )
        is None
    )


def test_transition_and_audit_same_transaction_rollback(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    ep_id = _seed_endpoint(tmp_ledger, task_id, "GET api.example.com /api/v1/items/{id}")
    ptg = PtgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    hid = ptg.create(
        task_id=task_id,
        vuln_class=VulnClass.UNAUTH,
        target_endpoint_node=ep_id,
        title="UNAUTH",
    )
    assert hid is not None

    def _failing_txn(conn: sqlite3.Connection) -> None:
        transition_hypothesis(
            conn,
            hypothesis_id=hid,
            to_status=H.INVESTIGATING,
            reason_code=ReasonCode.FOUR_POINT_PASS,
            ts=tmp_ledger.clock.now_ms(),
        )
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        tmp_ledger.writer.run(_failing_txn)

    # 回滚后状态与审计表均未改变
    assert (
        tmp_ledger.query("SELECT status FROM ptg_nodes WHERE node_id=?", (hid,))[0][0]
        == H.PROPOSED.value
    )
    assert (
        tmp_ledger.query(
            "SELECT COUNT(*) FROM hypothesis_transitions WHERE hypothesis_id=?", (hid,)
        )[0][0]
        == 0
    )
