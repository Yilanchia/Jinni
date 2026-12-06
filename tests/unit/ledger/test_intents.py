"""M1-05：StepIntent / StepReceipt 两阶段协议。"""

from __future__ import annotations

import sqlite3

import pytest

from jinni.contracts.enums import ActionRisk, Outcome
from jinni.contracts.ledger import BudgetCharge
from jinni.ledger import budget, faults
from jinni.ledger.budget import BudgetLevel as L
from jinni.ledger.errors import (
    CasCorrupt,
    CasNotFound,
    FaultInjected,
    IdempotencyKeyConflict,
    IdempotencyKeyRetired,
    IllegalTransition,
    IntentInFlight,
    IntentNotFound,
)
from jinni.ledger.intents import ALLOWED_TRANSITIONS, IntentStatus, check_transition, transition
from tests.conftest import TmpLedger


def test_normal_lifecycle_with_cas_mutation_and_budget(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    tmp_ledger.add_budget(tid, L.TASK, tid, steps=10, http=10)
    intent = tmp_ledger.new_intent(tid, risk=ActionRisk.READ_ONLY, key="k-ok")

    res = tmp_ledger.intents.begin(intent)
    assert res.created and res.cached_receipt is None
    assert tmp_ledger.intent_status(intent.intent_id) == "PENDING"

    tmp_ledger.intents.mark_sent(intent.intent_id)
    assert tmp_ledger.intent_status(intent.intent_id) == "SENT"

    sha = tmp_ledger.cas.put(b"HTTP/1.1 200 OK\r\n\r\n{}")
    rcp = tmp_ledger.receipt_for(intent, Outcome.OK)

    def mut(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
            (tid, tmp_ledger.clock.now_ms(), "MUTATED", intent.intent_id, "{}"),
        )

    c_res = tmp_ledger.intents.commit(
        rcp,
        mutations=[mut],
        charge=BudgetCharge(d_steps=1, d_http_requests=1, reason="OK"),
        evidence_sha256=sha,
    )
    assert c_res.receipt_id == rcp.receipt_id
    assert c_res.budget_outcome is not None and c_res.budget_outcome.ok
    assert tmp_ledger.intent_status(intent.intent_id) == "COMMITTED"
    rcp_rows = tmp_ledger.query(
        "SELECT * FROM step_receipts WHERE intent_id=?", (intent.intent_id,)
    )
    assert len(rcp_rows) == 1
    assert len(tmp_ledger.query("SELECT * FROM events WHERE kind='MUTATED'")) == 1
    st = tmp_ledger.writer.run(lambda c: budget.get_state(c, tid, L.TASK, tid))
    assert st.used_steps == 1 and st.used_http_requests == 1


def test_duplicate_idempotency_key_returns_cached_receipt(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    i1 = tmp_ledger.new_intent(tid, key="dup-key", digest="same")
    tmp_ledger.intents.begin(i1)
    tmp_ledger.intents.mark_sent(i1.intent_id)
    rcp = tmp_ledger.receipt_for(i1)
    tmp_ledger.intents.commit(rcp)

    i2 = tmp_ledger.new_intent(tid, key="dup-key", digest="same")
    res = tmp_ledger.intents.begin(i2)
    assert not res.created
    assert res.intent_id == i1.intent_id
    assert res.cached_receipt == rcp

    # 同 key 但不同 digest → 冲突
    i3 = tmp_ledger.new_intent(tid, key="dup-key", digest="diff")
    with pytest.raises(IdempotencyKeyConflict):
        tmp_ledger.intents.begin(i3)


def test_duplicate_key_when_in_flight_or_retired(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    i1 = tmp_ledger.new_intent(tid, key="k-flight", digest="d")
    tmp_ledger.intents.begin(i1)
    with pytest.raises(IntentInFlight):  # PENDING
        tmp_ledger.intents.begin(tmp_ledger.new_intent(tid, key="k-flight", digest="d"))

    tmp_ledger.intents.mark_sent(i1.intent_id)
    with pytest.raises(IntentInFlight):  # SENT
        tmp_ledger.intents.begin(tmp_ledger.new_intent(tid, key="k-flight", digest="d"))

    # UNKNOWN 也视为 in-flight 拒绝重复执行
    tmp_ledger.writer.run(lambda c: transition(c, i1.intent_id, IntentStatus.UNKNOWN, 1))
    with pytest.raises(IntentInFlight):
        tmp_ledger.intents.begin(tmp_ledger.new_intent(tid, key="k-flight", digest="d"))

    # ABORTED → 旧 key 作废
    i2 = tmp_ledger.new_intent(tid, key="k-aborted", digest="d")
    tmp_ledger.intents.begin(i2)
    tmp_ledger.intents.abort(i2.intent_id)
    with pytest.raises(IdempotencyKeyRetired):
        tmp_ledger.intents.begin(tmp_ledger.new_intent(tid, key="k-aborted", digest="d"))


def test_commit_mid_txn_fault_rolls_back_all(
    tmp_ledger: TmpLedger, monkeypatch: pytest.MonkeyPatch
) -> None:
    tid = tmp_ledger.add_task()
    tmp_ledger.add_budget(tid, L.TASK, tid, steps=10, http=10)
    intent = tmp_ledger.new_intent(tid, key="k-fail")
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)
    rcp = tmp_ledger.receipt_for(intent)

    def mut(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
            (tid, 1, "SHOULD_ROLLBACK", intent.intent_id, "{}"),
        )

    faults.reset_hits()
    monkeypatch.setenv(faults.ENV_VAR, "inside_commit_txn_before_commit:raise")
    with pytest.raises(FaultInjected):
        tmp_ledger.intents.commit(
            rcp,
            mutations=[mut],
            charge=BudgetCharge(d_steps=2, d_http_requests=1, reason="OK"),
        )
    monkeypatch.delenv(faults.ENV_VAR, raising=False)
    faults.reset_hits()

    # 全部回滚：intent 仍为 SENT、无回执、无事件、预算未扣
    assert tmp_ledger.intent_status(intent.intent_id) == "SENT"
    assert tmp_ledger.query("SELECT * FROM step_receipts") == []
    assert tmp_ledger.query("SELECT * FROM events WHERE kind='SHOULD_ROLLBACK'") == []
    st = tmp_ledger.writer.run(lambda c: budget.get_state(c, tid, L.TASK, tid))
    assert st.used_steps == 0 and st.used_http_requests == 0
    assert tmp_ledger.query("SELECT * FROM budget_ledger") == []


def test_commit_requires_valid_cas_evidence(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    intent = tmp_ledger.new_intent(tid)
    tmp_ledger.intents.begin(intent)
    tmp_ledger.intents.mark_sent(intent.intent_id)
    rcp = tmp_ledger.receipt_for(intent)

    with pytest.raises(CasNotFound):
        tmp_ledger.intents.commit(rcp, evidence_sha256="0" * 64)

    sha = tmp_ledger.cas.put(b"good")
    tmp_ledger.cas.path_for(sha).write_bytes(b"corrupted")
    with pytest.raises(CasCorrupt):
        tmp_ledger.intents.commit(rcp, evidence_sha256=sha)
    assert tmp_ledger.intent_status(intent.intent_id) == "SENT"


def test_state_transition_matrix_exhaustive(tmp_ledger: TmpLedger) -> None:
    """穷举 5x5 状态转移矩阵，验证所有合法与非法转移。"""
    for src in IntentStatus:
        for dst in IntentStatus:
            if dst in ALLOWED_TRANSITIONS[src]:
                check_transition(src, dst)
            else:
                with pytest.raises(IllegalTransition):
                    check_transition(src, dst)

    # DB 层同样拒绝非法转移（例如 PENDING 直接 commit、COMMITTED 再 mark_sent）
    tid = tmp_ledger.add_task()
    i1 = tmp_ledger.new_intent(tid, key="m1")
    tmp_ledger.intents.begin(i1)
    with pytest.raises(IllegalTransition):
        tmp_ledger.intents.commit(tmp_ledger.receipt_for(i1))

    tmp_ledger.intents.mark_sent(i1.intent_id)
    tmp_ledger.intents.commit(tmp_ledger.receipt_for(i1))
    with pytest.raises(IllegalTransition):
        tmp_ledger.intents.mark_sent(i1.intent_id)
    with pytest.raises(IllegalTransition):
        tmp_ledger.intents.abort(i1.intent_id)

    with pytest.raises(IntentNotFound):
        tmp_ledger.intents.mark_sent("int_00000000000000000000000000")
