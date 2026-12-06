"""M1-06：启动恢复（Recovery）。"""

from __future__ import annotations

import sqlite3

from jinni.contracts.enums import ActionRisk, ReasonCode
from jinni.ledger import recovery
from tests.conftest import TmpLedger


def _add_hypothesis(tl: TmpLedger, task_id: str, status: str = "INVESTIGATING") -> str:
    hid = tl.idgen.new_id("hyp")
    now = tl.clock.now_ms()

    def cmd(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO ptg_nodes(node_id,task_id,type,status,title,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (hid, task_id, "Hypothesis", status, "test hyp", now, now),
        )

    tl.writer.run(cmd)
    return hid


def _add_artifact(tl: TmpLedger, task_id: str, sha: str) -> str:
    aid = tl.idgen.new_id("art")
    now = tl.clock.now_ms()

    def cmd(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO artifacts(artifact_id,task_id,kind,trust,sha256,size_bytes,"
            "media_type,sanitized,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (aid, task_id, "HTTP_RAW", "UNTRUSTED_EXTERNAL", sha, 10, "text/plain", 1, now),
        )

    tl.writer.run(cmd)
    return aid


def test_rule1_sent_state_mutating_becomes_unknown_and_updates_hyp(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    hid = _add_hypothesis(tmp_ledger, tid, "INVESTIGATING")
    i = tmp_ledger.new_intent(tid, risk=ActionRisk.STATE_MUTATING, hypothesis_id=hid)
    tmp_ledger.intents.begin(i)
    tmp_ledger.intents.mark_sent(i.intent_id)

    rep = recovery.run(tmp_ledger.writer, tmp_ledger.clock, task_id=tid)
    assert rep.unknown_intents == (i.intent_id,)
    assert rep.hypotheses_unknown == (hid,)
    assert tmp_ledger.intent_status(i.intent_id) == "UNKNOWN"
    assert tmp_ledger.query("SELECT status FROM ptg_nodes WHERE node_id=?", (hid,)) == [
        ("UNKNOWN",)
    ]
    evs = tmp_ledger.query("SELECT kind, ref_id FROM events WHERE task_id=?", (tid,))
    assert ("RECOVERY_UNKNOWN", i.intent_id) in evs
    trs = tmp_ledger.query(
        "SELECT from_status, to_status, reason_code FROM hypothesis_transitions"
        " WHERE hypothesis_id=?",
        (hid,),
    )
    assert trs == [("INVESTIGATING", "UNKNOWN", ReasonCode.WRITE_INTENT_UNKNOWN.value)]


def test_rule2_sent_read_only_and_pure_become_aborted(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    i_ro = tmp_ledger.new_intent(tid, risk=ActionRisk.READ_ONLY)
    i_pure = tmp_ledger.new_intent(tid, risk=ActionRisk.PURE)
    for intent in (i_ro, i_pure):
        tmp_ledger.intents.begin(intent)
        tmp_ledger.intents.mark_sent(intent.intent_id)

    rep = recovery.run(tmp_ledger.writer, tmp_ledger.clock, task_id=tid)
    assert set(rep.retryable_intents) == {i_ro.intent_id, i_pure.intent_id}
    assert tmp_ledger.intent_status(i_ro.intent_id) == "ABORTED"
    assert tmp_ledger.intent_status(i_pure.intent_id) == "ABORTED"


def test_rule3_pending_becomes_aborted(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    i = tmp_ledger.new_intent(tid, risk=ActionRisk.STATE_MUTATING)
    tmp_ledger.intents.begin(i)

    rep = recovery.run(tmp_ledger.writer, tmp_ledger.clock, task_id=tid)
    assert rep.aborted_pending == (i.intent_id,)
    assert rep.unknown_intents == ()
    assert tmp_ledger.intent_status(i.intent_id) == "ABORTED"


def test_rule4_orphan_blobs_reported_only_deleted_with_gc(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    kept_sha = tmp_ledger.cas.put(b"referenced")
    orphan_sha = tmp_ledger.cas.put(b"orphan")
    _add_artifact(tmp_ledger, tid, kept_sha)

    # 宽限期内不报告
    rep_grace = recovery.run(
        tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, orphan_grace_s=3600.0
    )
    assert rep_grace.orphan_blobs == ()

    # 超过宽限期：仅报告不删除
    rep_report = recovery.run(
        tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, orphan_grace_s=0.0
    )
    assert rep_report.orphan_blobs == (orphan_sha,)
    assert rep_report.gc_removed == 0
    assert tmp_ledger.cas.exists(orphan_sha)

    # --gc 才删除
    rep_gc = recovery.run(
        tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, orphan_grace_s=0.0, gc=True
    )
    assert rep_gc.orphan_blobs == (orphan_sha,)
    assert rep_gc.gc_removed == 1
    assert not tmp_ledger.cas.exists(orphan_sha)
    assert tmp_ledger.cas.exists(kept_sha)


def test_rule5_recovery_is_idempotent(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    hid = _add_hypothesis(tmp_ledger, tid)
    i = tmp_ledger.new_intent(tid, risk=ActionRisk.STATE_MUTATING, hypothesis_id=hid)
    tmp_ledger.intents.begin(i)
    tmp_ledger.intents.mark_sent(i.intent_id)

    rep1 = recovery.run(tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, task_id=tid)
    assert not rep1.is_noop
    rep2 = recovery.run(tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, task_id=tid)
    assert rep2.is_noop
    assert rep2.unknown_intents == ()
    assert len(tmp_ledger.query("SELECT * FROM events WHERE kind='RECOVERY_UNKNOWN'")) == 1


def test_mixed_scenario_all_rules_together(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    hid = _add_hypothesis(tmp_ledger, tid)
    i_pend = tmp_ledger.new_intent(tid, risk=ActionRisk.READ_ONLY)
    i_ro = tmp_ledger.new_intent(tid, risk=ActionRisk.READ_ONLY)
    i_mut = tmp_ledger.new_intent(tid, risk=ActionRisk.STATE_MUTATING, hypothesis_id=hid)
    i_done = tmp_ledger.new_intent(tid, risk=ActionRisk.STATE_MUTATING)

    tmp_ledger.intents.begin(i_pend)
    tmp_ledger.intents.begin(i_ro)
    tmp_ledger.intents.mark_sent(i_ro.intent_id)
    tmp_ledger.intents.begin(i_mut)
    tmp_ledger.intents.mark_sent(i_mut.intent_id)
    tmp_ledger.intents.begin(i_done)
    tmp_ledger.intents.mark_sent(i_done.intent_id)
    tmp_ledger.intents.commit(tmp_ledger.receipt_for(i_done))

    orphan = tmp_ledger.cas.put(b"dangling")

    rep = recovery.run(
        tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, orphan_grace_s=0.0
    )
    assert rep.aborted_pending == (i_pend.intent_id,)
    assert rep.retryable_intents == (i_ro.intent_id,)
    assert rep.unknown_intents == (i_mut.intent_id,)
    assert rep.hypotheses_unknown == (hid,)
    assert rep.orphan_blobs == (orphan,)
    assert tmp_ledger.intent_status(i_done.intent_id) == "COMMITTED"

    # 第二次空操作
    rep2 = recovery.run(
        tmp_ledger.writer, tmp_ledger.clock, cas=tmp_ledger.cas, orphan_grace_s=0.0
    )
    assert rep2.is_noop
    assert rep2.orphan_blobs == (orphan,)
