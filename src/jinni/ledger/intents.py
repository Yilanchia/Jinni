"""StepIntent / StepReceipt 两阶段协议。

顺序铁律：begin(PENDING 落盘) → mark_sent(SENT 落盘) → 才可调用 EgressPort.execute →
证据先写 CAS(fsync) → commit（单事务：回执 + 图谱变更 + 预算扣减 + intent→COMMITTED）。
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from jinni.common.clock import Clock
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.ledger import budget
from jinni.ledger.cas import Cas
from jinni.ledger.errors import (
    CasCorrupt,
    CasNotFound,
    IdempotencyKeyConflict,
    IdempotencyKeyRetired,
    IllegalTransition,
    IntentInFlight,
    IntentNotFound,
)
from jinni.ledger.faults import fault_point
from jinni.ledger.writer import Writer

Mutation = Callable[[sqlite3.Connection], None]


class IntentStatus(StrEnum):
    PENDING = "PENDING"
    SENT = "SENT"
    COMMITTED = "COMMITTED"
    UNKNOWN = "UNKNOWN"
    ABORTED = "ABORTED"


S = IntentStatus
ALLOWED_TRANSITIONS: dict[IntentStatus, frozenset[IntentStatus]] = {
    S.PENDING: frozenset({S.SENT, S.ABORTED}),
    S.SENT: frozenset({S.COMMITTED, S.UNKNOWN, S.ABORTED}),
    S.COMMITTED: frozenset(),
    S.UNKNOWN: frozenset(),
    S.ABORTED: frozenset(),
}


def check_transition(frm: IntentStatus, to: IntentStatus) -> None:
    if to not in ALLOWED_TRANSITIONS[frm]:
        raise IllegalTransition(f"{frm} -> {to}")


def transition(conn: sqlite3.Connection, intent_id: str, to: IntentStatus, ts: int) -> None:
    """事务内的状态转移（校验转移表）。"""
    row = conn.execute("SELECT status FROM step_intents WHERE intent_id=?", (intent_id,)).fetchone()
    if row is None:
        raise IntentNotFound(intent_id)
    check_transition(IntentStatus(row["status"]), to)
    if to is IntentStatus.SENT:
        conn.execute(
            "UPDATE step_intents SET status=?, sent_at=? WHERE intent_id=?",
            (to.value, ts, intent_id),
        )
    else:
        conn.execute("UPDATE step_intents SET status=? WHERE intent_id=?", (to.value, intent_id))


@dataclass(frozen=True)
class BeginResult:
    intent_id: str
    created: bool
    cached_receipt: StepReceipt | None = None
    budget_outcome: budget.ChargeOutcome | None = None


@dataclass(frozen=True)
class CommitResult:
    receipt_id: str
    budget_outcome: budget.ChargeOutcome | None


def _load_receipt(conn: sqlite3.Connection, intent_id: str) -> StepReceipt:
    r = conn.execute("SELECT * FROM step_receipts WHERE intent_id=?", (intent_id,)).fetchone()
    return StepReceipt(
        receipt_id=r["receipt_id"],
        intent_id=r["intent_id"],
        outcome=r["outcome"],
        evidence_artifact_id=r["evidence_artifact_id"],
        summary=json.loads(r["summary_json"]),
    )


class IntentStore:
    def __init__(self, writer: Writer, clock: Clock, cas: Cas | None = None) -> None:
        self._w = writer
        self._clock = clock
        self._cas = cas

    # ---- 阶段 1：落 PENDING（支持发包前同事务预算预检） ----
    def begin(
        self,
        intent: StepIntent,
        *,
        precheck_charge: BudgetCharge | None = None,
        worker_run_id: str | None = None,
    ) -> BeginResult:
        def cmd(conn: sqlite3.Connection) -> BeginResult:
            existing = conn.execute(
                "SELECT intent_id, status, request_digest FROM step_intents"
                " WHERE task_id=? AND idempotency_key=?",
                (intent.task_id, intent.idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["request_digest"] != intent.request_digest:
                    raise IdempotencyKeyConflict(intent.idempotency_key)
                status = IntentStatus(existing["status"])
                if status is IntentStatus.COMMITTED:
                    return BeginResult(
                        existing["intent_id"], False, _load_receipt(conn, existing["intent_id"])
                    )
                if status is IntentStatus.ABORTED:
                    raise IdempotencyKeyRetired(intent.idempotency_key)
                raise IntentInFlight(f"{intent.idempotency_key} is {status}")
            if precheck_charge is not None:
                has_task_budget = conn.execute(
                    "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=?",
                    (intent.task_id, intent.task_id),
                ).fetchone()
                if has_task_budget is not None:
                    owners = budget.resolve_owners(
                        conn, intent.task_id, intent.hypothesis_id, worker_run_id
                    )
                    pre_out = budget.check_and_mark_exhausted(
                        conn, intent.task_id, owners, precheck_charge
                    )
                    if not pre_out.ok:
                        return BeginResult(intent.intent_id, False, None, pre_out)
            conn.execute(
                "INSERT INTO step_intents(intent_id, task_id, step_seq, action_type, action_risk,"
                " idempotency_key, request_digest, status, hypothesis_id, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    intent.intent_id,
                    intent.task_id,
                    intent.step_seq,
                    intent.action_type.value,
                    intent.action_risk.value,
                    intent.idempotency_key,
                    intent.request_digest,
                    IntentStatus.PENDING.value,
                    intent.hypothesis_id,
                    self._clock.now_ms(),
                ),
            )
            return BeginResult(intent.intent_id, True)

        res = self._w.run(cmd, name="intent.begin")
        if res.created:
            fault_point("after_intent_begin")
        return res

    # ---- 阶段 2：落 SENT（之后才允许真正发送） ----
    def mark_sent(self, intent_id: str) -> None:
        self._w.run(
            lambda conn: transition(conn, intent_id, IntentStatus.SENT, self._clock.now_ms()),
            name="intent.mark_sent",
        )
        fault_point("after_mark_sent")

    # ---- 阶段 3：单事务提交 ----
    def commit(
        self,
        receipt: StepReceipt,
        mutations: Sequence[Mutation] = (),
        *,
        charge: BudgetCharge | None = None,
        worker_run_id: str | None = None,
        evidence_sha256: str | None = None,
    ) -> CommitResult:
        if evidence_sha256 is not None:
            # 先落盘后提交：证据必须已在 CAS 且哈希正确
            if self._cas is None:
                raise ValueError("evidence_sha256 given but no CAS configured")
            if not self._cas.exists(evidence_sha256):
                raise CasNotFound(evidence_sha256)
            if not self._cas.verify(evidence_sha256):
                raise CasCorrupt(evidence_sha256)
        fault_point("after_cas_fsync_before_commit")

        def cmd(conn: sqlite3.Connection) -> CommitResult:
            now = self._clock.now_ms()
            row = conn.execute(
                "SELECT task_id, hypothesis_id, status FROM step_intents WHERE intent_id=?",
                (receipt.intent_id,),
            ).fetchone()
            if row is None:
                raise IntentNotFound(receipt.intent_id)
            check_transition(IntentStatus(row["status"]), IntentStatus.COMMITTED)
            if IntentStatus(row["status"]) is not IntentStatus.SENT:
                raise IllegalTransition(f"commit requires SENT, got {row['status']}")
            # 先执行 mutations（如写入 artifacts 行），满足 step_receipts.evidence_artifact_id 外键
            for m in mutations:
                m(conn)
            # P1-6：receipt.evidence_artifact_id 非空时必须校验 CAS（不可省略 evidence_sha256 绕过）
            if receipt.evidence_artifact_id is not None and evidence_sha256 is None:
                if self._cas is None:
                    raise ValueError("evidence_artifact_id given but no CAS configured")
                art_row = conn.execute(
                    "SELECT sha256 FROM artifacts WHERE artifact_id=?",
                    (receipt.evidence_artifact_id,),
                ).fetchone()
                if art_row is None:
                    raise CasNotFound(receipt.evidence_artifact_id)
                art_sha = str(art_row["sha256"])
                if not self._cas.exists(art_sha):
                    raise CasNotFound(art_sha)
                if not self._cas.verify(art_sha):
                    raise CasCorrupt(art_sha)
            conn.execute(
                "INSERT INTO step_receipts(receipt_id, intent_id, task_id, outcome,"
                " evidence_artifact_id, summary_json, committed_at) VALUES (?,?,?,?,?,?,?)",
                (
                    receipt.receipt_id,
                    receipt.intent_id,
                    row["task_id"],
                    receipt.outcome.value,
                    receipt.evidence_artifact_id,
                    json.dumps(receipt.summary, sort_keys=True, separators=(",", ":")),
                    now,
                ),
            )
            outcome: budget.ChargeOutcome | None = None
            if charge is not None:
                owners = budget.resolve_owners(
                    conn, row["task_id"], row["hypothesis_id"], worker_run_id
                )
                outcome = budget.charge(
                    conn,
                    row["task_id"],
                    owners,
                    charge,
                    intent_id=receipt.intent_id,
                    ts=now,
                    allow_overshoot_record=True,
                )
            transition(conn, receipt.intent_id, IntentStatus.COMMITTED, now)
            fault_point("inside_commit_txn_before_commit")
            return CommitResult(receipt.receipt_id, outcome)

        res = self._w.run(cmd, name="intent.commit")
        fault_point("after_commit")
        return res

    def abort(self, intent_id: str) -> None:
        self._w.run(
            lambda conn: transition(conn, intent_id, IntentStatus.ABORTED, self._clock.now_ms()),
            name="intent.abort",
        )
