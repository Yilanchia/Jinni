"""测试夹具：真实 tmp 账本（DB + CAS + Writer）、固定时钟、序列 ID 生成器。"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.enums import ActionRisk, ActionType, Outcome
from jinni.contracts.ledger import BudgetLimits, StepIntent, StepReceipt
from jinni.ledger import budget
from jinni.ledger.cas import Cas
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer


@dataclass
class TmpLedger:
    """真实临时账本：已初始化的 DB、单写者、CAS，以及常用测试辅助方法。"""

    root: Path
    db_path: Path
    blob_dir: Path
    clock: FixedClock
    idgen: SeqIdGen
    writer: Writer
    cas: Cas
    intents: IntentStore
    _seq: dict[str, int] = field(default_factory=dict)

    def add_task(self) -> str:
        tid = self.idgen.new_id("tsk")
        now = self.clock.now_ms()

        def cmd(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (tid, "t", "CREATED", json.dumps({}), now, now),
            )

        self.writer.run(cmd)
        return tid

    def add_budget(
        self,
        task_id: str,
        level: budget.BudgetLevel,
        owner_id: str,
        *,
        steps: int = 100,
        prompt: int = 10_000,
        completion: int = 10_000,
        http: int = 100,
    ) -> str:
        bid = self.idgen.new_id("bud")
        limits = BudgetLimits(
            max_steps=steps,
            max_prompt_tokens=prompt,
            max_completion_tokens=completion,
            max_http_requests=http,
        )
        self.writer.run(
            lambda c: budget.create(
                c, budget_id=bid, task_id=task_id, level=level, owner_id=owner_id, limits=limits
            )
        )
        return bid

    def new_intent(
        self,
        task_id: str,
        *,
        risk: ActionRisk = ActionRisk.READ_ONLY,
        key: str | None = None,
        hypothesis_id: str | None = None,
        digest: str = "d",
    ) -> StepIntent:
        seq = self._seq.get(task_id, 0) + 1
        self._seq[task_id] = seq
        return StepIntent(
            intent_id=self.idgen.new_id("int"),
            task_id=task_id,
            step_seq=seq,
            action_type=ActionType.HTTP_EXECUTE,
            action_risk=risk,
            idempotency_key=key or f"key-{seq}",
            request_digest=digest,
            hypothesis_id=hypothesis_id,
        )

    def receipt_for(self, intent: StepIntent, outcome: Outcome = Outcome.OK) -> StepReceipt:
        return StepReceipt(
            receipt_id=self.idgen.new_id("rcp"),
            intent_id=intent.intent_id,
            outcome=outcome,
            summary={"status": 200},
        )

    def query(self, sql: str, params: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
        return [tuple(r) for r in read_all(self.db_path, sql, params)]

    def intent_status(self, intent_id: str) -> str:
        rows = self.query("SELECT status FROM step_intents WHERE intent_id=?", (intent_id,))
        return str(rows[0][0])


@pytest.fixture
def tmp_ledger(tmp_path: Path) -> Iterator[TmpLedger]:
    root = tmp_path / "data"
    blob_dir = root / "blobs"
    clock = FixedClock(1_700_000_000_000)
    writer = Writer(root / "jinni.db").start()
    cas = Cas(blob_dir)
    ledger = TmpLedger(
        root=root,
        db_path=root / "jinni.db",
        blob_dir=blob_dir,
        clock=clock,
        idgen=SeqIdGen(start=1),
        writer=writer,
        cas=cas,
        intents=IntentStore(writer, clock, cas),
    )
    try:
        yield ledger
    finally:
        writer.stop()


@pytest.fixture
def fixed_clock() -> FixedClock:
    return FixedClock(1_700_000_000_000)


@pytest.fixture
def seq_idgen() -> SeqIdGen:
    return SeqIdGen()
