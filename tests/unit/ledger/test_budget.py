"""M1-08：三级预算守卫。"""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from jinni.contracts.ledger import BudgetCharge
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel as L
from jinni.ledger.errors import BudgetExceeded, BudgetNotFound
from tests.conftest import TmpLedger


def _setup(tl: TmpLedger, **limits: int) -> tuple[str, list[budget.Owner]]:
    tid = tl.add_task()
    tl.add_budget(tid, L.TASK, tid, **limits)
    return tid, [(L.TASK, tid)]


def _charge(
    tl: TmpLedger,
    tid: str,
    owners: list[budget.Owner],
    c: BudgetCharge,
) -> budget.ChargeOutcome:
    return tl.writer.run(
        lambda conn: budget.charge(conn, tid, owners, c, intent_id=None, ts=tl.clock.now_ms())
    )


def _state(tl: TmpLedger, tid: str, level: L, owner: str) -> budget.BudgetState:
    return tl.writer.run(lambda conn: budget.get_state(conn, tid, level, owner))


@pytest.mark.parametrize(
    ("dim", "kw"),
    [
        ("steps", "d_steps"),
        ("prompt", "d_prompt_tokens"),
        ("completion", "d_completion_tokens"),
        ("http", "d_http_requests"),
    ],
)
def test_each_dimension_hits_ceiling(tmp_ledger: TmpLedger, dim: str, kw: str) -> None:
    limits = {"steps": 100, "prompt": 100, "completion": 100, "http": 100, dim: 3}
    tid, owners = _setup(tmp_ledger, **limits)
    assert _charge(tmp_ledger, tid, owners, BudgetCharge(reason="OK", **{kw: 2})).ok
    out = _charge(tmp_ledger, tid, owners, BudgetCharge(reason="OK", **{kw: 2}))
    assert not out.ok and out.exceeded[0].exhausted
    with pytest.raises(BudgetExceeded):
        out.raise_if_exceeded()
    st = _state(tmp_ledger, tid, L.TASK, tid)
    assert st.exhausted
    assert getattr(st, "used_" + {"d_steps": "steps", "d_prompt_tokens": "prompt_tokens",
                                  "d_completion_tokens": "completion_tokens",
                                  "d_http_requests": "http_requests"}[kw]) == 2  # 超限那次未扣
    # exhausted 后任何扣减均被拒
    assert not _charge(tmp_ledger, tid, owners, BudgetCharge(reason="OK")).ok


def test_exactly_at_limit_allowed(tmp_ledger: TmpLedger) -> None:
    tid, owners = _setup(tmp_ledger, steps=2)
    assert _charge(tmp_ledger, tid, owners, BudgetCharge(d_steps=2, reason="OK")).ok
    assert not _state(tmp_ledger, tid, L.TASK, tid).exhausted


def test_child_ok_but_parent_ceiling(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    tmp_ledger.add_budget(tid, L.TASK, tid, steps=2)
    tmp_ledger.add_budget(tid, L.HYPOTHESIS, "hyp_a", steps=10)
    tmp_ledger.add_budget(tid, L.WORKER_RUN, "wr_a", steps=10)
    owners = [(L.TASK, tid), (L.HYPOTHESIS, "hyp_a"), (L.WORKER_RUN, "wr_a")]
    one = BudgetCharge(d_steps=1, reason="OK")
    assert _charge(tmp_ledger, tid, owners, one).ok
    assert _charge(tmp_ledger, tid, owners, one).ok
    out = _charge(tmp_ledger, tid, owners, one)
    assert not out.ok
    assert [s.level for s in out.exceeded] == [L.TASK]  # 只有父层触顶
    # 子层未被扣（整体原子）、也未置位
    assert _state(tmp_ledger, tid, L.HYPOTHESIS, "hyp_a").used_steps == 2
    assert not _state(tmp_ledger, tid, L.HYPOTHESIS, "hyp_a").exhausted
    assert _state(tmp_ledger, tid, L.TASK, tid).exhausted


def test_child_ceiling_blocks_and_does_not_charge_parent(tmp_ledger: TmpLedger) -> None:
    tid = tmp_ledger.add_task()
    tmp_ledger.add_budget(tid, L.TASK, tid, steps=50)
    tmp_ledger.add_budget(tid, L.HYPOTHESIS, "h", steps=1)
    owners = [(L.TASK, tid), (L.HYPOTHESIS, "h")]
    assert _charge(tmp_ledger, tid, owners, BudgetCharge(d_steps=1, reason="OK")).ok
    out = _charge(tmp_ledger, tid, owners, BudgetCharge(d_steps=1, reason="OK"))
    assert [s.level for s in out.exceeded] == [L.HYPOTHESIS]
    assert _state(tmp_ledger, tid, L.TASK, tid).used_steps == 1


@pytest.mark.parametrize("reason", ["OK", "RETRY", "TRUNCATED", "FAILED"])
def test_all_reasons_are_charged_and_logged(tmp_ledger: TmpLedger, reason: str) -> None:
    tid, owners = _setup(tmp_ledger)
    assert _charge(
        tmp_ledger, tid, owners, BudgetCharge(d_steps=1, d_http_requests=1, reason=reason)  # type: ignore[arg-type]
    ).ok
    assert _state(tmp_ledger, tid, L.TASK, tid).used_steps == 1
    rows = tmp_ledger.query("SELECT reason, d_steps, d_http_requests FROM budget_ledger")
    assert rows == [(reason, 1, 1)]


def test_negative_charge_rejected_by_contract() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        BudgetCharge(d_steps=-1, reason="OK")


def test_concurrent_charges_never_exceed(tmp_ledger: TmpLedger) -> None:
    tid, owners = _setup(tmp_ledger, steps=50)
    one = BudgetCharge(d_steps=1, reason="OK")
    with ThreadPoolExecutor(16) as ex:
        results = list(ex.map(lambda _: _charge(tmp_ledger, tid, owners, one).ok, range(200)))
    assert sum(results) == 50
    assert _state(tmp_ledger, tid, L.TASK, tid).used_steps == 50
    assert len(tmp_ledger.query("SELECT * FROM budget_ledger")) == 50


def test_rollback_does_not_charge(tmp_ledger: TmpLedger) -> None:
    tid, owners = _setup(tmp_ledger)

    def cmd(conn: sqlite3.Connection) -> None:
        budget.charge(
            conn, tid, owners, BudgetCharge(d_steps=5, reason="OK"), intent_id=None, ts=1
        )
        raise RuntimeError("later failure")

    with pytest.raises(RuntimeError):
        tmp_ledger.writer.run(cmd)
    assert _state(tmp_ledger, tid, L.TASK, tid).used_steps == 0
    assert tmp_ledger.query("SELECT * FROM budget_ledger") == []


def test_check_is_read_only_and_resolve_owners(tmp_ledger: TmpLedger) -> None:
    tid, owners = _setup(tmp_ledger, steps=1)
    out = tmp_ledger.writer.run(
        lambda conn: budget.check(conn, tid, owners, BudgetCharge(d_steps=5, reason="OK"))
    )
    assert not out.ok
    assert not _state(tmp_ledger, tid, L.TASK, tid).exhausted  # check 不置位
    tmp_ledger.add_budget(tid, L.HYPOTHESIS, "h1")
    res = tmp_ledger.writer.run(lambda conn: budget.resolve_owners(conn, tid, "h1", "no_such_wr"))
    assert res == [(L.TASK, tid), (L.HYPOTHESIS, "h1")]
    with pytest.raises(BudgetNotFound):
        tmp_ledger.writer.run(lambda conn: budget.resolve_owners(conn, "tsk_missing"))


def test_duplicate_budget_rejected(tmp_ledger: TmpLedger) -> None:
    tid, _ = _setup(tmp_ledger)
    with pytest.raises(sqlite3.IntegrityError):
        tmp_ledger.add_budget(tid, L.TASK, tid)
    _ = threading  # keep import used for clarity
