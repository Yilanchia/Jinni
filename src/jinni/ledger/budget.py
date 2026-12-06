"""三级预算守卫：WORKER_RUN → HYPOTHESIS → TASK 联动原子扣减。

本模块的函数都作用于调用方给定的连接（即写事务内），自身不开启/提交事务，
因此与 intents.commit 等同一事务内完成，回滚时不扣。

触顶语义：先检查后扣；任一层会超限（或已 exhausted）则**整体不扣**，
把触顶的层置 `exhausted=1`，返回 `ChargeOutcome(ok=False)`（不抛异常，以免事务回滚丢失
exhausted 标记）；调用方据此把假设转 BUDGET_EXHAUSTED，或调用 `raise_if_exceeded()`。
重试/截断/失败的扣减也照常记账（reason 写入 budget_ledger）。
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from jinni.contracts.ledger import BudgetCharge, BudgetLimits
from jinni.ledger.errors import BudgetExceeded, BudgetNotFound


class BudgetLevel(StrEnum):
    TASK = "TASK"
    HYPOTHESIS = "HYPOTHESIS"
    WORKER_RUN = "WORKER_RUN"


# 由子到父的联动顺序
_RANK = {BudgetLevel.WORKER_RUN: 0, BudgetLevel.HYPOTHESIS: 1, BudgetLevel.TASK: 2}

_DIMS = (
    ("max_steps", "used_steps", "d_steps"),
    ("max_prompt_tokens", "used_prompt_tokens", "d_prompt_tokens"),
    ("max_completion_tokens", "used_completion_tokens", "d_completion_tokens"),
    ("max_http_requests", "used_http_requests", "d_http_requests"),
)

Owner = tuple[BudgetLevel, str]


@dataclass(frozen=True)
class BudgetState:
    budget_id: str
    level: BudgetLevel
    owner_id: str
    limits: BudgetLimits
    used_steps: int
    used_prompt_tokens: int
    used_completion_tokens: int
    used_http_requests: int
    exhausted: bool


@dataclass(frozen=True)
class ChargeOutcome:
    ok: bool
    exceeded: tuple[BudgetState, ...] = ()

    def raise_if_exceeded(self) -> None:
        if not self.ok:
            levels = ",".join(f"{s.level}:{s.owner_id}" for s in self.exceeded)
            raise BudgetExceeded(f"budget exceeded at {levels}")


def _state(row: sqlite3.Row) -> BudgetState:
    return BudgetState(
        budget_id=row["budget_id"],
        level=BudgetLevel(row["level"]),
        owner_id=row["owner_id"],
        limits=BudgetLimits(
            max_steps=row["max_steps"],
            max_prompt_tokens=row["max_prompt_tokens"],
            max_completion_tokens=row["max_completion_tokens"],
            max_http_requests=row["max_http_requests"],
        ),
        used_steps=row["used_steps"],
        used_prompt_tokens=row["used_prompt_tokens"],
        used_completion_tokens=row["used_completion_tokens"],
        used_http_requests=row["used_http_requests"],
        exhausted=bool(row["exhausted"]),
    )


def create(
    conn: sqlite3.Connection,
    *,
    budget_id: str,
    task_id: str,
    level: BudgetLevel,
    owner_id: str,
    limits: BudgetLimits,
) -> str:
    conn.execute(
        "INSERT INTO budgets(budget_id, task_id, level, owner_id, max_steps, max_prompt_tokens,"
        " max_completion_tokens, max_http_requests) VALUES (?,?,?,?,?,?,?,?)",
        (
            budget_id,
            task_id,
            level.value,
            owner_id,
            limits.max_steps,
            limits.max_prompt_tokens,
            limits.max_completion_tokens,
            limits.max_http_requests,
        ),
    )
    return budget_id


def _row(conn: sqlite3.Connection, task_id: str, level: BudgetLevel, owner_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM budgets WHERE task_id=? AND level=? AND owner_id=?",
        (task_id, level.value, owner_id),
    ).fetchone()
    if row is None:
        raise BudgetNotFound(f"{level}:{owner_id}")
    return row


def get_state(
    conn: sqlite3.Connection, task_id: str, level: BudgetLevel, owner_id: str
) -> BudgetState:
    return _state(_row(conn, task_id, level, owner_id))


def resolve_owners(
    conn: sqlite3.Connection,
    task_id: str,
    hypothesis_id: str | None = None,
    worker_run_id: str | None = None,
) -> list[Owner]:
    """TASK 层必须存在；HYPOTHESIS/WORKER_RUN 层仅在对应预算行存在时纳入。"""
    _row(conn, task_id, BudgetLevel.TASK, task_id)
    owners: list[Owner] = [(BudgetLevel.TASK, task_id)]
    for level, oid in (
        (BudgetLevel.HYPOTHESIS, hypothesis_id),
        (BudgetLevel.WORKER_RUN, worker_run_id),
    ):
        if oid is None:
            continue
        exists = conn.execute(
            "SELECT 1 FROM budgets WHERE task_id=? AND level=? AND owner_id=?",
            (task_id, level.value, oid),
        ).fetchone()
        if exists:
            owners.append((level, oid))
    return owners


def _would_exceed(row: sqlite3.Row, charge: BudgetCharge) -> bool:
    if row["exhausted"]:
        return True
    return any(row[used] + getattr(charge, d) > row[mx] for mx, used, d in _DIMS)


def _ordered_rows(
    conn: sqlite3.Connection, task_id: str, owners: Sequence[Owner]
) -> list[sqlite3.Row]:
    ordered = sorted(owners, key=lambda o: _RANK[o[0]])
    return [_row(conn, task_id, lvl, oid) for lvl, oid in ordered]


def check(
    conn: sqlite3.Connection,
    task_id: str,
    owners: Sequence[Owner],
    charge: BudgetCharge | None = None,
) -> ChargeOutcome:
    """只读检查（不扣、不置位）。charge 缺省时仅检查是否已 exhausted。"""
    c = charge if charge is not None else BudgetCharge(reason="OK")
    bad = tuple(_state(r) for r in _ordered_rows(conn, task_id, owners) if _would_exceed(r, c))
    return ChargeOutcome(ok=not bad, exceeded=bad)


def check_and_mark_exhausted(
    conn: sqlite3.Connection,
    task_id: str,
    owners: Sequence[Owner],
    charge: BudgetCharge,
) -> ChargeOutcome:
    """发包前同事务预检：若任一层已耗尽或扣减将超限，则置 exhausted=1 且拒绝放行。"""
    rows = _ordered_rows(conn, task_id, owners)
    bad = [r for r in rows if _would_exceed(r, charge)]
    if not bad:
        return ChargeOutcome(ok=True)
    for r in bad:
        conn.execute("UPDATE budgets SET exhausted=1 WHERE budget_id=?", (r["budget_id"],))
    refreshed = tuple(
        _state(_row(conn, task_id, BudgetLevel(r["level"]), r["owner_id"])) for r in bad
    )
    return ChargeOutcome(ok=False, exceeded=refreshed)


def charge(
    conn: sqlite3.Connection,
    task_id: str,
    owners: Sequence[Owner],
    charge: BudgetCharge,
    *,
    intent_id: str | None,
    ts: int,
    allow_overshoot_record: bool = False,
) -> ChargeOutcome:
    """各层原子扣减（调用方保证处于同一写事务）。

    默认任一层超限则整体不扣并置 exhausted=1；
    当 allow_overshoot_record=True（请求已实际发出后的回执实扣）时，
    即使触顶也必须如实递增 used_* 并写入 budget_ledger，同时置 exhausted=1 返回 ok=False。
    """
    rows = _ordered_rows(conn, task_id, owners)
    bad = [r for r in rows if _would_exceed(r, charge)]
    if bad and not allow_overshoot_record:
        for r in bad:
            conn.execute("UPDATE budgets SET exhausted=1 WHERE budget_id=?", (r["budget_id"],))
        refreshed = tuple(
            _state(_row(conn, task_id, BudgetLevel(r["level"]), r["owner_id"])) for r in bad
        )
        return ChargeOutcome(ok=False, exceeded=refreshed)
    for r in rows:
        conn.execute(
            "UPDATE budgets SET used_steps=used_steps+?, used_prompt_tokens=used_prompt_tokens+?,"
            " used_completion_tokens=used_completion_tokens+?,"
            " used_http_requests=used_http_requests+? WHERE budget_id=?",
            (
                charge.d_steps,
                charge.d_prompt_tokens,
                charge.d_completion_tokens,
                charge.d_http_requests,
                r["budget_id"],
            ),
        )
        conn.execute(
            "INSERT INTO budget_ledger(budget_id, intent_id, d_steps, d_prompt_tokens,"
            " d_completion_tokens, d_http_requests, reason, ts) VALUES (?,?,?,?,?,?,?,?)",
            (
                r["budget_id"],
                intent_id,
                charge.d_steps,
                charge.d_prompt_tokens,
                charge.d_completion_tokens,
                charge.d_http_requests,
                charge.reason,
                ts,
            ),
        )
    if bad:
        for r in bad:
            conn.execute("UPDATE budgets SET exhausted=1 WHERE budget_id=?", (r["budget_id"],))
        refreshed = tuple(
            _state(_row(conn, task_id, BudgetLevel(r["level"]), r["owner_id"])) for r in bad
        )
        return ChargeOutcome(ok=False, exceeded=refreshed)
    return ChargeOutcome(ok=True)
