"""PTG（假设/任务图）状态机与同事务审计转移（M1-19）。"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from jinni.common.clock import Clock
from jinni.common.idgen import IdGen
from jinni.contracts.enums import HypothesisStatus, ReasonCode, VulnClass
from jinni.ledger.errors import IllegalTransition
from jinni.ledger.writer import Writer

H = HypothesisStatus

ALLOWED_HYPOTHESIS_TRANSITIONS: dict[HypothesisStatus, frozenset[HypothesisStatus]] = {
    H.PROPOSED: frozenset({H.INVESTIGATING, H.RETRACTED, H.BUDGET_EXHAUSTED, H.UNKNOWN}),
    H.INVESTIGATING: frozenset(
        {
            H.PENDING_VERIFICATION,
            H.NEEDS_HUMAN_INPUT,
            H.INDETERMINATE,
            H.RETRACTED,
            H.BUDGET_EXHAUSTED,
            H.UNKNOWN,
        }
    ),
    H.PENDING_VERIFICATION: frozenset(
        {
            H.CONFIRMED,
            H.NEEDS_HUMAN_INPUT,
            H.INDETERMINATE,
            H.RETRACTED,
            H.BUDGET_EXHAUSTED,
            H.UNKNOWN,
        }
    ),
    # 终态不可再转移（INDETERMINATE 仅在刷新凭据或写审批放行标志时允许回到 INVESTIGATING）
    H.CONFIRMED: frozenset(),
    H.RETRACTED: frozenset(),
    H.NEEDS_HUMAN_INPUT: frozenset(),
    H.BUDGET_EXHAUSTED: frozenset(),
    H.UNKNOWN: frozenset(),
    H.INDETERMINATE: frozenset(),
}


def check_transition(
    frm: HypothesisStatus,
    to: HypothesisStatus,
    *,
    refresh_credentials: bool = False,
    human_resolution: bool = False,
    write_approved: bool = False,
) -> None:
    if human_resolution and (
        (frm is H.NEEDS_HUMAN_INPUT and to in (H.CONFIRMED, H.RETRACTED))
        or (frm is H.UNKNOWN and to is H.RETRACTED)
    ):
        return
    if frm is H.INDETERMINATE and to is H.INVESTIGATING and (refresh_credentials or write_approved):
        return
    if to not in ALLOWED_HYPOTHESIS_TRANSITIONS[frm]:
        raise IllegalTransition(f"{frm.value} -> {to.value}")


def has_retracted(
    conn: sqlite3.Connection,
    task_id: str,
    target_endpoint_node: str,
    vuln_class: VulnClass,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM ptg_nodes"
        " WHERE task_id=? AND type='Hypothesis' AND target_endpoint_node=?"
        " AND vuln_class=? AND status='RETRACTED' LIMIT 1",
        (task_id, target_endpoint_node, vuln_class.value),
    ).fetchone()
    return row is not None


def has_active_or_retracted(
    conn: sqlite3.Connection,
    task_id: str,
    target_endpoint_node: str,
    vuln_class: VulnClass,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM ptg_nodes"
        " WHERE task_id=? AND type='Hypothesis' AND target_endpoint_node=?"
        " AND vuln_class=? AND status IN"
        " ('PROPOSED','INVESTIGATING','PENDING_VERIFICATION',"
        "'RETRACTED','CONFIRMED','UNKNOWN','NEEDS_HUMAN_INPUT')"
        " LIMIT 1",
        (task_id, target_endpoint_node, vuln_class.value),
    ).fetchone()
    return row is not None


def create_hypothesis(
    conn: sqlite3.Connection,
    *,
    hypothesis_id: str,
    task_id: str,
    vuln_class: VulnClass,
    target_endpoint_node: str,
    title: str,
    detail: dict[str, Any],
    created_at: int,
) -> str | None:
    """创建 PROPOSED 假设；若同 (端点, 类别) 已 RETRACTED 或活跃则跳过防重入。"""
    if has_active_or_retracted(conn, task_id, target_endpoint_node, vuln_class):
        return None
    conn.execute(
        "INSERT INTO ptg_nodes"
        "(node_id, task_id, type, status, vuln_class, target_endpoint_node,"
        " title, detail_json, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            hypothesis_id,
            task_id,
            "Hypothesis",
            H.PROPOSED.value,
            vuln_class.value,
            target_endpoint_node,
            title,
            json.dumps(detail, sort_keys=True, ensure_ascii=False),
            created_at,
            created_at,
        ),
    )
    conn.execute(
        "INSERT INTO ptg_edges(task_id, src, dst, dst_kind, rel, span_ref, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (task_id, hypothesis_id, target_endpoint_node, "EKG", "ABOUT", None, created_at),
    )
    return hypothesis_id


def transition_hypothesis(
    conn: sqlite3.Connection,
    *,
    hypothesis_id: str,
    to_status: HypothesisStatus,
    reason_code: ReasonCode | str,
    ts: int,
    refresh_credentials: bool = False,
    human_resolution: bool = False,
    write_approved: bool = False,
) -> None:
    """同事务校验并转移 Hypothesis 状态，同时追加 hypothesis_transitions 审计。"""
    row = conn.execute(
        "SELECT status FROM ptg_nodes WHERE node_id=? AND type='Hypothesis'",
        (hypothesis_id,),
    ).fetchone()
    if row is None:
        raise KeyError(f"hypothesis not found: {hypothesis_id!r}")
    frm = HypothesisStatus(str(row[0]))
    check_transition(
        frm,
        to_status,
        refresh_credentials=refresh_credentials,
        human_resolution=human_resolution,
        write_approved=write_approved,
    )
    rc_str = reason_code.value if isinstance(reason_code, ReasonCode) else str(reason_code)
    conn.execute(
        "UPDATE ptg_nodes SET status=?, updated_at=? WHERE node_id=?",
        (to_status.value, ts, hypothesis_id),
    )
    conn.execute(
        "INSERT INTO hypothesis_transitions(hypothesis_id, from_status, to_status, reason_code, ts)"
        " VALUES (?,?,?,?,?)",
        (hypothesis_id, frm.value, to_status.value, rc_str, ts),
    )


class PtgStore:
    def __init__(self, writer: Writer, clock: Clock, idgen: IdGen) -> None:
        self._writer = writer
        self._clock = clock
        self._idgen = idgen

    def create(
        self,
        *,
        task_id: str,
        vuln_class: VulnClass,
        target_endpoint_node: str,
        title: str,
        detail: dict[str, Any] | None = None,
    ) -> str | None:
        hid = self._idgen.new_id("hyp")
        now = self._clock.now_ms()
        return self._writer.run(
            lambda c: create_hypothesis(
                c,
                hypothesis_id=hid,
                task_id=task_id,
                vuln_class=vuln_class,
                target_endpoint_node=target_endpoint_node,
                title=title,
                detail=detail or {},
                created_at=now,
            ),
            name="ptg_create",
        )

    def transition(
        self,
        hypothesis_id: str,
        to_status: HypothesisStatus,
        reason_code: ReasonCode | str,
        *,
        refresh_credentials: bool = False,
        human_resolution: bool = False,
        write_approved: bool = False,
    ) -> None:
        now = self._clock.now_ms()
        self._writer.run(
            lambda c: transition_hypothesis(
                c,
                hypothesis_id=hypothesis_id,
                to_status=to_status,
                reason_code=reason_code,
                ts=now,
                refresh_credentials=refresh_credentials,
                human_resolution=human_resolution,
                write_approved=write_approved,
            ),
            name="ptg_transition",
        )
