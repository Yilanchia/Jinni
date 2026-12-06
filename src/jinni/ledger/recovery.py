"""启动恢复：扫描悬挂 intent、熔断 UNKNOWN、报告孤儿 blob。"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass

from jinni.common.clock import Clock
from jinni.contracts.enums import ActionRisk, FindingStatus, ReasonCode, VulnClass
from jinni.contracts.finding import CostMetrics, FindingRecord
from jinni.ledger.cas import Cas
from jinni.ledger.intents import IntentStatus, transition
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer

# 严格对齐 ptg.ALLOWED_HYPOTHESIS_TRANSITIONS 中允许转移到 UNKNOWN 的非终态集合
_NON_TERMINAL_HYP = ("PROPOSED", "INVESTIGATING", "PENDING_VERIFICATION")


@dataclass(frozen=True)
class RecoveryReport:
    unknown_intents: tuple[str, ...] = ()  # 写操作 SENT 无回执 → UNKNOWN（不重试）
    retryable_intents: tuple[str, ...] = ()  # 读操作 SENT 无回执 → ABORTED，可由调度发起新 intent
    aborted_pending: tuple[str, ...] = ()  # 未发送 → ABORTED
    hypotheses_unknown: tuple[str, ...] = ()
    orphan_blobs: tuple[str, ...] = ()  # 仅报告
    stale_tmp: tuple[str, ...] = ()
    gc_removed: int = 0

    @property
    def is_noop(self) -> bool:
        """账本层无任何变更（孤儿报告不计入）。"""
        return not (
            self.unknown_intents
            or self.retryable_intents
            or self.aborted_pending
            or self.hypotheses_unknown
        )


def _event(
    conn: sqlite3.Connection, task_id: str, ts: int, kind: str, ref: str, payload: object
) -> None:
    conn.execute(
        "INSERT INTO events(task_id, ts, kind, ref_id, payload) VALUES (?,?,?,?,?)",
        (task_id, ts, kind, ref, json.dumps(payload, sort_keys=True)),
    )


def run(
    writer: Writer,
    clock: Clock,
    *,
    cas: Cas | None = None,
    task_id: str | None = None,
    orphan_grace_s: float = 300.0,
    gc: bool = False,
    now_s: float | None = None,
) -> RecoveryReport:
    """恢复扫描（幂等）。`task_id=None` 表示全部任务。`gc=True` 才删除孤儿 blob 与残留 tmp。"""

    def cmd(conn: sqlite3.Connection) -> RecoveryReport:
        ts = clock.now_ms()
        sql = (
            "SELECT i.intent_id, i.task_id, i.action_risk, i.status, i.hypothesis_id"
            " FROM step_intents i WHERE i.status IN ('PENDING','SENT')"
            " AND NOT EXISTS (SELECT 1 FROM step_receipts r WHERE r.intent_id=i.intent_id)"
        )
        params: tuple[str, ...] = ()
        if task_id is not None:
            sql += " AND i.task_id=?"
            params = (task_id,)
        rows = conn.execute(sql + " ORDER BY i.task_id, i.step_seq", params).fetchall()
        unknown: list[str] = []
        retryable: list[str] = []
        pending: list[str] = []
        hyps: list[str] = []
        for r in rows:
            iid, tid = r["intent_id"], r["task_id"]
            if r["status"] == IntentStatus.PENDING:
                transition(conn, iid, IntentStatus.ABORTED, ts)
                _event(conn, tid, ts, "RECOVERY_ABORTED_PENDING", iid, {"intent_id": iid})
                pending.append(iid)
            elif r["action_risk"] == ActionRisk.STATE_MUTATING:
                transition(conn, iid, IntentStatus.UNKNOWN, ts)
                _event(
                    conn,
                    tid,
                    ts,
                    "RECOVERY_UNKNOWN",
                    iid,
                    {"intent_id": iid, "hypothesis_id": r["hypothesis_id"]},
                )
                unknown.append(iid)
                hid = r["hypothesis_id"]
                if hid is not None:
                    node = conn.execute(
                        "SELECT status, vuln_class, title, detail_json FROM ptg_nodes"
                        " WHERE node_id=? AND type='Hypothesis'",
                        (hid,),
                    ).fetchone()
                    if node is not None and node["status"] in _NON_TERMINAL_HYP:
                        conn.execute(
                            "UPDATE ptg_nodes SET status='UNKNOWN', updated_at=? WHERE node_id=?",
                            (ts, hid),
                        )
                        conn.execute(
                            "INSERT INTO hypothesis_transitions(hypothesis_id, from_status,"
                            " to_status, reason_code, ts) VALUES (?,?,?,?,?)",
                            (
                                hid,
                                node["status"],
                                "UNKNOWN",
                                ReasonCode.WRITE_INTENT_UNKNOWN.value,
                                ts,
                            ),
                        )
                        # 同步物化 UNKNOWN FindingRecord，确保 jinni findings 可见并返回退出码 4
                        detail_raw = json.loads(str(node["detail_json"] or "{}"))
                        target_key = (
                            str(detail_raw.get("endpoint_key", ""))
                            if isinstance(detail_raw, dict)
                            else ""
                        ) or hid
                        raw_vc = str(node["vuln_class"] or VulnClass.BOLA.value)
                        try:
                            vc = VulnClass(raw_vc)
                        except ValueError:
                            vc = VulnClass.BOLA
                        sent_row = conn.execute(
                            "SELECT COUNT(*) FROM step_receipts r"
                            " JOIN step_intents i ON r.intent_id=i.intent_id"
                            " WHERE i.task_id=? AND i.hypothesis_id=?"
                            " AND i.action_type='HTTP_EXECUTE'",
                            (tid, hid),
                        ).fetchone()
                        sent_count = int(sent_row[0]) if sent_row is not None else 0
                        fid = f"fnd_{hid[4:]}" if hid.startswith("hyp_") else f"fnd_{hid}"
                        rec = FindingRecord(
                            finding_id=fid,
                            status=FindingStatus.UNKNOWN,
                            title=str(node["title"] or f"UNKNOWN hypothesis {hid}"),
                            vuln_class=vc,
                            target=target_key,
                            evidence_chain=(),
                            reason_codes=(ReasonCode.WRITE_INTENT_UNKNOWN,),
                            reasoning_summary=(
                                "写操作在回执提交前中断，远端状态未知，"
                                "已熔断为 UNKNOWN（严禁自动重试）。"
                            ),
                            unverified_boundaries=(
                                f"intent={iid} 在 STATE_MUTATING SENT 状态中断，需人工核实远端状态",
                            ),
                            questions_for_human=(
                                f"请核实写操作 intent={iid} 是否已在目标系统生效，再决定后续处置。",
                            ),
                            cost_metrics=CostMetrics(http_requests_sent=sent_count),
                        )
                        conn.execute(
                            "INSERT OR REPLACE INTO findings"
                            "(finding_id, task_id, hypothesis_id, status, record_json, created_at)"
                            " VALUES (?,?,?,?,?,?)",
                            (fid, tid, hid, rec.status.value, rec.model_dump_json(), ts),
                        )
                        if hid not in hyps:
                            hyps.append(hid)
            else:
                transition(conn, iid, IntentStatus.ABORTED, ts)
                _event(conn, tid, ts, "RECOVERY_ABORTED_RETRYABLE", iid, {"intent_id": iid})
                retryable.append(iid)
        return RecoveryReport(
            unknown_intents=tuple(unknown),
            retryable_intents=tuple(retryable),
            aborted_pending=tuple(pending),
            hypotheses_unknown=tuple(hyps),
        )

    report = writer.run(cmd, name="recovery.run")
    if cas is None:
        return report

    referenced = [r["sha256"] for r in read_all(writer.db_path, "SELECT sha256 FROM artifacts")]
    now = time.time() if now_s is None else now_s
    orphans = cas.list_orphans(referenced, min_age_s=orphan_grace_s, now_s=now)
    tmp = [p.name for p in cas.list_tmp()]
    removed = 0
    if gc:
        removed = sum(1 for sha in orphans if cas.remove(sha))
        removed += cas.cleanup_tmp(min_age_s=orphan_grace_s, now_s=now)
    return RecoveryReport(
        unknown_intents=report.unknown_intents,
        retryable_intents=report.retryable_intents,
        aborted_pending=report.aborted_pending,
        hypotheses_unknown=report.hypotheses_unknown,
        orphan_blobs=tuple(orphans),
        stale_tmp=tuple(tmp),
        gc_removed=removed,
    )
