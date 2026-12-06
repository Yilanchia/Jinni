"""Human write approvals persisted as append-only events."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from jinni.common.clock import Clock
from jinni.common.idgen import IdGen
from jinni.contracts.egress import ApprovalRef
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.report.render import assert_no_credentials


def grant_write_approval(
    db_path: Path | str,
    writer: Writer,
    clock: Clock,
    idgen: IdGen,
    *,
    task_id: str,
    hypothesis_id: str,
    reason: str,
    approved_by: str,
) -> ApprovalRef:
    if Path(db_path).resolve() != writer.db_path.resolve():
        raise ValueError("writer and db_path must refer to the same ledger")
    for value in (reason, approved_by):
        if not isinstance(value, str) or not value.strip() or len(value) > 4000:
            raise ValueError("approval reason and identity required (1..4000 characters)")
        assert_no_credentials(value)

    def txn(conn: sqlite3.Connection) -> ApprovalRef:
        row = conn.execute(
            "SELECT detail_json FROM ptg_nodes WHERE task_id=? AND node_id=? AND type='Hypothesis'",
            (task_id, hypothesis_id),
        ).fetchone()
        if row is None:
            raise ValueError("hypothesis not found in task")
        detail = json.loads(row[0])
        # Validate the persisted target, rather than accepting a risk claim alone.
        key = str(detail.get("endpoint_key", ""))
        method = key.split(" ", 1)[0]
        mutating = method in ("POST", "PUT", "PATCH", "DELETE")
        if detail.get("graphql_op_type") == "query":
            mutating = False
        if detail.get("action_risk") != "STATE_MUTATING" or not mutating:
            raise ValueError("hypothesis target must be STATE_MUTATING")
        ref = ApprovalRef(approval_id="apr_" + idgen.new_id("art").split("_", 1)[1])
        conn.execute(
            "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
            (
                task_id,
                clock.now_ms(),
                "WRITE_APPROVAL_GRANTED",
                hypothesis_id,
                json.dumps(
                    {
                        "approval_id": ref.approval_id,
                        "hypothesis_id": hypothesis_id,
                        "reason": reason.strip(),
                        "approved_by": approved_by.strip(),
                    }
                ),
            ),
        )
        return ref

    return writer.run(txn, name="grant_write_approval")


def list_write_approvals(db_path: Path | str, task_id: str) -> list[ApprovalRef]:
    active: dict[str, ApprovalRef] = {}
    for row in read_all(
        db_path,
        "SELECT kind,ref_id,payload FROM events WHERE task_id=? "
        "AND kind IN ('WRITE_APPROVAL_GRANTED','WRITE_APPROVAL_REVOKED') "
        "ORDER BY event_id",
        (task_id,),
    ):
        data = json.loads(row["payload"])
        aid = data.get("approval_id", row["ref_id"])
        if row["kind"] == "WRITE_APPROVAL_REVOKED":
            active.pop(aid, None)
        else:
            active[aid] = ApprovalRef(approval_id=aid)
    return list(active.values())


def get_approved_ref(db_path: Path | str, task_id: str, hypothesis_id: str) -> ApprovalRef | None:
    active = {r.approval_id for r in list_write_approvals(db_path, task_id)}
    for row in read_all(
        db_path,
        "SELECT payload FROM events WHERE task_id=? AND ref_id=? AND kind='WRITE_APPROVAL_GRANTED' "
        "ORDER BY event_id DESC",
        (task_id, hypothesis_id),
    ):
        ref = ApprovalRef.model_validate({"approval_id": json.loads(row["payload"])["approval_id"]})
        if ref.approval_id in active:
            return ref
    return None
