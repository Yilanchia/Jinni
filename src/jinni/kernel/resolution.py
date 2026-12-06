"""Explicit human adjudication, atomically recorded with graph transitions."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Literal

from jinni.common.clock import Clock
from jinni.contracts.enums import HypothesisStatus
from jinni.contracts.finding import FindingRecord
from jinni.graph.ptg import transition_hypothesis
from jinni.ledger.writer import Writer
from jinni.report.render import assert_no_credentials

# Preserve UNKNOWN execution facts; closure is an explicit audit annotation.
UNRESOLVED_INTENT = (
    "status='UNKNOWN' AND NOT EXISTS (SELECT 1 FROM events e"
    " WHERE e.task_id=step_intents.task_id AND e.ref_id=step_intents.intent_id"
    " AND e.kind='HUMAN_UNKNOWN_RESOLVED')"
)


def resolve_finding(
    db_path: Path | str,
    writer: Writer,
    clock: Clock,
    task_id: str,
    finding_id: str,
    *,
    decision: Literal["CONFIRMED", "RETRACTED"],
    note: str,
) -> dict[str, str]:
    """Resolve a finding, or close an UNKNOWN hypothesis/intent by its own ID.

    All reads and writes use the writer transaction so stale evidence or concurrent
    adjudications cannot result in a partial resolution. db_path identifies the
    caller's ledger; the supplied writer must belong to that same ledger.
    """
    if Path(db_path).resolve() != writer.db_path.resolve():
        raise ValueError("writer and db_path must refer to the same ledger")
    if decision not in ("CONFIRMED", "RETRACTED"):
        raise ValueError("decision must be CONFIRMED or RETRACTED")
    if not isinstance(note, str) or not note.strip() or len(note) > 4000:
        raise ValueError("note must contain 1 to 4000 characters")
    assert_no_credentials(note)
    now = clock.now_ms()

    def txn(conn: sqlite3.Connection) -> dict[str, str]:
        row = conn.execute(
            "SELECT hypothesis_id,record_json FROM findings WHERE task_id=? AND finding_id=?",
            (task_id, finding_id),
        ).fetchone()
        kind = "HUMAN_RESOLUTION"
        hid = None
        if row is not None:
            data = json.loads(row[1])
            if data["status"] not in ("NEEDS_HUMAN_INPUT", "UNKNOWN"):
                raise ValueError("finding is not awaiting human resolution")
            if data["status"] == "UNKNOWN" and decision != "RETRACTED":
                raise ValueError("UNKNOWN can only be retracted after human review")
            data["status"] = decision
            data["questions_for_human"] = []
            data["reasoning_summary"] += "\nHuman resolution: " + note
            if decision == "RETRACTED":
                data["unverified_boundaries"] = [*data["unverified_boundaries"], note]
            # Reconstruct, never model_copy: this executes I1 against existing evidence.
            record = FindingRecord.model_validate(data)
            assert_no_credentials(record.model_dump_json())
            hid = str(row[0])
            conn.execute(
                "UPDATE findings SET status=?,record_json=? WHERE task_id=? AND finding_id=?",
                (decision, record.model_dump_json(), task_id, finding_id),
            )
            if json.loads(row[1])["status"] == "UNKNOWN":
                kind = "HUMAN_UNKNOWN_RESOLVED"
        else:
            if decision != "RETRACTED":
                raise ValueError("UNKNOWN closure requires RETRACTED")
            hyp = conn.execute(
                "SELECT node_id FROM ptg_nodes WHERE task_id=? AND node_id=?"
                " AND type='Hypothesis' AND status='UNKNOWN'",
                (task_id, finding_id),
            ).fetchone()
            if hyp is not None:
                # A hypothesis ID must not bypass validation of its linked finding.
                if conn.execute(
                    "SELECT 1 FROM findings WHERE task_id=? AND hypothesis_id=?",
                    (task_id, finding_id),
                ).fetchone():
                    raise ValueError("resolve the linked finding by its finding_id")
                hid = finding_id
            elif (
                conn.execute(
                    "SELECT 1 FROM step_intents WHERE task_id=? AND intent_id=? AND "
                    + UNRESOLVED_INTENT,
                    (task_id, finding_id),
                ).fetchone()
                is None
            ):
                raise ValueError("pending finding or UNKNOWN item not found in task")
            kind = "HUMAN_UNKNOWN_RESOLVED"
        if hid is not None:
            # Task isolation is checked here even for inconsistent imported records.
            if (
                conn.execute(
                    "SELECT 1 FROM ptg_nodes WHERE task_id=? AND node_id=?",
                    (task_id, hid),
                ).fetchone()
                is None
            ):
                raise ValueError("linked hypothesis not found in task")
            transition_hypothesis(
                conn,
                hypothesis_id=hid,
                to_status=HypothesisStatus(decision),
                reason_code=kind,
                ts=now,
                human_resolution=True,
            )
        kinds = [kind]
        if row is not None and kind == "HUMAN_UNKNOWN_RESOLVED":
            kinds.insert(0, "HUMAN_RESOLUTION")
        for event_kind in kinds:
            conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (
                    task_id,
                    now,
                    event_kind,
                    finding_id,
                    json.dumps({"decision": decision, "note": note}),
                ),
            )
        return {"task_id": task_id, "finding_id": finding_id, "status": decision}

    return writer.run(txn, name="human_resolution")
