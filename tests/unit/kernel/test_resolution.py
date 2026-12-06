"""Human adjudication must preserve invariants and commit graph/audit atomically."""

import json

import pytest

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.contracts.enums import HypothesisStatus as H
from jinni.graph.ptg import check_transition
from jinni.kernel.resolution import resolve_finding
from jinni.ledger.errors import IllegalTransition
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.report.render import CredentialLeakError
from jinni.web.demo import seed_demo


@pytest.fixture
def pending(tmp_path):
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    row = read_one(db, "SELECT * FROM findings WHERE status='NEEDS_HUMAN_INPUT'")
    return tmp_path, db, tid, row


def resolve(pending, decision="RETRACTED", note="Reviewed by operator"):
    root, db, tid, row = pending
    with Writer(db) as writer:
        return resolve_finding(
            db, writer, SystemClock(), tid, row["finding_id"], decision=decision, note=note
        )


@pytest.mark.parametrize(
    "frm,to",
    [
        (H.NEEDS_HUMAN_INPUT, H.CONFIRMED),
        (H.NEEDS_HUMAN_INPUT, H.RETRACTED),
        (H.UNKNOWN, H.RETRACTED),
    ],
)
def test_explicit_transitions(frm, to):
    with pytest.raises(IllegalTransition):
        check_transition(frm, to)
    check_transition(frm, to, human_resolution=True)
    with pytest.raises(IllegalTransition):
        check_transition(H.UNKNOWN, H.CONFIRMED, human_resolution=True)


def test_insufficient_evidence_rolls_back(pending):
    _, db, _, row = pending
    with Writer(db) as writer:

        def strip(conn):
            data = json.loads(row["record_json"])
            data["evidence_chain"] = []
            conn.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(data), row["finding_id"]),
            )

        writer.run(strip)
    before = len(read_all(db, "SELECT * FROM events"))
    with pytest.raises(ValueError, match="I1"):
        resolve(pending, "CONFIRMED")
    assert (
        read_one(db, "SELECT status FROM findings WHERE finding_id=?", (row["finding_id"],))[0]
        == "NEEDS_HUMAN_INPUT"
    )
    assert len(read_all(db, "SELECT * FROM events")) == before


def test_confirm_with_complete_existing_evidence(pending):
    _, db, _, row = pending
    evidence = json.loads(
        read_one(db, "SELECT record_json FROM findings WHERE status='CONFIRMED'")[0]
    )["evidence_chain"]
    with Writer(db) as writer:

        def prepare(conn):
            data = json.loads(row["record_json"])
            data["evidence_chain"] = evidence
            conn.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(data), row["finding_id"]),
            )

        writer.run(prepare)
    resolve(pending, "CONFIRMED")
    data = json.loads(
        read_one(db, "SELECT record_json FROM findings WHERE finding_id=?", (row["finding_id"],))[0]
    )
    assert data["status"] == "CONFIRMED" and not data["questions_for_human"]
    assert (
        read_one(db, "SELECT status FROM ptg_nodes WHERE node_id=?", (row["hypothesis_id"],))[0]
        == "CONFIRMED"
    )
    assert (
        read_one(
            db,
            "SELECT to_status FROM hypothesis_transitions"
            " WHERE hypothesis_id=? ORDER BY tr_id DESC",
            (row["hypothesis_id"],),
        )[0]
        == "CONFIRMED"
    )


def test_retract_and_reject_repeated_or_secret_note(pending):
    _, db, _, row = pending
    with pytest.raises(CredentialLeakError):
        resolve(pending, note="Bearer abcdefghijklmnop")
    with pytest.raises(ValueError):
        resolve(pending, note=" ")
    resolve(pending)
    data = json.loads(
        read_one(db, "SELECT record_json FROM findings WHERE finding_id=?", (row["finding_id"],))[0]
    )
    assert data["status"] == "RETRACTED"
    assert "Reviewed by operator" in data["unverified_boundaries"]
    assert read_one(db, "SELECT kind FROM events ORDER BY event_id DESC")[0] == "HUMAN_RESOLUTION"
    with pytest.raises(ValueError):
        resolve(pending)


def test_unknown_closure_cli_and_task_isolation(pending, capsys):
    root, db, tid, row = pending
    with Writer(db) as writer:

        def unknown(conn):
            conn.execute("DELETE FROM findings WHERE finding_id=?", (row["finding_id"],))
            conn.execute(
                "UPDATE ptg_nodes SET status='UNKNOWN' WHERE node_id=?", (row["hypothesis_id"],)
            )
            conn.execute(
                "INSERT INTO step_intents(intent_id,task_id,step_seq,action_type,"
                "action_risk,idempotency_key,request_digest,status,created_at)"
                " VALUES (?,?,100,'IMPORT','PURE','human-test','digest','UNKNOWN',0)",
                ("int_unknown", tid),
            )

        writer.run(unknown)
    assert cli.main(["findings", tid, "--data-dir", str(root)]) == 4
    capsys.readouterr()
    for item in (row["hypothesis_id"], "int_unknown"):
        args = [
            "resolve",
            tid,
            item,
            "--decision",
            "RETRACTED",
            "--note",
            "Manually reviewed",
            "--data-dir",
            str(root),
        ]
        assert cli.main([*args[:1], "tsk_wrong", *args[2:]]) == 2
        assert cli.main(args) == 0
    assert cli.main(["findings", tid, "--data-dir", str(root)]) == 0
    intent = read_one(db, "SELECT status FROM step_intents WHERE intent_id='int_unknown'")
    assert intent[0] == "UNKNOWN"
    assert len(read_all(db, "SELECT * FROM events WHERE kind='HUMAN_UNKNOWN_RESOLVED'")) == 2


def test_unknown_finding_retraction(pending):
    root, db, tid, row = pending
    with Writer(db) as writer:

        def unknown(conn):
            data = json.loads(row["record_json"])
            data["status"] = "UNKNOWN"
            conn.execute(
                "UPDATE findings SET status='UNKNOWN',record_json=? WHERE finding_id=?",
                (json.dumps(data), row["finding_id"]),
            )
            conn.execute(
                "UPDATE ptg_nodes SET status='UNKNOWN' WHERE node_id=?", (row["hypothesis_id"],)
            )

        writer.run(unknown)
    with pytest.raises(ValueError):
        resolve(pending, "CONFIRMED")
    resolve(pending)
    kinds = {
        r[0] for r in read_all(db, "SELECT kind FROM events WHERE ref_id=?", (row["finding_id"],))
    }
    assert {"HUMAN_RESOLUTION", "HUMAN_UNKNOWN_RESOLVED"} <= kinds
    assert cli.main(["findings", tid, "--data-dir", str(root)]) == 0


def test_transition_failure_rolls_back_finding(pending):
    _, db, _, row = pending
    with Writer(db) as writer:
        writer.run(
            lambda conn: (
                conn.execute(
                    "UPDATE ptg_nodes SET status='CONFIRMED' WHERE node_id=?",
                    (row["hypothesis_id"],),
                ).rowcount
            )
        )
    with pytest.raises(IllegalTransition):
        resolve(pending)
    assert (
        read_one(db, "SELECT status FROM findings WHERE finding_id=?", (row["finding_id"],))[0]
        == "NEEDS_HUMAN_INPUT"
    )
    assert not read_all(db, "SELECT * FROM events WHERE kind='HUMAN_RESOLUTION'")
