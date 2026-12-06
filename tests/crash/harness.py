"""强杀恢复测试框架（M1-07）。

以独立子进程执行账本操作并通过环境变量 `JINNI_FAULT=<name>:kill` 触发 `os._exit(137)`，
模拟进程在任意关键点被强杀（兼容 Windows）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.enums import ActionRisk, ActionType, Outcome
from jinni.contracts.ledger import BudgetCharge, BudgetLimits, StepIntent, StepReceipt
from jinni.ledger import budget, faults, recovery
from jinni.ledger.budget import BudgetLevel as L
from jinni.ledger.cas import Cas
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer

KILL_EXIT_CODE = 137


def run_worker(
    root: Path,
    mode: str,
    *extra: str,
    fault: str | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    """在子进程中运行本模块。"""
    env = os.environ.copy()
    if fault:
        env[faults.ENV_VAR] = fault
    else:
        env.pop(faults.ENV_VAR, None)
    cmd = [sys.executable, "-m", "tests.crash.harness", "--root", str(root), mode, *extra]
    return subprocess.run(
        cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False
    )


def integrity_ok(db_path: Path) -> bool:
    rows = read_all(db_path, "PRAGMA integrity_check")
    return len(rows) == 1 and str(rows[0][0]).lower() == "ok"


def _bump_counter(path: Path) -> int:
    n = int(path.read_text(encoding="utf-8").strip()) if path.exists() else 0
    n += 1
    path.write_text(str(n), encoding="utf-8")
    return n


def _init_fixture_task(writer: Writer, clock: FixedClock, idgen: SeqIdGen) -> tuple[str, str]:
    """幂等确保存在固定任务与假设，并返回 (task_id, hypothesis_id)。"""
    tid = idgen.new_id("tsk")
    hid = idgen.new_id("hyp")
    bid = idgen.new_id("bud")
    now = clock.now_ms()

    def cmd(conn: sqlite3.Connection) -> tuple[str, str]:
        row = conn.execute("SELECT task_id FROM tasks ORDER BY created_at LIMIT 1").fetchone()
        if row is not None:
            hrow = conn.execute(
                "SELECT node_id FROM ptg_nodes WHERE task_id=? AND type='Hypothesis' LIMIT 1",
                (row["task_id"],),
            ).fetchone()
            assert hrow is not None
            return str(row["task_id"]), str(hrow["node_id"])
        conn.execute(
            "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?)",
            (tid, "crash-task", "RUNNING", "{}", now, now),
        )
        conn.execute(
            "INSERT INTO ptg_nodes(node_id,task_id,type,status,title,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (hid, tid, "Hypothesis", "INVESTIGATING", "crash hyp", now, now),
        )
        budget.create(
            conn,
            budget_id=bid,
            task_id=tid,
            level=L.TASK,
            owner_id=tid,
            limits=BudgetLimits(
                max_steps=1000,
                max_prompt_tokens=100_000,
                max_completion_tokens=100_000,
                max_http_requests=1000,
            ),
        )
        return tid, hid

    return writer.run(cmd, name="harness.init")


def _next_step_seq(writer: Writer, task_id: str) -> int:
    def cmd(conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT COALESCE(MAX(step_seq), 0) FROM step_intents WHERE task_id=?", (task_id,)
        ).fetchone()
        return int(row[0]) + 1

    return writer.run(cmd, name="harness.next_seq")


def _run_step(root: Path, risk: str, key: str, payload: str, *, skip_if_unknown: bool) -> None:
    db_path = root / "jinni.db"
    cas = Cas(root / "blobs")
    clock = FixedClock(1_700_000_000_000)
    counter_path = root / "replay_calls.txt"

    with Writer(db_path) as writer:
        idgen = SeqIdGen(start=1)
        tid, hid = _init_fixture_task(writer, clock, idgen)
        if skip_if_unknown:
            recovery.run(writer, clock, cas=cas, task_id=tid, orphan_grace_s=0.0)
            h_status = read_all(db_path, "SELECT status FROM ptg_nodes WHERE node_id=?", (hid,))[0][
                0
            ]
            if h_status == "UNKNOWN":
                return  # 已熔断：禁止自动重发

        seq = _next_step_seq(writer, tid)
        step_idgen = SeqIdGen(start=1000 + seq * 10)
        intents = IntentStore(writer, clock, cas)
        intent = StepIntent(
            intent_id=step_idgen.new_id("int"),
            task_id=tid,
            step_seq=seq,
            action_type=ActionType.HTTP_EXECUTE,
            action_risk=ActionRisk(risk),
            idempotency_key=key,
            request_digest=hashlib.sha256(payload.encode()).hexdigest(),
            hypothesis_id=hid,
        )
        res = intents.begin(intent)
        if not res.created:
            return
        intents.mark_sent(intent.intent_id)

        # 模拟回放后端被调用
        _bump_counter(counter_path)
        raw = payload.encode("utf-8")
        sha = cas.put(raw)

        art_id = step_idgen.new_id("art")
        rcp = StepReceipt(
            receipt_id=step_idgen.new_id("rcp"),
            intent_id=intent.intent_id,
            outcome=Outcome.OK,
            evidence_artifact_id=art_id,
            summary={"status": 200},
        )

        def mutate(conn: sqlite3.Connection) -> None:
            now = clock.now_ms()
            conn.execute(
                "INSERT OR IGNORE INTO artifacts(artifact_id,task_id,kind,trust,sha256,"
                "size_bytes,media_type,sanitized,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    art_id,
                    tid,
                    "HTTP_RAW",
                    "UNTRUSTED_EXTERNAL",
                    sha,
                    len(raw),
                    "text/plain",
                    1,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (tid, now, "STEP_GRAPH_MUTATION", intent.intent_id, json.dumps({"seq": seq})),
            )

        intents.commit(
            rcp,
            mutations=[mutate],
            charge=BudgetCharge(d_steps=1, d_http_requests=1, reason="OK"),
            evidence_sha256=sha,
        )


def _run_import_batch(root: Path, count: int) -> None:
    """模拟 HAR 单事务批导入：写入 snapshot + 多个 ekg_nodes + ekg_edges。"""
    db_path = root / "jinni.db"
    clock = FixedClock(1_700_000_000_000)

    with Writer(db_path) as writer:
        idgen = SeqIdGen(start=1)
        tid, _ = _init_fixture_task(writer, clock, idgen)

        def cmd(conn: sqlite3.Connection) -> None:
            now = clock.now_ms()
            seq = int(
                conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM snapshots WHERE task_id=?", (tid,)
                ).fetchone()[0]
            ) + 1
            snap_id = SeqIdGen(start=5000 + seq).new_id("snp")
            conn.execute(
                "INSERT INTO snapshots(snapshot_id,task_id,seq,source_kind,created_at)"
                " VALUES (?,?,?,?,?)",
                (snap_id, tid, seq, "HAR", now),
            )
            for idx in range(count):
                key = f"GET api.example.com /v1/items/{idx}"
                nid = "Endpoint:" + hashlib.sha1(key.encode()).hexdigest()[:16]
                conn.execute(
                    "INSERT INTO ekg_nodes(node_id,task_id,type,canonical_key,trust,"
                    "first_seen_snapshot,last_seen_snapshot) VALUES (?,?,?,?,?,?,?)"
                    " ON CONFLICT(task_id,type,canonical_key)"
                    " DO UPDATE SET last_seen_snapshot=excluded.last_seen_snapshot",
                    (nid, tid, "Endpoint", key, "UNTRUSTED_EXTERNAL", snap_id, snap_id),
                )
                if idx == count // 2:
                    faults.fault_point("during_import_batch")

        writer.run(cmd, name="harness.import_batch")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    sub = parser.add_subparsers(dest="mode", required=True)

    p_step = sub.add_parser("step")
    p_step.add_argument("--risk", default="READ_ONLY")
    p_step.add_argument("--key", required=True)
    p_step.add_argument("--payload", default="resp-body")
    p_step.add_argument("--skip-if-unknown", action="store_true")

    p_imp = sub.add_parser("import_batch")
    p_imp.add_argument("--count", type=int, default=10)

    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.mode == "step":
        _run_step(
            root,
            args.risk,
            args.key,
            args.payload,
            skip_if_unknown=bool(args.skip_if_unknown),
        )
    elif args.mode == "import_batch":
        _run_import_batch(root, args.count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
