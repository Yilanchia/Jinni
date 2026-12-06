"""M1-07 必过强杀恢复用例 C1–C8（subprocess + os._exit(137)，兼容 Windows）。"""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

from jinni.common.clock import FixedClock
from jinni.ledger import recovery
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from tests.crash.harness import KILL_EXIT_CODE, integrity_ok, run_worker


def _replay_calls(root: Path) -> int:
    p = root / "replay_calls.txt"
    return int(p.read_text(encoding="utf-8").strip()) if p.exists() else 0


def _recover(root: Path) -> recovery.RecoveryReport:
    with Writer(root / "jinni.db") as w:
        return recovery.run(
            w, FixedClock(1_700_000_001_000), cas=Cas(root / "blobs"), orphan_grace_s=0.0
        )


def test_c1_kill_after_intent_begin(tmp_path: Path) -> None:
    """C1: after_intent_begin → intent=PENDING → 恢复后 ABORTED；无回执、无图谱变更。"""
    proc = run_worker(
        tmp_path, "step", "--risk", "READ_ONLY", "--key", "c1", fault="after_intent_begin:kill"
    )
    assert proc.returncode == KILL_EXIT_CODE
    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["PENDING"]

    rep = _recover(tmp_path)
    assert len(rep.aborted_pending) == 1
    assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["ABORTED"]
    assert read_all(db, "SELECT * FROM step_receipts") == []
    assert read_all(db, "SELECT * FROM events WHERE kind='STEP_GRAPH_MUTATION'") == []


def test_c2_kill_after_mark_sent_state_mutating(tmp_path: Path) -> None:
    """C2: after_mark_sent (STATE_MUTATING) → intent→UNKNOWN；不自动重发；假设→UNKNOWN。"""
    proc = run_worker(
        tmp_path,
        "step",
        "--risk",
        "STATE_MUTATING",
        "--key",
        "c2",
        fault="after_mark_sent:kill",
    )
    assert proc.returncode == KILL_EXIT_CODE
    assert _replay_calls(tmp_path) == 0

    # 重启并尝试恢复+继续：应熔断且重放后端调用计数=0
    proc2 = run_worker(
        tmp_path,
        "step",
        "--risk",
        "STATE_MUTATING",
        "--key",
        "c2-retry",
        "--skip-if-unknown",
    )
    assert proc2.returncode == 0
    assert _replay_calls(tmp_path) == 0

    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["UNKNOWN"]
    assert [r["status"] for r in read_all(db, "SELECT status FROM ptg_nodes")] == ["UNKNOWN"]
    assert read_all(db, "SELECT * FROM step_receipts") == []


def test_c3_kill_after_mark_sent_read_only(tmp_path: Path) -> None:
    """C3: after_mark_sent (READ_ONLY) → 旧 intent ABORTED；允许新 intent；最终回执仅 1 份。"""
    proc = run_worker(
        tmp_path, "step", "--risk", "READ_ONLY", "--key", "c3-1", fault="after_mark_sent:kill"
    )
    assert proc.returncode == KILL_EXIT_CODE

    rep = _recover(tmp_path)
    assert len(rep.retryable_intents) == 1

    # 允许发起新 intent 并完成提交
    proc2 = run_worker(tmp_path, "step", "--risk", "READ_ONLY", "--key", "c3-2")
    assert proc2.returncode == 0

    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    statuses = [
        r["status"] for r in read_all(db, "SELECT status FROM step_intents ORDER BY step_seq")
    ]
    assert statuses == ["ABORTED", "COMMITTED"]
    assert len(read_all(db, "SELECT * FROM step_receipts")) == 1


def test_c4_kill_after_cas_fsync_before_commit(tmp_path: Path) -> None:
    """C4: after_cas_fsync_before_commit → CAS 文件存在且校验通过，被报告为孤儿；无半截图谱。"""
    payload = "c4-evidence-bytes"
    expected_sha = hashlib.sha256(payload.encode()).hexdigest()

    proc = run_worker(
        tmp_path,
        "step",
        "--risk",
        "READ_ONLY",
        "--key",
        "c4",
        "--payload",
        payload,
        fault="after_cas_fsync_before_commit:kill",
    )
    assert proc.returncode == KILL_EXIT_CODE

    cas = Cas(tmp_path / "blobs")
    assert cas.exists(expected_sha) and cas.verify(expected_sha)
    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert read_all(db, "SELECT * FROM step_receipts") == []
    assert read_all(db, "SELECT * FROM artifacts") == []
    assert read_all(db, "SELECT * FROM events WHERE kind='STEP_GRAPH_MUTATION'") == []

    rep = _recover(tmp_path)
    assert rep.orphan_blobs == (expected_sha,)
    assert cas.exists(expected_sha)  # 未启用 gc 时不删除


def test_c5_kill_inside_commit_txn_before_commit(tmp_path: Path) -> None:
    """C5: inside_commit_txn_before_commit → 回滚：无回执/预算/图谱变更；integrity_check=ok。"""
    proc = run_worker(
        tmp_path,
        "step",
        "--risk",
        "READ_ONLY",
        "--key",
        "c5",
        fault="inside_commit_txn_before_commit:kill",
    )
    assert proc.returncode == KILL_EXIT_CODE

    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["SENT"]
    assert read_all(db, "SELECT * FROM step_receipts") == []
    assert read_all(db, "SELECT * FROM events WHERE kind='STEP_GRAPH_MUTATION'") == []
    assert read_all(db, "SELECT * FROM budget_ledger") == []
    used = read_all(db, "SELECT used_steps, used_http_requests FROM budgets")[0]
    assert (used["used_steps"], used["used_http_requests"]) == (0, 0)


def test_c6_kill_after_commit(tmp_path: Path) -> None:
    """C6: after_commit → 回执/图谱/预算齐全；恢复不改变任何已提交数据；重复运行为空操作。"""
    proc = run_worker(
        tmp_path, "step", "--risk", "READ_ONLY", "--key", "c6", fault="after_commit:kill"
    )
    assert proc.returncode == KILL_EXIT_CODE

    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["COMMITTED"]
    assert len(read_all(db, "SELECT * FROM step_receipts")) == 1
    assert len(read_all(db, "SELECT * FROM events WHERE kind='STEP_GRAPH_MUTATION'")) == 1
    used_before = tuple(read_all(db, "SELECT used_steps, used_http_requests FROM budgets")[0])
    assert used_before == (1, 1)

    rep1 = _recover(tmp_path)
    rep2 = _recover(tmp_path)
    assert rep1.is_noop and rep2.is_noop
    used_after = tuple(read_all(db, "SELECT used_steps, used_http_requests FROM budgets")[0])
    assert used_after == used_before


def test_c7_kill_during_import_batch(tmp_path: Path) -> None:
    """C7: during_import_batch → 单事务批要么全入要么全不入；重导入后与一次性导入一致。"""
    # 强杀：应全不入
    proc = run_worker(
        tmp_path, "import_batch", "--count", "10", fault="during_import_batch:kill"
    )
    assert proc.returncode == KILL_EXIT_CODE

    db = tmp_path / "jinni.db"
    assert integrity_ok(db)
    assert read_all(db, "SELECT * FROM snapshots") == []
    assert read_all(db, "SELECT * FROM ekg_nodes") == []

    # 重新完整导入
    proc2 = run_worker(tmp_path, "import_batch", "--count", "10")
    assert proc2.returncode == 0
    nodes_recovered = [
        (r["node_id"], r["canonical_key"])
        for r in read_all(db, "SELECT node_id, canonical_key FROM ekg_nodes ORDER BY node_id")
    ]
    assert len(nodes_recovered) == 10

    # 与干净目录一次性导入对比
    clean = tmp_path / "clean"
    clean.mkdir()
    assert run_worker(clean, "import_batch", "--count", "10").returncode == 0
    nodes_clean = [
        (r["node_id"], r["canonical_key"])
        for r in read_all(
            clean / "jinni.db", "SELECT node_id, canonical_key FROM ekg_nodes ORDER BY node_id"
        )
    ]
    assert nodes_recovered == nodes_clean


def test_c8_random_20_rounds_crash_recovery(tmp_path: Path) -> None:
    """C8: 连续强杀 N=20 轮（随机杀点）→ integrity_check 通过、UNKNOWN 只增不减、预算不倒退。"""
    rng = random.Random(20261204)
    kill_points = [
        "after_intent_begin",
        "after_mark_sent",
        "after_cas_fsync_before_commit",
        "inside_commit_txn_before_commit",
        "after_commit",
        None,  # 允许部分轮次正常完成以推进预算
    ]
    db = tmp_path / "jinni.db"
    prev_unknown: set[str] = set()
    prev_used = (0, 0)

    for i in range(20):
        fp = rng.choice(kill_points)
        risk = rng.choice(["READ_ONLY", "STATE_MUTATING"])
        fault_spec = f"{fp}:kill" if fp is not None else None
        proc = run_worker(
            tmp_path,
            "step",
            "--risk",
            risk,
            "--key",
            f"c8-{i}",
            "--payload",
            f"body-{i}",
            fault=fault_spec,
        )
        if fp is not None:
            assert proc.returncode == KILL_EXIT_CODE
        else:
            assert proc.returncode == 0

        assert integrity_ok(db)
        _recover(tmp_path)
        assert integrity_ok(db)

        cur_unknown = {
            str(r["intent_id"])
            for r in read_all(db, "SELECT intent_id FROM step_intents WHERE status='UNKNOWN'")
        }
        assert prev_unknown <= cur_unknown  # UNKNOWN 集合只增不减
        prev_unknown = cur_unknown

        row = read_all(db, "SELECT used_steps, used_http_requests FROM budgets")[0]
        cur_used = (int(row["used_steps"]), int(row["used_http_requests"]))
        assert cur_used[0] >= prev_used[0] and cur_used[1] >= prev_used[1]  # 预算不倒退
        prev_used = cur_used
