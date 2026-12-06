"""M2-10 真实网关强杀恢复测试（兼容 Windows，subprocess + os._exit(137)）。

覆盖两种核心子情形：
1. 网关已响应（上游已执行、证据已落 CAS），但 Agent 提交 SQLite 账本前被 os._exit(137) 强杀；
2. 网关未响应 / 请求在途（mark_sent 后或上游慢响应期间），Agent 被 os._exit(137) 中途强杀。

严格断言：
- STATE_MUTATING 写操作恢复为 UNKNOWN，且网关侧上游请求计数绝不增加（严禁重发）；
- READ_ONLY 读操作允许发起新 intent，且网关侧按幂等键去重（上游计数维持为 1）；
- CAS 与 SQLite 账本完全一致、PRAGMA integrity_check=ok。
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from jinni.common.clock import FixedClock
from jinni.ledger import recovery
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from tests.crash.gateway_harness import (
    KILL_EXIT_CODE,
    integrity_ok,
    read_upstream_count,
    run_agent,
    running_gateway,
)


def _recover(root: Path) -> recovery.RecoveryReport:
    with Writer(root / "jinni.db") as w:
        return recovery.run(
            w,
            FixedClock(1_700_000_001_000),
            cas=Cas(root / "blobs"),
            orphan_grace_s=0.0,
        )


def _wait_for_upstream_count(root: Path, expected: int, timeout_s: float = 5.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        cnt = read_upstream_count(root)
        if cnt >= expected:
            return cnt
        time.sleep(0.05)
    return read_upstream_count(root)


# =====================================================================
# 子情形 1：网关已响应，但 Agent 提交 SQLite 前被 os._exit(137) 强杀
# =====================================================================


@pytest.mark.parametrize(
    "kill_point",
    ["after_cas_fsync_before_commit:kill", "inside_commit_txn_before_commit:kill"],
)
def test_m2_10_state_mutating_kill_after_gateway_response_before_commit(
    tmp_path: Path, kill_point: str
) -> None:
    """写操作：网关已响应且上游已执行(1次)，Agent 提交前强杀 → 恢复为 UNKNOWN，绝不重发。"""
    with running_gateway(tmp_path) as gw_url:
        proc1 = run_agent(
            tmp_path,
            gw_url,
            risk="STATE_MUTATING",
            method="POST",
            url="https://api.example.com/v1/orders",
            ledger_key="mut-post-resp-1",
            gateway_key="gw-mut-post-resp",
            approval_id="apr_m2_10",
            fault=kill_point,
        )
        assert proc1.returncode == KILL_EXIT_CODE
        assert read_upstream_count(tmp_path) == 1

        db = tmp_path / "jinni.db"
        assert integrity_ok(db)
        assert read_all(db, "SELECT * FROM step_receipts") == []

        # 重启恢复并尝试继续：应熔断为 UNKNOWN，网关上游计数绝不增加
        proc2 = run_agent(
            tmp_path,
            gw_url,
            risk="STATE_MUTATING",
            method="POST",
            url="https://api.example.com/v1/orders",
            ledger_key="mut-post-resp-2",
            gateway_key="gw-mut-post-resp-retry",
            approval_id="apr_m2_10",
            skip_if_unknown=True,
        )
        assert proc2.returncode == 0
        assert read_upstream_count(tmp_path) == 1

        assert integrity_ok(db)
        assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["UNKNOWN"]
        assert [r["status"] for r in read_all(db, "SELECT status FROM ptg_nodes")] == ["UNKNOWN"]
        assert read_all(db, "SELECT * FROM step_receipts") == []
        # 恢复幂等且 CAS 孤儿可被准确报告（未丢数据）
        rep = _recover(tmp_path)
        assert rep.is_noop
        assert len(rep.orphan_blobs) == 1
        assert Cas(tmp_path / "blobs").verify(rep.orphan_blobs[0]) is True


@pytest.mark.parametrize(
    "kill_point",
    ["after_cas_fsync_before_commit:kill", "inside_commit_txn_before_commit:kill"],
)
def test_m2_10_read_only_kill_after_gateway_response_before_commit_dedup(
    tmp_path: Path, kill_point: str
) -> None:
    """读操作：网关已响应(上游=1)，Agent 提交前强杀 → 恢复后新 intent + 网关幂等去重(上游仍=1)。"""
    with running_gateway(tmp_path) as gw_url:
        proc1 = run_agent(
            tmp_path,
            gw_url,
            risk="READ_ONLY",
            method="GET",
            url="https://api.example.com/v1/orders/42",
            ledger_key="ro-post-resp-1",
            gateway_key="gw-ro-post-resp",
            fault=kill_point,
        )
        assert proc1.returncode == KILL_EXIT_CODE
        assert read_upstream_count(tmp_path) == 1

        rep1 = _recover(tmp_path)
        assert len(rep1.retryable_intents) == 1
        assert len(rep1.orphan_blobs) == 1

        # 发起新 intent（新 ledger_key、相同 gateway_key）→ 网关幂等命中，上游不增
        proc2 = run_agent(
            tmp_path,
            gw_url,
            risk="READ_ONLY",
            method="GET",
            url="https://api.example.com/v1/orders/42",
            ledger_key="ro-post-resp-2",
            gateway_key="gw-ro-post-resp",
        )
        assert proc2.returncode == 0
        assert read_upstream_count(tmp_path) == 1

        db = tmp_path / "jinni.db"
        assert integrity_ok(db)
        statuses = [
            r["status"] for r in read_all(db, "SELECT status FROM step_intents ORDER BY step_seq")
        ]
        assert statuses == ["ABORTED", "COMMITTED"]
        receipts = read_all(db, "SELECT * FROM step_receipts")
        assert len(receipts) == 1
        artifacts = read_all(db, "SELECT artifact_id, sha256 FROM artifacts")
        assert len(artifacts) == 1
        assert receipts[0]["evidence_artifact_id"] == artifacts[0]["artifact_id"]
        assert Cas(tmp_path / "blobs").verify(str(artifacts[0]["sha256"])) is True

        # 提交完成后 CAS 与账本完全一致，零孤儿 blob
        rep2 = _recover(tmp_path)
        assert rep2.is_noop
        assert rep2.orphan_blobs == ()


# =====================================================================
# 子情形 2：网关未响应 / 请求在途时 Agent 被 os._exit(137) 中途强杀
# =====================================================================


def test_m2_10_state_mutating_kill_mid_flight_before_gateway_responds(tmp_path: Path) -> None:
    """写操作：上游慢响应期间 Agent 在途强杀 → 恢复为 UNKNOWN，重启绝不重发（上游计数不增）。"""
    with running_gateway(tmp_path, upstream_delay_ms=600) as gw_url:
        proc1 = run_agent(
            tmp_path,
            gw_url,
            risk="STATE_MUTATING",
            method="POST",
            url="https://api.example.com/v1/orders",
            ledger_key="mut-inflight-1",
            gateway_key="gw-mut-inflight",
            approval_id="apr_m2_10_inflight",
            kill_in_flight_ms=150,
        )
        assert proc1.returncode == KILL_EXIT_CODE

        # 等待网关侧在途上游请求完成，记录其基准计数（应为 1，若未及送达则为 0）
        _wait_for_upstream_count(tmp_path, expected=1, timeout_s=3.0)
        baseline_count = read_upstream_count(tmp_path)
        assert baseline_count in (0, 1)

        # 重启恢复并尝试继续：写操作熔断为 UNKNOWN，网关侧上游请求计数绝不增加
        proc2 = run_agent(
            tmp_path,
            gw_url,
            risk="STATE_MUTATING",
            method="POST",
            url="https://api.example.com/v1/orders",
            ledger_key="mut-inflight-2",
            gateway_key="gw-mut-inflight-retry",
            approval_id="apr_m2_10_inflight",
            skip_if_unknown=True,
        )
        assert proc2.returncode == 0
        assert read_upstream_count(tmp_path) == baseline_count

        db = tmp_path / "jinni.db"
        assert integrity_ok(db)
        assert [r["status"] for r in read_all(db, "SELECT status FROM step_intents")] == ["UNKNOWN"]
        assert [r["status"] for r in read_all(db, "SELECT status FROM ptg_nodes")] == ["UNKNOWN"]
        assert read_all(db, "SELECT * FROM step_receipts") == []


def test_m2_10_read_only_kill_mid_flight_recovers_with_gateway_dedup(tmp_path: Path) -> None:
    """读操作：上游慢响应期间 Agent 在途强杀 → 恢复后新 intent 命中网关幂等缓存，上游仅=1。"""
    with running_gateway(tmp_path, upstream_delay_ms=600) as gw_url:
        proc1 = run_agent(
            tmp_path,
            gw_url,
            risk="READ_ONLY",
            method="GET",
            url="https://api.example.com/v1/orders/99",
            ledger_key="ro-inflight-1",
            gateway_key="gw-ro-inflight",
            kill_in_flight_ms=150,
        )
        assert proc1.returncode == KILL_EXIT_CODE

        # 不做任何人为等待：直接恢复并立即发起同 gateway_key 新 intent，
        # 即使首包仍在途执行，网关单飞互斥锁（Singleflight）也必须保证上游计数严格为 1。
        rep1 = _recover(tmp_path)
        assert len(rep1.retryable_intents) == 1

        # 发起新 intent + 相同 gateway_key → 命中网关幂等缓存，上游计数维持 1
        proc2 = run_agent(
            tmp_path,
            gw_url,
            risk="READ_ONLY",
            method="GET",
            url="https://api.example.com/v1/orders/99",
            ledger_key="ro-inflight-2",
            gateway_key="gw-ro-inflight",
        )
        assert proc2.returncode == 0
        assert read_upstream_count(tmp_path) == 1

        db = tmp_path / "jinni.db"
        assert integrity_ok(db)
        statuses = [
            r["status"] for r in read_all(db, "SELECT status FROM step_intents ORDER BY step_seq")
        ]
        assert statuses == ["ABORTED", "COMMITTED"]
        receipts = read_all(db, "SELECT * FROM step_receipts")
        assert len(receipts) == 1
        artifacts = read_all(db, "SELECT artifact_id, sha256 FROM artifacts")
        assert len(artifacts) == 1
        assert receipts[0]["evidence_artifact_id"] == artifacts[0]["artifact_id"]
        assert Cas(tmp_path / "blobs").verify(str(artifacts[0]["sha256"])) is True

        rep2 = _recover(tmp_path)
        assert rep2.is_noop
        assert rep2.orphan_blobs == ()
