"""M1-04：单写者服务。"""

from __future__ import annotations

import socket
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from jinni.ledger.errors import Backpressure, NetworkInTransaction, WriterStopped
from jinni.ledger.reader import read_all
from jinni.ledger.writer import WriteCmd, Writer


def _mk(tmp_path: Path, **kw: object) -> Writer:
    w = Writer(tmp_path / "jinni.db", **kw)  # type: ignore[arg-type]
    w.start()
    w.run(lambda c: c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER)"))
    return w


def test_1000_concurrent_submits_serialized(tmp_path: Path) -> None:
    w = _mk(tmp_path, queue_size=64)
    threads_seen: set[int] = set()
    per_thread: dict[int, list[int]] = {}

    def make(v: int):  # type: ignore[no-untyped-def]
        def cmd(c: sqlite3.Connection) -> int:
            threads_seen.add(threading.get_ident())
            c.execute("INSERT INTO t(v) VALUES (?)", (v,))
            return v

        return cmd

    def producer(pid: int) -> None:
        futs = [w.submit(WriteCmd(make(pid * 1000 + i)), timeout=30) for i in range(125)]
        per_thread[pid] = [f.result(timeout=30) for f in futs]

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(producer, range(8)))
    w.stop()
    assert len(threads_seen) == 1  # 全部在写线程串行执行
    rows = [r["v"] for r in read_all(w.db_path, "SELECT v FROM t ORDER BY id")]
    assert len(rows) == 1000
    for pid in range(8):  # 同一生产者的顺序保持
        mine = [v for v in rows if v // 1000 == pid]
        assert mine == [pid * 1000 + i for i in range(125)]


def test_failing_cmd_rolls_back_and_writer_survives(tmp_path: Path) -> None:
    w = _mk(tmp_path)

    def bad(c: sqlite3.Connection) -> None:
        c.execute("INSERT INTO t(v) VALUES (1)")
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        w.run(bad)
    assert read_all(w.db_path, "SELECT * FROM t") == []
    w.run(lambda c: c.execute("INSERT INTO t(v) VALUES (2)"))
    assert [r["v"] for r in read_all(w.db_path, "SELECT v FROM t")] == [2]
    w.stop()


def test_constraint_error_rolls_back_whole_cmd(tmp_path: Path) -> None:
    w = _mk(tmp_path)

    def cmd(c: sqlite3.Connection) -> None:
        c.execute("INSERT INTO t(v) VALUES (1)")
        c.execute("INSERT INTO events(task_id,ts,kind,payload) VALUES ('nope',1,'K','{}')")

    with pytest.raises(sqlite3.IntegrityError):
        w.run(cmd)
    assert read_all(w.db_path, "SELECT * FROM t") == []
    w.stop()


def test_backpressure_when_queue_full(tmp_path: Path) -> None:
    w = _mk(tmp_path, queue_size=2, submit_timeout=0.1)
    gate = threading.Event()
    started = threading.Event()

    def blocker(c: sqlite3.Connection) -> None:
        started.set()
        gate.wait(10)

    f1 = w.submit(WriteCmd(blocker))
    assert started.wait(5)  # 已被写线程取走
    f2 = w.submit(WriteCmd(lambda c: None))
    f3 = w.submit(WriteCmd(lambda c: None))  # 队列已满(2)
    assert w.queue_depth == 2
    with pytest.raises(Backpressure):
        w.submit(WriteCmd(lambda c: None), timeout=0.1)
    gate.set()
    for f in (f1, f2, f3):
        f.result(timeout=5)
    w.stop()


def test_network_inside_txn_is_blocked(tmp_path: Path) -> None:
    w = _mk(tmp_path)

    def connect(c: sqlite3.Connection) -> None:
        c.execute("INSERT INTO t(v) VALUES (1)")
        socket.socket().connect(("127.0.0.1", 9))

    def resolve(c: sqlite3.Connection) -> None:
        socket.getaddrinfo("example.com", 80)

    with pytest.raises(NetworkInTransaction):
        w.run(connect)
    with pytest.raises(NetworkInTransaction):
        w.run(resolve)
    assert read_all(w.db_path, "SELECT * FROM t") == []  # 回滚
    # 事务外不受影响（真实连接被拒绝而非被守卫拦截）
    s = socket.socket()
    try:
        with pytest.raises(OSError) as ei:
            s.settimeout(2)
            s.connect(("127.0.0.1", 9))
        assert not isinstance(ei.value, NetworkInTransaction)
    finally:
        s.close()
    w.stop()


def test_readers_not_blocked_during_write(tmp_path: Path) -> None:
    w = _mk(tmp_path)
    w.run(lambda c: c.execute("INSERT INTO t(v) VALUES (1)"))
    inside = threading.Event()

    def slow(c: sqlite3.Connection) -> None:
        c.execute("INSERT INTO t(v) VALUES (2)")
        inside.set()
        time.sleep(1.0)

    fut = w.submit(WriteCmd(slow))
    assert inside.wait(5)
    t0 = time.monotonic()
    rows = read_all(w.db_path, "SELECT v FROM t ORDER BY id")
    elapsed = time.monotonic() - t0
    assert [r["v"] for r in rows] == [1]  # 读到提交前快照
    assert elapsed < 0.5  # WAL：不被写事务阻塞
    fut.result(timeout=5)
    assert [r["v"] for r in read_all(w.db_path, "SELECT v FROM t ORDER BY id")] == [1, 2]
    w.stop()


def test_stop_drains_queue_and_rejects_new(tmp_path: Path) -> None:
    w = _mk(tmp_path)
    futs = [
        w.submit(WriteCmd(lambda c, i=i: c.execute("INSERT INTO t(v) VALUES (?)", (i,))))
        for i in range(50)
    ]
    w.stop()
    assert all(f.done() and f.exception() is None for f in futs)
    assert len(read_all(w.db_path, "SELECT * FROM t")) == 50
    with pytest.raises(WriterStopped):
        w.submit(WriteCmd(lambda c: None))


def test_metrics(tmp_path: Path) -> None:
    w = _mk(tmp_path)
    assert w.queue_depth == 0
    assert w.wal_size_bytes() >= 0
    w.stop()

