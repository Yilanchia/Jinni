"""单写者服务：专用线程 + 有界队列 + 命令模式；事务内禁网守卫。

除本模块持有的写连接外，任何代码不得写库。每个命令即一个事务：
`BEGIN IMMEDIATE` → fn(conn) → `COMMIT`；异常整体回滚。命令必须只作用于已备好的数据。
"""

from __future__ import annotations

import queue
import socket
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, TypeVar

from jinni.ledger.db import connect_writer, init_db
from jinni.ledger.errors import Backpressure, NetworkInTransaction, WriterStopped

T = TypeVar("T")

DEFAULT_QUEUE_SIZE = 256
DEFAULT_SUBMIT_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class WriteCmd(Generic[T]):
    fn: Callable[[sqlite3.Connection], T]
    name: str = ""


# ---------------- 事务内禁网守卫 ----------------
_tls = threading.local()
_guard_installed = False
_guard_lock = threading.Lock()


def in_write_txn() -> bool:
    return bool(getattr(_tls, "active", False))


def _blocked(what: str) -> NetworkInTransaction:
    return NetworkInTransaction(f"network access ({what}) inside write transaction is forbidden")


def install_network_guard() -> None:
    """包装 socket 入口：仅在写线程的事务执行期间拒绝，其他线程不受影响。幂等。"""
    global _guard_installed
    with _guard_lock:
        if _guard_installed:
            return
        orig_connect: Any = socket.socket.connect
        orig_connect_ex: Any = socket.socket.connect_ex
        orig_getaddrinfo: Any = socket.getaddrinfo

        def connect(self: socket.socket, *a: Any, **k: Any) -> Any:
            if in_write_txn():
                raise _blocked("connect")
            return orig_connect(self, *a, **k)

        def connect_ex(self: socket.socket, *a: Any, **k: Any) -> Any:
            if in_write_txn():
                raise _blocked("connect_ex")
            return orig_connect_ex(self, *a, **k)

        def getaddrinfo(*a: Any, **k: Any) -> Any:
            if in_write_txn():
                raise _blocked("getaddrinfo")
            return orig_getaddrinfo(*a, **k)

        socket.socket.connect = connect  # type: ignore[assignment,method-assign]
        socket.socket.connect_ex = connect_ex  # type: ignore[assignment,method-assign]
        socket.getaddrinfo = getaddrinfo
        _guard_installed = True


_STOP: Any = object()


class Writer:
    def __init__(
        self,
        db_path: Path | str,
        *,
        queue_size: int = DEFAULT_QUEUE_SIZE,
        submit_timeout: float = DEFAULT_SUBMIT_TIMEOUT_S,
    ) -> None:
        self.db_path = Path(db_path)
        self._q: queue.Queue[Any] = queue.Queue(maxsize=queue_size)
        self._submit_timeout = submit_timeout
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None
        self._lock = threading.Lock()
        self._closing = False
        self._started = False

    # ---- 生命周期 ----
    def start(self) -> Writer:
        with self._lock:
            if self._started:
                raise RuntimeError("writer already started")
            self._started = True
        init_db(self.db_path)
        install_network_guard()
        self._thread = threading.Thread(target=self._run, name="jinni-writer", daemon=True)
        self._thread.start()
        self._ready.wait()
        if self._start_error is not None:
            raise self._start_error
        return self

    def stop(self, timeout: float | None = 30.0) -> None:
        with self._lock:
            if self._closing or self._thread is None:
                return
            self._closing = True
        self._q.put(_STOP)  # FIFO：此前已入队的命令都会先被执行（排空）
        self._thread.join(timeout)
        self._fail_leftovers()

    def __enter__(self) -> Writer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ---- 提交 ----
    def submit(self, cmd: WriteCmd[T], timeout: float | None = None) -> Future[T]:
        with self._lock:
            if self._thread is None or self._closing:
                raise WriterStopped("writer is not running")
        fut: Future[T] = Future()
        try:
            self._q.put((cmd, fut), timeout=self._submit_timeout if timeout is None else timeout)
        except queue.Full:
            raise Backpressure("write queue full") from None
        return fut

    def run(self, fn: Callable[[sqlite3.Connection], T], *, name: str = "") -> T:
        """提交并等待结果（同步便捷封装）。"""
        return self.submit(WriteCmd(fn, name)).result()

    # ---- 指标 ----
    @property
    def queue_depth(self) -> int:
        return self._q.qsize()

    def wal_size_bytes(self) -> int:
        try:
            return Path(str(self.db_path) + "-wal").stat().st_size
        except OSError:
            return 0

    # ---- 内部 ----
    def _fail_leftovers(self) -> None:
        while True:
            try:
                item = self._q.get_nowait()
            except queue.Empty:
                return
            if item is not _STOP:
                item[1].set_exception(WriterStopped("writer stopped before execution"))

    def _run(self) -> None:
        try:
            conn = connect_writer(self.db_path)
        except BaseException as exc:
            self._start_error = exc
            self._ready.set()
            return
        self._ready.set()
        try:
            while True:
                item = self._q.get()
                if item is _STOP:
                    return
                self._execute(conn, item[0], item[1])
        finally:
            conn.close()

    @staticmethod
    def _execute(conn: sqlite3.Connection, cmd: WriteCmd[Any], fut: Future[Any]) -> None:
        if not fut.set_running_or_notify_cancel():
            return
        _tls.active = True
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = cmd.fn(conn)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        except BaseException as exc:
            fut.set_exception(exc)
        else:
            fut.set_result(result)
        finally:
            _tls.active = False
