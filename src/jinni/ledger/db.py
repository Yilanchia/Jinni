"""SQLite 连接、PRAGMA 强制与 user_version 迁移（§2.1）。"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from importlib import resources
from pathlib import Path

from jinni.ledger.errors import LedgerError, SchemaTooNew

BUSY_TIMEOUT_MS = 5000
WAL_AUTOCHECKPOINT = 1000


def _schema_v1() -> str:
    return resources.files("jinni.ledger").joinpath("schema.sql").read_text(encoding="utf-8")


# user_version -> 产生该版本的迁移脚本；按序执行。
MIGRATIONS: dict[int, Callable[[], str]] = {1: _schema_v1}
SCHEMA_VERSION = max(MIGRATIONS)


def _user_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _raw_connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _apply_common_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")


def _apply_writer_pragmas(conn: sqlite3.Connection) -> None:
    _apply_common_pragmas(conn)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute(f"PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT}")
    state = pragma_state(conn)
    if (
        str(state["journal_mode"]).lower() != "wal"
        or state["synchronous"] != 2
        or state["foreign_keys"] != 1
    ):
        raise LedgerError(f"required PRAGMAs not in effect: {state}")


def pragma_state(conn: sqlite3.Connection) -> dict[str, int | str]:
    """回读关键 PRAGMA（用于自检与测试）。"""
    out: dict[str, int | str] = {}
    for name in (
        "journal_mode",
        "synchronous",
        "foreign_keys",
        "busy_timeout",
        "wal_autocheckpoint",
        "user_version",
        "query_only",
    ):
        out[name] = conn.execute(f"PRAGMA {name}").fetchone()[0]
    return out


def _migrate(conn: sqlite3.Connection) -> None:
    current = _user_version(conn)
    if current > SCHEMA_VERSION:
        raise SchemaTooNew(f"database user_version={current} > supported {SCHEMA_VERSION}")
    for version in range(current + 1, SCHEMA_VERSION + 1):
        script = MIGRATIONS[version]()
        try:
            conn.executescript(f"BEGIN;\n{script}\nPRAGMA user_version = {version};\nCOMMIT;")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def connect_writer(path: Path | str) -> sqlite3.Connection:
    """打开已初始化的写连接；版本过高/过低均拒绝。仅 `Writer` 线程应持有。"""
    conn = _raw_connect(path)
    try:
        version = _user_version(conn)
        if version > SCHEMA_VERSION:
            raise SchemaTooNew(f"database user_version={version} > supported {SCHEMA_VERSION}")
        if version < SCHEMA_VERSION:
            raise LedgerError("database not initialised; call init_db first")
        _apply_writer_pragmas(conn)
    except BaseException:
        conn.close()
        raise
    return conn


def init_db(path: Path | str) -> None:
    """建库并迁移到最新版本；幂等。数据库版本更高则拒绝（不修改文件内容）。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = _raw_connect(p)
    try:
        if _user_version(conn) > SCHEMA_VERSION:
            raise SchemaTooNew(
                f"database user_version={_user_version(conn)} > supported {SCHEMA_VERSION}"
            )
        _apply_writer_pragmas(conn)
        _migrate(conn)
    finally:
        conn.close()


def connect_reader(path: Path | str) -> sqlite3.Connection:
    """只读连接（`query_only=ON`）。库不存在则报错而不是新建。"""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(p))
    conn = _raw_connect(p)
    _apply_common_pragmas(conn)
    conn.execute("PRAGMA query_only = ON")
    return conn
