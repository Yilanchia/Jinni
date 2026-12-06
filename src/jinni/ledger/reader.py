"""只读连接工厂与短事务分页：每次读取单独开连接，用完即关。"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from jinni.ledger.db import connect_reader

Params = Sequence[object]


@contextmanager
def read_conn(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    conn = connect_reader(db_path)
    try:
        yield conn
    finally:
        conn.close()


def read_all(db_path: Path | str, sql: str, params: Params = ()) -> list[sqlite3.Row]:
    with read_conn(db_path) as conn:
        return conn.execute(sql, tuple(params)).fetchall()


def read_one(db_path: Path | str, sql: str, params: Params = ()) -> sqlite3.Row | None:
    with read_conn(db_path) as conn:
        row: sqlite3.Row | None = conn.execute(sql, tuple(params)).fetchone()
        return row


def read_page(
    db_path: Path | str,
    sql: str,
    params: Params = (),
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[sqlite3.Row]:
    """单页读取（一个短读事务）。`sql` 必须带稳定的 ORDER BY。"""
    if limit <= 0 or offset < 0:
        raise ValueError("limit must be > 0 and offset >= 0")
    wrapped = f"SELECT * FROM ({sql}) LIMIT ? OFFSET ?"
    with read_conn(db_path) as conn:
        return conn.execute(wrapped, (*params, limit, offset)).fetchall()


def iter_pages(
    db_path: Path | str,
    sql: str,
    params: Params = (),
    *,
    page_size: int = 100,
) -> Iterator[list[sqlite3.Row]]:
    """逐页迭代；每页独立短事务，不长期占用读快照。"""
    offset = 0
    while True:
        page = read_page(db_path, sql, params, limit=page_size, offset=offset)
        if not page:
            return
        yield page
        if len(page) < page_size:
            return
        offset += page_size
