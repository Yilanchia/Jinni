"""M1-02：连接、PRAGMA、迁移、约束、只读连接与分页。"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from jinni.ledger import db
from jinni.ledger.errors import LedgerError, SchemaTooNew
from jinni.ledger.reader import iter_pages, read_all, read_conn, read_page

NOW = 1_700_000_000_000


@pytest.fixture
def conn(tmp_path: Path):  # type: ignore[no-untyped-def]
    p = tmp_path / "x" / "jinni.db"
    db.init_db(p)
    c = db.connect_writer(p)
    yield c
    c.close()


def _task(c: sqlite3.Connection, tid: str = "tsk_1") -> None:
    c.execute(
        "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
        " VALUES (?,?,?,?,?,?)",
        (tid, "n", "CREATED", "{}", NOW, NOW),
    )


def test_pragmas_readback(conn: sqlite3.Connection) -> None:
    st = db.pragma_state(conn)
    assert str(st["journal_mode"]).lower() == "wal"
    assert st["synchronous"] == 2  # FULL
    assert st["foreign_keys"] == 1
    assert st["busy_timeout"] == db.BUSY_TIMEOUT_MS
    assert st["wal_autocheckpoint"] == db.WAL_AUTOCHECKPOINT
    assert st["user_version"] == db.SCHEMA_VERSION == 1


def test_all_expected_tables_exist(conn: sqlite3.Connection) -> None:
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {
        "tasks", "events", "artifacts", "step_intents", "step_receipts", "snapshots",
        "ekg_nodes", "ekg_edges", "graph_deltas", "ptg_nodes", "ptg_edges",
        "hypothesis_transitions", "findings", "host_baselines", "budgets", "budget_ledger",
    } <= names  # fmt: skip


def test_check_constraints(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
            " VALUES ('t','n','BOGUS','{}',1,1)"
        )
    _task(conn)
    with pytest.raises(sqlite3.IntegrityError):  # 非法 intent status
        conn.execute(
            "INSERT INTO step_intents(intent_id,task_id,step_seq,action_type,action_risk,"
            "idempotency_key,request_digest,status,created_at)"
            " VALUES ('i','tsk_1',1,'HTTP_EXECUTE','READ_ONLY','k','d','WEIRD',1)"
        )
    with pytest.raises(sqlite3.IntegrityError):  # 负预算
        conn.execute(
            "INSERT INTO budgets(budget_id,task_id,level,owner_id,max_steps,max_prompt_tokens,"
            "max_completion_tokens,max_http_requests,used_steps)"
            " VALUES ('b','tsk_1','TASK','x',1,1,1,1,-1)"
        )
    with pytest.raises(sqlite3.IntegrityError):  # 假设状态 CHECK
        conn.execute(
            "INSERT INTO ptg_nodes(node_id,task_id,type,status,title,created_at,updated_at)"
            " VALUES ('hyp_1','tsk_1','Hypothesis','NOPE','t',1,1)"
        )


def test_foreign_keys_enforced(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO events(task_id,ts,kind,payload) VALUES ('missing',1,'K','{}')"
        )


def test_unique_idempotency_key_and_step_seq(conn: sqlite3.Connection) -> None:
    _task(conn)
    sql = (
        "INSERT INTO step_intents(intent_id,task_id,step_seq,action_type,action_risk,"
        "idempotency_key,request_digest,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)"
    )
    conn.execute(sql, ("i1", "tsk_1", 1, "HTTP_EXECUTE", "READ_ONLY", "k1", "d", "PENDING", 1))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql, ("i2", "tsk_1", 1, "HTTP_EXECUTE", "READ_ONLY", "k2", "d", "PENDING", 1))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql, ("i3", "tsk_1", 2, "HTTP_EXECUTE", "READ_ONLY", "k1", "d", "PENDING", 1))


def test_init_is_idempotent_and_preserves_data(tmp_path: Path) -> None:
    p = tmp_path / "jinni.db"
    db.init_db(p)
    c = db.connect_writer(p)
    _task(c)
    c.close()
    db.init_db(p)
    db.init_db(p)
    assert [r["task_id"] for r in read_all(p, "SELECT task_id FROM tasks")] == ["tsk_1"]
    with read_conn(p) as r:
        assert r.execute("PRAGMA user_version").fetchone()[0] == 1


def test_newer_db_refused_and_untouched(tmp_path: Path) -> None:
    p = tmp_path / "jinni.db"
    raw = sqlite3.connect(p)
    raw.execute("PRAGMA user_version = 99")
    raw.execute("CREATE TABLE marker(x)")
    raw.commit()
    raw.close()
    with pytest.raises(SchemaTooNew):
        db.init_db(p)
    with pytest.raises(SchemaTooNew):
        db.connect_writer(p)
    raw = sqlite3.connect(p)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 99
    assert raw.execute("PRAGMA journal_mode").fetchone()[0] != "wal"
    assert [r[0] for r in raw.execute("SELECT name FROM sqlite_master")] == ["marker"]
    raw.close()


def test_writer_connection_requires_init(tmp_path: Path) -> None:
    p = tmp_path / "fresh.db"
    with pytest.raises(LedgerError):
        db.connect_writer(p)


def test_reader_is_query_only(tmp_path: Path) -> None:
    p = tmp_path / "jinni.db"
    db.init_db(p)
    with read_conn(p) as r:
        assert r.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            _task(r)


def test_reader_missing_db_not_created(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        db.connect_reader(tmp_path / "nope.db")
    assert not (tmp_path / "nope.db").exists()


def test_pagination(tmp_path: Path) -> None:
    p = tmp_path / "jinni.db"
    db.init_db(p)
    c = db.connect_writer(p)
    _task(c)
    for i in range(25):
        c.execute("INSERT INTO events(task_id,ts,kind,payload) VALUES ('tsk_1',?,'K','{}')", (i,))
    c.close()
    sql = "SELECT event_id, ts FROM events ORDER BY event_id"
    assert [r["ts"] for r in read_page(p, sql, limit=10)] == list(range(10))
    assert [r["ts"] for r in read_page(p, sql, limit=10, offset=20)] == list(range(20, 25))
    pages = list(iter_pages(p, sql, page_size=10))
    assert [len(x) for x in pages] == [10, 10, 5]
    assert [r["ts"] for pg in pages for r in pg] == list(range(25))
    with pytest.raises(ValueError):
        read_page(p, sql, limit=0)
