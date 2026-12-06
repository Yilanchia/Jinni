"""M1-14 材料供给层（L0/L1/L2 与污点传播）单元测试。"""

from __future__ import annotations

import json
import sqlite3

import pytest
from tests.conftest import TmpLedger

from jinni.common.errors import SpanOutOfRange
from jinni.contracts.artifact import SpanRef
from jinni.contracts.enums import Trust
from jinni.graph.ekg import EkgStore
from jinni.materials import index_l0, read_l2, slice_l1
from jinni.materials.taint import TaintedText, UnprivilegedExtractor, propagate_trust
from jinni.packs.webapi.har import ObservedExchange
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch


def _ex(
    path: str,
    *,
    query: tuple[tuple[str, str], ...] = (),
    status: int = 200,
    idx: int = 0,
) -> ObservedExchange:
    return ObservedExchange(
        har_entry_index=idx,
        method="GET",
        url=f"https://api.example.com{path}",
        scheme="https",
        host="api.example.com",
        port=443,
        path=path,
        query_params=query,
        status_code=status,
        principal="user_a",
    )


def _insert_artifact(
    ledger: TmpLedger,
    task_id: str,
    data: bytes,
    *,
    kind: str = "HTTP_RAW",
    trust: Trust = Trust.UNTRUSTED_EXTERNAL,
) -> str:
    aid = ledger.idgen.new_id("art")
    sha = ledger.cas.put(data)
    now = ledger.clock.now_ms()

    def _ins(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO artifacts"
            "(artifact_id, task_id, kind, trust, sha256, size_bytes,"
            " media_type, parent_id, sanitized, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (aid, task_id, kind, trust.value, sha, len(data), "application/json", None, 1, now),
        )

    ledger.writer.run(_ins)
    return aid


def test_l0_stable_ordering_and_snapshot_tags(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    # 快照 1：导入两个端点（不同路径深度，避免触发同层级基数归并）
    b1 = templates_to_ekg_batch(
        cluster_exchanges([_ex("/api/v1/zebra", idx=0), _ex("/api/v1/alpha/list", idx=1)])
    )
    snap1, _ = store.ingest(task_id, "HAR", b1)
    l0_1 = index_l0.build(tmp_ledger.db_path, task_id, snapshot_id=snap1)
    assert [r.canonical_key for r in l0_1.routes] == [
        "GET api.example.com /api/v1/alpha/list",
        "GET api.example.com /api/v1/zebra",
    ]
    assert all(r.change_tag == "NEW" for r in l0_1.routes)
    assert l0_1.trust == Trust.UNTRUSTED_EXTERNAL

    # 快照 2：alpha/list 不变，zebra 新增 query 参数 (MODIFIED)，新增 middle/items (NEW)
    b2 = templates_to_ekg_batch(
        cluster_exchanges(
            [
                _ex("/api/v1/alpha/list", idx=0),
                _ex("/api/v1/zebra", query=(("filter", "1"),), idx=1),
                _ex("/api/v1/middle/items", idx=2),
            ]
        )
    )
    snap2, _ = store.ingest(task_id, "HAR", b2)
    l0_2 = index_l0.build(tmp_ledger.db_path, task_id, snapshot_id=snap2)
    tags = {r.path_template: r.change_tag for r in l0_2.routes}
    assert tags == {
        "/api/v1/alpha/list": "UNCHANGED",
        "/api/v1/middle/items": "NEW",
        "/api/v1/zebra": "MODIFIED",
    }


def test_l1_preserves_custom_headers_and_business_code(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)
    store.ingest(
        task_id,
        "HAR",
        templates_to_ekg_batch(cluster_exchanges([_ex("/api/v1/orders/42")])),
    )

    body = json.dumps(
        {
            "code": 40401,
            "message": "order not found",
            "data": {"id": 42, "total": 19.5},
        }
    )
    headers = {
        "Content-Type": "application/json",
        "X-Request-Id": "req-abc",
        "X-Business-Status": "NOT_FOUND",
    }
    sl = slice_l1.get(
        tmp_ledger.db_path,
        task_id,
        "GET api.example.com /api/v1/orders/{id}",
        sample_response=(200, headers, body),
    )
    assert sl is not None
    assert sl.trust == Trust.UNTRUSTED_EXTERNAL
    assert len(sl.params) == 1
    assert sl.response_skeleton is not None
    assert "X-Business-Status" in sl.response_skeleton.custom_headers
    assert "Content-Type" not in sl.response_skeleton.custom_headers
    assert sl.response_skeleton.preserved_codes == {"code": 40401}
    assert sl.response_skeleton.body_skeleton["code"] == 40401
    assert sl.response_skeleton.body_skeleton["data"] == {"id": "int", "total": "float"}


def test_l2_line_and_byte_slicing_bounds_and_pagination(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    content = b"line1\nline2\nline3\nline4\nline5\n"
    aid = _insert_artifact(tmp_ledger, task_id, content, trust=Trust.TRUSTED_LOCAL)

    # 行切片
    r_line = read_l2.read(
        tmp_ledger.db_path,
        tmp_ledger.cas,
        SpanRef(artifact_id=aid, part="whole", unit="line", start=2, end=3),
    )
    assert r_line.text == "line2\nline3\n"
    assert r_line.tainted is None
    assert r_line.has_more is True

    # 字节切片 + parse_locator 闭环
    locator = SpanRef(artifact_id=aid, part="whole", unit="byte", start=6, end=12).to_locator()
    r_byte = read_l2.read_locator(tmp_ledger.db_path, tmp_ledger.cas, locator)
    assert r_byte.text == "line2\n"

    # 越界报错
    with pytest.raises(SpanOutOfRange):
        read_l2.read(
            tmp_ledger.db_path,
            tmp_ledger.cas,
            SpanRef(artifact_id=aid, part="whole", unit="line", start=1, end=99),
        )

    # 分页
    pages = list(
        read_l2.iter_pages(tmp_ledger.db_path, tmp_ledger.cas, aid, unit="line", page_size=2)
    )
    assert [p.text for p in pages] == ["line1\nline2\n", "line3\nline4\n", "line5\n"]
    assert [p.has_more for p in pages] == [True, True, False]


@pytest.mark.parametrize(
    ("parents", "expected"),
    [
        ((), Trust.UNTRUSTED_EXTERNAL),
        ((Trust.TRUSTED_LOCAL,), Trust.TRUSTED_LOCAL),
        ((Trust.TRUSTED_LOCAL, Trust.TRUSTED_LOCAL), Trust.TRUSTED_LOCAL),
        ((Trust.TRUSTED_LOCAL, Trust.UNTRUSTED_EXTERNAL), Trust.UNTRUSTED_EXTERNAL),
        ((Trust.UNTRUSTED_EXTERNAL, Trust.TRUSTED_LOCAL), Trust.UNTRUSTED_EXTERNAL),
        ((Trust.UNTRUSTED_EXTERNAL, Trust.UNTRUSTED_EXTERNAL), Trust.UNTRUSTED_EXTERNAL),
    ],
)
def test_trust_propagation_matrix(parents: tuple[Trust, ...], expected: Trust) -> None:
    assert propagate_trust(*parents) == expected


def test_untrusted_l2_returns_tainted_text(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    payload = json.dumps({"request": "GET /a", "response": "HTTP/1.1 200 OK\nsecret_hint"}).encode(
        "utf-8"
    )
    aid = _insert_artifact(tmp_ledger, task_id, payload, trust=Trust.UNTRUSTED_EXTERNAL)

    res = read_l2.read(
        tmp_ledger.db_path,
        tmp_ledger.cas,
        SpanRef(artifact_id=aid, part="response", unit="line", start=1, end=2),
    )
    assert res.text is None
    assert isinstance(res.tainted, TaintedText)
    assert res.tainted.trust == Trust.UNTRUSTED_EXTERNAL
    assert "HTTP/1.1 200 OK" in res.tainted.text
    assert hasattr(UnprivilegedExtractor, "extract")
