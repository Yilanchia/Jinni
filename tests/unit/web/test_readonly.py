import sqlite3

import pytest
from fastapi.testclient import TestClient

from jinni.contracts.artifact import Artifact, SpanRef
from jinni.contracts.finding import EvidenceItem, FindingRecord
from jinni.kernel.orchestrator import register_artifact
from jinni.web.readonly import create_app


@pytest.fixture
def web_data(tmp_ledger):
    ledger = tmp_ledger
    tid = ledger.add_task()
    text = '<script>alert("x")</script>&\'\n'
    raw = text.encode()
    art = Artifact(
        artifact_id=ledger.idgen.new_id("art"),
        kind="SOURCE",
        trust="UNTRUSTED_EXTERNAL",
        sha256=ledger.cas.put(raw),
        size_bytes=len(raw),
        media_type="text/plain",
        sanitized=True,
    )
    register_artifact(ledger.writer, ledger.clock, task_id=tid, artifact=art)
    locator = SpanRef(
        artifact_id=art.artifact_id, part="whole", unit="line", start=1, end=1
    ).to_locator()
    record = FindingRecord(
        finding_id=ledger.idgen.new_id("fnd"),
        status="RETRACTED",
        title=text,
        vuln_class="BOLA",
        target=text,
        reason_codes=("SOFT404_MATCH",),
        reasoning_summary=text,
        evidence_chain=(
            EvidenceItem(
                role="POSITIVE_BASELINE",
                principal="user_a",
                gateway_evidence_id=ledger.idgen.new_id("ev"),
                artifact_locator=locator,
                summary=text,
            ),
        ),
    )
    hid = ledger.idgen.new_id("hyp")

    def txn(conn):
        conn.execute("UPDATE tasks SET name=? WHERE task_id=?", (text, tid))
        conn.execute(
            "INSERT INTO ptg_nodes(node_id,task_id,type,status,title,"
            "created_at,updated_at)"
            " VALUES (?,?,'Hypothesis','RETRACTED','title',1,1)",
            (hid, tid),
        )
        conn.execute(
            "INSERT INTO findings VALUES (?,?,?,?,?,?)",
            (record.finding_id, tid, hid, "RETRACTED", record.model_dump_json(), 1),
        )

    ledger.writer.run(txn)
    return tid, locator


def test_get_views_escape_and_use_query_only(tmp_ledger, web_data, monkeypatch):
    from jinni.ledger import reader

    original = reader.connect_reader
    pragmas = []

    def connect(path):
        conn = original(path)
        pragmas.append(conn.execute("PRAGMA query_only").fetchone()[0])
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("UPDATE tasks SET name='bad'")
        return conn

    monkeypatch.setattr(reader, "connect_reader", connect)
    tid, locator = web_data
    with TestClient(create_app(tmp_ledger.db_path, tmp_ledger.blob_dir)) as client:
        for route, params in [
            ("/tasks", {}),
            (f"/tasks/{tid}/findings", {}),
            (f"/tasks/{tid}/slice", {"locator": locator}),
        ]:
            response = client.get(route, params=params)
            assert response.status_code == 200
            assert "<script>" not in response.text
            assert "&lt;script&gt;" in response.text
            assert "&amp;" in response.text
            assert "&#x27;" in response.text
        assert "/slice?" in client.get(f"/tasks/{tid}/findings").text
    assert pragmas and set(pragmas) == {1}


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"])
def test_non_get_is_405(tmp_ledger, web_data, method):
    tid, locator = web_data
    app = create_app(tmp_ledger.db_path, tmp_ledger.blob_dir)
    assert all(route.methods == {"GET"} for route in app.routes)
    with TestClient(app) as client:
        for route in ["/tasks", f"/tasks/{tid}/findings", f"/tasks/{tid}/slice"]:
            assert client.request(method, route, params={"locator": locator}).status_code == 405


def test_all_outputs_block_decoded_canaries(tmp_ledger, web_data):
    tid, locator = web_data
    # Include a quote to ensure scanning happens before JSON serialization/escaping.
    with TestClient(
        create_app(tmp_ledger.db_path, tmp_ledger.blob_dir, canaries=('alert("x")',))
    ) as client:
        for route, params in [
            ("/tasks", {}),
            (f"/tasks/{tid}/findings", {}),
            (f"/tasks/{tid}/slice", {"locator": locator}),
        ]:
            response = client.get(route, params=params)
            assert response.status_code == 500
            assert "alert" not in response.text
            assert "<script>" not in response.text


def test_l2_task_isolation_and_invalid_locator(tmp_ledger, web_data):
    tid, locator = web_data
    other = tmp_ledger.add_task()
    with TestClient(create_app(tmp_ledger.db_path, tmp_ledger.blob_dir)) as client:
        assert client.get(f"/tasks/{other}/slice", params={"locator": locator}).status_code == 404
        assert client.get(f"/tasks/{tid}/slice", params={"locator": "../bad"}).status_code == 404
        assert client.get("/tasks/missing/findings").status_code == 404
