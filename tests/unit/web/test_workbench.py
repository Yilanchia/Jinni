"""Offline workbench integration, output safety and launcher smoke checks."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact, SpanRef
from jinni.kernel.orchestrator import register_artifact
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.web.demo import seed_demo
from jinni.web.workbench import MAX_UPLOAD, STATIC, create_app

HEADERS = {"X-Jinni-Action": "local-workbench"}


@pytest.fixture
def workspace(tmp_path):
    tid = seed_demo(tmp_path)
    return tmp_path, tid


def client_for(root, **kwargs):
    return TestClient(create_app(root, **kwargs), base_url="http://127.0.0.1")


def test_demo_real_pipeline_is_offline_and_idempotent(tmp_path, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("offline operation attempted network access")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    tid = seed_demo(tmp_path)
    assert seed_demo(tmp_path) == tid
    db = tmp_path / "jinni.db"
    assert len(read_all(db, "SELECT * FROM tasks")) == 1
    assert {r[0] for r in read_all(db, "SELECT status FROM findings")} == {
        "CONFIRMED",
        "NEEDS_HUMAN_INPUT",
        "INDETERMINATE",
        "RETRACTED",
    }
    assert read_one(db, "SELECT COUNT(*) FROM step_receipts")[0] == 9
    assert read_one(db, "SELECT used_steps,used_http_requests FROM budgets")[:] == (9, 9)
    assert read_one(db, "SELECT COUNT(*) FROM artifacts WHERE sanitized=0")[0] == 0


def test_four_views_and_static_security(workspace):
    root, tid = workspace
    with client_for(root) as client:
        page = client.get("/")
        assert page.status_code == 200
        for view in ("overview", "findings", "inbox", "evaluation"):
            assert f'id="{view}"' in page.text
        assert "script-src 'self'" in page.headers["content-security-policy"]
        assert "'unsafe-inline'" not in page.headers["content-security-policy"]
        for path in ("/static/workbench.css", "/static/workbench.js"):
            assert client.get(path).status_code == 200
        overview = client.get("/api/overview").json()
        assert overview["tasks"][0]["task_id"] == tid
        assert overview["events"] and overview["budgets"]
        assert len(client.get("/api/findings").json()["findings"]) == 4
        assert len(client.get("/api/findings?status=CONFIRMED").json()["findings"]) == 1
        inbox = client.get("/api/inbox").json()
        assert len(inbox["findings"]) == 1
        assert inbox["findings"][0]["questions_for_human"]
        assert client.get("/api/eval").json()["report"] is None
        report = client.post("/api/eval", headers=HEADERS).json()["report"]
        assert report["thresholds_passed"]
        assert report["metrics"]["total_cases"] > 0
        assert report["metrics"]["overall_accuracy"] == 1
        assert report["metrics"]["confirmed_false_positives"] == 0
        assert client.get("/api/eval").json()["report"] == report
        assert client.post("/api/demo", headers=HEADERS).json()["task_id"] == tid


def test_l2_same_task_sanitized_text_and_context(workspace):
    root, tid = workspace
    with client_for(root) as client:
        record = client.get("/api/findings?status=CONFIRMED").json()["findings"][0]
        ev = record["evidence_chain"][0]
        response = client.get(f"/api/tasks/{tid}/slice", params={"locator": ev["artifact_locator"]})
        assert response.status_code == 200
        result = response.json()
        assert result["trust"] == "UNTRUSTED_EXTERNAL"
        assert result["tainted"]["text"]
        assert "demo protected delivery note" in result["context"]["tainted"]["text"]
        for wrong_task in ("tsk_OTHER", "../../secret"):
            assert (
                client.get(
                    f"/api/tasks/{wrong_task}/slice",
                    params={
                        "locator": ev["artifact_locator"],
                    },
                ).status_code
                == 404
            )
        for locator in ("../../secret", "http_raw://art_ABC#whole:L1-L9999"):
            assert (
                client.get(
                    f"/api/tasks/{tid}/slice",
                    params={
                        "locator": locator,
                    },
                ).status_code
                == 404
            )


def inject_text(root, tid, text, *, sanitized=True):
    db = root / "jinni.db"
    clock = SystemClock()
    ids = UlidIdGen(clock)
    from jinni.ledger.cas import Cas

    raw = text.encode()
    art = Artifact(
        artifact_id=ids.new_id("art"),
        kind="SOURCE",
        trust="UNTRUSTED_EXTERNAL",
        sha256=Cas(root / "blobs").put(raw),
        size_bytes=len(raw),
        media_type="text/plain",
        sanitized=sanitized,
    )
    with Writer(db) as writer:
        register_artifact(writer, clock, task_id=tid, artifact=art)

        def change(conn):
            conn.execute("UPDATE tasks SET name=? WHERE task_id=?", (text, tid))
            row = conn.execute(
                "SELECT finding_id,record_json FROM findings WHERE status='NEEDS_HUMAN_INPUT'"
            ).fetchone()
            record = json.loads(row["record_json"])
            record["title"] = text
            conn.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(record), row["finding_id"]),
            )

        writer.run(change)
    return SpanRef(artifact_id=art.artifact_id, part="whole", unit="line", start=1, end=1)


def test_xss_escaped_json_and_text_only_dom(workspace):
    root, tid = workspace
    attack = '<script>alert("x")</script>&\' <img src=x onerror=alert(1)>'
    span = inject_text(root, tid, attack)
    with client_for(root) as client:
        for path in (
            "/api/overview",
            "/api/findings",
            "/api/inbox",
            f"/api/tasks/{tid}/slice?locator={span.to_locator()}",
        ):
            # A locator fragment must be supplied as a query value, not URL syntax.
            if "/slice" in path:
                response = client.get(
                    f"/api/tasks/{tid}/slice", params={"locator": span.to_locator()}
                )
            else:
                response = client.get(path)
            assert response.status_code == 200
            assert "<script>" not in response.text and "<img" not in response.text
            assert "\\u003c" in response.text
            assert attack in json.dumps(response.json(), ensure_ascii=False).replace('\\"', '"')
    script = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert "textContent" in script
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert unsafe not in script


@pytest.mark.parametrize("secret", ['canary_特殊"字符串', "Bearer AAAAAAAAAAAAAAAA"])
def test_credentials_blocked_in_all_views(workspace, secret):
    root, tid = workspace
    span = inject_text(root, tid, secret)
    with client_for(root, canaries=(secret,)) as client:
        for path in ("/api/overview", "/api/findings", "/api/inbox"):
            response = client.get(path)
            assert response.status_code == 500
            assert secret not in response.text
            assert "credential check" in response.json()["detail"]
        response = client.get(f"/api/tasks/{tid}/slice", params={"locator": span.to_locator()})
        assert response.status_code == 500
        assert secret not in response.text
        # Validation errors must not reflect attacker-controlled input either.
        response = client.get(f"/api/tasks/{tid}/slice", params={"locator": secret * 600})
        assert response.status_code == 422
        assert secret not in response.text


def test_unsanitized_artifacts_are_unavailable(workspace):
    root, tid = workspace
    span = inject_text(root, tid, "unredacted local source", sanitized=False)
    with client_for(root) as client:
        assert (
            client.get(
                f"/api/tasks/{tid}/slice",
                params={
                    "locator": span.to_locator(),
                },
            ).status_code
            == 404
        )


def test_json_encoded_event_canary_is_blocked(workspace):
    root, tid = workspace
    secret = "金丝雀隐藏值"
    with Writer(root / "jinni.db") as writer:
        writer.run(
            lambda conn: conn.execute(
                "UPDATE events SET payload=? WHERE task_id=?",
                (json.dumps({"nested": [secret]}, ensure_ascii=True), tid),
            )
        )
    with client_for(root, canaries=(secret,)) as client:
        response = client.get("/api/overview")
        assert response.status_code == 500
        assert "credential check" in response.json()["detail"]


def test_eval_output_credential_check(tmp_path):
    with client_for(tmp_path, canaries=("accuracy_and_calibration",)) as client:
        response = client.post("/api/eval", headers=HEADERS)
        # Report dictionary keys are scanned along with values.
        assert response.status_code == 500
        assert "accuracy_and_calibration" not in response.text
        assert client.get("/api/eval").status_code == 500


def test_inbox_includes_unknown_items_and_boundaries(workspace):
    root, tid = workspace
    with Writer(root / "jinni.db") as writer:

        def change(conn):
            conn.execute("UPDATE ptg_nodes SET status='UNKNOWN' WHERE task_id=?", (tid,))
            conn.execute("UPDATE step_intents SET status='UNKNOWN' WHERE task_id=?", (tid,))
            row = conn.execute(
                "SELECT finding_id,record_json FROM findings WHERE status='NEEDS_HUMAN_INPUT'"
            ).fetchone()
            record = json.loads(row["record_json"])
            record["unverified_boundaries"] = ["需要确认租户关系"]
            conn.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(record), row["finding_id"]),
            )

        writer.run(change)
    with client_for(root) as client:
        inbox = client.get("/api/inbox").json()
        assert len(inbox["unknown_hypotheses"]) == 4
        assert len(inbox["unknown_intents"]) == 9
        assert inbox["findings"][0]["unverified_boundaries"] == ["需要确认租户关系"]


def test_host_and_cross_origin_write_protection(tmp_path):
    with client_for(tmp_path) as client:
        assert client.get("/api/overview", headers={"Host": "evil.example"}).status_code == 403
        for route in ("/api/demo", "/api/eval", "/api/import-har", "/api/range-run"):
            assert client.post(route).status_code == 403
            assert (
                client.post(
                    route, headers={**HEADERS, "Origin": "https://evil.example"}
                ).status_code
                == 403
            )
            assert (
                client.post(route, headers={**HEADERS, "Sec-Fetch-Site": "cross-site"}).status_code
                == 403
            )
        assert client.get("/api/overview").json()["tasks"] == []


def test_har_upload_sanitizes_without_network_or_raw_files(tmp_path, monkeypatch):
    secret = "sensitive-upload-value"
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.invalid/orders/1001",
                        "headers": [{"name": "Authorization", "value": "Bearer " + secret}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"password": secret}),
                        },
                    },
                }
            ]
        }
    }
    with client_for(tmp_path) as client:

        def no_network(*args, **kwargs):
            raise AssertionError("network attempted")

        monkeypatch.setattr(socket.socket, "connect", no_network)
        response = client.post("/api/import-har?filename=local.har", headers=HEADERS, json=har)
        assert response.status_code == 200
        assert client.get("/api/findings").json()["findings"][0]["status"] == "INDETERMINATE"
    for file in (tmp_path / "blobs" / "objects").rglob("*"):
        if file.is_file():
            assert secret.encode() not in file.read_bytes()
    assert not list(tmp_path.rglob("*.har"))


@pytest.mark.parametrize("payload", [b"invalid", b"[]", b"{}", b'{"log":{"entries":[]}}'])
def test_invalid_upload_does_not_create_task(tmp_path, payload):
    with client_for(tmp_path) as client:
        assert client.post("/api/import-har", content=payload, headers=HEADERS).status_code == 400
        assert client.get("/api/overview").json()["tasks"] == []
        assert (
            client.post("/api/import-har?filename=bad.txt", json={}, headers=HEADERS).status_code
            == 400
        )


def test_upload_limit(tmp_path):
    with client_for(tmp_path) as client:
        assert (
            client.post(
                "/api/import-har", content=b"x" * (MAX_UPLOAD + 1), headers=HEADERS
            ).status_code
            == 413
        )
        assert client.get("/api/overview").json()["tasks"] == []


def test_cli_ui_help_host_and_auto_demo(tmp_path, monkeypatch, capsys):
    assert cli.main(["ui", "--help"]) == 0
    assert "--no-browser" in capsys.readouterr().out
    assert cli.main(["ui", "--host", "0.0.0.0"]) == 2
    assert cli.main(["ui", "--port", "0", "--data-dir", str(tmp_path)]) == 2
    served = []
    monkeypatch.setattr(cli, "_serve_asgi", lambda app, **kwargs: served.append(kwargs))
    args = ["ui", "--data-dir", str(tmp_path), "--no-browser"]
    assert cli.main(args) == 0
    assert served == [{"host": "127.0.0.1", "port": 8080}]
    assert len(read_all(tmp_path / "jinni.db", "SELECT * FROM findings")) == 4
    assert cli.main([*args, "--demo"]) == 0
    assert len(read_all(tmp_path / "jinni.db", "SELECT * FROM tasks")) == 1


def test_cli_browser_opens_after_ready(tmp_path, monkeypatch):
    import threading
    import urllib.request
    import webbrowser

    launched = []
    pending = []

    class Thread:
        def __init__(self, *, target, daemon):
            pending.append(target)

        def start(self):
            pass

    class Ready:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def open(self, *args, **kwargs):
            return self

    # Seed before patching Thread, since Writer itself owns a real thread.
    seed_demo(tmp_path)
    monkeypatch.setattr(threading, "Thread", Thread)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: Ready())
    monkeypatch.setattr(webbrowser, "open", launched.append)
    monkeypatch.setattr(cli, "_serve_asgi", lambda *args, **kwargs: pending[-1]())
    assert cli.main(["ui", "--data-dir", str(tmp_path)]) == 0
    assert launched == ["http://127.0.0.1:8080"]


def test_windows_launchers_set_copy_and_use_demo():
    root = Path(__file__).resolve().parents[3]
    ps = (root / "start-jinni.ps1").read_text()
    bat = (root / "start-jinni.bat").read_text()
    assert '$env:UV_LINK_MODE = "copy"' in ps
    assert "Get-Command uv" in ps and "uv run jinni ui" in ps and "--demo" in ps
    assert "UV_LINK_MODE=copy" in bat and "start-jinni.ps1" in bat


def test_range_run_endpoint_populates_findings_and_slices(tmp_path):
    with client_for(tmp_path) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert 'id="run-range"' in page.text
        assert 'id="finding-detail"' in page.text
        assert 'id="finding-search"' in page.text

        res = client.post("/api/range-run", headers=HEADERS)
        assert res.status_code == 200
        data = res.json()
        task_id = data["task_id"]
        assert task_id.startswith("tsk_")

        findings = client.get("/api/findings").json()["findings"]
        statuses = {f["status"] for f in findings}
        assert "CONFIRMED" in statuses
        assert len(findings) >= 4

        confirmed = next(f for f in findings if f["status"] == "CONFIRMED")
        locator = confirmed["evidence_chain"][0]["artifact_locator"]
        slice_res = client.get(f"/api/tasks/{task_id}/slice", params={"locator": locator})
        assert slice_res.status_code == 200
        assert slice_res.json()["tainted"]["text"]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {**HEADERS, "Origin": "https://evil.example"},
        {**HEADERS, "Sec-Fetch-Site": "cross-site"},
    ],
)
def test_resolution_same_origin_guard(workspace, headers):
    root, tid = workspace
    with client_for(root) as client:
        finding = client.get("/api/inbox").json()["findings"][0]
        path = f"/api/tasks/{tid}/findings/{finding['finding_id']}/resolve"
        response = client.post(
            path, headers=headers, json={"decision": "RETRACTED", "note": "Reviewed"}
        )
        assert response.status_code == 403
        assert len(client.get("/api/inbox").json()["findings"]) == 1


def test_resolution_rejects_incomplete_evidence_and_refreshes_inbox(workspace, capsys):
    root, tid = workspace
    db = root / "jinni.db"
    with client_for(root) as client:
        finding = client.get("/api/inbox").json()["findings"][0]
        fid = finding["finding_id"]
        with Writer(db) as writer:

            def strip(conn):
                data = dict(finding)
                data.pop("task_id")
                data["evidence_chain"] = []
                conn.execute(
                    "UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(data), fid)
                )

            writer.run(strip)
        path = f"/api/tasks/{tid}/findings/{fid}/resolve"
        assert (
            client.post(
                path,
                headers=HEADERS,
                json={
                    "decision": "CONFIRMED",
                    "note": "Reviewed",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                path,
                headers=HEADERS,
                json={
                    "decision": "RETRACTED",
                    "note": "Bearer abcdefghijklmnop",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                path,
                headers=HEADERS,
                json={
                    "decision": "RETRACTED",
                    "note": "Reviewed; insufficient evidence",
                },
            ).status_code
            == 200
        )
        inbox = client.get("/api/inbox").json()
        assert not any(inbox.values())
        records = client.get("/api/findings").json()["findings"]
        resolved = next(r for r in records if r["finding_id"] == fid)
        assert resolved["status"] == "RETRACTED" and not resolved["questions_for_human"]
        assert client.get("/api/overview").json()["events"][0]["kind"] == "HUMAN_RESOLUTION"
        assert cli.main(["findings", tid, "--data-dir", str(root)]) == 0
        script = client.get("/static/workbench.js").text
        assert "resolutionControls(card, record.task_id" in script
        assert "JSON.stringify({ decision, note: note.value })" in script
        assert "await refresh()" in script


def test_resolution_canary_and_wrong_task_rejected(workspace):
    root, tid = workspace
    with client_for(root, canaries=("private-canary",)) as client:
        fid = client.get("/api/inbox").json()["findings"][0]["finding_id"]
        for task, note in [(tid, "private-canary"), ("tsk_OTHER", "Reviewed")]:
            assert (
                client.post(
                    f"/api/tasks/{task}/findings/{fid}/resolve",
                    headers=HEADERS,
                    json={"decision": "RETRACTED", "note": note},
                ).status_code
                == 400
            )
        assert len(client.get("/api/inbox").json()["findings"]) == 1


def test_unknown_intent_human_closure_clears_inbox(workspace, capsys):
    root, tid = workspace
    db = root / "jinni.db"
    with Writer(db) as writer:
        writer.run(
            lambda conn: (
                conn.execute(
                    "INSERT INTO step_intents(intent_id,task_id,step_seq,action_type,action_risk,"
                    "idempotency_key,request_digest,status,created_at)"
                    " VALUES (?,?,100,'IMPORT','PURE','unknown-web','digest','UNKNOWN',0)",
                    ("int_web_unknown", tid),
                ).rowcount
            )
        )
    assert cli.main(["findings", tid, "--data-dir", str(root)]) == 4
    with client_for(root) as client:
        assert len(client.get("/api/inbox").json()["unknown_intents"]) == 1
        assert (
            client.post(
                f"/api/tasks/{tid}/findings/int_web_unknown/resolve",
                headers=HEADERS,
                json={"decision": "RETRACTED", "note": "Manually checked"},
            ).status_code
            == 200
        )
        assert not client.get("/api/inbox").json()["unknown_intents"]
    assert cli.main(["findings", tid, "--data-dir", str(root)]) == 0


def test_write_approval_endpoint(workspace):
    root, tid = workspace
    db = root / "jinni.db"
    hid = read_one(
        db,
        "SELECT node_id FROM ptg_nodes WHERE type='Hypothesis' "
        "AND json_extract(detail_json,'$.action_risk')='READ_ONLY'",
    )[0]
    url = f"/api/tasks/{tid}/hypotheses/{hid}/approve"
    body = {"approved_by": "researcher", "reason": "Controlled validation reviewed"}
    with client_for(root) as client:
        assert client.post(url, json=body).status_code == 403
        cross = {**HEADERS, "Origin": "https://evil.test"}
        assert client.post(url, json=body, headers=cross).status_code == 403
        assert client.post(url, json=body, headers=HEADERS).status_code == 400
        with Writer(db) as writer:
            writer.run(
                lambda c: c.execute(
                    "UPDATE ptg_nodes SET detail_json=? WHERE node_id=?",
                    (
                        json.dumps(
                            {
                                "action_risk": "STATE_MUTATING",
                                "endpoint_key": "POST target.example /write",
                            }
                        ),
                        hid,
                    ),
                )
            )
        response = client.post(url, json=body, headers=HEADERS)
        assert response.status_code == 200
        assert response.json()["approval_id"].startswith("apr_")
        assert client.post(url, json={"reason": ""}, headers=HEADERS).status_code == 400
        other = url.replace(tid, "missing")
        assert client.post(other, json=body, headers=HEADERS).status_code == 400


def test_render_src_report_and_credential_blocking(workspace):
    from jinni.contracts.finding import FindingRecord
    from jinni.report.render import CredentialLeakError, render_src_report

    root, tid = workspace
    row = read_one(
        root / "jinni.db",
        "SELECT record_json FROM findings WHERE task_id=? AND status='CONFIRMED'",
        (tid,),
    )
    rec = FindingRecord.model_validate_json(row[0])
    md = render_src_report(rec, task_name="acme-src")
    assert "## 1. 漏洞概览" in md
    assert "curl -i -X " in md
    assert "<REDACTED_TOKEN>" in md
    assert "## 4. 四点差分证据链" in md
    assert "## 7. 修复建议" in md

    leaked = rec.model_copy(update={"reasoning_summary": "Bearer TOPSECRETTOKEN123456"})
    with pytest.raises(CredentialLeakError):
        render_src_report(leaked, task_name="acme-src")

    canary_hit = rec.model_copy(update={"reasoning_summary": "contains my-secret-canary value"})
    with pytest.raises(CredentialLeakError):
        render_src_report(canary_hit, task_name="acme-src", canaries=("my-secret-canary",))


def test_workbench_create_task_and_import_assets(tmp_path):
    openapi_spec = json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": "Orders", "version": "1.0"},
            "servers": [{"url": "https://api.example.com"}],
            "paths": {
                "/api/orders/{id}": {
                    "get": {
                        "parameters": [
                            {
                                "name": "id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
    )
    recon_jsonl = json.dumps({"url": "https://api.example.com/api/profile", "method": "GET"})
    js_bundle = 'fetch("/api/hidden/admin_export");'

    with client_for(tmp_path) as client:
        # Guardrail check
        assert (
            client.post("/api/tasks", json={"name": "t", "allowed_hosts": ["api.example.com"]})
            .status_code
            == 403
        )
        assert client.post("/api/tasks", headers=HEADERS, json={"name": ""}).status_code == 400

        created = client.post(
            "/api/tasks",
            headers=HEADERS,
            json={"name": "prod-src", "allowed_hosts": ["api.example.com"]},
        )
        assert created.status_code == 200
        tid = created.json()["task_id"]
        assert tid.startswith("tsk_")
        assert created.json()["allowed_hosts"] == ["api.example.com"]

        # OpenAPI first import vs duplicate idempotency
        r1 = client.post(
            f"/api/tasks/{tid}/import?kind=openapi",
            headers=HEADERS,
            content=openapi_spec.encode("utf-8"),
        )
        assert r1.status_code == 200
        assert r1.json()["delta_empty"] is False
        r1_dup = client.post(
            f"/api/tasks/{tid}/import?kind=openapi",
            headers=HEADERS,
            content=openapi_spec.encode("utf-8"),
        )
        assert r1_dup.status_code == 200
        assert r1_dup.json()["delta_empty"] is True

        # Recon JSONL import
        r2 = client.post(
            f"/api/tasks/{tid}/import?kind=recon",
            headers=HEADERS,
            content=recon_jsonl.encode("utf-8"),
        )
        assert r2.status_code == 200
        assert r2.json()["delta_empty"] is False

        # JS import requires origin
        assert (
            client.post(
                f"/api/tasks/{tid}/import?kind=js",
                headers=HEADERS,
                content=js_bundle.encode("utf-8"),
            ).status_code
            == 400
        )
        r3 = client.post(
            f"/api/tasks/{tid}/import?kind=js&origin=https://api.example.com",
            headers=HEADERS,
            content=js_bundle.encode("utf-8"),
        )
        assert r3.status_code == 200
        assert r3.json()["delta_empty"] is False

        # Non-existent task returns 404
        assert (
            client.post(
                "/api/tasks/tsk_MISSING/import?kind=recon",
                headers=HEADERS,
                content=recon_jsonl.encode("utf-8"),
            ).status_code
            == 404
        )


def test_workbench_export_src_report_and_canary_blocking(workspace):
    root, tid = workspace
    with client_for(root) as client:
        fid = client.get("/api/findings?status=CONFIRMED").json()["findings"][0]["finding_id"]

        md_res = client.get(f"/api/tasks/{tid}/findings/{fid}/export?format=md")
        assert md_res.status_code == 200
        md_body = md_res.json()
        assert md_body["filename"] == f"jinni-{fid}.md"
        assert "curl -i -X " in md_body["content"]
        assert "## 7. 修复建议" in md_body["content"]

        json_res = client.get(f"/api/tasks/{tid}/findings/{fid}/export?format=json")
        assert json_res.status_code == 200
        parsed = json.loads(json_res.json()["content"])
        assert parsed[0]["finding_id"] == fid

        assert client.get(f"/api/tasks/{tid}/findings/{fid}/export?format=pdf").status_code == 400
        assert client.get(f"/api/tasks/{tid}/findings/fnd_NONE/export?format=md").status_code == 404

        script = client.get("/static/workbench.js").text
        assert "/api/tasks" in script
        assert "/export?format=" in script
        forbidden_tokens = (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        )
        for forbidden in forbidden_tokens:
            assert forbidden not in script

    # Canary leak in finding must block export with 500
    secret = "super-secret-export-canary"
    db = root / "jinni.db"
    row = read_one(db, "SELECT record_json FROM findings WHERE finding_id=?", (fid,))
    data = json.loads(row[0])
    data["reasoning_summary"] = f"contains {secret}"
    with Writer(db) as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (json.dumps(data), fid),
            )
        )
    with client_for(root, canaries=(secret,)) as client:
        for fmt in ("md", "json"):
            blocked = client.get(f"/api/tasks/{tid}/findings/{fid}/export?format={fmt}")
            assert blocked.status_code == 500
            assert secret not in blocked.text
            assert "credential check" in blocked.json()["detail"]
