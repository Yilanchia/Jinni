import json

import pytest

from jinni import cli
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.js_extract import parse_js_text
from jinni.web.demo import seed_demo


def extract(text):
    return parse_js_text(
        text, origin="https://target.example", scope=ScopeConfig(allowed_hosts=("target.example",))
    )


def test_routes():
    batch = extract(
        "fetch(`/api/users/${userId}?objectId=42&token=SECRET`); "
        "axios.post('/admin/create'); xhr.open('DELETE', '/items/:itemId'); "
        "webpack.push({url:'/graphql'}); fetch('/other/list');"
    )
    assert {n.canonical_key for n in batch.nodes if n.type == "Endpoint"} == {
        "GET target.example /api/users/{id}",
        "POST target.example /admin/create",
        "DELETE target.example /items/{id}",
        "GET target.example /graphql",
        "GET target.example /other/list",
    }
    assert "SECRET" not in batch.model_dump_json()
    assert all(n.trust == "UNTRUSTED_EXTERNAL" for n in batch.nodes)
    assert any(
        n.attrs.get("name") == "objectId" and n.attrs["param_kind"] == "OBJECT_ID"
        for n in batch.nodes
    )


def test_filters_and_bounds():
    assert not extract(
        "fetch('https://evil.example/api/x'); fetch('//evil/api/x'); "
        "fetch('/api/a.js'); fetch('/api/../secret');"
    ).nodes
    with pytest.raises(ValueError):
        parse_js_text(
            "12345",
            origin="https://target.example",
            scope=ScopeConfig(allowed_hosts=("target.example",)),
            max_bytes=4,
        )


def test_cli_idempotent(tmp_path, capsys):
    from jinni.ledger.writer import Writer

    tid = seed_demo(tmp_path)
    with Writer(tmp_path / "jinni.db") as w:

        def scope(conn):
            row = conn.execute("SELECT config_json FROM tasks WHERE task_id=?", (tid,)).fetchone()
            cfg = json.loads(row[0])
            cfg["scope"] = {"allowed_hosts": ["target.example"]}
            conn.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?", (json.dumps(cfg["scope"]), tid)
            )

        w.run(scope)
    path = tmp_path / "bundle.js"
    path.write_text("fetch('/api/hidden?token=SECRET')")
    args = [
        "import",
        "js",
        tid,
        str(path),
        "--origin",
        "https://target.example",
        "--data-dir",
        str(tmp_path),
    ]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert not first["delta_empty"]
    assert cli.main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["delta_empty"] and first["artifact_id"] == second["artifact_id"]


def test_har_javascript_and_credential_paths():
    from jinni.packs.webapi.har import ObservedExchange
    from jinni.packs.webapi.js_extract import extract_har_javascript

    exchange = ObservedExchange(
        har_entry_index=0,
        method="GET",
        url="https://target.example/app.js",
        scheme="https",
        host="target.example",
        port=443,
        path="/app.js",
        response_mime_type="application/javascript; charset=utf-8",
        response_body="fetch('/api/token/SECRET?password=SECRET');",
    )
    batch = extract_har_javascript(
        (exchange,), scope=ScopeConfig(allowed_hosts=("target.example",))
    )
    assert batch.nodes
    assert "SECRET" not in batch.model_dump_json()
