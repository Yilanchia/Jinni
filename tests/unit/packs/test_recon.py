"""Offline recon parsing, bounded input, sanitation and delta smoke tests."""

import json

import pytest

from jinni import cli
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_one
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.recon import parse_recon_file
from jinni.web.demo import seed_demo


@pytest.mark.parametrize("wrapper", [None, "results", "data", "assets", "jsonl"])
def test_formats_scope_and_templates(tmp_path, wrapper):
    rows = [
        {"host": "api.example.com", "endpoint": "/users/123", "tech": ["nginx"]},
        {"domain": "api.example.com", "request": {"endpoint": "/users/456", "method": "post"}},
        {"url": "https://api.example.com/users/789", "status_code": 200},
        {"url": "https://evil.example/users"},
        {"url": "https://api.example.com:8080/blocked"},
    ]
    content = (
        "\n".join(json.dumps(r) for r in rows)
        if wrapper == "jsonl"
        else json.dumps({wrapper: rows} if wrapper else rows)
    )
    path = tmp_path / "snapshot.json"
    path.write_text(content)
    result = parse_recon_file(
        path,
        scope=ScopeConfig(
            allowed_hosts=("*.example.com",),
            allowed_ports=(443,),
        ),
    )
    assert result.report.parsed_count == 3
    assert result.report.skipped_out_of_scope == 2
    endpoints = [n for n in result.batch.nodes if n.type == "Endpoint"]
    assert {n.canonical_key for n in endpoints} == {
        "GET api.example.com /users/{id}",
        "POST api.example.com /users/{id}",
    }
    assert all(n.trust == "UNTRUSTED_EXTERNAL" for n in result.batch.nodes)


def test_bad_rows_and_limits(tmp_path):
    path = tmp_path / "rows.jsonl"
    path.write_text('{"domain":"example.com"}\nBAD\n42\n{"url":"http://[bad"}\n')
    result = parse_recon_file(path, scope=ScopeConfig())
    assert result.report.parsed_count == 1
    assert result.report.malformed_count == 3
    limited = parse_recon_file(path, scope=ScopeConfig(), max_records=1)
    assert limited.report.truncated_count
    cut = parse_recon_file(path, scope=ScopeConfig(), max_file_bytes=26)
    assert cut.report.truncated_count
    with pytest.raises(ValueError):
        parse_recon_file(path, scope=ScopeConfig(), max_records=0)


def test_single_json_sanitized_summary(tmp_path):
    path = tmp_path / "single.json"
    path.write_text(
        json.dumps(
            {
                "url": "https://user:SECRET@example.com/token/SECRET?api_key=SECRET#SECRET",
                "headers": {"Authorization": "Bearer SECRET"},
                "webserver": "nginx",
            }
        )
    )
    result = parse_recon_file(path, scope=ScopeConfig())
    assert result.report.parsed_count == 1
    assert "SECRET" not in result.batch.model_dump_json()
    assert "nginx" in result.batch.model_dump_json()


def test_cli_idempotency_and_new_url(tmp_path, capsys):
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    host = "recon.example.com"
    path = tmp_path / "snapshot.jsonl"
    path.write_text(json.dumps({"url": f"https://{host}/recon/new/123?token=SECRET"}))
    args = ["import", "recon", tid, str(path), "--data-dir", str(tmp_path)]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert not first["delta_empty"] and first["parsed"] == 1
    assert cli.main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["delta_empty"] and second["artifact_id"] == first["artifact_id"]
    art = read_one(db, "SELECT * FROM artifacts WHERE artifact_id=?", (first["artifact_id"],))
    assert art["kind"] == "RECON_JSON" and art["sanitized"] == 1
    assert b"SECRET" not in Cas(tmp_path / "blobs").get(art["sha256"])
    with path.open("a") as stream:
        stream.write("\n" + json.dumps({"url": f"https://{host}/recon/another"}))
    assert cli.main(args) == 0
    assert not json.loads(capsys.readouterr().out)["delta_empty"]


def test_port_zero_exclusion_and_complete_row_at_byte_limit(tmp_path):
    path = tmp_path / "bounded.jsonl"
    row = b'{"url":"https://example.com:0/blocked"}\n'
    path.write_bytes(row + b"invalid")
    result = parse_recon_file(
        path, scope=ScopeConfig(allowed_ports=(443,)), max_file_bytes=len(row),
    )
    assert result.report.skipped_out_of_scope == 1
    assert result.report.truncated_count == 1
    path.write_text('{"url":"https://excluded.example.com/"}')
    result = parse_recon_file(path, scope=ScopeConfig(
        allowed_hosts=("*.example.com",), excluded_hosts=("excluded.example.com",),
    ))
    assert result.report.skipped_out_of_scope == 1
