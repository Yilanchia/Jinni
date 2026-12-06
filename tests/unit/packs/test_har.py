"""M1-10 HAR 解析器单元测试。"""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

from jinni.packs.webapi.har import (
    ScopeConfig,
    parse_har_dict,
    parse_har_file,
)


def test_parse_golden_chrome_sample() -> None:
    sample = Path("tests/golden/har/chrome_sample.har")
    res = parse_har_file(sample, principal="user_a")
    assert res.report.total_entries == 1
    assert res.report.parsed_count == 1
    assert len(res.exchanges) == 1
    ex = res.exchanges[0]
    assert ex.method == "GET"
    assert ex.host == "api.example.com"
    assert ex.path == "/api/v2/orders/1001"
    assert ex.status_code == 200
    assert ex.principal == "user_a"
    assert ex.elapsed_ms == 42.5
    # 绝不含任何金丝雀凭据
    dumped = ex.model_dump_json()
    assert "CANARY_HAR_TOK_1" not in dumped
    assert "CANARY_HAR_AUTH_2" not in dumped
    assert "CANARY_HAR_COOKIE_3" not in dumped


def test_missing_fields_and_non_http_urls() -> None:
    har = {
        "log": {
            "entries": [
                {"request": {"url": "data:text/plain;base64,SGVsbG8="}, "response": {}},
                {"request": {"url": "chrome-extension://abc/page.html"}, "response": {}},
                {"request": {"url": "https://api.example.com/ping"}, "response": {}},
            ]
        }
    }
    res = parse_har_dict(har)
    assert res.report.skipped_non_http == 2
    assert res.report.parsed_count == 1
    ex = res.exchanges[0]
    assert ex.method == "GET"
    assert ex.status_code == 0
    assert ex.response_body == ""


def test_base64_and_gzip_decode() -> None:
    payload = json.dumps({"ok": True, "api_key": "CANARY_B64_KEY"}).encode("utf-8")
    b64_plain = base64.b64encode(payload).decode("ascii")
    gz_b64 = base64.b64encode(gzip.compress(b'{"hello": "world"}')).decode("ascii")

    har = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://api.example.com/a"},
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "encoding": "base64",
                            "text": b64_plain,
                        },
                    },
                },
                {
                    "request": {"method": "GET", "url": "https://api.example.com/b"},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Encoding", "value": "gzip"}],
                        "content": {
                            "mimeType": "application/json",
                            "encoding": "base64",
                            "text": gz_b64,
                        },
                    },
                },
            ]
        }
    }
    res = parse_har_dict(har)
    assert res.report.parsed_count == 2
    assert "CANARY_B64_KEY" not in res.exchanges[0].response_body
    assert json.loads(res.exchanges[0].response_body)["ok"] is True
    assert json.loads(res.exchanges[1].response_body) == {"hello": "world"}


def test_large_body_truncation() -> None:
    big_text = "x" * 500
    har = {
        "log": {
            "entries": [
                {
                    "request": {"method": "POST", "url": "https://api.example.com/upload"},
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "text/plain", "text": big_text},
                    },
                }
            ]
        }
    }
    res = parse_har_dict(har, max_body_bytes=128)
    assert res.report.truncated_count == 1
    ex = res.exchanges[0]
    assert ex.response_truncated is True
    assert ex.response_body_size == 500
    assert len(ex.response_body) == 128


def test_scope_out_of_scope_filtering() -> None:
    scope = ScopeConfig(
        allowed_hosts=("*.example.com", "auth.local"),
        excluded_hosts=("admin.example.com",),
        allowed_ports=(443,),
    )
    har = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://api.example.com/1"},
                    "response": {"status": 200},
                },
                {
                    "request": {"method": "GET", "url": "https://admin.example.com/2"},
                    "response": {"status": 200},
                },
                {
                    "request": {"method": "GET", "url": "https://evil-example.com/3"},
                    "response": {"status": 200},
                },
                {
                    "request": {"method": "GET", "url": "http://api.example.com/4"},
                    "response": {"status": 200},
                },
            ]
        }
    }
    res = parse_har_dict(har, scope=scope)
    assert res.report.parsed_count == 1
    assert res.report.skipped_out_of_scope == 3
    assert "admin.example.com" in res.report.out_of_scope_hosts
    assert "evil-example.com" in res.report.out_of_scope_hosts
