"""M1-09 凭据脱敏器单元测试（含 hypothesis 金丝雀属性测试）。"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from jinni.packs.webapi.sanitize import (
    REDACTED_RE,
    hash6,
    sanitize_entries,
    sanitize_entry,
)


def _make_entry(
    *,
    url: str = "https://api.example.com/v1/orders",
    req_headers: list[dict[str, str]] | None = None,
    req_cookies: list[dict[str, str]] | None = None,
    query_string: list[dict[str, str]] | None = None,
    post_data: dict[str, Any] | None = None,
    resp_headers: list[dict[str, str]] | None = None,
    resp_cookies: list[dict[str, str]] | None = None,
    resp_content: dict[str, Any] | None = None,
) -> dict[str, Any]:
    req: dict[str, Any] = {
        "method": "POST",
        "url": url,
        "headers": req_headers or [],
        "cookies": req_cookies or [],
        "queryString": query_string or [],
    }
    if post_data is not None:
        req["postData"] = post_data
    resp: dict[str, Any] = {
        "status": 200,
        "headers": resp_headers or [],
        "cookies": resp_cookies or [],
        "content": resp_content or {"mimeType": "application/json", "text": "{}"},
    }
    return {"request": req, "response": resp}


@pytest.mark.parametrize(
    ("name", "entry", "canary"),
    [
        (
            "auth_header",
            _make_entry(
                req_headers=[{"name": "Authorization", "value": "Bearer super_secret_tok_123"}]
            ),
            "super_secret_tok_123",
        ),
        (
            "proxy_auth_header",
            _make_entry(
                req_headers=[{"name": "Proxy-Authorization", "value": "Basic YWRtaW46cGFzcw=="}]
            ),
            "YWRtaW46cGFzcw==",
        ),
        (
            "api_key_header",
            _make_entry(req_headers=[{"name": "X-Api-Key", "value": "ak_live_99887766"}]),
            "ak_live_99887766",
        ),
        (
            "set_cookie_resp",
            _make_entry(
                resp_headers=[{"name": "Set-Cookie", "value": "sid=sess_canary_xyz; HttpOnly"}]
            ),
            "sess_canary_xyz",
        ),
        (
            "req_cookie",
            _make_entry(req_cookies=[{"name": "sessionid", "value": "cookie_canary_456"}]),
            "cookie_canary_456",
        ),
        (
            "query_param",
            _make_entry(
                url="https://api.example.com/items?access_token=q_canary_777&page=1",
                query_string=[
                    {"name": "access_token", "value": "q_canary_777"},
                    {"name": "page", "value": "1"},
                ],
            ),
            "q_canary_777",
        ),
        (
            "nested_json_body",
            _make_entry(
                post_data={
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "user": {"name": "alice", "password": "pw_canary_nested"},
                            "meta": [{"api_key": "ak_canary_nested"}],
                        }
                    ),
                }
            ),
            "pw_canary_nested",
        ),
        (
            "form_body_params_and_text",
            _make_entry(
                post_data={
                    "mimeType": "application/x-www-form-urlencoded",
                    "params": [{"name": "client_secret", "value": "form_canary_111"}],
                    "text": "grant_type=client_credentials&client_secret=form_canary_111",
                }
            ),
            "form_canary_111",
        ),
        (
            "jwt_in_response",
            _make_entry(
                resp_content={
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "data": {
                                "msg": (
                                    "eyJhbGciOiJIUzI1NiJ9."
                                    "eyJzdWIiOiIxMjM0NTYifQ."
                                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
                                )
                            }
                        }
                    ),
                }
            ),
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        (
            "aws_key_in_text",
            _make_entry(
                resp_content={
                    "mimeType": "text/plain",
                    "text": "leaked key=AKIAIOSFODNN7EXAMPLE here",
                }
            ),
            "AKIAIOSFODNN7EXAMPLE",
        ),
    ],
)
def test_sanitize_table_driven(name: str, entry: dict[str, Any], canary: str) -> None:
    sanitized, report = sanitize_entry(entry)
    assert sanitized is not None, name
    dumped = json.dumps(sanitized, ensure_ascii=False)
    assert canary not in dumped, f"{name}: canary leaked"
    assert report.total_redactions >= 1
    assert REDACTED_RE.search(dumped) is not None


def test_csrf_presence_metadata_preserved() -> None:
    entry = _make_entry(
        req_headers=[{"name": "X-CSRF-Token", "value": "csrf_secret_val"}],
        post_data={
            "mimeType": "application/json",
            "text": json.dumps({"_csrf": "body_csrf_val", "amount": 100}),
        },
    )
    sanitized, report = sanitize_entry(entry)
    assert sanitized is not None
    assert report.csrf_present is True
    assert "header:X-CSRF-Token" in report.csrf_locations
    assert "body:_csrf" in report.csrf_locations
    dumped = json.dumps(sanitized)
    assert "csrf_secret_val" not in dumped
    assert "body_csrf_val" not in dumped


def test_same_value_same_hash6_and_diff_value_diff_hash6() -> None:
    e1 = _make_entry(req_headers=[{"name": "Authorization", "value": "Bearer tok_A"}])
    e2 = _make_entry(req_headers=[{"name": "Authorization", "value": "Bearer tok_A"}])
    e3 = _make_entry(req_headers=[{"name": "Authorization", "value": "Bearer tok_B"}])

    s1, _ = sanitize_entry(e1)
    s2, _ = sanitize_entry(e2)
    s3, _ = sanitize_entry(e3)
    assert s1 is not None and s2 is not None and s3 is not None

    v1 = s1["request"]["headers"][0]["value"]
    v2 = s2["request"]["headers"][0]["value"]
    v3 = s3["request"]["headers"][0]["value"]
    assert v1 == v2
    assert v1 != v3
    assert hash6("Bearer tok_A") in v1


def test_sanitize_idempotent() -> None:
    entry = _make_entry(
        url="https://api.example.com/orders?token=abc123&ok=1",
        req_headers=[
            {"name": "Authorization", "value": "Bearer my_jwt_tok"},
            {"name": "X-Custom", "value": "Bearer inline_secret"},
        ],
        post_data={
            "mimeType": "application/json",
            "text": json.dumps({"password": "p1", "nested": {"api_key": "k1"}, "id": 42}),
        },
    )
    once, _ = sanitize_entry(entry)
    assert once is not None
    twice, rep2 = sanitize_entry(once)
    assert twice == once
    assert rep2.total_redactions == 0


def test_malformed_json_and_binary_body_do_not_crash() -> None:
    malformed = _make_entry(
        post_data={
            "mimeType": "application/json",
            "text": '{"token": "bad_json_but Bearer secret_xyz"',
        }
    )
    s_mal, _ = sanitize_entry(malformed)
    assert s_mal is not None
    assert "secret_xyz" not in json.dumps(s_mal)

    raw_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    binary = _make_entry(
        resp_content={
            "mimeType": "image/png",
            "encoding": "base64",
            "text": base64.b64encode(raw_bytes).decode("ascii"),
        }
    )
    s_bin, rep_bin = sanitize_entry(binary)
    assert s_bin is not None
    assert s_bin["response"]["content"]["text"] == ""
    assert s_bin["response"]["content"]["size"] == len(raw_bytes)
    assert len(rep_bin.binary_bodies) == 1


def test_exception_drops_entry_and_counts() -> None:
    # 非 dict 条目触发异常，必须整条丢弃而不原样返回
    bad_entries: list[Any] = ["not_a_dict", _make_entry()]
    cleaned, rep = sanitize_entries(bad_entries)
    assert len(cleaned) == 1
    assert rep.dropped_entries == 1


_CANARY_ALPHA = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=12,
    max_size=32,
).map(lambda s: f"cnry_{s}")


@settings(max_examples=50)
@given(canary=_CANARY_ALPHA)
def test_hypothesis_canary_zero_leak(canary: str) -> None:
    entry = _make_entry(
        url=f"https://api.example.com/v1/me?api_key={canary}&ok=1",
        req_headers=[
            {"name": "Authorization", "value": f"Bearer {canary}"},
            {"name": "Cookie", "value": f"sid={canary}"},
        ],
        req_cookies=[{"name": "auth", "value": canary}],
        query_string=[{"name": "api_key", "value": canary}],
        post_data={
            "mimeType": "application/json",
            "text": json.dumps({"nested": {"secret_token": canary}, "public": "ok"}),
        },
        resp_headers=[{"name": "Set-Cookie", "value": f"sid={canary}"}],
        resp_content={
            "mimeType": "application/json",
            "text": json.dumps({"session_id": canary}),
        },
    )
    sanitized, _ = sanitize_entry(entry)
    assert sanitized is not None
    assert canary not in json.dumps(sanitized, ensure_ascii=False)
