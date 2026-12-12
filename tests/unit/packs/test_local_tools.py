"""Unit tests for v3.2.0 Slice 1 local_tools module."""

from __future__ import annotations

import base64
import json

import pytest

from jinni.packs.webapi.local_tools import local_transform, read_redacted_text


def test_local_transform_ops_and_artifact_slicing() -> None:
    blacklist = r"[a-zA-Z1-9!'@#%^&*:{}\-<\?>\"|`~\\]"
    bad_payload = "$_POST[0]($_POST[1]);"
    good_payload = (
        "$_=(_/_._)[0];;$__=++$_;$__=_.++$_.$__;"
        "++$_;++$_;$__.=++$_.++$_;$$__[0]($$__[_]);"
    )

    r_bad = local_transform("regex_test", literal=bad_payload, args={"pattern": blacklist})
    assert r_bad["matched"] is True
    assert "P" in r_bad["matches_sample"]

    r_good = local_transform("regex_test", literal=good_payload, args={"pattern": blacklist})
    assert r_good["matched"] is False
    r_len = local_transform("length", literal=good_payload, args={"max_len": 84})
    assert r_len["within_max"] is True

    enc = local_transform("b64_encode", literal="hello=world&a=1")
    dec = local_transform("b64_decode", literal=enc["output"])
    assert dec["output"] == "hello=world&a=1"

    u_enc = local_transform("url_encode", literal="/a?b=1&c=你好")
    u_dec = local_transform("url_decode", literal=u_enc["output"])
    assert u_dec["output"] == "/a?b=1&c=你好"

    jp = local_transform(
        "json_path",
        literal='{"a": {"items": [{"id": 99}]}}',
        args={"path": "$.a.items.0.id"},
    )
    assert jp["value"] == 99

    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"sub":"user_a","exp":1893456000}').decode().rstrip("=")
    jwt_res = local_transform("jwt_decode", literal=f"{hdr}.{pld}.sig")
    assert jwt_res["alg"] == "HS256"
    assert jwt_res["payload"]["sub"] == "user_a"

    doc = "line1\nline2 secret\nline3\n"
    diff_res = local_transform(
        "text_diff",
        artifact_text=doc,
        input_range={"lines": [1, 2]},
        right_literal="line1\nline2 changed\n",
    )
    assert diff_res["identical"] is False
    assert "-line2 secret" in diff_res["output"]
    assert "+line2 changed" in diff_res["output"]

    h_res = local_transform("hash", literal="abc", args={"algo": "sha256"})
    assert len(h_res["digest"]) == 64

    with pytest.raises(ValueError):
        local_transform("unknown_op", literal="x")


def test_read_redacted_text_lines_bytes_and_grep() -> None:
    lines_text = "\n".join(f"line_{i}: value_{i}" for i in range(1, 15))
    r_lines = read_redacted_text(lines_text, mode="lines", start=3, limit=4)
    assert "line_3: value_3" in r_lines["content"]
    assert r_lines["next_cursor"] == 7
    assert r_lines["view"] == "redacted"

    r_bytes = read_redacted_text(lines_text, mode="bytes", start=0, limit=16)
    assert len(r_bytes["content"].encode("utf-8")) == 16
    assert r_bytes["next_cursor"] == 16

    r_grep = read_redacted_text(
        lines_text, mode="grep", pattern=r"value_1[01]", context_lines=1
    )
    assert len(r_grep["matches"]) == 2
    assert r_grep["matches"][0]["line"] == 10
    assert any("9: line_9" in ln for ln in r_grep["matches"][0]["context"])
    assert json.dumps(r_grep)
