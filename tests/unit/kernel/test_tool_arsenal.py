"""武器库纯逻辑单测：表单解析 / oracle 判定 / 盲注二分 / 载荷约束。"""

from __future__ import annotations

import re

import pytest

from jinni.kernel.tool_arsenal import (
    ArsenalError,
    BlindExtractor,
    OracleSpec,
    escape_spaces,
    lint_many,
    lint_payload,
    merge_form_fields,
    parse_forms,
    render_probe,
)

_LOGIN_HTML = """
<!DOCTYPE html>
<html><body>
<form action="/login.php" method="post">
  <input type="hidden" name="csrf" value="tok123">
  <input type="text" id="username" name="userName" required>
  <input type="password" id="password" name="passWord" required>
  <button type="submit">Login</button>
</form>
</body></html>
"""


def test_parse_forms_extracts_action_fields_and_hidden_defaults() -> None:
    forms = parse_forms(_LOGIN_HTML)
    assert len(forms) == 1
    form = forms[0]
    assert form.action == "/login.php"
    assert form.method == "post"
    assert [f.name for f in form.fields] == ["csrf", "userName", "passWord"]
    # 隐藏字段进入默认底稿，按钮类被跳过
    assert form.defaults() == {"csrf": "tok123", "userName": "", "passWord": ""}


def test_merge_form_fields_keeps_hidden_and_applies_overrides() -> None:
    form = parse_forms(_LOGIN_HTML)[0]
    merged = merge_form_fields(form, {"userName": "admin", "passWord": "x"})
    assert merged == {"csrf": "tok123", "userName": "admin", "passWord": "x"}


def test_merge_form_fields_rejects_double_underscore_keys() -> None:
    form = parse_forms(_LOGIN_HTML)[0]
    with pytest.raises(ArsenalError):
        merge_form_fields(form, {"__proto__": "x"})


def test_oracle_spec_boolean_status_and_validation() -> None:
    spec = OracleSpec.from_args({"kind": "boolean_status", "true_status": [302, 200]})
    assert spec.matches(status=302, body_text="", elapsed_ms=1)
    assert not spec.matches(status=401, body_text="", elapsed_ms=1)

    with pytest.raises(ArsenalError):
        OracleSpec.from_args({"kind": "unknown"})
    with pytest.raises(ArsenalError):
        OracleSpec.from_args({"kind": "boolean_body"})
    with pytest.raises(ArsenalError):
        OracleSpec.from_args({"kind": "boolean_status", "true_status": []})


def test_oracle_spec_body_and_time() -> None:
    body_spec = OracleSpec.from_args(
        {"kind": "boolean_body", "true_body_regex": r"welcome,\s*admin"}
    )
    assert body_spec.matches(status=200, body_text="Welcome, admin", elapsed_ms=1)
    assert not body_spec.matches(status=200, body_text="invalid", elapsed_ms=1)

    time_spec = OracleSpec.from_args({"kind": "time_delta", "time_threshold_ms": 1500})
    assert time_spec.matches(status=200, body_text="", elapsed_ms=1600)
    assert not time_spec.matches(status=200, body_text="", elapsed_ms=200)


def test_render_probe_and_space_escape() -> None:
    assert render_probe("x' and ({{probe}})#", "1=1") == "x' and (1=1)#"
    with pytest.raises(ArsenalError):
        render_probe("no placeholder", "1=1")
    assert escape_spaces("length(database()) <= 13") == "length(database())/**/<=/**/13"
    assert escape_spaces("a b", "") == "ab"
    assert escape_spaces("length(database())<=13") == "length(database())<=13"


def _fake_ask_factory(secret: str) -> tuple[object, list[str]]:
    seen: list[str] = []

    def ask(cond: str) -> bool:
        seen.append(cond)
        m = re.fullmatch(r"length\(secret\)<=(\d+)", cond)
        if m:
            return len(secret) <= int(m.group(1))
        m = re.fullmatch(r"ascii\(substr\(secret,(\d+),1\)\)<=(\d+)", cond)
        if m:
            return ord(secret[int(m.group(1)) - 1]) <= int(m.group(2))
        raise AssertionError(f"unexpected condition: {cond}")

    return ask, seen


def test_blind_extractor_recovers_secret_within_budget() -> None:
    secret = "ctfshow{blind_ok}"
    ask, seen = _fake_ask_factory(secret)
    extractor = BlindExtractor(ask, max_requests=200)
    res = extractor.extract("secret", label="db", max_len=64)
    assert res["complete"] is True
    assert res["value"] == secret
    assert res["length"] == len(secret)
    # 每字符 <= 7 次二分
    assert extractor.requests_used <= 4 + 7 * len(secret)
    assert len(seen) == extractor.requests_used


def test_blind_extractor_returns_partial_on_budget_exhaustion() -> None:
    secret = "abcdefghij"
    ask, _seen = _fake_ask_factory(secret)
    extractor = BlindExtractor(ask, max_requests=8)
    res = extractor.extract("secret", max_len=64)
    assert res["complete"] is False
    assert res["stopped_reason"] == "BUDGET_EXHAUSTED"
    assert secret.startswith(res["value"])


def test_blind_extractor_rejects_bad_charset() -> None:
    ask, _seen = _fake_ask_factory("x")
    with pytest.raises(ArsenalError):
        BlindExtractor(ask, charset=(100, 50))


def test_lint_payload_catches_no_alnum_blacklist() -> None:
    # 第一例题面的约束：长度<=84，黑名单禁 a-zA-Z1-9 等
    constraints = {
        "max_length": 84,
        "forbidden_regex": r"[a-zA-Z1-9!'@#%^&*:{}\-<\?>\"|`~\\\\]",
    }
    bad = "$_=system('cat /f*');"
    res = lint_payload(bad, constraints)
    assert res["ok"] is False
    rules = {v["rule"] for v in res["violations"]}
    assert "forbidden_regex" in rules
    assert any(v.get("match") == "s" for v in res["violations"])

    good = "$_=(_/_._)[0];;$__=++$_;$$__[0]($$__[_]);"
    ok_res = lint_payload(good, constraints)
    assert ok_res["ok"] is True, ok_res["violations"]
    assert ok_res["length"] == len(good)


def test_lint_many_splits_passing_and_failing() -> None:
    constraints = {"max_length": 5}
    res = lint_many(["abc", "abcdefg", ""], constraints)
    assert res["passing"] == ["abc", ""]
    assert len(res["failing"]) == 1
    assert res["checked"] == 3
