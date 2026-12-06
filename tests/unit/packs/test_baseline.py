"""M1-15 站点基线指纹与响应归一化单元测试（含 hypothesis 幂等属性测试）。"""

from __future__ import annotations

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from jinni.contracts.enums import ReasonCode
from jinni.packs.webapi.fingerprint import (
    BaselineSample,
    build_host_baseline,
    detect_auth_failure,
    matches_soft404,
)
from jinni.packs.webapi.normalize import normalize_response


def test_soft404_http200_with_business_code() -> None:
    samples = [
        BaselineSample(
            status_code=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "code": 40401,
                    "msg": "order not found",
                    "trace_id": "11111111-1111-1111-1111-111111111111",
                    "timestamp": 1700000001,
                }
            ),
        ),
        BaselineSample(
            status_code=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "code": 40401,
                    "msg": "user not found",
                    "trace_id": "22222222-2222-2222-2222-222222222222",
                    "timestamp": 1700000002,
                }
            ),
        ),
    ]
    baseline = build_host_baseline("https://api.example.com", samples)
    assert baseline.confidence == "HIGH"
    assert "code=40401" in baseline.soft404_business_codes

    probe_body = json.dumps(
        {
            "code": 40401,
            "msg": "item not found",
            "trace_id": "33333333-3333-3333-3333-333333333333",
            "timestamp": 1700000999,
        }
    )
    matched, sim = matches_soft404(baseline, 200, probe_body, content_type="application/json")
    assert matched is True
    assert sim >= 0.99

    real_data = json.dumps({"code": 0, "data": {"id": 1001, "owner": "user_a", "amount": 99}})
    matched_real, _ = matches_soft404(baseline, 200, real_data, content_type="application/json")
    assert matched_real is False


def test_spa_fallback_html_baseline() -> None:
    html_a = (
        "<!doctype html><html><head><title>App</title></head>"
        "<body><div id='root'>Not found: /orders/999</div></body></html>"
    )
    html_b = (
        "<!doctype html><html><head><title>App</title></head>"
        "<body><div id='root'>Not found: /orders/888</div></body></html>"
    )
    baseline = build_host_baseline(
        "https://spa.example.com",
        [
            BaselineSample(status_code=200, content_type="text/html", body=html_a),
            BaselineSample(status_code=200, content_type="text/html", body=html_b),
        ],
    )
    probe = (
        "<!doctype html><html><head><title>App</title></head>"
        "<body><div id='root'>Not found: /orders/777</div></body></html>"
    )
    matched, sim = matches_soft404(baseline, 200, probe, content_type="text/html")
    assert matched is True
    assert sim == 1.0


def test_noise_fields_stripped_for_stable_hash() -> None:
    r1 = normalize_response(
        json.dumps(
            {
                "b": 2,
                "a": 1,
                "timestamp": 1700000001,
                "trace_id": "abc-123",
                "nonce": "xyz",
            }
        ),
        content_type="application/json",
    )
    r2 = normalize_response(
        json.dumps(
            {
                "a": 1,
                "b": 2,
                "timestamp": 1700009999,
                "trace_id": "def-456",
                "nonce": "uvw",
            }
        ),
        content_type="application/json",
    )
    assert r1.structure_hash == r2.structure_hash
    assert r1.normalized_json == '{"a": 1, "b": 2}'


def test_low_sample_confidence_marker() -> None:
    baseline = build_host_baseline(
        "https://api.example.com",
        [BaselineSample(status_code=404, body='{"error": "not found"}')],
    )
    assert baseline.sample_count == 1
    assert baseline.confidence == "LOW_CONFIDENCE"

    empty_baseline = build_host_baseline("https://api.example.com", [])
    assert empty_baseline.sample_count == 0
    assert empty_baseline.confidence == "LOW_CONFIDENCE"


def test_auth_failure_detection() -> None:
    assert (
        detect_auth_failure(403, {}, '{"error": "invalid_csrf_token"}')
        == ReasonCode.CSRF_DETECTED
    )
    assert (
        detect_auth_failure(400, {}, '{"error": "nonce expired"}')
        == ReasonCode.NONCE_EXPIRED
    )
    assert detect_auth_failure(401, {}, '{"error": "denied"}') == ReasonCode.SESSION_EXPIRED


_JSON_VALUES = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(-1000, 1000), st.text(max_size=12)),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(min_size=1, max_size=8), children, max_size=4),
    ),
    max_leaves=10,
)


@settings(max_examples=50)
@given(obj=_JSON_VALUES)
def test_hypothesis_normalize_idempotent(obj: object) -> None:
    raw = json.dumps(obj, ensure_ascii=False)
    once = normalize_response(raw, content_type="application/json")
    twice = normalize_response(once.normalized_json, content_type="application/json")
    assert twice == once
