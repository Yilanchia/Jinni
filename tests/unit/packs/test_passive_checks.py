"""Unit tests for v3.1.0 Slice 1 passive defensive checks & custom header guardrails."""

from __future__ import annotations

import pytest

from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.passive_checks import (
    audit_cors_headers,
    audit_readonly_exposure,
    audit_redirect_location,
    sanitize_custom_headers,
)


def test_sanitize_custom_headers_whitelist_and_rejections() -> None:
    cleaned = sanitize_custom_headers(
        {"Origin": "https://evil.invalid", "Accept": "application/json"}
    )
    assert cleaned == {"origin": "https://evil.invalid", "accept": "application/json"}

    for bad in (
        {"Authorization": "Bearer abc"},
        {"Cookie": "session=123"},
        {"X-Forwarded-Host": "evil.com"},
        {"Origin": "https://a.com\r\nX-Injected: 1"},
        {"X-Unknown-Custom": "val"},
    ):
        with pytest.raises(ValueError):
            sanitize_custom_headers(bad)


def test_audit_cors_headers_detects_reflected_credentials_and_ignores_wildcard() -> None:
    f_high = audit_cors_headers(
        "https://jinni-cors-check.invalid",
        {
            "Access-Control-Allow-Origin": "https://jinni-cors-check.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
        target_url="https://api.example.com/me",
    )
    assert f_high is not None
    assert f_high.check_kind == "cors_credentials"
    assert f_high.severity == "HIGH"

    # Wildcard without credentials=true must NOT trigger false positive
    f_ok = audit_cors_headers(
        "https://jinni-cors-check.invalid",
        {"Access-Control-Allow-Origin": "*"},
        target_url="https://api.example.com/public",
    )
    assert f_ok is None


def test_audit_redirect_location_detects_external_only() -> None:
    f_ext = audit_redirect_location(
        "jinni-redirect-check.invalid",
        302,
        {"Location": "https://jinni-redirect-check.invalid/login"},
        target_url="https://api.example.com/?next=...",
    )
    assert f_ext is not None
    assert f_ext.check_kind == "open_redirect"

    f_same = audit_redirect_location(
        "jinni-redirect-check.invalid",
        302,
        {"Location": "/dashboard"},
        target_url="https://api.example.com/?next=/dashboard",
    )
    assert f_same is None


def test_audit_readonly_exposure_with_soft404_filtering() -> None:
    gql_body = '{"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}'
    f_gql = audit_readonly_exposure(
        "/graphql", 200, gql_body, target_url="https://api.example.com/graphql"
    )
    assert f_gql is not None
    assert f_gql.check_kind == "readonly_exposure"

    # Soft-404 catch-all SPA page returning 200 JSON matching baseline must be suppressed
    spa_catchall = '{"status": "ok", "message": "fallback route", "version": "1"}'
    baseline = build_host_baseline(
        "https://api.example.com",
        [
            BaselineSample(status_code=200, body=spa_catchall),
            BaselineSample(status_code=200, body=spa_catchall),
        ],
    )
    assert (
        audit_readonly_exposure(
            "/openapi.json",
            200,
            spa_catchall,
            target_url="https://api.example.com/openapi.json",
            baseline=baseline,
        )
        is None
    )

    f_git = audit_readonly_exposure(
        "/.git/HEAD",
        200,
        "ref: refs/heads/main\n",
        target_url="https://api.example.com/.git/HEAD",
        baseline=baseline,
    )
    assert f_git is not None and f_git.severity == "HIGH"
