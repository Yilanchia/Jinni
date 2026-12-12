"""Unit tests for v3.2.0 Slice 1 PolicyProfile and PolicyEngine."""

from __future__ import annotations

import pytest

from jinni.packs.webapi.policy_profile import (
    PolicyEngine,
    get_policy_profile,
)


def test_builtin_policy_profiles_and_hash_stability() -> None:
    sb = get_policy_profile("sandbox_full")
    pr = get_policy_profile("production_strict")

    assert sb.name == "sandbox_full"
    assert "POST" in sb.allowed_methods
    assert sb.allow_request_body is True
    assert sb.max_batch_items == 200
    assert sb.allow_discovered_batch_paths is True
    assert sb.policy_hash().startswith("sha256:")
    assert sb.policy_hash() != pr.policy_hash()

    assert pr.allowed_methods == ("GET", "HEAD", "OPTIONS")
    assert pr.allow_request_body is False
    assert pr.max_batch_items == 20
    assert pr.allow_discovered_batch_paths is False

    with pytest.raises(ValueError):
        get_policy_profile("nonexistent_profile")


def test_policy_engine_decisions_for_http_and_batch_probe() -> None:
    sb_engine = PolicyEngine(get_policy_profile("sandbox_full"))
    pr_engine = PolicyEngine(get_policy_profile("production_strict"))

    assert sb_engine.decide_http("POST", has_body=True).allowed is True
    assert sb_engine.decide_batch_probe(item_count=50, path_source="discovered").allowed is True

    d_post = pr_engine.decide_http("POST", has_body=True)
    assert d_post.allowed is False
    assert d_post.action == "DENY"
    assert d_post.code == "POLICY_DENIED"

    d_body = pr_engine.decide_http("GET", has_body=True)
    assert d_body.allowed is False
    assert d_body.code == "POLICY_DENIED"

    d_bad = pr_engine.decide_http("TRACE")
    assert d_bad.code == "INVALID_ARGS"

    d_disc = pr_engine.decide_batch_probe(item_count=5, path_source="discovered")
    assert d_disc.action == "APPROVAL_REQUIRED"
    assert d_disc.code == "APPROVAL_REQUIRED"

    d_over = pr_engine.decide_batch_probe(item_count=25, path_source="path_set")
    assert d_over.action == "DENY"
    assert d_over.code == "POLICY_DENIED"

    summary = pr_engine.summarize_for_prompt()
    assert "production_strict" in summary
    assert "GET, HEAD, OPTIONS" in summary
