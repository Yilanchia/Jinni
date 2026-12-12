"""Unit tests for v3.2.0 Slice 1 normalized fingerprinting & 301 batch aggregation."""

from __future__ import annotations

from jinni.packs.webapi.response_fp import (
    BUILTIN_PATH_SETS,
    BatchProbeBaseline,
    BatchProbeSample,
    aggregate_batch_probe_results,
    compute_response_fingerprint,
    is_baseline_equivalent,
)


def test_normalized_fingerprint_collapses_echoed_paths_uuids_and_timestamps() -> None:
    b1 = (
        "<html><body><h1>404 Not Found</h1><p>Path /nonexistent-aaa missing</p>"
        "<span>req=550e8400-e29b-41d4-a716-446655440000 at "
        "2026-12-13T00:00:01Z</span></body></html>"
    )
    b2 = (
        "<html><body><h1>404 Not Found</h1><p>Path /other-bbb-probe missing</p>"
        "<span>req=123e4567-e89b-12d3-a456-426614174000 at "
        "2026-12-13T00:05:09Z</span></body></html>"
    )
    fp1 = compute_response_fingerprint(
        b1, request_path="/nonexistent-aaa", content_type="text/html"
    )
    fp2 = compute_response_fingerprint(
        b2, request_path="/other-bbb-probe", content_type="text/html"
    )

    assert fp1.fp == fp2.fp
    assert fp1.struct_hash == fp2.struct_hash
    assert fp1.len_bucket == fp2.len_bucket

    base = BatchProbeBaseline(status=200, location=None, fingerprint=fp1)
    assert is_baseline_equivalent(
        status=200, location=None, fingerprint=fp2, baseline=base
    )
    # 状态码或 Location 不同绝不判定为软 404 基线等价
    assert not is_baseline_equivalent(
        status=301, location="/.git/", fingerprint=fp2, baseline=base
    )


def test_aggregate_batch_probe_detects_301_dir_and_soft404_body_delta() -> None:
    assert "/.git" in BUILTIN_PATH_SETS["common_dirs_and_leaks"]
    assert "/.git/" in BUILTIN_PATH_SETS["common_dirs_and_leaks"]

    soft404_body = "web7:where is flag?"
    base_fp = compute_response_fingerprint(soft404_body, request_path="/__rand_probe__")
    baseline = BatchProbeBaseline(status=200, location=None, fingerprint=base_fp)

    flag_body = "ctfshow{b3a78220-b651-43e6-b932-05299f39fb45}"
    samples = [
        BatchProbeSample(path="/robots.txt", status=200, body=soft404_body, evidence_id="ev_1"),
        BatchProbeSample(path="/.git/HEAD", status=200, body=soft404_body, evidence_id="ev_2"),
        BatchProbeSample(path="/.env", status=200, body=soft404_body, evidence_id="ev_3"),
        BatchProbeSample(
            path="/.git",
            status=301,
            location="https://site.test/.git/",
            body="",
            evidence_id="ev_4",
        ),
        BatchProbeSample(path="/.git/", status=200, body=flag_body, evidence_id="ev_5"),
    ]
    res = aggregate_batch_probe_results(samples, baseline=baseline)
    assert res["total"] == 5

    # 3 条 200软404 应折叠为一个基线组
    soft_groups = [g for g in res["groups"] if g["is_baseline"] == "soft404"]
    assert len(soft_groups) == 1
    assert soft_groups[0]["count"] == 3

    anomalies = {a["path"]: a for a in res["anomalies"]}
    assert set(anomalies) == {"/.git", "/.git/"}
    assert anomalies["/.git"]["redirect_to_dir"] is True
    assert anomalies["/.git"]["follow_up_path"] == "/.git/"
    assert "status_differs_from_baseline" in anomalies["/.git"]["delta"]
    assert "struct_differs" in anomalies["/.git/"]["delta"]
    assert anomalies["/.git/"]["fp"] != base_fp.fp
