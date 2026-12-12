"""归一化响应指纹、301 目录信号识别与批量聚合（v3.2.0 Slice 1，严禁 import jinni.ledger）。"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_LONG_HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
_LONG_NUM_RE = re.compile(r"\b\d{4,}\b")
_WS_RE = re.compile(r"\s+")
_HTML_TAG_RE = re.compile(r"<(/?[a-zA-Z][a-zA-Z0-9-]{0,30})\b")
_HTML_DETECT_RE = re.compile(r"<!doctype|<html|<head|<body|<div|<title|<script", re.IGNORECASE)

BUILTIN_PATH_SETS: dict[str, tuple[str, ...]] = {
    "common_dirs_and_leaks": (
        "/.git",
        "/.git/",
        "/.git/HEAD",
        "/.git/config",
        "/.svn/entries",
        "/.env",
        "/.env.local",
        "/.env.prod",
        "/.DS_Store",
        "/robots.txt",
        "/sitemap.xml",
        "/flag.php",
        "/flag.txt",
        "/phpinfo.php",
        "/info.php",
        "/index.php.bak",
        "/index.php~",
        "/index.phps",
        "/.index.php.swp",
        "/www.zip",
        "/backup.zip",
        "/backup.tar.gz",
        "/source.zip",
        "/admin",
        "/admin/",
        "/manage",
        "/manage/",
        "/debug",
        "/metrics",
        "/health",
        "/actuator/env",
        "/swagger.json",
        "/openapi.json",
        "/v3/api-docs",
        "/graphql",
    ),
    "api_common": (
        "/api",
        "/api/",
        "/api/v1",
        "/api/v2",
        "/api/users",
        "/api/user",
        "/api/profile",
        "/api/orders",
        "/api/invoices",
        "/api/admin",
        "/api/export",
        "/api/config",
        "/api/health",
        "/graphql",
        "/v1/users",
        "/v1/orders",
        "/v2/billing",
    ),
}


@dataclass(frozen=True)
class ResponseFingerprint:
    """脱敏正文的归一化指纹。"""

    fp: str
    len_bucket: str
    struct_hash: str


@dataclass(frozen=True)
class BatchProbeBaseline:
    """站点不存在路径（404 / 软 404）的基线对照快照。"""

    status: int
    location: str | None
    fingerprint: ResponseFingerprint


@dataclass(frozen=True)
class BatchProbeSample:
    """单条 batch_probe 执行后的归一化样本。"""

    path: str
    status: int
    location: str | None = None
    body: str = ""
    content_type: str = ""
    evidence_id: str = ""


def _len_bucket(byte_len: int) -> str:
    if byte_len <= 0:
        return "0"
    if byte_len <= 128:
        return "1-128"
    if byte_len <= 512:
        return "128-512"
    if byte_len <= 2048:
        return "512-2K"
    if byte_len <= 8192:
        return "2K-8K"
    if byte_len <= 32768:
        return "8K-32K"
    if byte_len <= 131072:
        return "32K-128K"
    return "128K+"


def _json_shape(obj: Any, *, depth: int = 0) -> Any:
    if depth >= 4:
        return type(obj).__name__
    if isinstance(obj, dict):
        return {str(k): _json_shape(obj[k], depth=depth + 1) for k in sorted(obj, key=str)[:40]}
    if isinstance(obj, list):
        if not obj:
            return []
        return [_json_shape(obj[0], depth=depth + 1)]
    if obj is None:
        return "null"
    return type(obj).__name__


def _compute_struct_hash(body: str, *, content_type: str) -> str:
    stripped = body.strip()
    ct_low = content_type.lower()
    if stripped and (stripped[0] in ("{", "[") or "json" in ct_low):
        try:
            parsed: object = json.loads(stripped)
            shape = json.dumps(_json_shape(parsed), sort_keys=True, separators=(",", ":"))
            return f"st:{hashlib.sha256(shape.encode('utf-8')).hexdigest()[:12]}"
        except (ValueError, TypeError):
            pass

    if "html" in ct_low or _HTML_DETECT_RE.search(stripped[:1024]):
        tags = [m.group(1).lower() for m in _HTML_TAG_RE.finditer(stripped[:32768])]
        if tags:
            skel = ">".join(tags[:200])
            return f"st:{hashlib.sha256(skel.encode('utf-8')).hexdigest()[:12]}"

    lines = [
        _WS_RE.sub(" ", ln).strip()
        for ln in stripped.splitlines()[:60]
        if ln.strip()
    ]
    joined = "\n".join(lines)[:4096]
    return f"st:{hashlib.sha256(joined.encode('utf-8')).hexdigest()[:12]}"


def _strip_reflected_path(text: str, request_path: str) -> str:
    raw = str(request_path or "").strip()
    if not raw:
        return text
    path_only = raw.split("?", 1)[0]
    candidates = [path_only]
    trimmed = path_only.lstrip("/")
    if trimmed:
        candidates.append(trimmed)
    encoded = quote(path_only, safe="/")
    if encoded not in candidates:
        candidates.append(encoded)
    out = text
    for cand in sorted(candidates, key=len, reverse=True):
        if len(cand) >= 2:
            out = out.replace(cand, "<PATH>")
    return out


def compute_response_fingerprint(
    body: str,
    *,
    request_path: str = "",
    content_type: str = "",
) -> ResponseFingerprint:
    """计算消除回显路径、UUID、时间戳与高熵令牌后的归一化响应指纹。"""
    text = body or ""
    norm = _strip_reflected_path(text, request_path)
    norm = _UUID_RE.sub("<UUID>", norm)
    norm = _ISO_TS_RE.sub("<TS>", norm)
    norm = _LONG_HEX_RE.sub("<HEX>", norm)
    norm = _LONG_NUM_RE.sub("<NUM>", norm)
    norm = _WS_RE.sub(" ", norm).strip()
    fp = f"nf:{hashlib.sha256(norm.encode('utf-8', errors='replace')).hexdigest()[:12]}"
    return ResponseFingerprint(
        fp=fp,
        len_bucket=_len_bucket(len(text.encode("utf-8", errors="replace"))),
        struct_hash=_compute_struct_hash(text, content_type=content_type),
    )


def _normalize_location_path(location: str | None) -> str:
    raw = str(location or "").strip()
    if not raw:
        return ""
    try:
        u = urlsplit(raw)
    except ValueError:
        return raw
    if u.scheme and u.netloc:
        out = u.path or "/"
        if u.query:
            out = f"{out}?{u.query}"
        return out
    return raw


def is_baseline_equivalent(
    *,
    status: int,
    location: str | None,
    fingerprint: ResponseFingerprint,
    baseline: BatchProbeBaseline,
) -> bool:
    """判定是否与 404/软 404 基线等价；状态码或 Location 不同一律视为非等价信号。"""
    if int(status) != int(baseline.status):
        return False
    if _normalize_location_path(location) != _normalize_location_path(baseline.location):
        return False
    bfp = baseline.fingerprint
    if fingerprint.fp == bfp.fp:
        return True
    return fingerprint.struct_hash == bfp.struct_hash and fingerprint.len_bucket == bfp.len_bucket


def _detect_redirect_to_dir(
    path: str, status: int, location: str | None
) -> tuple[bool, str | None]:
    if status not in (301, 302, 303, 307, 308) or not location:
        return False, None
    loc_path = _normalize_location_path(location).split("?", 1)[0]
    clean_req = "/" + path.strip().lstrip("/")
    dir_req = clean_req.rstrip("/") + "/"
    if clean_req != "/" and not clean_req.endswith("/") and loc_path == dir_req:
        return True, dir_req
    return False, None


def aggregate_batch_probe_results(
    samples: Sequence[BatchProbeSample],
    *,
    baseline: BatchProbeBaseline | None = None,
) -> dict[str, Any]:
    """按 (status, location, 归一化指纹) 聚合批量探测结果，高亮 301 目录与基线异常。"""
    groups_map: dict[tuple[int, str, str], dict[str, Any]] = {}
    anomalies: list[dict[str, Any]] = []

    for sample in samples:
        fp = compute_response_fingerprint(
            sample.body,
            request_path=sample.path,
            content_type=sample.content_type,
        )
        loc_norm = _normalize_location_path(sample.location)
        g_key = (int(sample.status), loc_norm, fp.fp)
        is_base = (
            is_baseline_equivalent(
                status=sample.status,
                location=sample.location,
                fingerprint=fp,
                baseline=baseline,
            )
            if baseline is not None
            else sample.status == 404
        )
        base_label: str | None = None
        if is_base:
            base_label = "soft404" if sample.status == 200 else "not_found"

        group = groups_map.get(g_key)
        if group is None:
            group = {
                "key": {
                    "status": int(sample.status),
                    "location": loc_norm or None,
                    "fp": fp.fp,
                    "len_bucket": fp.len_bucket,
                    "struct_hash": fp.struct_hash,
                },
                "count": 0,
                "is_baseline": base_label,
                "sample_paths": [],
                "evidence_ids": [],
            }
            groups_map[g_key] = group
        group["count"] += 1
        if len(group["sample_paths"]) < 8:
            group["sample_paths"].append(sample.path)
        if sample.evidence_id and len(group["evidence_ids"]) < 10:
            group["evidence_ids"].append(sample.evidence_id)

        if not is_base:
            deltas: list[str] = []
            if baseline is not None:
                if int(sample.status) != int(baseline.status):
                    deltas.append("status_differs_from_baseline")
                if loc_norm != _normalize_location_path(baseline.location):
                    deltas.append("location_differs_from_baseline")
                if fp.len_bucket != baseline.fingerprint.len_bucket:
                    deltas.append("len_bucket_differs")
                if fp.struct_hash != baseline.fingerprint.struct_hash:
                    deltas.append("struct_differs")
                if not deltas:
                    deltas.append("body_differs")
            elif sample.status in (301, 302, 303, 307, 308):
                deltas.append("redirect_signal")
            elif sample.status != 404:
                deltas.append(f"http_{sample.status}")

            redir_dir, follow_path = _detect_redirect_to_dir(
                sample.path, sample.status, sample.location
            )
            if redir_dir and "redirect_to_dir" not in deltas:
                deltas.append("redirect_to_dir")

            anomaly_entry: dict[str, Any] = {
                "path": sample.path,
                "status": int(sample.status),
                "location": loc_norm or None,
                "fp": fp.fp,
                "len_bucket": fp.len_bucket,
                "delta": deltas,
                "redirect_to_dir": redir_dir,
            }
            if follow_path:
                anomaly_entry["follow_up_path"] = follow_path
            if sample.evidence_id:
                anomaly_entry["evidence_id"] = sample.evidence_id
            anomalies.append(anomaly_entry)

    # 非基线组优先展示，按数量排序方便模型快速抓出少数异常
    groups = sorted(
        groups_map.values(),
        key=lambda g: (1 if g["is_baseline"] else 0, int(g["count"])),
    )
    anomalies_sorted = sorted(
        anomalies,
        key=lambda a: (0 if a["redirect_to_dir"] else 1, a["status"], a["path"]),
    )
    return {
        "total": len(samples),
        "groups": groups[:20],
        "anomalies": anomalies_sorted[:30],
    }
