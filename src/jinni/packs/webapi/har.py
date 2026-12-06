"""HAR 解析器（M1-10）。

流程：读取 HAR JSON → 逐条先调用 sanitize_entry 脱敏 → 过滤非 http(s) 与越界 host →
base64/gzip 解码与过大截断 → 产出 ObservedExchange 列表与解析报告。
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from jinni.contracts._base import ContractModel
from jinni.packs.webapi.sanitize import (
    DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES,
    SanitizeConfig,
    SanitizeReport,
    safe_gzip_decompress,
    sanitize_entry,
)

DEFAULT_MAX_BODY_BYTES = 256 * 1024  # 256 KiB
DEFAULT_MAX_HAR_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB


class ScopeConfig(ContractModel):
    """授权范围配置：支持精确域名、*.example.com 通配、端口与排除列表。"""

    allowed_hosts: tuple[str, ...] = ()
    excluded_hosts: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()

    def is_host_allowed(self, host: str, port: int | None = None) -> bool:
        h = host.strip().lower()
        if not h:
            return False
        if self.allowed_ports and port is not None and port not in self.allowed_ports:
            return False
        for ex in self.excluded_hosts:
            if _match_host_pattern(h, ex):
                return False
        if not self.allowed_hosts:
            return True
        return any(_match_host_pattern(h, pat) for pat in self.allowed_hosts)


def _match_host_pattern(host: str, pattern: str) -> bool:
    pat = pattern.strip().lower()
    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pat


class ObservedExchange(ContractModel):
    har_entry_index: int
    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query_params: tuple[tuple[str, str], ...] = ()
    request_headers: tuple[tuple[str, str], ...] = ()
    request_body: str = ""
    request_mime_type: str = ""
    request_body_size: int = 0
    request_truncated: bool = False
    status_code: int = 0
    response_headers: tuple[tuple[str, str], ...] = ()
    response_body: str = ""
    response_mime_type: str = ""
    response_body_size: int = 0
    response_truncated: bool = False
    elapsed_ms: float = 0.0
    started_at: str = ""
    principal: str = "anon"
    csrf_present: bool = False
    csrf_locations: tuple[str, ...] = ()


class HarParseReport(ContractModel):
    total_entries: int = 0
    parsed_count: int = 0
    skipped_non_http: int = 0
    skipped_out_of_scope: int = 0
    out_of_scope_hosts: tuple[str, ...] = ()
    dropped_by_sanitizer: int = 0
    truncated_count: int = 0
    sanitize_report: SanitizeReport = SanitizeReport()


class HarParseResult(ContractModel):
    exchanges: tuple[ObservedExchange, ...]
    report: HarParseReport


def _headers_tuple(raw: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, list):
        return ()
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if isinstance(item, dict) and "name" in item:
            pairs.append((str(item.get("name", "")), str(item.get("value", ""))))
    return tuple(pairs)


def _has_gzip_header(headers: tuple[tuple[str, str], ...]) -> bool:
    return any(k.lower() == "content-encoding" and "gzip" in v.lower() for k, v in headers)


def _decode_body(
    block: dict[str, Any] | None,
    *,
    max_body_bytes: int,
    gzip_hint: bool = False,
) -> tuple[str, str, int, bool]:
    """解码 HAR body（含 base64/gzip），超长截断并保留原始字节数。"""
    if not isinstance(block, dict):
        return "", "", 0, False
    mime = str(block.get("mimeType", ""))
    encoding = str(block.get("encoding", "")).lower()
    raw_text = block.get("text")
    declared_size = block.get("size")

    if raw_text is None:
        size = int(declared_size) if isinstance(declared_size, int) and declared_size >= 0 else 0
        return "", mime, size, False

    text_str = str(raw_text)
    raw_bytes: bytes
    if encoding == "base64":
        compact = re.sub(r"\s+", "", text_str)
        try:
            raw_bytes = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            # 严禁将解码失败的原始文本回退放行
            raw_bytes = b""
        else:
            if gzip_hint or raw_bytes[:2] == b"\x1f\x8b":
                with contextlib.suppress(OSError, ValueError):
                    raw_bytes = safe_gzip_decompress(
                        raw_bytes,
                        max_bytes=max(max_body_bytes * 4, DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES),
                    )
    else:
        raw_bytes = text_str.encode("utf-8", errors="replace")

    orig_size = (
        int(declared_size)
        if isinstance(declared_size, int) and declared_size > len(raw_bytes) and text_str == ""
        else len(raw_bytes)
    )
    truncated = len(raw_bytes) > max_body_bytes
    sliced = raw_bytes[:max_body_bytes] if truncated else raw_bytes
    decoded_text = sliced.decode("utf-8", errors="replace")
    return decoded_text, mime, orig_size, truncated


def parse_har_dict(
    har_data: dict[str, Any],
    *,
    scope: ScopeConfig | None = None,
    principal: str = "anon",
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    sanitize_config: SanitizeConfig | None = None,
) -> HarParseResult:
    """解析内存中的 HAR 字典（先脱敏再解析，不落盘原始数据）。"""
    log = har_data.get("log") if isinstance(har_data, dict) else None
    raw_entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(raw_entries, list):
        return HarParseResult(exchanges=(), report=HarParseReport())

    exchanges: list[ObservedExchange] = []
    skipped_non_http = 0
    skipped_oos = 0
    oos_hosts: list[str] = []
    dropped = 0
    truncated_count = 0
    agg_hits: dict[str, int] = {}
    csrf_locs: list[str] = []

    for idx, raw_entry in enumerate(raw_entries):
        # 1. 先脱敏再解析
        sanitized, s_rep = sanitize_entry(raw_entry, sanitize_config)
        dropped += s_rep.dropped_entries
        for k, v in s_rep.hits_by_rule.items():
            agg_hits[k] = agg_hits.get(k, 0) + v
        for loc in s_rep.csrf_locations:
            if loc not in csrf_locs:
                csrf_locs.append(loc)
        if sanitized is None:
            continue

        req = sanitized.get("request")
        resp = sanitized.get("response")
        if not isinstance(req, dict):
            continue

        raw_url = str(req.get("url", ""))
        parts = urlsplit(raw_url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            skipped_non_http += 1
            continue

        host = parts.hostname.lower()
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)

        if scope is not None and not scope.is_host_allowed(host, port):
            skipped_oos += 1
            if host not in oos_hosts:
                oos_hosts.append(host)
            continue

        method = str(req.get("method", "GET")).upper()
        req_headers = _headers_tuple(req.get("headers"))
        resp_headers = _headers_tuple(resp.get("headers") if isinstance(resp, dict) else None)

        req_body, req_mime, req_size, req_trunc = _decode_body(
            req.get("postData") if isinstance(req.get("postData"), dict) else None,
            max_body_bytes=max_body_bytes,
            gzip_hint=_has_gzip_header(req_headers),
        )
        resp_body, resp_mime, resp_size, resp_trunc = _decode_body(
            resp.get("content") if isinstance(resp, dict) else None,
            max_body_bytes=max_body_bytes,
            gzip_hint=_has_gzip_header(resp_headers),
        )
        if req_trunc or resp_trunc:
            truncated_count += 1

        q_pairs: list[tuple[str, str]] = []
        if parts.query:
            q_pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        elif isinstance(req.get("queryString"), list):
            q_pairs = [
                (str(item.get("name", "")), str(item.get("value", "")))
                for item in req["queryString"]
                if isinstance(item, dict)
            ]

        status_code = 0
        if isinstance(resp, dict) and isinstance(resp.get("status"), int):
            status_code = resp["status"]

        raw_time = sanitized.get("time")
        elapsed_ms = (
            float(raw_time) if isinstance(raw_time, (int, float)) and raw_time >= 0 else 0.0
        )
        started_at = str(sanitized.get("startedDateTime", ""))

        exchanges.append(
            ObservedExchange(
                har_entry_index=idx,
                method=method,
                url=raw_url,
                scheme=scheme,
                host=host,
                port=port,
                path=parts.path or "/",
                query_params=tuple(q_pairs),
                request_headers=req_headers,
                request_body=req_body,
                request_mime_type=req_mime,
                request_body_size=req_size,
                request_truncated=req_trunc,
                status_code=status_code,
                response_headers=resp_headers,
                response_body=resp_body,
                response_mime_type=resp_mime,
                response_body_size=resp_size,
                response_truncated=resp_trunc,
                elapsed_ms=elapsed_ms,
                started_at=started_at,
                principal=principal,
                csrf_present=s_rep.csrf_present,
                csrf_locations=s_rep.csrf_locations,
            )
        )

    san_report = SanitizeReport(
        hits_by_rule=agg_hits,
        total_redactions=sum(agg_hits.values()),
        csrf_present=bool(csrf_locs),
        csrf_locations=tuple(csrf_locs),
        dropped_entries=dropped,
    )
    report = HarParseReport(
        total_entries=len(raw_entries),
        parsed_count=len(exchanges),
        skipped_non_http=skipped_non_http,
        skipped_out_of_scope=skipped_oos,
        out_of_scope_hosts=tuple(oos_hosts),
        dropped_by_sanitizer=dropped,
        truncated_count=truncated_count,
        sanitize_report=san_report,
    )
    return HarParseResult(exchanges=tuple(exchanges), report=report)


def parse_har_file(
    path: Path | str,
    *,
    scope: ScopeConfig | None = None,
    principal: str = "anon",
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    max_file_bytes: int = DEFAULT_MAX_HAR_FILE_BYTES,
    sanitize_config: SanitizeConfig | None = None,
) -> HarParseResult:
    """从 `.har` 文件读取并解析（UTF-8 BOM 兼容，含文件体积硬上限）。"""
    p = Path(path)
    file_size = p.stat().st_size
    if file_size > max_file_bytes:
        raise ValueError(f"HAR file exceeds max_file_bytes ({file_size} > {max_file_bytes})")
    raw_text = p.read_text(encoding="utf-8-sig")
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("HAR root must be a JSON object")
    return parse_har_dict(
        data,
        scope=scope,
        principal=principal,
        max_body_bytes=max_body_bytes,
        sanitize_config=sanitize_config,
    )
