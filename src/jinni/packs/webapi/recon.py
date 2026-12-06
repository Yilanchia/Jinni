"""Bounded offline reconnaissance parser; only sanitized summaries leave this module."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from jinni.contracts._base import ContractModel
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.packs.webapi.har import ObservedExchange, ScopeConfig
from jinni.packs.webapi.sanitize import sanitize_entry
from jinni.packs.webapi.template import cluster_exchanges

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 10000
MAX_FIELD_CHARS = 4096


class ReconParseReport(ContractModel):
    parsed_count: int = 0
    skipped_out_of_scope: int = 0
    malformed_count: int = 0
    truncated_count: int = 0


class ReconParseResult(ContractModel):
    batch: EkgIngestBatch
    report: ReconParseReport


def parse_recon_file(
    path: Path | str,
    *,
    scope: ScopeConfig,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_records: int = MAX_RECORDS,
) -> ReconParseResult:
    """Accept JSON objects/arrays, data/results/assets wrappers, or tolerant JSONL.

    Input bytes and record counts are bounded. A cut JSON document is rejected as
    a malformed record; complete JSONL rows preceding the cut remain usable.
    Credentials, bodies, headers, queries and fragments are never exported.
    """
    if max_file_bytes < 1 or max_records < 1:
        raise ValueError("recon limits must be positive")
    with Path(path).open("rb") as stream:
        raw = stream.read(max_file_bytes + 1)
    truncated = int(len(raw) > max_file_bytes)
    raw = raw[:max_file_bytes]
    text = raw.decode("utf-8-sig", errors="replace")
    items: list[Any]
    malformed = 0
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        items = []
        lines = text.splitlines()
        if truncated and lines and not raw.endswith(b"\n"):
            lines = lines[:-1]
        for line in lines:
            if not line.strip():
                continue
            if len(items) >= max_records:
                truncated += 1
                break
            try:
                items.append(json.loads(line))
            except (ValueError, RecursionError):
                malformed += 1
    else:
        if isinstance(doc, dict):
            doc = next(
                (doc[k] for k in ("results", "data", "assets") if isinstance(doc.get(k), list)), doc
            )
        items = doc if isinstance(doc, list) else [doc]
    if len(items) > max_records:
        truncated += len(items) - max_records
        items = items[:max_records]
    exchanges = []
    hosts: dict[str, set[str]] = {}
    skipped = parsed = 0
    for index, item in enumerate(items):
        try:
            if not isinstance(item, dict):
                raise ValueError("record must be an object")
            req = item.get("request")
            req = req if isinstance(req, dict) else {}
            host = item.get("host") or item.get("domain") or ""
            endpoint = item.get("endpoint") or req.get("endpoint") or "/"
            url = (
                item.get("url")
                or req.get("url")
                or (
                    endpoint
                    if str(endpoint).startswith(("http://", "https://"))
                    else f"https://{host}/{str(endpoint).lstrip('/')}"
                )
            )
            if not isinstance(url, str) or len(url) > MAX_FIELD_CHARS:
                truncated += 1
                continue
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("invalid HTTP URL")
            hostname = parts.hostname.lower()
            port = parts.port if parts.port is not None else (
                443 if parts.scheme == "https" else 80
            )
            if not scope.is_host_allowed(hostname, port):
                skipped += 1
                continue
            method = str(item.get("method") or req.get("method") or "GET").upper()
            if not re.fullmatch(r"[A-Z]{1,20}", method):
                raise ValueError("invalid method")
            status = int(item.get("status_code") or 0)
            if not 0 <= status <= 599:
                raise ValueError("invalid status")
            tech = item.get("tech") or item.get("webserver") or []
            tech = tech if isinstance(tech, list) else [tech]
            # Whitelist technology labels, then apply the shared credential sanitizer.
            labels = sorted(
                {
                    v
                    for v in tech
                    if isinstance(v, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9 ._+/-]{0,79}", v)
                }
            )[:32]
            path = unquote(parts.path or "/")
            path = re.sub(
                r"(?i)(/(?:token|password|secret|api[_-]?key)/)[^/]+",
                r"\1REDACTED",
                path,
            )
            safe, _ = sanitize_entry(
                {
                    "request": {"url": url},
                    "response": {
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"tech": labels, "path": path}),
                        }
                    },
                }
            )
            if safe is None:
                raise ValueError("sanitization failed")
            summary = json.loads(safe["response"]["content"]["text"])
            path_part = summary["path"]
            # No userinfo/query/fragment or unrecognized fields enter summaries.
            exchanges.append(
                ObservedExchange(
                    har_entry_index=index,
                    method=method,
                    url="",
                    scheme=parts.scheme,
                    host=hostname,
                    port=port,
                    path=path_part,
                    status_code=status,
                )
            )
            hosts.setdefault(hostname, set()).update(summary["tech"])
            parsed += 1
        except (ValueError, TypeError, KeyError, OverflowError):
            malformed += 1
    nodes = [
        EkgNodeSpec(type="ScopeAsset", canonical_key=h, attrs={"host": h, "tech": sorted(tech)})
        for h, tech in sorted(hosts.items())
    ]
    edges = []
    # Per-path normalization keeps canonical keys stable as snapshots grow.
    templates = {}
    status_groups: dict[str, set[int]] = {}
    for ex in exchanges:
        for tpl in cluster_exchanges([ex], skip_static=False):
            templates.setdefault(tpl.canonical_key, tpl)
            status_groups.setdefault(tpl.canonical_key, set()).add(ex.status_code)
    for key, tpl in sorted(templates.items()):
        statuses = sorted(status_groups[key])
        nodes.append(
            EkgNodeSpec(
                type="Endpoint",
                canonical_key=key,
                attrs={
                    "host": tpl.host,
                    "method": tpl.method,
                    "path_template": tpl.path_template,
                    "protocol": "REST",
                    "status_codes": statuses,
                    "sources": ["RECON"],
                },
            )
        )
        edges.append(
            EkgEdgeSpec(
                src_type="Endpoint",
                src_key=key,
                dst_type="ScopeAsset",
                dst_key=tpl.host,
                rel="BELONGS_TO",
            )
        )
    return ReconParseResult(
        batch=EkgIngestBatch(nodes=tuple(nodes), edges=tuple(edges)),
        report=ReconParseReport(
            parsed_count=parsed,
            skipped_out_of_scope=skipped,
            malformed_count=malformed,
            truncated_count=truncated,
        ),
    )
