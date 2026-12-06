"""响应去噪归一化与结构骨架（M1-15）。

功能：
- JSON 去噪（剔除动态噪声字段）、键排序、数组形态摘要
- HTML DOM 骨架提取（标签序列）与纯文本规范化行骨架
- 确定性 structure_hash 与内容相似度计算
- 幂等：对 NormalizedResponse.normalized_json 再次 normalize 结果完全一致
"""

from __future__ import annotations

import hashlib
import json
import re
from difflib import SequenceMatcher
from html.parser import HTMLParser
from typing import Any, Literal

from jinni.contracts._base import ContractModel

DEFAULT_NOISE_FIELDS: frozenset[str] = frozenset(
    {
        "timestamp",
        "ts",
        "time",
        "created_at",
        "updated_at",
        "request_id",
        "req_id",
        "trace_id",
        "span_id",
        "correlation_id",
        "nonce",
        "server_time",
        "elapsed_ms",
        "duration_ms",
    }
)

_HTML_HINT_RE = re.compile(r"^\s*<(?:!doctype\s+html|html|head|body|div|script)\b", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")


class NormalizedResponse(ContractModel):
    kind: Literal["json", "html", "text", "empty"]
    normalized_json: str = ""
    skeleton: Any = None
    dom_tags: tuple[str, ...] = ()
    line_hashes: tuple[str, ...] = ()
    structure_hash: str


class _DomSkeletonParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # 保留 id/class 名作轻度区分，不保留动态文本
        attr_map = {k.lower(): (v or "") for k, v in attrs if k.lower() in ("id", "class")}
        if attr_map:
            suffix = ",".join(f"{k}={attr_map[k]}" for k in sorted(attr_map))
            self.tags.append(f"<{tag.lower()} {suffix}>")
        else:
            self.tags.append(f"<{tag.lower()}>")


def _strip_noise_json(obj: Any, noise_fields: frozenset[str]) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k in sorted(obj.keys(), key=str):
            ks = str(k)
            if ks.lower() in noise_fields:
                continue
            out[ks] = _strip_noise_json(obj[k], noise_fields)
        return out
    if isinstance(obj, list):
        return [_strip_noise_json(item, noise_fields) for item in obj]
    return obj


def _json_skeleton(obj: Any) -> Any:
    """将 JSON 归约为键排序 + 数组形态摘要（去重后元素骨架）的结构骨架。"""
    if isinstance(obj, dict):
        return {str(k): _json_skeleton(obj[k]) for k in sorted(obj.keys(), key=str)}
    if isinstance(obj, list):
        if not obj:
            return []
        # 数组形态摘要：保留去重后的元素结构骨架，稳定排序
        elem_skels = [_json_skeleton(item) for item in obj]
        seen: dict[str, Any] = {}
        for es in elem_skels:
            key = json.dumps(es, sort_keys=True, ensure_ascii=False)
            seen[key] = es
        return [seen[k] for k in sorted(seen.keys())]
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, (int, float)):
        return "num"
    if isinstance(obj, str):
        if _UUID_RE.match(obj):
            return "uuid"
        if _ISO_TS_RE.match(obj):
            return "ts"
        return "str"
    return "other"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


_PARSE_FAILED = object()


def normalize_response(
    body: str | bytes,
    *,
    content_type: str = "",
    noise_fields: frozenset[str] = DEFAULT_NOISE_FIELDS,
) -> NormalizedResponse:
    """对响应体执行去噪归一化，输出结构骨架与稳定哈希（幂等）。"""
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)
    stripped = text.strip()
    if not stripped:
        return NormalizedResponse(
            kind="empty",
            normalized_json="",
            skeleton=None,
            structure_hash=_sha256_text(""),
        )

    low_ct = content_type.split(";", 1)[0].strip().lower()
    if "json" in low_ct or stripped.startswith(("{", "[")):
        try:
            parsed: Any = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = _PARSE_FAILED
        if parsed is not _PARSE_FAILED:
            cleaned = _strip_noise_json(parsed, noise_fields)
            norm_json = json.dumps(cleaned, sort_keys=True, ensure_ascii=False)
            skel = _json_skeleton(cleaned)
            return NormalizedResponse(
                kind="json",
                normalized_json=norm_json,
                skeleton=skel,
                structure_hash=_sha256_text(norm_json),
            )

    if "html" in low_ct or _HTML_HINT_RE.search(stripped):
        parser = _DomSkeletonParser()
        try:
            parser.feed(stripped)
            parser.close()
        except Exception:
            pass
        tags = tuple(parser.tags)
        if tags:
            joined = "\n".join(tags)
            return NormalizedResponse(
                kind="html",
                normalized_json="",
                skeleton=list(tags),
                dom_tags=tags,
                structure_hash=_sha256_text(joined),
            )

    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    lhashes = tuple(_sha256_text(ln)[:16] for ln in lines)
    return NormalizedResponse(
        kind="text",
        normalized_json="",
        skeleton=list(lhashes),
        line_hashes=lhashes,
        structure_hash=_sha256_text("\n".join(lines)),
    )


def response_similarity(a: NormalizedResponse, b: NormalizedResponse) -> float:
    """计算两个归一化响应的结构相似度 [0.0, 1.0]。"""
    if a.kind != b.kind:
        return 0.0
    if a.structure_hash == b.structure_hash:
        return 1.0
    if a.kind == "json":
        sa = json.dumps(a.skeleton, sort_keys=True, ensure_ascii=False)
        sb = json.dumps(b.skeleton, sort_keys=True, ensure_ascii=False)
        return SequenceMatcher(None, sa, sb).ratio()
    if a.kind == "html":
        return SequenceMatcher(None, a.dom_tags, b.dom_tags).ratio()
    return SequenceMatcher(None, a.line_hashes, b.line_hashes).ratio()
