"""v3.1.0 Slice 2: 列表/个人接口真实样本 ID 收割与邻近 ID 变形（严禁 import jinni.ledger）。"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from jinni.contracts._base import ContractModel

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_NUMERIC_STR_RE = re.compile(r"^[1-9][0-9]{0,14}$")
_PREFIXED_ID_RE = re.compile(r"^([a-z]{2,8})_([A-Za-z0-9-]{3,40})$")
_PREFIXED_NUM_RE = re.compile(r"^([A-Za-z]{2,8}_)([1-9][0-9]{0,14})$")

_IGNORED_ID_KEYS: frozenset[str] = frozenset(
    {
        "request_id",
        "trace_id",
        "correlation_id",
        "span_id",
        "session_id",
        "csrf_token",
        "xsrf_token",
        "error_code",
        "status_code",
        "code",
    }
)
_SECRET_PREFIXES: frozenset[str] = frozenset(
    {"sk", "pk", "rk", "tok", "key", "pat", "ghp", "gho", "ak", "sec", "pwd"}
)
_SENSITIVE_KEY_KW: tuple[str, ...] = (
    "phone",
    "email",
    "tax",
    "amount",
    "balance",
    "address",
    "salary",
    "ssn",
    "card",
    "owner",
    "secret",
    "private",
    "note",
    "mobile",
    "bank",
    "license",
)


class HarvestedResourceId(ContractModel):
    """从主体只读响应中自动提取的归属资源样本 ID 及其同对象敏感字段线索。"""

    principal: str
    field_name: str
    resource_id: str
    id_kind: Literal["uuid", "numeric", "prefixed"]
    source_path: str
    sensitive_pointers: tuple[str, ...] = ()


def _is_id_key(key: str) -> bool:
    low = key.strip().lower()
    if not low or low in _IGNORED_ID_KEYS:
        return False
    if low in ("id", "uuid", "uid"):
        return True
    if low.endswith(("_id", "_uuid", "_uid", "_no")):
        return True
    return len(key) >= 3 and key.endswith("Id")


def _classify_id_value(val: Any) -> tuple[str, Literal["uuid", "numeric", "prefixed"]] | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        if 1 <= val <= 10**15:
            return str(val), "numeric"
        return None
    if not isinstance(val, str):
        return None
    clean = val.strip()
    if not clean or len(clean) > 64 or any(ch.isspace() for ch in clean):
        return None
    if _UUID_RE.fullmatch(clean):
        return clean, "uuid"
    if _NUMERIC_STR_RE.fullmatch(clean):
        return clean, "numeric"
    m_pref = _PREFIXED_ID_RE.fullmatch(clean)
    if m_pref is not None and m_pref.group(1) not in _SECRET_PREFIXES:
        return clean, "prefixed"
    return None


def _collect_sensitive_pointers(obj: dict[str, Any]) -> tuple[str, ...]:
    ptrs: list[str] = []
    for k, v in obj.items():
        if v is None or v == "" or isinstance(v, (dict, list)):
            continue
        low = str(k).strip().lower()
        if any(kw in low for kw in _SENSITIVE_KEY_KW):
            escaped = str(k).replace("~", "~0").replace("/", "~1")
            ptrs.append(f"/{escaped}")
            if len(ptrs) >= 6:
                break
    return tuple(ptrs)


def extract_resource_ids_from_json(
    body: str,
    *,
    principal: str,
    source_path: str,
    max_ids: int = 20,
) -> list[HarvestedResourceId]:
    """安全扫描 JSON 响应（限深度/节点数），抽取真实业务样本 ID 与伴随敏感字段指针。"""
    if not body or not body.lstrip().startswith(("{", "[")):
        return []
    try:
        doc = json.loads(body)
    except ValueError:
        return []

    cap = max(1, min(50, int(max_ids)))
    results: list[HarvestedResourceId] = []
    seen: set[tuple[str, str]] = set()
    stack: list[tuple[Any, int]] = [(doc, 0)]
    visited = 0

    while stack and len(results) < cap and visited < 400:
        cur, depth = stack.pop()
        visited += 1
        if depth > 6:
            continue
        if isinstance(cur, dict):
            sibling_ptrs = _collect_sensitive_pointers(cur)
            for k, v in cur.items():
                key_str = str(k)
                if _is_id_key(key_str):
                    classified = _classify_id_value(v)
                    if classified is not None:
                        rid, kind = classified
                        dedup = (key_str.lower(), rid)
                        if dedup not in seen:
                            seen.add(dedup)
                            results.append(
                                HarvestedResourceId(
                                    principal=principal,
                                    field_name=key_str,
                                    resource_id=rid,
                                    id_kind=kind,
                                    source_path=source_path,
                                    sensitive_pointers=sibling_ptrs,
                                )
                            )
                            if len(results) >= cap:
                                break
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for item in reversed(cur[:40]):
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))

    return results


def generate_neighbor_ids(resource_id: str) -> list[str]:
    """为数值型或带前缀数值 ID 生成 ±1 相邻枚举样本；UUID 返回空列表。"""
    clean = str(resource_id or "").strip()
    if _NUMERIC_STR_RE.fullmatch(clean):
        n = int(clean)
        return [str(cand) for cand in (n - 1, n + 1) if cand >= 1]
    m = _PREFIXED_NUM_RE.fullmatch(clean)
    if m is not None:
        prefix, num_str = m.group(1), m.group(2)
        n = int(num_str)
        return [f"{prefix}{cand}" for cand in (n - 1, n + 1) if cand >= 1]
    return []
