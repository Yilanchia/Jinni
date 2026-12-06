"""L1 结构化切片视图（参数 Schema + 样例 + 响应骨架，保留非标 Header 与业务错误码，M1-14）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import Trust
from jinni.ledger.reader import read_all, read_one
from jinni.materials.taint import propagate_trust

# 需在 L1 响应骨架中显式保留的业务状态/错误码字段名（小写）
BUSINESS_CODE_KEYS: frozenset[str] = frozenset(
    {"code", "errcode", "err_code", "error_code", "status", "status_code", "ret", "errno"}
)

_STANDARD_HEADERS: frozenset[str] = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "date",
        "etag",
        "host",
        "pragma",
        "server",
        "user-agent",
        "vary",
    }
)


class L1ParamSchema(ContractModel):
    name: str
    where: str
    param_kind: str
    sample_values: tuple[str, ...] = ()


class L1ResponseSkeleton(ContractModel):
    status_code: int = 0
    custom_headers: dict[str, str] = {}
    body_skeleton: Any = None
    preserved_codes: dict[str, Any] = {}


class L1Slice(ContractModel):
    task_id: str
    endpoint_key: str
    method: str
    host: str
    path_template: str
    protocol: str
    params: tuple[L1ParamSchema, ...] = ()
    principals: tuple[str, ...] = ()
    response_skeleton: L1ResponseSkeleton | None = None
    trust: Trust = Trust.UNTRUSTED_EXTERNAL


def extract_json_skeleton(
    obj: Any, *, preserved_codes: dict[str, Any] | None = None
) -> Any:
    """提取 JSON 结构骨架（保留键名与类型标签，保留业务错误码字段的标量值）。"""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k in sorted(obj.keys(), key=str):
            ks = str(k)
            val = obj[k]
            if ks.lower() in BUSINESS_CODE_KEYS and isinstance(val, (int, str, bool)):
                if preserved_codes is not None:
                    preserved_codes[ks] = val
                out[ks] = val
            else:
                out[ks] = extract_json_skeleton(val, preserved_codes=preserved_codes)
        return out
    if isinstance(obj, list):
        if not obj:
            return []
        return [extract_json_skeleton(obj[0], preserved_codes=preserved_codes)]
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, int):
        return "int"
    if isinstance(obj, float):
        return "float"
    return "str"


def build_response_skeleton(
    *,
    status_code: int,
    headers: list[tuple[str, str]] | tuple[tuple[str, str], ...] | dict[str, str],
    body: str,
) -> L1ResponseSkeleton:
    """构造响应结构骨架，保留所有非标 Header 名与业务错误码字段。"""
    hdr_items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    custom_hdrs: dict[str, str] = {}
    for k, v in sorted(hdr_items, key=lambda kv: kv[0].lower()):
        if k.strip().lower() not in _STANDARD_HEADERS:
            custom_hdrs[k] = v

    codes: dict[str, Any] = {}
    skeleton: Any = None
    stripped = body.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            skeleton = extract_json_skeleton(parsed, preserved_codes=codes)
        except json.JSONDecodeError:
            skeleton = "<non-json>"
    elif stripped:
        skeleton = "<text>"

    return L1ResponseSkeleton(
        status_code=status_code,
        custom_headers=custom_hdrs,
        body_skeleton=skeleton,
        preserved_codes=codes,
    )


def get(
    db_path: Path | str,
    task_id: str,
    endpoint_key: str,
    *,
    sample_response: tuple[int, dict[str, str] | list[tuple[str, str]], str] | None = None,
) -> L1Slice | None:
    """读取指定端点的 L1 结构化切片视图。"""
    ep_row = read_one(
        db_path,
        "SELECT node_id, attrs_json, trust FROM ekg_nodes"
        " WHERE task_id=? AND type='Endpoint' AND canonical_key=?",
        (task_id, endpoint_key),
    )
    if ep_row is None:
        return None

    ep_id = str(ep_row[0])
    attrs = json.loads(str(ep_row[1]))
    trusts: list[Trust] = [Trust(str(ep_row[2]))]

    param_rows = read_all(
        db_path,
        "SELECT n.attrs_json, n.trust FROM ekg_edges e"
        " JOIN ekg_nodes n ON e.dst = n.node_id"
        " WHERE e.task_id=? AND e.src=? AND e.rel='HAS_PARAM'"
        " ORDER BY n.canonical_key ASC",
        (task_id, ep_id),
    )
    params: list[L1ParamSchema] = []
    for prow in param_rows:
        pattrs = json.loads(str(prow[0]))
        trusts.append(Trust(str(prow[1])))
        params.append(
            L1ParamSchema(
                name=str(pattrs.get("name", "")),
                where=str(pattrs.get("where", "")),
                param_kind=str(pattrs.get("param_kind", "free")),
                sample_values=tuple(str(v) for v in pattrs.get("sample_values", [])),
            )
        )

    prin_rows = read_all(
        db_path,
        "SELECT n.canonical_key FROM ekg_edges e"
        " JOIN ekg_nodes n ON e.src = n.node_id"
        " WHERE e.task_id=? AND e.dst=? AND e.rel='OBSERVED_AS'"
        " ORDER BY n.canonical_key ASC",
        (task_id, ep_id),
    )
    principals = tuple(str(r[0]) for r in prin_rows)

    resp_skel: L1ResponseSkeleton | None = None
    if sample_response is not None:
        st, hdrs, body = sample_response
        resp_skel = build_response_skeleton(status_code=st, headers=hdrs, body=body)

    return L1Slice(
        task_id=task_id,
        endpoint_key=endpoint_key,
        method=str(attrs.get("method", "")),
        host=str(attrs.get("host", "")),
        path_template=str(attrs.get("path_template", "")),
        protocol=str(attrs.get("protocol", "REST")),
        params=tuple(params),
        principals=principals,
        response_skeleton=resp_skel,
        trust=propagate_trust(*trusts),
    )
