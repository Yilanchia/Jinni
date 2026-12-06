"""路径模板与 GraphQL 聚类 + 参数类型推断（M1-11）。"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import defaultdict
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from jinni.contracts._base import ContractModel
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import Trust
from jinni.packs.webapi.har import ObservedExchange

_VERSION_SEG_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$", re.IGNORECASE)
_INT_RE = re.compile(r"^\d+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{12,}$")
_PREFIXED_ID_RE = re.compile(r"^[a-zA-Z]{2,8}_[A-Za-z0-9]{6,}$")
_ID_NAME_RE = re.compile(r"(?:^id$|_id$|Id$)")
_ENUM_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
_SAFE_PTR_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def extract_json_field_pointers(
    body: str | None,
    *,
    max_depth: int = 4,
    max_pointers: int = 32,
) -> tuple[str, ...]:
    """仅从 JSON 响应体提取安全字符集的 RFC 6901 键路径（绝不读取任何字段值）。"""
    if not body:
        return ()
    stripped = body.strip()
    if not stripped.startswith(("{", "[")):
        return ()
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return ()

    collected: set[str] = set()

    def _walk(node: Any, prefix: str, depth: int) -> None:
        if len(collected) >= max_pointers or depth > max_depth:
            return
        if isinstance(node, dict):
            for raw_key, val in node.items():
                key = str(raw_key).strip()
                if not _SAFE_PTR_SEG_RE.match(key):
                    continue
                ptr = f"{prefix}/{key}"
                if isinstance(val, dict) and val and depth < max_depth:
                    _walk(val, ptr, depth + 1)
                elif (
                    isinstance(val, list)
                    and val
                    and isinstance(val[0], dict)
                    and depth < max_depth
                ):
                    _walk(val[0], f"{ptr}/0", depth + 1)
                else:
                    collected.add(ptr)
                if len(collected) >= max_pointers:
                    return
        elif isinstance(node, list) and node and isinstance(node[0], dict) and depth < max_depth:
            _walk(node[0], f"{prefix}/0", depth + 1)

    _walk(parsed, "", 1)
    return tuple(sorted(collected)[:max_pointers])

STATIC_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
        ".webp",
        ".avif",
    }
)


class ParamKind(StrEnum):
    OBJECT_ID = "object_id"
    UUID = "uuid"
    INT = "int"
    ENUM = "enum"
    FREE = "free"


class InferredParam(ContractModel):
    name: str
    where: Literal["path", "query", "body", "graphql_var"]
    kind: ParamKind
    sample_values: tuple[str, ...] = ()


class EndpointTemplate(ContractModel):
    canonical_key: str
    method: str
    host: str
    path_template: str
    protocol: Literal["REST", "GRAPHQL"]
    operation_name: str | None = None
    graphql_op_type: Literal["query", "mutation", "subscription"] | None = None
    graphql_query: str | None = None
    graphql_field_path: tuple[str, ...] = ()
    query_params: tuple[str, ...] = ()
    params: tuple[InferredParam, ...] = ()
    status_codes: tuple[int, ...] = ()
    samples_by_principal: dict[str, tuple[ObservedExchange, ...]] = {}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_id_segment(seg: str) -> bool:
    """判断单个路径段是否应归并为 {id}。"""
    if not seg or _VERSION_SEG_RE.match(seg):
        return False
    if _UUID_RE.match(seg) or _ULID_RE.match(seg) or _INT_RE.match(seg):
        return True
    if _HEX_RE.match(seg) or _PREFIXED_ID_RE.match(seg):
        return True
    has_alpha = any(c.isalpha() for c in seg)
    has_digit = any(c.isdigit() for c in seg)
    return len(seg) >= 8 and has_alpha and has_digit and _shannon_entropy(seg) >= 2.8


def is_static_path(path: str) -> bool:
    low = path.lower().split("?", 1)[0]
    return any(low.endswith(ext) for ext in STATIC_EXTENSIONS)


def normalize_segments(path: str) -> tuple[str, ...]:
    decoded = unquote(path or "/")
    segs = [s for s in decoded.split("/") if s]
    return tuple(segs)


def _normalize_single_segment(seg: str) -> str:
    if _VERSION_SEG_RE.match(seg):
        return seg.lower()
    if is_id_segment(seg):
        return "{id}"
    return seg.lower()


def _normalize_graphql_query(query: str) -> str:
    collapsed = re.sub(r"\s+", " ", query).strip()
    return hashlib.sha1(collapsed.encode("utf-8", errors="replace")).hexdigest()[:10]


_GQL_COMMENT_RE = re.compile(r"#[^\r\n]*")
_GQL_OP_TYPE_RE = re.compile(r"^\s*(query|mutation|subscription)\b", re.IGNORECASE)
_GQL_ROOT_FIELD_RE = re.compile(r"\{\s*(?:[A-Za-z_]\w*\s*:\s*)?([A-Za-z_]\w*)")


def _infer_graphql_op_meta(
    query_text: str,
) -> tuple[Literal["query", "mutation", "subscription"], tuple[str, ...]]:
    cleaned = _GQL_COMMENT_RE.sub("", query_text).lstrip()
    m = _GQL_OP_TYPE_RE.match(cleaned)
    op_type: Literal["query", "mutation", "subscription"] = "query"
    if m is not None:
        raw_t = m.group(1).lower()
        if raw_t == "mutation":
            op_type = "mutation"
        elif raw_t == "subscription":
            op_type = "subscription"
    fm = _GQL_ROOT_FIELD_RE.search(cleaned)
    field_path = (fm.group(1),) if fm is not None else ()
    return op_type, field_path


GqlOpType = Literal["query", "mutation", "subscription"]
GqlOpRecord = tuple[str, dict[str, Any], GqlOpType, str, tuple[str, ...]]


def _endpoint_host(ex: ObservedExchange) -> str:
    """保留非默认端口的 authority（标准 80/443 保持纯主机名兼容）。"""
    host = ex.host.strip().lower()
    if (ex.scheme == "https" and ex.port == 443) or (ex.scheme == "http" and ex.port == 80):
        return host
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{ex.port}"
    return f"{host}:{ex.port}"


def _bare_hostname(host_authority: str) -> str:
    parsed = urlsplit(f"//{host_authority}")
    return (parsed.hostname or host_authority).lower()


def _extract_graphql_ops(ex: ObservedExchange) -> list[GqlOpRecord]:
    """从请求中提取 GraphQL 操作列表（含操作类型、原始 query 与根字段路径）。"""
    path_low = ex.path.lower().rstrip("/")
    if ex.method != "POST" or not (path_low.endswith("/graphql") or path_low.endswith("/gql")):
        return []
    body = ex.request_body.strip()
    if not body:
        return []
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return []

    items = parsed if isinstance(parsed, list) else [parsed]
    ops: list[GqlOpRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        op_name = item.get("operationName")
        query_text = item.get("query")
        if not op_name and not query_text:
            continue
        q_str = str(query_text or "")
        resolved_op = (
            str(op_name).strip()
            if isinstance(op_name, str) and op_name.strip()
            else f"anon_{_normalize_graphql_query(q_str)}"
        )
        op_type, field_path = _infer_graphql_op_meta(q_str)
        variables = item.get("variables")
        vars_dict = variables if isinstance(variables, dict) else {}
        ops.append((resolved_op, vars_dict, op_type, q_str, field_path))
    return ops


def infer_param_kind(
    name: str,
    values: list[str],
    *,
    where: Literal["path", "query", "body", "graphql_var"],
) -> ParamKind:
    non_empty = [v for v in values if v != ""]
    if non_empty and all(_UUID_RE.match(v) for v in non_empty):
        return ParamKind.UUID
    if where == "path" or _ID_NAME_RE.search(name):
        return ParamKind.OBJECT_ID
    if non_empty and all(_INT_RE.match(v) for v in non_empty):
        return ParamKind.INT
    distinct = sorted(set(non_empty))
    if 2 <= len(distinct) <= 5 and all(_ENUM_TOKEN_RE.match(v) for v in distinct):
        return ParamKind.ENUM
    return ParamKind.FREE


def cluster_exchanges(
    exchanges: list[ObservedExchange] | tuple[ObservedExchange, ...],
    *,
    skip_static: bool = True,
    cardinality_threshold: int = 3,
) -> list[EndpointTemplate]:
    """将 ObservedExchange 聚类为稳定的 EndpointTemplate 列表。"""
    rest_items: list[tuple[ObservedExchange, tuple[str, ...]]] = []
    gql_groups: dict[
        tuple[str, str, str],
        list[
            tuple[
                ObservedExchange,
                dict[str, Any],
                Literal["query", "mutation", "subscription"],
                str,
                tuple[str, ...],
            ]
        ],
    ] = defaultdict(list)

    for ex in exchanges:
        if skip_static and is_static_path(ex.path):
            continue
        gql_ops = _extract_graphql_ops(ex)
        if gql_ops:
            segs = normalize_segments(ex.path)
            base_path = "/" + "/".join(s.lower() for s in segs) if segs else "/graphql"
            for op_name, variables, op_type, q_str, field_path in gql_ops:
                gql_groups[(_endpoint_host(ex), base_path, op_name)].append(
                    (ex, variables, op_type, q_str, field_path)
                )
            continue

        raw_segs = normalize_segments(ex.path)
        norm_segs = tuple(_normalize_single_segment(s) for s in raw_segs)
        rest_items.append((ex, norm_segs))

    # 多样本同层级基数归并：若同一 (method, host, len(segs))
    # 在某位点出现 >= 阈值种不同静态值，则归并为 {id}
    by_shape: dict[tuple[str, str, int], list[tuple[ObservedExchange, tuple[str, ...]]]] = (
        defaultdict(list)
    )
    for ex, norm_segs in rest_items:
        by_shape[(ex.method.upper(), _endpoint_host(ex), len(norm_segs))].append((ex, norm_segs))

    merged_rest: dict[tuple[str, str, str], list[tuple[ObservedExchange, tuple[str, ...]]]] = (
        defaultdict(list)
    )
    for (method, host, seg_len), group in by_shape.items():
        collapsed_indices: set[int] = set()
        if seg_len > 0 and len(group) >= cardinality_threshold:
            for pos in range(seg_len):
                # 按除 pos 外的其余段分组
                by_context: dict[tuple[str, ...], set[str]] = defaultdict(set)
                for ex, n_segs in group:
                    raw_segs = normalize_segments(ex.path)
                    if _VERSION_SEG_RE.match(raw_segs[pos]):
                        continue
                    ctx = n_segs[:pos] + n_segs[pos + 1 :]
                    by_context[ctx].add(n_segs[pos])
                if any(len(vals) >= cardinality_threshold for vals in by_context.values()):
                    collapsed_indices.add(pos)

        for ex, n_segs in group:
            raw_segs = normalize_segments(ex.path)
            final_segs = tuple(
                "{id}"
                if (i in collapsed_indices and not _VERSION_SEG_RE.match(raw_segs[i]))
                else n_segs[i]
                for i in range(seg_len)
            )
            path_tpl = "/" + "/".join(final_segs) if final_segs else "/"
            merged_rest[(method, host, path_tpl)].append((ex, raw_segs))

    templates: list[EndpointTemplate] = []

    for (method, host, path_tpl), items in sorted(merged_rest.items()):
        tpl_segs = [s for s in path_tpl.split("/") if s]
        id_positions = [i for i, s in enumerate(tpl_segs) if s == "{id}"]
        path_param_vals: dict[str, list[str]] = defaultdict(list)
        query_param_vals: dict[str, list[str]] = defaultdict(list)
        status_set: set[int] = set()
        by_principal: dict[str, list[ObservedExchange]] = defaultdict(list)

        for ex, raw_segs in items:
            status_set.add(ex.status_code)
            by_principal[ex.principal].append(ex)
            for idx_pos, pos in enumerate(id_positions):
                pname = "id" if len(id_positions) == 1 else f"id_{idx_pos + 1}"
                if pos < len(raw_segs):
                    path_param_vals[pname].append(raw_segs[pos])
            for qk, qv in ex.query_params:
                query_param_vals[qk].append(qv)

        inferred: list[InferredParam] = []
        for pname, vals in sorted(path_param_vals.items()):
            inferred.append(
                InferredParam(
                    name=pname,
                    where="path",
                    kind=infer_param_kind(pname, vals, where="path"),
                    sample_values=tuple(sorted(set(vals))[:5]),
                )
            )
        for qname, vals in sorted(query_param_vals.items()):
            inferred.append(
                InferredParam(
                    name=qname,
                    where="query",
                    kind=infer_param_kind(qname, vals, where="query"),
                    sample_values=tuple(sorted(set(vals))[:5]),
                )
            )

        samples_sorted = {
            p: tuple(sorted(exs, key=lambda e: (e.har_entry_index, e.url, e.status_code)))
            for p, exs in sorted(by_principal.items())
        }
        canonical_key = f"{method} {host} {path_tpl}"
        templates.append(
            EndpointTemplate(
                canonical_key=canonical_key,
                method=method,
                host=host,
                path_template=path_tpl,
                protocol="REST",
                query_params=tuple(sorted(query_param_vals.keys())),
                params=tuple(inferred),
                status_codes=tuple(sorted(status_set)),
                samples_by_principal=samples_sorted,
            )
        )

    for (host, base_path, op_name), gql_items in sorted(gql_groups.items()):
        var_vals: dict[str, list[str]] = defaultdict(list)
        status_set = set()
        by_principal = defaultdict(list)
        resolved_op_type: Literal["query", "mutation", "subscription"] = "query"
        sample_query: str | None = None
        sample_field_path: tuple[str, ...] = ()
        for ex, variables, op_type, q_str, fpath in gql_items:
            status_set.add(ex.status_code)
            by_principal[ex.principal].append(ex)
            if op_type in ("mutation", "subscription"):
                resolved_op_type = op_type
            if sample_query is None and q_str.strip():
                sample_query = q_str
            if not sample_field_path and fpath:
                sample_field_path = fpath
            for vk, vv in variables.items():
                var_vals[str(vk)].append("" if vv is None else str(vv))

        inferred_gql = tuple(
            InferredParam(
                name=vname,
                where="graphql_var",
                kind=infer_param_kind(vname, vals, where="graphql_var"),
                sample_values=tuple(sorted(set(vals))[:5]),
            )
            for vname, vals in sorted(var_vals.items())
        )
        samples_sorted = {
            p: tuple(sorted(exs, key=lambda e: (e.har_entry_index, e.url, e.status_code)))
            for p, exs in sorted(by_principal.items())
        }
        path_tpl = f"{base_path}#op={op_name}"
        templates.append(
            EndpointTemplate(
                canonical_key=f"POST {host} {path_tpl}",
                method="POST",
                host=host,
                path_template=path_tpl,
                protocol="GRAPHQL",
                operation_name=op_name,
                graphql_op_type=resolved_op_type,
                graphql_query=sample_query,
                graphql_field_path=sample_field_path,
                params=inferred_gql,
                status_codes=tuple(sorted(status_set)),
                samples_by_principal=samples_sorted,
            )
        )

    return sorted(templates, key=lambda t: t.canonical_key)


def _extract_created_ids(body: str) -> list[tuple[str, str]]:
    """从 POST/PUT 2xx JSON 响应中提取可证明新建/归属的资源 ID。"""
    if not body.strip().startswith("{"):
        return []
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, dict):
        return []
    found: list[tuple[str, str]] = []
    for k, v in parsed.items():
        ks = str(k)
        if (_ID_NAME_RE.search(ks) or ks.lower() == "uuid") and isinstance(v, (str, int)):
            sv = str(v).strip()
            if sv and not sv.startswith("«REDACTED:"):
                found.append((ks, sv))
    return found


def templates_to_ekg_batch(
    templates: list[EndpointTemplate] | tuple[EndpointTemplate, ...],
    *,
    trust: Trust = Trust.UNTRUSTED_EXTERNAL,
) -> EkgIngestBatch:
    """将 EndpointTemplate 列表转换为 EKG 批导入结构（含 OBSERVED_AS 与可证明 OWNS）。"""
    nodes: dict[tuple[str, str], EkgNodeSpec] = {}
    edges: dict[tuple[str, str, str, str, str], EkgEdgeSpec] = {}

    def add_node(ntype: Any, key: str, attrs: dict[str, Any], node_trust: Trust) -> None:
        if (ntype, key) not in nodes:
            nodes[(ntype, key)] = EkgNodeSpec(
                type=ntype, canonical_key=key, attrs=attrs, trust=node_trust
            )

    def add_edge(
        st: Any, sk: str, dt: Any, dk: str, rel: Any, attrs: dict[str, Any] | None = None
    ) -> None:
        ek = (st, sk, dt, dk, rel)
        if ek not in edges:
            edges[ek] = EkgEdgeSpec(
                src_type=st, src_key=sk, dst_type=dt, dst_key=dk, rel=rel, attrs=attrs or {}
            )

    for tpl in templates:
        asset_host = _bare_hostname(tpl.host)
        add_node("ScopeAsset", asset_host, {"host": asset_host}, trust)
        resp_pointers: set[str] = set()
        for exs in tpl.samples_by_principal.values():
            for ex in exs:
                if 200 <= ex.status_code < 300 and ex.response_body:
                    resp_pointers.update(extract_json_field_pointers(ex.response_body))
        add_node(
            "Endpoint",
            tpl.canonical_key,
            {
                "method": tpl.method,
                "host": tpl.host,
                "path_template": tpl.path_template,
                "protocol": tpl.protocol,
                "operation_name": tpl.operation_name,
                "graphql_op_type": tpl.graphql_op_type,
                "graphql_query": tpl.graphql_query,
                "graphql_field_path": list(tpl.graphql_field_path),
                "query_params": list(tpl.query_params),
                "status_codes": list(tpl.status_codes),
                "response_field_pointers": sorted(resp_pointers)[:32],
                "sources": ["HAR"],
            },
            trust,
        )
        add_edge("Endpoint", tpl.canonical_key, "ScopeAsset", asset_host, "BELONGS_TO")

        for p in tpl.params:
            pkey = f"{tpl.canonical_key}#{p.where}:{p.name}"
            add_node(
                "Parameter",
                pkey,
                {
                    "name": p.name,
                    "where": p.where,
                    "param_kind": p.kind.value,
                    "sample_values": list(p.sample_values),
                },
                trust,
            )
            add_edge(
                "Endpoint",
                tpl.canonical_key,
                "Parameter",
                pkey,
                "HAS_PARAM",
                {"param_kind": p.kind.value},
            )

        for principal, exs in tpl.samples_by_principal.items():
            add_node("Principal", principal, {"principal": principal}, Trust.TRUSTED_LOCAL)
            add_edge("Principal", principal, "Endpoint", tpl.canonical_key, "OBSERVED_AS")

            if principal != "anon" and tpl.method in ("POST", "PUT"):
                for ex in exs:
                    if 200 <= ex.status_code < 300:
                        for field_name, val in _extract_created_ids(ex.response_body):
                            val_hash = hashlib.sha1(val.encode("utf-8")).hexdigest()[:16]
                            res_key = f"owned_id:{tpl.host}:{field_name}:{val_hash}"
                            add_node(
                                "Parameter",
                                res_key,
                                {
                                    "name": field_name,
                                    "where": "response_id",
                                    "param_kind": "object_id",
                                    "value_hash": val_hash,
                                },
                                trust,
                            )
                            add_edge(
                                "Principal",
                                principal,
                                "Parameter",
                                res_key,
                                "OWNS",
                                {"endpoint": tpl.canonical_key},
                            )

    return EkgIngestBatch(
        nodes=tuple(nodes.values()),
        edges=tuple(edges.values()),
    )
