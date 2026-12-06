"""OpenAPI 3.x / Swagger 2.0 导入器（M1-13）。

边界：
- 仅使用 yaml.safe_load（防注入）
- 文件大小上限检查
- $ref 解析限制深度并检测循环引用
- 缺 paths 报错而非静默
- GraphQL SDL 识别后仅标记登记 Artifact，M1 不解析
- 路径参数占位符统一规范为 {id}，与 HAR 模板按同一 canonical_key 合并
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from jinni.common.errors import JinniError
from jinni.contracts._base import ContractModel
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import Trust
from jinni.packs.webapi.template import ParamKind

DEFAULT_MAX_SPEC_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_REF_DEPTH = 16
DEFAULT_MAX_CONTAINER_DEPTH = 64
DEFAULT_MAX_EXPANDED_NODES = 50_000
DEFAULT_MAX_YAML_ALIASES = 256
DEFAULT_MAX_YAML_NODES = 100_000
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_PATH_PARAM_RE = re.compile(r"^\{([^}]+)\}$")
_SDL_RE = re.compile(r"^\s*(?:type\s+Query\b|schema\s*\{|input\s+\w+\s*\{)", re.MULTILINE)


class _BoundedSafeLoader(yaml.SafeLoader):
    """带别名计数与展开体积上限的 SafeLoader，防御 Billion Laughs YAML Anchor Bomb。"""

    def __init__(
        self,
        stream: Any,
        *,
        max_aliases: int = DEFAULT_MAX_YAML_ALIASES,
        max_nodes: int = DEFAULT_MAX_YAML_NODES,
    ) -> None:
        super().__init__(stream)
        self._max_aliases = max_aliases
        self._max_nodes = max_nodes
        self._alias_count = 0
        self._expanded_nodes = 0
        self._anchor_sizes: dict[str, int] = {}

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > self._max_aliases:
                raise OpenApiError(
                    f"YAML alias count exceeded limit ({self._max_aliases})"
                )
            event = self.peek_event()
            anchor = getattr(event, "anchor", None)
            added = self._anchor_sizes.get(str(anchor), 1)
            self._expanded_nodes += added
            if self._expanded_nodes > self._max_nodes:
                raise OpenApiError(
                    f"YAML alias expansion exceeded node limit ({self._max_nodes})"
                )
            return super().compose_node(parent, index)

        event = self.peek_event()
        anchor = getattr(event, "anchor", None)
        before = self._expanded_nodes
        self._expanded_nodes += 1
        if self._expanded_nodes > self._max_nodes:
            raise OpenApiError(f"YAML node count exceeded limit ({self._max_nodes})")
        node = super().compose_node(parent, index)
        if anchor is not None:
            self._anchor_sizes[str(anchor)] = max(1, self._expanded_nodes - before)
        return node


def _safe_load_yaml_bounded(
    text: str,
    *,
    max_aliases: int = DEFAULT_MAX_YAML_ALIASES,
    max_nodes: int = DEFAULT_MAX_YAML_NODES,
) -> Any:
    loader = _BoundedSafeLoader(text, max_aliases=max_aliases, max_nodes=max_nodes)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


class OpenApiError(JinniError, ValueError):
    """OpenAPI/Swagger 解析或校验错误。"""


class CircularRefError(OpenApiError):
    """检测到 $ref 循环或超出最大解析深度。"""


class OpenApiParseResult(ContractModel):
    spec_version: str
    is_graphql_sdl: bool = False
    batch: EkgIngestBatch = EkgIngestBatch()


def _resolve_pointer(root: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        raise OpenApiError(f"unsupported external/non-JSON-pointer $ref: {ref!r}")
    cur: Any = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise OpenApiError(f"unresolvable $ref: {ref!r}")
    return cur


def _resolve_refs(
    node: Any,
    root: dict[str, Any],
    *,
    stack: frozenset[str] = frozenset(),
    ref_depth: int = 0,
    container_depth: int = 0,
    max_ref_depth: int = DEFAULT_MAX_REF_DEPTH,
    max_container_depth: int = DEFAULT_MAX_CONTAINER_DEPTH,
    node_budget: list[int] | None = None,
    max_expanded_nodes: int = DEFAULT_MAX_EXPANDED_NODES,
) -> Any:
    if node_budget is None:
        node_budget = [0]
    node_budget[0] += 1
    if node_budget[0] > max_expanded_nodes:
        raise OpenApiError(
            f"$ref expansion exceeded max expanded nodes ({max_expanded_nodes})"
        )
    if ref_depth > max_ref_depth:
        raise CircularRefError(f"$ref resolution exceeded max ref depth {max_ref_depth}")
    if container_depth > max_container_depth:
        raise OpenApiError(
            f"schema nesting exceeded max container depth {max_container_depth}"
        )

    if isinstance(node, dict):
        if "$ref" in node and isinstance(node["$ref"], str):
            ref = node["$ref"]
            if ref in stack:
                raise CircularRefError(f"circular $ref detected: {ref!r}")
            target = _resolve_pointer(root, ref)
            resolved = _resolve_refs(
                target,
                root,
                stack=stack | {ref},
                ref_depth=ref_depth + 1,
                container_depth=container_depth,
                max_ref_depth=max_ref_depth,
                max_container_depth=max_container_depth,
                node_budget=node_budget,
                max_expanded_nodes=max_expanded_nodes,
            )
            if isinstance(resolved, dict) and len(node) > 1:
                merged = dict(resolved)
                for k, v in node.items():
                    if k != "$ref":
                        merged[k] = _resolve_refs(
                            v,
                            root,
                            stack=stack,
                            ref_depth=ref_depth,
                            container_depth=container_depth + 1,
                            max_ref_depth=max_ref_depth,
                            max_container_depth=max_container_depth,
                            node_budget=node_budget,
                            max_expanded_nodes=max_expanded_nodes,
                        )
                return merged
            return resolved
        return {
            k: _resolve_refs(
                v,
                root,
                stack=stack,
                ref_depth=ref_depth,
                container_depth=container_depth + 1,
                max_ref_depth=max_ref_depth,
                max_container_depth=max_container_depth,
                node_budget=node_budget,
                max_expanded_nodes=max_expanded_nodes,
            )
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [
            _resolve_refs(
                item,
                root,
                stack=stack,
                ref_depth=ref_depth,
                container_depth=container_depth + 1,
                max_ref_depth=max_ref_depth,
                max_container_depth=max_container_depth,
                node_budget=node_budget,
                max_expanded_nodes=max_expanded_nodes,
            )
            for item in node
        ]
    return node


def _deref_shallow(
    node: Any,
    root: dict[str, Any],
    *,
    max_ref_depth: int,
    node_budget: list[int],
    max_expanded_nodes: int,
) -> Any:
    """仅对顶层 $ref 链做按需解引用，不展开 responses 等无关子树。"""
    cur = node
    seen: set[str] = set()
    depth = 0
    while isinstance(cur, dict) and "$ref" in cur and isinstance(cur["$ref"], str):
        ref = cur["$ref"]
        if ref in seen:
            raise CircularRefError(f"circular $ref detected: {ref!r}")
        depth += 1
        if depth > max_ref_depth:
            raise CircularRefError(f"$ref resolution exceeded max ref depth {max_ref_depth}")
        node_budget[0] += 1
        if node_budget[0] > max_expanded_nodes:
            raise OpenApiError(
                f"$ref expansion exceeded max expanded nodes ({max_expanded_nodes})"
            )
        seen.add(ref)
        target = _resolve_pointer(root, ref)
        if isinstance(target, dict) and len(cur) > 1:
            merged = dict(target)
            for k, v in cur.items():
                if k != "$ref":
                    merged[k] = v
            cur = merged
        else:
            cur = target
    return cur


def _extract_host_and_base(doc: dict[str, Any], default_host: str) -> tuple[str, str]:
    # OpenAPI 3.x: servers[0].url
    servers = doc.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict) and isinstance(first.get("url"), str):
            parsed = urlsplit(first["url"])
            host = parsed.hostname.lower() if parsed.hostname else default_host
            base = parsed.path.rstrip("/")
            return host, base

    # Swagger 2.0: host + basePath（兼容 IPv6 字面量如 [::1]:8080）
    raw_host = doc.get("host")
    if isinstance(raw_host, str) and raw_host.strip():
        parsed_host = urlsplit(f"//{raw_host.strip()}").hostname
        host = parsed_host.lower() if parsed_host else default_host
    else:
        host = default_host
    raw_base = doc.get("basePath", "")
    base = str(raw_base).rstrip("/") if isinstance(raw_base, str) else ""
    return host, base


def _normalize_openapi_path(full_path: str) -> tuple[str, list[str]]:
    segs = [s for s in full_path.split("/") if s]
    norm_segs: list[str] = []
    param_names: list[str] = []
    for seg in segs:
        m = _PATH_PARAM_RE.match(seg)
        if m:
            norm_segs.append("{id}")
            param_names.append(m.group(1))
        else:
            norm_segs.append(seg.lower())
    return ("/" + "/".join(norm_segs) if norm_segs else "/"), param_names


def _schema_to_param_kind(schema: dict[str, Any] | None, name: str, where: str) -> ParamKind:
    if isinstance(schema, dict):
        if schema.get("format") == "uuid":
            return ParamKind.UUID
        if schema.get("enum"):
            return ParamKind.ENUM
        typ = schema.get("type")
        if typ == "integer" and where != "path" and not name.lower().endswith("id"):
            return ParamKind.INT
    if where == "path" or name.lower() == "id" or name.lower().endswith(("_id", "id")):
        return ParamKind.OBJECT_ID
    return ParamKind.FREE


def parse_openapi_text(
    text: str,
    *,
    trust: Trust = Trust.TRUSTED_LOCAL,
    default_host: str = "api.example.com",
    max_bytes: int = DEFAULT_MAX_SPEC_BYTES,
    max_ref_depth: int = DEFAULT_MAX_REF_DEPTH,
    max_container_depth: int = DEFAULT_MAX_CONTAINER_DEPTH,
    max_expanded_nodes: int = DEFAULT_MAX_EXPANDED_NODES,
    filename: str = "",
) -> OpenApiParseResult:
    raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) > max_bytes:
        raise OpenApiError(f"spec size {len(raw_bytes)} exceeds limit {max_bytes}")

    if filename.lower().endswith((".graphql", ".gql")) or (
        not text.lstrip().startswith("{") and _SDL_RE.search(text)
    ):
        return OpenApiParseResult(spec_version="graphql-sdl", is_graphql_sdl=True)

    try:
        doc = json.loads(text) if text.lstrip().startswith("{") else _safe_load_yaml_bounded(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise OpenApiError(f"failed to parse OpenAPI spec: {exc}") from exc

    if not isinstance(doc, dict):
        raise OpenApiError("OpenAPI spec root must be a mapping")

    spec_version = str(doc.get("openapi") or doc.get("swagger") or "")
    if not spec_version:
        raise OpenApiError("missing 'openapi' or 'swagger' version field")

    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise OpenApiError("OpenAPI spec missing non-empty 'paths'")

    node_budget = [0]
    host, base_path = _extract_host_and_base(doc, default_host)

    nodes: dict[tuple[str, str], EkgNodeSpec] = {}
    edges: dict[tuple[str, str, str, str, str], EkgEdgeSpec] = {}

    def add_node(ntype: Any, key: str, attrs: dict[str, Any]) -> None:
        if (ntype, key) not in nodes:
            nodes[(ntype, key)] = EkgNodeSpec(
                type=ntype, canonical_key=key, attrs=attrs, trust=trust
            )

    def add_edge(
        st: Any, sk: str, dt: Any, dk: str, rel: Any, attrs: dict[str, Any] | None = None
    ) -> None:
        ek = (st, sk, dt, dk, rel)
        if ek not in edges:
            edges[ek] = EkgEdgeSpec(
                src_type=st, src_key=sk, dst_type=dt, dst_key=dk, rel=rel, attrs=attrs or {}
            )

    add_node("ScopeAsset", host, {"host": host})

    for raw_path, raw_path_item in paths.items():
        path_item = _deref_shallow(
            raw_path_item,
            doc,
            max_ref_depth=max_ref_depth,
            node_budget=node_budget,
            max_expanded_nodes=max_expanded_nodes,
        )
        if not isinstance(path_item, dict):
            continue
        full_path = f"{base_path}/{str(raw_path).lstrip('/')}" if base_path else str(raw_path)
        norm_path, _ = _normalize_openapi_path(full_path)
        raw_path_params = path_item.get("parameters")
        path_level_params = (
            _resolve_refs(
                raw_path_params,
                doc,
                max_ref_depth=max_ref_depth,
                max_container_depth=max_container_depth,
                node_budget=node_budget,
                max_expanded_nodes=max_expanded_nodes,
            )
            if isinstance(raw_path_params, list)
            else []
        )

        for method_raw, raw_op in path_item.items():
            method_low = str(method_raw).lower()
            if method_low not in _HTTP_METHODS:
                continue
            op = _deref_shallow(
                raw_op,
                doc,
                max_ref_depth=max_ref_depth,
                node_budget=node_budget,
                max_expanded_nodes=max_expanded_nodes,
            )
            if not isinstance(op, dict):
                continue
            method = method_low.upper()
            ep_key = f"{method} {host} {norm_path}"
            add_node(
                "Endpoint",
                ep_key,
                {
                    "method": method,
                    "host": host,
                    "path_template": norm_path,
                    "protocol": "REST",
                    "sources": ["OPENAPI"],
                },
            )
            add_edge("Endpoint", ep_key, "ScopeAsset", host, "BELONGS_TO")

            raw_op_params = op.get("parameters")
            op_params = (
                _resolve_refs(
                    raw_op_params,
                    doc,
                    max_ref_depth=max_ref_depth,
                    max_container_depth=max_container_depth,
                    node_budget=node_budget,
                    max_expanded_nodes=max_expanded_nodes,
                )
                if isinstance(raw_op_params, list)
                else []
            )
            for param in [*path_level_params, *op_params]:
                if not isinstance(param, dict):
                    continue
                pname = str(param.get("name", "")).strip()
                pin = str(param.get("in", "query")).strip().lower()
                if not pname or pin not in ("path", "query", "header", "cookie", "body"):
                    continue
                where = "body" if pin == "body" else ("path" if pin == "path" else "query")
                if pin in ("header", "cookie"):
                    continue
                pkind = _schema_to_param_kind(param.get("schema"), pname, where)
                pkey = f"{ep_key}#{where}:{pname}"
                add_node(
                    "Parameter",
                    pkey,
                    {
                        "name": pname,
                        "where": where,
                        "param_kind": pkind.value,
                        "sources": ["OPENAPI"],
                    },
                )
                add_edge(
                    "Endpoint",
                    ep_key,
                    "Parameter",
                    pkey,
                    "HAS_PARAM",
                    {"param_kind": pkind.value},
                )

    return OpenApiParseResult(
        spec_version=spec_version,
        is_graphql_sdl=False,
        batch=EkgIngestBatch(nodes=tuple(nodes.values()), edges=tuple(edges.values())),
    )


def parse_openapi_file(
    path: Path | str,
    *,
    trust: Trust = Trust.TRUSTED_LOCAL,
    default_host: str = "api.example.com",
    max_bytes: int = DEFAULT_MAX_SPEC_BYTES,
    max_ref_depth: int = DEFAULT_MAX_REF_DEPTH,
) -> OpenApiParseResult:
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise OpenApiError(f"spec file size {size} exceeds limit {max_bytes}")
    text = p.read_text(encoding="utf-8-sig")
    return parse_openapi_text(
        text,
        trust=trust,
        default_host=default_host,
        max_bytes=max_bytes,
        max_ref_depth=max_ref_depth,
        filename=p.name,
    )
