"""SourceAuditPack 灰盒桥接器：提取路由/鉴权/返回字段线索转 EKG 批处理（零 ledger 依赖）。"""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import Field

from jinni.contracts._base import ContractModel
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import Trust
from jinni.packs.source_audit.pack import SourceAuditPack
from jinni.packs.source_audit.safety import resolve_safe_path
from jinni.packs.webapi.har import ScopeConfig

_AUTH_KW_RE = re.compile(
    r"(?:auth|login|jwt|token|role|perm|admin|guard|current_user|session|security)",
    re.IGNORECASE,
)
_PY_ROUTE_METHOD_DEC_RE = re.compile(
    r"^(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)$"
)
_PY_ROUTE_GENERIC_DEC_RE = re.compile(r"^(?:app|router|bp|blueprint)\.route$")
_JS_ROUTE_LINE_RE = re.compile(
    r"""(?:app|router)\.(get|post|put|patch|delete)\(\s*["']([^"']+)["']([^)\r\n]*)"""
)
_PATH_PARAM_SEG_RE = re.compile(
    r"^\{([^}:]+)(?::[^}]*)?\}$|^<(?:[^:>]+:)?([^>]+)>$|^:([A-Za-z_][A-Za-z0-9_]*)$"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_GENERIC_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"id", "code", "status", "ok", "success", "msg", "message", "error", "err", "detail"}
)


class SourceRouteHint(ContractModel):
    """从静态源码中提取的单条端点与鉴权/敏感字段线索。"""

    method: str = Field(min_length=1)
    path_template: str = Field(min_length=1)
    id_param_name: str | None = None
    handler_name: str = Field(min_length=1)
    rel_path: str = Field(min_length=1)
    line: int = Field(ge=1)
    auth_decorators: tuple[str, ...] = ()
    missing_auth_hint: bool = False
    sensitive_field_pointers: tuple[str, ...] = ()


def _normalize_route_path(raw_path: str) -> tuple[str, str | None]:
    path = raw_path.strip()
    if not path.startswith("/"):
        path = "/" + path
    segments = [seg for seg in path.split("/") if seg != ""]
    norm_segs: list[str] = []
    first_param: str | None = None
    param_count = 0
    for seg in segments:
        if m := _PATH_PARAM_SEG_RE.match(seg):
            raw_name = m.group(1) or m.group(2) or m.group(3) or "id"
            param_count += 1
            if first_param is None:
                first_param = raw_name
            placeholder = "{id}" if param_count == 1 else f"{{id_{param_count}}}"
            norm_segs.append(placeholder)
        else:
            norm_segs.append(seg)
    return "/" + "/".join(norm_segs), first_param


def _extract_dict_pointers(
    node: ast.AST,
    *,
    prefix: str = "",
    depth: int = 0,
    out: list[str],
) -> None:
    if depth >= 3 or len(out) >= 16 or not isinstance(node, ast.Dict):
        return
    for key_node, val_node in zip(node.keys, node.values, strict=False):
        if not isinstance(key_node, ast.Constant) or not isinstance(key_node.value, str):
            continue
        raw_key = key_node.value.strip()
        if not raw_key:
            continue
        escaped = raw_key.replace("~", "~0").replace("/", "~1")
        ptr = f"{prefix}/{escaped}"
        if isinstance(val_node, ast.Dict):
            _extract_dict_pointers(val_node, prefix=ptr, depth=depth + 1, out=out)
        elif raw_key.lower() not in _GENERIC_ENVELOPE_KEYS and ptr not in out:
            out.append(ptr)
            if len(out) >= 16:
                return


def _extract_return_pointers(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    pointers: list[str] = []
    for sub in ast.walk(fn_node):
        if not isinstance(sub, ast.Return) or sub.value is None:
            continue
        val = sub.value
        if isinstance(val, ast.Dict):
            _extract_dict_pointers(val, out=pointers)
        elif isinstance(val, ast.Call):
            for arg in val.args:
                if isinstance(arg, ast.Dict):
                    _extract_dict_pointers(arg, out=pointers)
            for kw in val.keywords:
                if kw.arg in ("content", "data") and isinstance(kw.value, ast.Dict):
                    _extract_dict_pointers(kw.value, out=pointers)
    return tuple(sorted(pointers)[:16])


def _extract_py_auth_guards(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    guards: list[str] = []
    for dec in fn_node.decorator_list:
        dec_src = ast.unparse(dec)
        dec_name = dec_src.split("(", 1)[0].strip()
        if _PY_ROUTE_METHOD_DEC_RE.match(dec_name) or _PY_ROUTE_GENERIC_DEC_RE.match(dec_name):
            continue
        if _AUTH_KW_RE.search(dec_src) and dec_src not in guards:
            guards.append(dec_src)

    all_args = [*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs]
    defaults = [None] * (len(fn_node.args.args) - len(fn_node.args.defaults)) + list(
        fn_node.args.defaults
    )
    kw_defaults = list(fn_node.args.kw_defaults)
    for arg in all_args:
        if _AUTH_KW_RE.search(arg.arg) and arg.arg not in guards:
            guards.append(arg.arg)
    for d in [*defaults, *kw_defaults]:
        if d is None:
            continue
        d_src = ast.unparse(d)
        if _AUTH_KW_RE.search(d_src) and d_src not in guards:
            guards.append(d_src)
    return tuple(guards)


def _extract_py_route_decorator(dec: ast.expr) -> tuple[list[str], str] | None:
    if not isinstance(dec, ast.Call):
        return None
    target_src = ast.unparse(dec.func)
    methods: list[str] = []
    if m := _PY_ROUTE_METHOD_DEC_RE.match(target_src):
        methods = [m.group(1).upper()]
    elif _PY_ROUTE_GENERIC_DEC_RE.match(target_src):
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                parsed_methods = [
                    elt.value.strip().upper()
                    for elt in kw.value.elts
                    if isinstance(elt, ast.Constant)
                    and isinstance(elt.value, str)
                    and elt.value.strip()
                ]
                if parsed_methods:
                    methods = parsed_methods
    else:
        return None

    raw_path: str | None = None
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        raw_path = dec.args[0].value
    else:
        for kw in dec.keywords:
            if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(
                kw.value.value, str
            ):
                raw_path = kw.value.value
                break
    if not raw_path:
        return None
    return methods, raw_path


def _extract_python_hints(text: str, rel_path: str) -> list[SourceRouteHint]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []

    hints: list[SourceRouteHint] = []
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_nodes.append(node)
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_nodes.append(sub)

    for fn in fn_nodes:
        guards = _extract_py_auth_guards(fn)
        ptrs = _extract_return_pointers(fn)
        for dec in fn.decorator_list:
            extracted = _extract_py_route_decorator(dec)
            if extracted is None:
                continue
            methods, raw_path = extracted
            norm_path, id_name = _normalize_route_path(raw_path)
            for method in methods:
                hints.append(
                    SourceRouteHint(
                        method=method,
                        path_template=norm_path,
                        id_param_name=id_name,
                        handler_name=fn.name,
                        rel_path=rel_path,
                        line=dec.lineno,
                        auth_decorators=guards,
                        sensitive_field_pointers=ptrs,
                    )
                )
    return hints


def _extract_js_hints(text: str, rel_path: str) -> list[SourceRouteHint]:
    hints: list[SourceRouteHint] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _JS_ROUTE_LINE_RE.search(line)
        if not m:
            continue
        method = m.group(1).upper()
        norm_path, id_name = _normalize_route_path(m.group(2))
        rest = m.group(3)
        parts = [p.strip() for p in rest.split(",") if p.strip()]
        guards: list[str] = []
        handler = "anonymous"
        if parts:
            last_idents = _IDENT_RE.findall(parts[-1])
            if last_idents:
                handler = last_idents[0]
            for seg in parts[:-1]:
                for ident in _IDENT_RE.findall(seg):
                    if _AUTH_KW_RE.search(ident) and ident not in guards:
                        guards.append(ident)
        hints.append(
            SourceRouteHint(
                method=method,
                path_template=norm_path,
                id_param_name=id_name,
                handler_name=handler,
                rel_path=rel_path,
                line=lineno,
                auth_decorators=tuple(guards),
            )
        )
    return hints


def extract_source_route_hints(
    source_root: Path | str,
    *,
    pack: SourceAuditPack | None = None,
) -> tuple[SourceRouteHint, ...]:
    """扫描授权源码目录，提取路由模板、鉴权守卫与疑似敏感返回字段线索。"""
    audit = pack or SourceAuditPack(source_root)
    root_resolved = audit._require_root(source_root)
    l0 = audit.build_l0(root_resolved)

    collected: list[SourceRouteHint] = []
    for entry in l0.files:
        if entry.language not in ("python", "javascript", "typescript"):
            continue
        fpath = resolve_safe_path(root_resolved, entry.rel_path)
        text = fpath.read_bytes().decode("utf-8", errors="replace")
        if entry.language == "python":
            collected.extend(_extract_python_hints(text, entry.rel_path))
        else:
            collected.extend(_extract_js_hints(text, entry.rel_path))

    has_any_auth_guard = any(bool(h.auth_decorators) for h in collected)
    if not has_any_auth_guard:
        return tuple(collected)
    return tuple(
        h.model_copy(update={"missing_auth_hint": not bool(h.auth_decorators)})
        for h in collected
    )


def source_hints_to_ekg_batch(
    hints: Sequence[SourceRouteHint],
    *,
    host: str,
    scope: ScopeConfig | None = None,
) -> EkgIngestBatch:
    """将源码线索转换为严格 TRUSTED_LOCAL 的 EKG 增量批次，供动态验证复用。"""
    clean_host = host.strip().lower()
    if not clean_host:
        raise ValueError("host is required for source_hints_to_ekg_batch")
    if scope is not None:
        hostname = clean_host.rsplit(":", 1)[0] if ":" in clean_host else clean_host
        port: int | None = None
        if ":" in clean_host:
            try:
                port = int(clean_host.rsplit(":", 1)[1])
            except ValueError as exc:
                raise ValueError(f"invalid host port in {clean_host!r}") from exc
        if not scope.is_host_allowed(hostname, port):
            raise ValueError(f"host {clean_host!r} is outside task ScopeConfig")

    nodes: dict[tuple[str, str], EkgNodeSpec] = {}
    edges: dict[tuple[str, str, str, str, str], EkgEdgeSpec] = {}

    def add_node(ntype: Any, key: str, attrs: dict[str, Any]) -> None:
        nk = (str(ntype), key)
        if nk not in nodes:
            nodes[nk] = EkgNodeSpec(
                type=ntype,
                canonical_key=key,
                attrs=attrs,
                trust=Trust.TRUSTED_LOCAL,
            )

    def add_edge(st: Any, sk: str, dt: Any, dk: str, rel: Any) -> None:
        ek = (str(st), sk, str(dt), dk, str(rel))
        if ek not in edges:
            edges[ek] = EkgEdgeSpec(
                src_type=st,
                src_key=sk,
                dst_type=dt,
                dst_key=dk,
                rel=rel,
            )

    add_node("ScopeAsset", clean_host, {"host": clean_host})
    for h in hints:
        art_key = f"source:{h.rel_path}"
        add_node("Artifact", art_key, {"rel_path": h.rel_path})
        ep_key = f"{h.method.upper()} {clean_host} {h.path_template}"
        ep_attrs: dict[str, Any] = {
            "method": h.method.upper(),
            "host": clean_host,
            "path_template": h.path_template,
            "protocol": "REST",
            "response_field_pointers": list(h.sensitive_field_pointers),
            "source_hints": {
                "rel_path": h.rel_path,
                "line": h.line,
                "handler": h.handler_name,
                "auth_decorators": list(h.auth_decorators),
                "missing_auth_hint": h.missing_auth_hint,
            },
        }
        add_node("Endpoint", ep_key, ep_attrs)
        add_edge("Endpoint", ep_key, "ScopeAsset", clean_host, "BELONGS_TO")
        add_edge("Endpoint", ep_key, "Artifact", art_key, "DEFINED_IN")
        if h.id_param_name:
            param_key = f"{ep_key}::path:{h.id_param_name}"
            add_node(
                "Parameter",
                param_key,
                {
                    "where": "path",
                    "name": h.id_param_name,
                    "param_kind": "object_id",
                    "sources": ["SOURCE_AUDIT"],
                },
            )
            add_edge("Endpoint", ep_key, "Parameter", param_key, "HAS_PARAM")

    return EkgIngestBatch(nodes=tuple(nodes.values()), edges=tuple(edges.values()))
