"""域内只读轻量资产发现与目标 URL 规范化（Slice 1，严禁 import jinni.ledger）。"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Sequence
from urllib.parse import unquote, urljoin, urlsplit

from jinni.contracts.ekg import EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import Trust
from jinni.packs.webapi.har import ScopeConfig

DEFAULT_RECON_PATHS: tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
)
DEFAULT_MANIFEST_PATHS: tuple[str, ...] = (
    "/asset-manifest.json",
    "/manifest.json",
)

_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"\s>]+)"|'([^'\s>]+)'|([^\s>"']+))""",
    re.IGNORECASE,
)
_LINK_TAG_RE = re.compile(r"<link\b([^>]*)>", re.IGNORECASE)
_ATTR_REL_RE = re.compile(
    r"""\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))""",
    re.IGNORECASE,
)
_ATTR_AS_RE = re.compile(
    r"""\bas\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))""",
    re.IGNORECASE,
)
_ATTR_HREF_RE = re.compile(
    r"""\bhref\s*=\s*(?:"([^"\s>]+)"|'([^'\s>]+)'|([^\s>"']+))""",
    re.IGNORECASE,
)
_JS_FILE_EXT_RE = re.compile(r"\.(?:js|mjs)$", re.IGNORECASE)
_JS_CHUNK_STR_RE = re.compile(
    r"""(["'`])([^\s"'`\\$]{2,200}?\.(?:js|mjs)(?:\?[^\s"'`\\$]{0,100})?)\1""",
    re.IGNORECASE,
)
_LINK_HREF_RE = re.compile(
    r"""<(?:a|form)\b[^>]*\b(?:href|action)\s*=\s*(?:"([^"\s>]+)"|'([^'\s>]+)'|([^\s>"']+))""",
    re.IGNORECASE,
)
_ROBOTS_LINE_RE = re.compile(r"^\s*(?:Allow|Disallow)\s*:\s*(\S+)", re.IGNORECASE)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|mp4|pdf|js|mjs|cjs)$",
    re.IGNORECASE,
)
_HTML_LINK_STATIC_RE = re.compile(
    r"\.(?:css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|mp4|pdf)$",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_PREFIXED_SEG_RE = re.compile(r"^[a-z]{2,8}_(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{3,40}$")


def normalize_target_url(raw: str) -> tuple[str, str, int | None]:
    """将用户输入的目标 URL 或 Host:Port 规范化为 `(scheme, host_with_port, explicit_port)`。"""
    text = str(raw or "").strip()
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("目标地址不能为空且不能包含空白字符")

    if "://" in text:
        parsed = urlsplit(text)
    else:
        if text.startswith("/"):
            raise ValueError("目标地址缺少主机名")
        probe = urlsplit(f"http://{text}")
        if not probe.hostname:
            raise ValueError("目标地址缺少合法主机名")
        h_low = probe.hostname.lower()
        inferred = "http" if h_low in ("127.0.0.1", "::1", "localhost") else "https"
        parsed = urlsplit(f"{inferred}://{text}")

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("仅支持 http 或 https 目标协议")
    if parsed.username or parsed.password:
        raise ValueError("目标地址禁止包含明文凭据")
    if not parsed.hostname:
        raise ValueError("目标地址缺少合法主机名")

    hostname = parsed.hostname.lower()
    if any(ch.isspace() for ch in hostname):
        raise ValueError("主机名不能包含空白字符")
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and (
        ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast
    ):
        raise ValueError("目标地址不得指向链路本地、元数据或保留地址")
    port = parsed.port
    fmt_host = f"[{hostname}]" if ":" in hostname else hostname
    host_with_port = f"{fmt_host}:{port}" if port is not None else fmt_host
    return scheme, host_with_port, port


def _resolve_in_scope_path(
    candidate: str,
    *,
    origin: str,
    scope: ScopeConfig,
) -> str | None:
    raw = str(candidate or "").strip()
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
        return None
    try:
        resolved = urlsplit(urljoin(origin.rstrip("/") + "/", raw))
    except ValueError:
        return None
    if resolved.scheme not in ("http", "https") or not resolved.hostname:
        return None
    if resolved.username or resolved.password:
        return None
    port = resolved.port or (443 if resolved.scheme == "https" else 80)
    if not scope.is_host_allowed(resolved.hostname.lower(), port):
        return None
    path = unquote(resolved.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    segments = path.split("/")
    if ".." in segments or "//" in path or any(ch.isspace() for ch in path):
        return None
    if not re.fullmatch(r"/[A-Za-z0-9_/{},.~-]*", path):
        return None
    return path[:256]


def extract_from_html(
    html: str,
    *,
    origin: str,
    scope: ScopeConfig,
    max_scripts: int = 8,
) -> tuple[list[str], list[str]]:
    """从 HTML 提取同 Scope `<script src>` / `modulepreload` 与 `<a>/<form>` 路径。"""
    cap_scripts = max(1, min(20, int(max_scripts)))
    scripts: list[str] = []
    seen_scripts: set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(html):
        val = next((g for g in m.groups() if g), "")
        path = _resolve_in_scope_path(val, origin=origin, scope=scope)
        if path and path not in seen_scripts:
            seen_scripts.add(path)
            scripts.append(path)
            if len(scripts) >= cap_scripts:
                break

    if len(scripts) < cap_scripts:
        for lm in _LINK_TAG_RE.finditer(html):
            attrs = lm.group(1)
            rel_m = _ATTR_REL_RE.search(attrs)
            href_m = _ATTR_HREF_RE.search(attrs)
            if not rel_m or not href_m:
                continue
            rel_tokens = {tok.lower() for tok in next((g for g in rel_m.groups() if g), "").split()}
            as_m = _ATTR_AS_RE.search(attrs)
            as_val = next((g for g in as_m.groups() if g), "").strip().lower() if as_m else ""
            is_modulepreload = "modulepreload" in rel_tokens
            is_script_preload = "preload" in rel_tokens and as_val == "script"
            if not (is_modulepreload or is_script_preload):
                continue
            href_val = next((g for g in href_m.groups() if g), "")
            path = _resolve_in_scope_path(href_val, origin=origin, scope=scope)
            if path and _JS_FILE_EXT_RE.search(path) and path not in seen_scripts:
                seen_scripts.add(path)
                scripts.append(path)
                if len(scripts) >= cap_scripts:
                    break

    links: list[str] = []
    seen_links: set[str] = set()
    for m in _LINK_HREF_RE.finditer(html):
        val = next((g for g in m.groups() if g), "")
        path = _resolve_in_scope_path(val, origin=origin, scope=scope)
        if not path or _HTML_LINK_STATIC_RE.search(path):
            continue
        if path not in seen_links:
            seen_links.add(path)
            links.append(path)
            if len(links) >= 40:
                break
    return scripts, links


def extract_manifest_js_paths(
    manifest_text: str,
    *,
    origin: str,
    scope: ScopeConfig,
    max_scripts: int = 12,
) -> list[str]:
    """从 CRA `asset-manifest.json` 或 Vite `manifest.json` 提取同 Scope JS 脚本路径。"""
    cap = max(1, min(32, int(max_scripts)))
    try:
        loaded: object = json.loads(manifest_text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    if not isinstance(loaded, (dict, list)):
        return []

    raw_candidates: list[str] = []
    if isinstance(loaded, dict):
        files_map = loaded.get("files")
        if isinstance(files_map, dict):
            for val in files_map.values():
                if isinstance(val, str):
                    raw_candidates.append(val)
        entrypoints = loaded.get("entrypoints")
        if isinstance(entrypoints, list):
            for item in entrypoints:
                if isinstance(item, str):
                    raw_candidates.append(item)
        for entry in loaded.values():
            if isinstance(entry, str):
                raw_candidates.append(entry)
            elif isinstance(entry, dict):
                file_val = entry.get("file")
                if isinstance(file_val, str):
                    raw_candidates.append(file_val)
                for ref_key in ("imports", "dynamicImports"):
                    refs = entry.get(ref_key)
                    if isinstance(refs, list):
                        for ref in refs:
                            if not isinstance(ref, str):
                                continue
                            target = loaded.get(ref)
                            if isinstance(target, dict) and isinstance(target.get("file"), str):
                                raw_candidates.append(str(target["file"]))
                            elif "/" in ref:
                                raw_candidates.append(ref)
    else:
        for item in loaded:
            if isinstance(item, str):
                raw_candidates.append(item)

    paths: list[str] = []
    seen: set[str] = set()
    for cand in raw_candidates:
        resolved = _resolve_in_scope_path(cand, origin=origin, scope=scope)
        if not resolved or not _JS_FILE_EXT_RE.search(resolved):
            continue
        if "node_modules" in resolved.lower():
            continue
        if resolved not in seen:
            seen.add(resolved)
            paths.append(resolved)
            if len(paths) >= cap:
                break
    return paths


def extract_js_chunk_refs(
    js_text: str,
    *,
    origin: str,
    scope: ScopeConfig,
    base_script_path: str = "/",
    max_chunks: int = 12,
) -> list[str]:
    """静态提取 JS Bundle 中引用的异步 Webpack/Vite Chunk 路径（不执行任何脚本）。"""
    cap = max(1, min(32, int(max_chunks)))
    base_norm = _resolve_in_scope_path(base_script_path, origin=origin, scope=scope)
    base_url = (
        f"{origin.rstrip('/')}{base_norm}"
        if base_norm
        else f"{origin.rstrip('/')}/"
    )

    chunks: list[str] = []
    seen: set[str] = set()
    for m in _JS_CHUNK_STR_RE.finditer(js_text):
        raw = m.group(2).strip()
        if not raw or "node_modules" in raw.lower():
            continue
        if raw.startswith(("./", "../")):
            candidate = urljoin(base_url, raw)
        elif "/" in raw:
            candidate = raw
        else:
            stem = raw.rsplit(".", 1)[0]
            if len(stem) < 5:
                continue
            candidate = urljoin(base_url, raw)
        resolved = _resolve_in_scope_path(candidate, origin=origin, scope=scope)
        if not resolved or not _JS_FILE_EXT_RE.search(resolved):
            continue
        if "node_modules" in resolved.lower():
            continue
        if base_norm and resolved == base_norm:
            continue
        if resolved not in seen:
            seen.add(resolved)
            chunks.append(resolved)
            if len(chunks) >= cap:
                break
    return chunks


def extract_paths_from_robots(text: str) -> list[str]:
    """从 robots.txt 提取 Allow / Disallow 路由线索。"""
    paths: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines()[:400]:
        no_comment = raw_line.split("#", 1)[0]
        m = _ROBOTS_LINE_RE.match(no_comment)
        if not m:
            continue
        cand = m.group(1).split("*", 1)[0].rstrip("$").strip()
        if not cand.startswith("/") or ".." in cand.split("/") or "//" in cand:
            continue
        if not re.fullmatch(r"/[A-Za-z0-9_/{},.~-]*", cand):
            continue
        if cand not in seen:
            seen.add(cand)
            paths.append(cand[:256])
            if len(paths) >= 40:
                break
    return paths


def extract_paths_from_sitemap(text: str, *, scope: ScopeConfig) -> list[str]:
    """从 sitemap.xml 提取同 Scope `<loc>` 路径列表。"""
    paths: list[str] = []
    seen: set[str] = set()
    for m in _SITEMAP_LOC_RE.finditer(text):
        loc = m.group(1).strip()
        try:
            u = urlsplit(loc)
        except ValueError:
            continue
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            continue
        port = u.port or (443 if u.scheme == "https" else 80)
        if not scope.is_host_allowed(u.hostname.lower(), port):
            continue
        path = unquote(u.path or "/")
        if not path.startswith("/") or ".." in path.split("/") or "//" in path:
            continue
        if _STATIC_EXT_RE.search(path) or not re.fullmatch(r"/[A-Za-z0-9_/{},.~-]*", path):
            continue
        if path not in seen:
            seen.add(path)
            paths.append(path[:256])
            if len(paths) >= 40:
                break
    return paths


def _normalize_discovered_path(path: str) -> str | None:
    clean = str(path or "").strip()
    if not clean.startswith("/") or ".." in clean.split("/") or "//" in clean:
        return None
    if _STATIC_EXT_RE.search(clean) or not re.fullmatch(r"/[A-Za-z0-9_/{},.~-]*", clean):
        return None
    segs = clean.split("/")
    for i in range(1, len(segs)):
        seg = segs[i]
        if seg and (seg.isdigit() or _UUID_RE.fullmatch(seg) or _PREFIXED_SEG_RE.fullmatch(seg)):
            segs[i] = "{id}"
    return "/".join(segs)[:256]


def paths_to_ekg_batch(
    paths: Sequence[str],
    *,
    host: str,
    scope: ScopeConfig,
) -> EkgIngestBatch:
    """将自动侦察到的合法域内 GET 路径批量转换为 EKG Endpoint 节点。"""
    scheme, norm_host, explicit_port = normalize_target_url(host)
    hostname = norm_host.rsplit(":", 1)[0].strip("[]")
    port = explicit_port or (443 if scheme == "https" else 80)
    if not scope.is_host_allowed(hostname, port):
        raise ValueError(f"host out of authorized scope: {norm_host}")

    nodes: list[EkgNodeSpec] = []
    seen_keys: set[str] = set()
    for raw_path in paths:
        norm_path = _normalize_discovered_path(raw_path)
        if not norm_path:
            continue
        key = f"GET {norm_host} {norm_path}"
        if key in seen_keys:
            continue
        seen_keys.add(key)
        nodes.append(
            EkgNodeSpec(
                type="Endpoint",
                canonical_key=key,
                trust=Trust.UNTRUSTED_EXTERNAL,
                attrs={
                    "method": "GET",
                    "host": norm_host,
                    "path_template": norm_path,
                    "protocol": "REST",
                    "sources": ["AUTO_RECON"],
                },
            )
        )
    return EkgIngestBatch(nodes=tuple(nodes), edges=())
