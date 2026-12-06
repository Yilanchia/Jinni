"""Bounded, offline JavaScript route discovery. Never evaluates JavaScript."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import Trust
from jinni.packs.webapi.har import ObservedExchange, ScopeConfig
from jinni.packs.webapi.sanitize import DEFAULT_PARAM_RE, sanitize_entry

MAX_BYTES = 8 * 1024 * 1024
_LITERAL = re.compile(r"([\"'`])([^\"'`\n]{1,4096})\1")
_STATIC = re.compile(
    r"\.(?:js|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|html?|webp|mp4|pdf)(?:/|$)", re.I
)
_PARAM = re.compile(r"\$\{([A-Za-z_$][\w.$]*)\}|\{([\w]+)\}|:([A-Za-z_]\w*)")


def parse_js_text(
    text: str, *, origin: str, scope: ScopeConfig, max_bytes: int = MAX_BYTES
) -> EkgIngestBatch:
    """Extract literals and simple templates; dynamic expressions are never executed.

    Unknown method literals are discovery hints using GET, not execution permission.
    Query values and source text never leave this function.
    """
    if max_bytes < 1 or len(text.encode("utf-8")) > max_bytes:
        raise ValueError("JavaScript exceeds size limit")
    base = urlsplit(origin)
    if (
        base.scheme not in ("http", "https")
        or not base.hostname
        or base.username
        or base.password
        or base.path not in ("", "/")
        or base.query
        or base.fragment
        or not scope.allowed_hosts
        or not scope.is_host_allowed(
            base.hostname, base.port or (443 if base.scheme == "https" else 80)
        )
    ):
        raise ValueError("origin must be an authorized HTTP origin")
    clean, _ = sanitize_entry(
        {
            "response": {
                "content": {"mimeType": "application/javascript", "text": text.replace("`", "'")}
            }
        }
    )
    if clean is None:
        raise ValueError("JavaScript sanitization failed")
    text = clean["response"]["content"]["text"].replace(r"\/", "/")
    nodes: dict[str, EkgNodeSpec] = {}
    edges: list[EkgEdgeSpec] = []
    for match in _LITERAL.finditer(text):
        value = match[2]
        if not value.startswith(("/", "https://", "http://")) or value.startswith("//"):
            continue
        params = [next(g for g in m.groups() if g) for m in _PARAM.finditer(value)]
        value = _PARAM.sub("{id}", value)
        try:
            url = urlsplit(value)
            if url.netloc and (
                url.scheme != base.scheme
                or url.hostname != base.hostname
                or url.port != base.port
                or url.username
                or url.password
            ):
                continue
        except ValueError:
            continue
        path = unquote(url.path)
        segments = path.split("/")
        for i in range(1, len(segments)):
            if DEFAULT_PARAM_RE.search(segments[i - 1]):
                segments[i] = "{id}"
        path = "/".join(segments)
        if (
            _STATIC.search(path)
            or ".." in path.split("/")
            or "//" in path
            or not re.fullmatch(r"/[A-Za-z0-9_/{},.~-]*", path)
        ):
            continue
        context = text[max(0, match.start() - 80) : match.start()]
        call = re.search(
            r"(?:fetch|axios(?:\.(get|post|put|patch|delete|head|options))?)\s*\(\s*$", context
        )
        xhr = re.search(
            r"\.open\(\s*[\"\'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"\']\s*,\s*$",
            context,
            re.I,
        )
        if (
            not call
            and not xhr
            and not re.match(r"^/(?:api(?:/|$)|admin(?:/|$)|graphql(?:/|$))", path)
        ):
            continue
        method = (call[1] if call and call[1] else xhr[1] if xhr else "GET").upper()
        # fetch(url, {method: ...}) and axios({url: ...}) remain static hints.
        tail = text[match.end() : match.end() + 256]
        if call and not call[1]:
            explicit = re.match(
                r"\s*,\s*\{\s*method\s*:\s*[\"\'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"\']",
                tail,
                re.I,
            )
            if explicit:
                method = explicit[1].upper()
        path = re.sub(r"(?<=/)\d+(?=/|$)", "{id}", path)
        key = f"{method} {base.hostname} {path}"
        if key not in nodes:
            nodes[key] = EkgNodeSpec(
                type="Endpoint",
                canonical_key=key,
                attrs={
                    "method": method,
                    "host": base.hostname,
                    "path_template": path,
                    "protocol": "REST",
                    "sources": ["JS_BUNDLE"],
                },
                trust=Trust.UNTRUSTED_EXTERNAL,
            )
        for where, name in [("path", n) for n in params] + [
            ("query", n) for n, _ in parse_qsl(url.query)
        ]:
            if not re.fullmatch(r"[A-Za-z_$][\w.$]{0,127}", name):
                continue
            pk = f"{key}#{where}:{name}"
            if pk in nodes:
                continue
            kind = "OBJECT_ID" if where == "path" or name.lower().endswith("id") else "FREE"
            nodes[pk] = EkgNodeSpec(
                type="Parameter",
                canonical_key=pk,
                attrs={"name": name, "where": where, "param_kind": kind, "sources": ["JS_BUNDLE"]},
                trust=Trust.UNTRUSTED_EXTERNAL,
            )
            edges.append(
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key=key,
                    dst_type="Parameter",
                    dst_key=pk,
                    rel="HAS_PARAM",
                    attrs={"param_kind": kind},
                )
            )
    return EkgIngestBatch(nodes=tuple(nodes[k] for k in sorted(nodes)), edges=tuple(edges))


def parse_js_file(
    path: Path | str, *, origin: str, scope: ScopeConfig, max_bytes: int = MAX_BYTES
) -> EkgIngestBatch:
    with Path(path).open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("JavaScript exceeds size limit")
    return parse_js_text(raw.decode("utf-8-sig"), origin=origin, scope=scope, max_bytes=max_bytes)


def extract_har_javascript(
    exchanges: tuple[ObservedExchange, ...], *, scope: ScopeConfig
) -> EkgIngestBatch:
    nodes = {}
    edges = {}
    for exchange in exchanges:
        if exchange.response_mime_type.split(";")[0].strip().lower() != "application/javascript":
            continue
        url = urlsplit(exchange.url)
        batch = parse_js_text(
            exchange.response_body, origin=f"{url.scheme}://{url.netloc}", scope=scope
        )
        nodes.update({(n.type, n.canonical_key): n for n in batch.nodes})
        edges.update({(e.src_key, e.dst_key, e.rel): e for e in batch.edges})
    return EkgIngestBatch(nodes=tuple(nodes.values()), edges=tuple(edges.values()))
