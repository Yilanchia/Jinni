"""确定性凭据脱敏器（M1-09）。

规则：
- 敏感头（Authorization/Cookie/Set-Cookie/X-Api-Key/X-CSRF-Token 等）→ «REDACTED:<type>:<hash6>»
- Query/Body 参数名匹配敏感正则 → 同格式脱敏
- JSON body 递归键匹配 + 字符串正则兜底（JWT/Bearer/AWS Key）
- 保留 CSRF 参数存在性元数据（值被脱敏）
- 二进制/非 UTF-8 内容记录大小与类型而不解析
- 幂等：二次脱敏结果完全不变
- 异常安全：单条脱敏抛出任何异常则整条丢弃并计数，绝不原样输出
"""

from __future__ import annotations

import base64
import binascii
import copy
import gzip
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from jinni.contracts._base import ContractModel

DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MiB
_URL_VALUE_HEADERS: frozenset[str] = frozenset({"location", "content-location", "referer"})
_JSON_KV_TEXT_RE = re.compile(
    r"""(["'])([A-Za-z0-9_.-]{2,64})\1\s*:\s*(["'])((?:\\.|(?!\3).)*)\3"""
)
_INLINE_KV_TEXT_RE = re.compile(
    r"""\b([A-Za-z0-9_.-]{2,64})=([^\s&;,"'<>«»]+)"""
)


def safe_gzip_decompress(
    raw: bytes, *, max_bytes: int = DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES
) -> bytes:
    """限流解压 gzip 载荷，防止 Gzip Bomb 内存耗尽。"""
    chunks: list[bytes] = []
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        while True:
            chunk = gz.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"gzip decompressed size exceeds limit ({max_bytes} bytes)")
            chunks.append(chunk)
    return b"".join(chunks)

REDACTED_RE = re.compile(r"«REDACTED:[a-z0-9_]+:[0-9a-f]{6}»")
_EXACT_REDACTED_RE = re.compile(r"^«REDACTED:[a-z0-9_]+:[0-9a-f]{6}»$")

# 正则兜底：Bearer / JWT / AWS Access Key
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b")

DEFAULT_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "xsrf-token",
        "x-access-token",
        "x-session-token",
        "x-secret",
        "api-key",
    }
)

DEFAULT_CSRF_HEADERS: frozenset[str] = frozenset(
    {"x-csrf-token", "x-xsrf-token", "csrf-token", "xsrf-token"}
)

DEFAULT_PARAM_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|session|sig|auth|credential|jwt|csrf|xsrf)",
    re.IGNORECASE,
)
DEFAULT_CSRF_PARAM_RE = re.compile(r"(csrf|xsrf|_token$|anti_csrf)", re.IGNORECASE)

_BINARY_MIME_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MIME_EXACT = frozenset(
    {"application/octet-stream", "application/pdf", "application/zip", "application/gzip"}
)


def hash6(value: str) -> str:
    """不可逆 6 位十六进制关联摘要。"""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:6]


def make_redacted(kind: str, value: str) -> str:
    if _EXACT_REDACTED_RE.match(value):
        return value
    clean_kind = re.sub(r"[^a-z0-9_]", "_", kind.lower()).strip("_") or "secret"
    return f"«REDACTED:{clean_kind}:{hash6(value)}»"


@dataclass(frozen=True)
class SanitizeConfig:
    sensitive_headers: frozenset[str] = DEFAULT_SENSITIVE_HEADERS
    csrf_headers: frozenset[str] = DEFAULT_CSRF_HEADERS
    param_pattern: re.Pattern[str] = DEFAULT_PARAM_RE
    csrf_param_pattern: re.Pattern[str] = DEFAULT_CSRF_PARAM_RE


class SanitizeReport(ContractModel):
    hits_by_rule: dict[str, int] = {}
    total_redactions: int = 0
    csrf_present: bool = False
    csrf_locations: tuple[str, ...] = ()
    dropped_entries: int = 0
    binary_bodies: tuple[dict[str, Any], ...] = ()


@dataclass
class _Collector:
    hits: dict[str, int] = field(default_factory=dict)
    csrf_locs: list[str] = field(default_factory=list)
    binary_bodies: list[dict[str, Any]] = field(default_factory=list)

    def hit(self, rule: str, count: int = 1) -> None:
        if count > 0:
            self.hits[rule] = self.hits.get(rule, 0) + count

    def add_csrf(self, location: str) -> None:
        if location not in self.csrf_locs:
            self.csrf_locs.append(location)

    def add_binary(self, part: str, mime_type: str, size_bytes: int) -> None:
        self.binary_bodies.append({"part": part, "mime_type": mime_type, "size_bytes": size_bytes})

    def to_report(self, *, dropped: int = 0) -> SanitizeReport:
        return SanitizeReport(
            hits_by_rule=dict(self.hits),
            total_redactions=sum(self.hits.values()),
            csrf_present=bool(self.csrf_locs),
            csrf_locations=tuple(self.csrf_locs),
            dropped_entries=dropped,
            binary_bodies=tuple(self.binary_bodies),
        )


def _redact_inline_patterns(text: str, col: _Collector) -> str:
    """对自由文本做 Bearer / JWT / AWS Key 兜底脱敏，跳过已脱敏占位符。"""
    if not text or _EXACT_REDACTED_RE.match(text):
        return text

    # 先保护已有的 «REDACTED:...» 占位符，避免二次哈希
    placeholders: list[str] = []

    def _save(m: re.Match[str]) -> str:
        idx = len(placeholders)
        placeholders.append(m.group(0))
        return f"\x00R{idx}\x00"

    masked = REDACTED_RE.sub(_save, text)

    def _sub_bearer(m: re.Match[str]) -> str:
        col.hit("regex_bearer")
        return f"{m.group(1)}{make_redacted('bearer', m.group(2))}"

    def _sub_jwt(m: re.Match[str]) -> str:
        col.hit("regex_jwt")
        return make_redacted("jwt", m.group(0))

    def _sub_aws(m: re.Match[str]) -> str:
        col.hit("regex_aws_key")
        return make_redacted("aws_key", m.group(1))

    masked = _BEARER_RE.sub(_sub_bearer, masked)
    masked = _JWT_RE.sub(_sub_jwt, masked)
    masked = _AWS_KEY_RE.sub(_sub_aws, masked)

    if placeholders:
        for idx, ph in enumerate(placeholders):
            masked = masked.replace(f"\x00R{idx}\x00", ph)
    return masked


def _redact_value(kind: str, val: Any, rule: str, col: _Collector) -> str:
    s = "" if val is None else str(val)
    if _EXACT_REDACTED_RE.match(s):
        return s
    col.hit(rule)
    return make_redacted(kind, s)


def _header_kind(name_lower: str, cfg: SanitizeConfig) -> str:
    if name_lower in cfg.csrf_headers:
        return "csrf"
    if "cookie" in name_lower:
        return "cookie"
    if "authorization" in name_lower:
        return "auth"
    return "header"


def _sanitize_headers(
    headers: Any, cfg: SanitizeConfig, col: _Collector, prefix: str
) -> list[dict[str, str]]:
    if not isinstance(headers, list):
        return []
    out: list[dict[str, str]] = []
    for item in headers:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", ""))
        val = str(item.get("value", ""))
        low = name.strip().lower()
        if low in cfg.csrf_headers:
            col.add_csrf(f"{prefix}:{name}")
        if low in cfg.sensitive_headers:
            kind = _header_kind(low, cfg)
            new_val = _redact_value(kind, val, f"header:{low}", col)
        elif low in _URL_VALUE_HEADERS:
            new_val = _redact_inline_patterns(_sanitize_url(val, cfg, col), col)
        else:
            new_val = _redact_inline_patterns(val, col)
        out.append({"name": name, "value": new_val})
    return out


def _sanitize_cookies(cookies: Any, col: _Collector) -> list[dict[str, Any]]:
    if not isinstance(cookies, list):
        return []
    out: list[dict[str, Any]] = []
    for item in cookies:
        if not isinstance(item, dict):
            continue
        copy_item = dict(item)
        name = str(copy_item.get("name", ""))
        val = str(copy_item.get("value", ""))
        if "csrf" in name.lower() or "xsrf" in name.lower():
            col.add_csrf(f"cookie:{name}")
            copy_item["value"] = _redact_value("csrf", val, "cookie", col)
        else:
            copy_item["value"] = _redact_value("cookie", val, "cookie", col)
        out.append(copy_item)
    return out


def _sanitize_kv_list(
    items: Any, cfg: SanitizeConfig, col: _Collector, loc_prefix: str
) -> list[dict[str, str]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", ""))
        val = str(item.get("value", ""))
        is_csrf = bool(cfg.csrf_param_pattern.search(name))
        if is_csrf:
            col.add_csrf(f"{loc_prefix}:{name}")
            new_val = _redact_value("csrf", val, f"{loc_prefix}_param", col)
        elif cfg.param_pattern.search(name):
            new_val = _redact_value("param", val, f"{loc_prefix}_param", col)
        else:
            new_val = _redact_inline_patterns(val, col)
        out.append({"name": name, "value": new_val})
    return out


def _sanitize_url(url: str, cfg: SanitizeConfig, col: _Collector) -> str:
    if not url:
        return url
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            red_pwd = _redact_value("password", pwd, "url_userinfo", col)
            netloc = f"{user}:{red_pwd}@{host}"
        else:
            red_user = _redact_value("auth", userinfo, "url_userinfo", col)
            netloc = f"{red_user}@{host}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if cfg.csrf_param_pattern.search(k):
                col.add_csrf(f"query:{k}")
                new_pairs.append((k, _redact_value("csrf", v, "url_query", col)))
            elif cfg.param_pattern.search(k):
                new_pairs.append((k, _redact_value("param", v, "url_query", col)))
            else:
                new_pairs.append((k, _redact_inline_patterns(v, col)))
        query = urlencode(new_pairs)

    fragment = parts.fragment
    if fragment:
        fragment = _sanitize_fragment(fragment, cfg, col)

    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def _sanitize_fragment(fragment: str, cfg: SanitizeConfig, col: _Collector) -> str:
    """脱敏 URL #fragment（覆盖 OAuth2 Implicit/Hybrid Flow 与 SPA 路由参数）。"""
    if "?" in fragment:
        prefix, frag_q = fragment.split("?", 1)
        clean_prefix = _sanitize_fragment(prefix, cfg, col)
        pairs = parse_qsl(frag_q, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if cfg.csrf_param_pattern.search(k):
                col.add_csrf(f"fragment:{k}")
                new_pairs.append((k, _redact_value("csrf", v, "url_fragment", col)))
            elif cfg.param_pattern.search(k):
                new_pairs.append((k, _redact_value("param", v, "url_fragment", col)))
            else:
                new_pairs.append((k, _redact_inline_patterns(v, col)))
        return f"{clean_prefix}?{urlencode(new_pairs)}"
    if "=" in fragment:
        pairs = parse_qsl(fragment, keep_blank_values=True)
        if pairs:
            new_pairs = []
            for k, v in pairs:
                if cfg.csrf_param_pattern.search(k):
                    col.add_csrf(f"fragment:{k}")
                    new_pairs.append((k, _redact_value("csrf", v, "url_fragment", col)))
                elif cfg.param_pattern.search(k):
                    new_pairs.append((k, _redact_value("param", v, "url_fragment", col)))
                else:
                    new_pairs.append((k, _redact_inline_patterns(v, col)))
            return urlencode(new_pairs)
    return _redact_inline_patterns(fragment, col)


def _sanitize_json_obj(
    obj: Any,
    cfg: SanitizeConfig,
    col: _Collector,
    *,
    inherited_kind: str | None = None,
) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            is_csrf = bool(cfg.csrf_param_pattern.search(key_str))
            if is_csrf:
                col.add_csrf(f"body:{key_str}")
            if is_csrf:
                eff_kind: str | None = "csrf"
            elif cfg.param_pattern.search(key_str):
                eff_kind = "json_field"
            else:
                eff_kind = inherited_kind

            if eff_kind is not None:
                if isinstance(v, (dict, list)):
                    out[k] = _sanitize_json_obj(v, cfg, col, inherited_kind=eff_kind)
                elif v is None or isinstance(v, bool):
                    out[k] = v
                else:
                    out[k] = _redact_value(eff_kind, v, "json_key", col)
            else:
                out[k] = _sanitize_json_obj(v, cfg, col, inherited_kind=None)
        return out
    if isinstance(obj, list):
        return [_sanitize_json_obj(item, cfg, col, inherited_kind=inherited_kind) for item in obj]
    if inherited_kind is not None:
        if obj is None or isinstance(obj, bool):
            return obj
        return _redact_value(inherited_kind, obj, "json_key", col)
    if isinstance(obj, str):
        return _redact_inline_patterns(obj, col)
    return obj


def _redact_sensitive_kv_text(text: str, cfg: SanitizeConfig, col: _Collector) -> str:
    """对截断 JSON / 自由文本中的敏感键值对做正则兜底脱敏。"""
    if not text or _EXACT_REDACTED_RE.match(text):
        return text

    def _sub_json_kv(m: re.Match[str]) -> str:
        q1, key, q2, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if _EXACT_REDACTED_RE.match(val):
            return m.group(0)
        if cfg.csrf_param_pattern.search(key):
            col.add_csrf(f"body:{key}")
            red = _redact_value("csrf", val, "text_kv", col)
            return f"{q1}{key}{q1}: {q2}{red}{q2}"
        if cfg.param_pattern.search(key):
            red = _redact_value("json_field", val, "text_kv", col)
            return f"{q1}{key}{q1}: {q2}{red}{q2}"
        return m.group(0)

    def _sub_inline_kv(m: re.Match[str]) -> str:
        key, val = m.group(1), m.group(2)
        if _EXACT_REDACTED_RE.match(val):
            return m.group(0)
        if cfg.csrf_param_pattern.search(key):
            col.add_csrf(f"body:{key}")
            return f"{key}={_redact_value('csrf', val, 'text_kv', col)}"
        if cfg.param_pattern.search(key):
            return f"{key}={_redact_value('param', val, 'text_kv', col)}"
        return m.group(0)

    out = _JSON_KV_TEXT_RE.sub(_sub_json_kv, text)
    out = _INLINE_KV_TEXT_RE.sub(_sub_inline_kv, out)
    return _redact_inline_patterns(out, col)


def _is_binary_mime(mime: str) -> bool:
    low = mime.split(";", 1)[0].strip().lower()
    return low.startswith(_BINARY_MIME_PREFIXES) or low in _BINARY_MIME_EXACT


def _sanitize_body_text(
    text: str, mime_type: str, cfg: SanitizeConfig, col: _Collector, part: str
) -> str:
    if not text:
        return text
    low_mime = mime_type.split(";", 1)[0].strip().lower()
    stripped = text.lstrip()
    looks_json = "json" in low_mime or stripped.startswith(("{", "["))
    if looks_json:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            # 尝试按 NDJSON 逐行解析；失败行走敏感键文本兜底
            if "\n" in text:
                san_lines: list[str] = []
                for line in text.splitlines():
                    if not line.strip():
                        san_lines.append(line)
                        continue
                    try:
                        line_obj = json.loads(line)
                    except json.JSONDecodeError:
                        san_lines.append(_redact_sensitive_kv_text(line, cfg, col))
                    else:
                        san_lines.append(
                            json.dumps(_sanitize_json_obj(line_obj, cfg, col), ensure_ascii=False)
                        )
                return "\n".join(san_lines)
            return _redact_sensitive_kv_text(text, cfg, col)
        sanitized_obj = _sanitize_json_obj(parsed, cfg, col)
        return json.dumps(sanitized_obj, ensure_ascii=False)

    if "x-www-form-urlencoded" in low_mime:
        pairs = parse_qsl(text, keep_blank_values=True)
        if pairs:
            new_pairs: list[tuple[str, str]] = []
            for k, v in pairs:
                if cfg.csrf_param_pattern.search(k):
                    col.add_csrf(f"body:{k}")
                    new_pairs.append((k, _redact_value("csrf", v, "form_body", col)))
                elif cfg.param_pattern.search(k):
                    new_pairs.append((k, _redact_value("param", v, "form_body", col)))
                else:
                    new_pairs.append((k, _redact_inline_patterns(v, col)))
            return urlencode(new_pairs)

    return _redact_sensitive_kv_text(text, cfg, col)


def _sanitize_content_block(
    block: dict[str, Any], cfg: SanitizeConfig, col: _Collector, part: str
) -> dict[str, Any]:
    out = dict(block)
    mime = str(out.get("mimeType", ""))
    encoding = str(out.get("encoding", "")).lower()
    text = out.get("text")

    if text is None:
        return out
    if isinstance(text, bytes):
        col.add_binary(part, mime or "application/octet-stream", len(text))
        out["text"] = ""
        out["size"] = len(text)
        return out

    text_str = str(text)
    if encoding == "base64":
        compact = re.sub(r"\s+", "", text_str)
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            col.add_binary(part, mime or "application/octet-stream", len(text_str))
            out["size"] = len(text_str)
            out["text"] = ""
            return out
        if _is_binary_mime(mime):
            col.add_binary(part, mime, len(raw))
            out["size"] = len(raw)
            out["text"] = ""
            return out
        is_gzip = raw[:2] == b"\x1f\x8b"
        payload_bytes = raw
        if is_gzip:
            try:
                payload_bytes = safe_gzip_decompress(raw)
            except OSError:
                is_gzip = False
                payload_bytes = raw
        try:
            decoded = payload_bytes.decode("utf-8")
        except UnicodeDecodeError:
            col.add_binary(part, mime or "application/octet-stream", len(raw))
            out["size"] = len(raw)
            out["text"] = ""
            return out
        sanitized_text = _sanitize_body_text(decoded, mime, cfg, col, part)
        reencoded = sanitized_text.encode("utf-8")
        if is_gzip:
            reencoded = gzip.compress(reencoded)
        out["text"] = base64.b64encode(reencoded).decode("ascii")
        return out

    if _is_binary_mime(mime):
        col.add_binary(part, mime, len(text_str.encode("utf-8", errors="replace")))
        out["text"] = ""
        return out

    out["text"] = _sanitize_body_text(text_str, mime, cfg, col, part)
    return out


def sanitize_entry(
    entry: dict[str, Any], config: SanitizeConfig | None = None
) -> tuple[dict[str, Any] | None, SanitizeReport]:
    """对单条 HAR entry 执行确定性脱敏。

    任何异常均捕获并返回 (None, report[dropped_entries=1])，绝不原样返回未脱敏数据。
    """
    cfg = config or SanitizeConfig()
    col = _Collector()
    try:
        if not isinstance(entry, dict):
            raise TypeError("HAR entry must be a dict")
        out = copy.deepcopy(entry)

        req = out.get("request")
        if isinstance(req, dict):
            if "url" in req and isinstance(req["url"], str):
                req["url"] = _sanitize_url(req["url"], cfg, col)
            if "headers" in req:
                req["headers"] = _sanitize_headers(req["headers"], cfg, col, "header")
            if "cookies" in req:
                req["cookies"] = _sanitize_cookies(req["cookies"], col)
            if "queryString" in req:
                req["queryString"] = _sanitize_kv_list(req["queryString"], cfg, col, "query")
            post_data = req.get("postData")
            if isinstance(post_data, dict):
                if "params" in post_data:
                    post_data["params"] = _sanitize_kv_list(post_data["params"], cfg, col, "body")
                if "text" in post_data:
                    sanitized_pd = _sanitize_content_block(post_data, cfg, col, "request")
                    req["postData"] = sanitized_pd

        resp = out.get("response")
        if isinstance(resp, dict):
            if "redirectURL" in resp and isinstance(resp["redirectURL"], str):
                resp["redirectURL"] = _redact_inline_patterns(
                    _sanitize_url(resp["redirectURL"], cfg, col), col
                )
            if "headers" in resp:
                resp["headers"] = _sanitize_headers(resp["headers"], cfg, col, "resp_header")
            if "cookies" in resp:
                resp["cookies"] = _sanitize_cookies(resp["cookies"], col)
            content = resp.get("content")
            if isinstance(content, dict):
                resp["content"] = _sanitize_content_block(content, cfg, col, "response")

        return out, col.to_report(dropped=0)
    except Exception:
        return None, SanitizeReport(dropped_entries=1)


def sanitize_entries(
    entries: list[dict[str, Any]], config: SanitizeConfig | None = None
) -> tuple[list[dict[str, Any]], SanitizeReport]:
    """批量脱敏 HAR entries，汇总报告并丢弃异常条目。"""
    cfg = config or SanitizeConfig()
    cleaned: list[dict[str, Any]] = []
    agg_hits: dict[str, int] = {}
    csrf_locs: list[str] = []
    binaries: list[dict[str, Any]] = []
    dropped = 0

    for entry in entries:
        sanitized, rep = sanitize_entry(entry, cfg)
        dropped += rep.dropped_entries
        for k, v in rep.hits_by_rule.items():
            agg_hits[k] = agg_hits.get(k, 0) + v
        for loc in rep.csrf_locations:
            if loc not in csrf_locs:
                csrf_locs.append(loc)
        binaries.extend(rep.binary_bodies)
        if sanitized is not None:
            cleaned.append(sanitized)

    return cleaned, SanitizeReport(
        hits_by_rule=agg_hits,
        total_redactions=sum(agg_hits.values()),
        csrf_present=bool(csrf_locs),
        csrf_locations=tuple(csrf_locs),
        dropped_entries=dropped,
        binary_bodies=tuple(binaries),
    )
