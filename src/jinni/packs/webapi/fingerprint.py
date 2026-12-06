"""站点基线指纹（软 404 / 动态噪声字段识别 / 低样本置信度 / CSRF 与会话失效规则，M1-15）。"""

from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from typing import Any, Literal

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import ReasonCode
from jinni.packs.webapi.normalize import (
    DEFAULT_NOISE_FIELDS,
    NormalizedResponse,
    normalize_response,
    response_similarity,
)

_HIGH_ENTROPY_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")


class BaselineSample(ContractModel):
    status_code: int
    headers: dict[str, str] = {}
    body: str = ""
    content_type: str = ""
    is_not_found_probe: bool = False


class AuthFailureRuleSet(ContractModel):
    """可配置的 CSRF / Nonce / 会话失效识别规则集（供 Verifier  règle 2 使用）。"""

    csrf_keywords: tuple[str, ...] = (
        "csrf",
        "xsrf",
        "invalid_csrf_token",
        "missing csrf",
        "csrf token mismatch",
    )
    nonce_keywords: tuple[str, ...] = (
        "nonce expired",
        "invalid nonce",
        "replay detected",
        "timestamp expired",
    )
    session_expired_keywords: tuple[str, ...] = (
        "session expired",
        "token expired",
        "login required",
        "please sign in",
        "unauthenticated",
    )


class HostBaseline(ContractModel):
    origin: str
    sample_count: int = 0
    confidence: Literal["HIGH", "LOW_CONFIDENCE"] = "LOW_CONFIDENCE"
    noise_fields: tuple[str, ...] = ()
    soft404_status_codes: tuple[int, ...] = ()
    soft404_templates: tuple[NormalizedResponse, ...] = ()
    soft404_business_codes: tuple[str, ...] = ()
    error_envelope_keys: tuple[str, ...] = ()


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_dynamic_noise_value(val: Any) -> bool:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return val > 1_000_000_000  # unix timestamp (s or ms)
    if not isinstance(val, str):
        return False
    if _HIGH_ENTROPY_UUID_RE.match(val) or _ISO_DATE_RE.match(val):
        return True
    return len(val) >= 16 and _shannon_entropy(val) >= 3.2


def _collect_leaf_values(obj: Any, prefix: str = "") -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = defaultdict(list)
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_name = str(k)
            if isinstance(v, (dict, list)):
                sub = _collect_leaf_values(v, f"{prefix}.{key_name}" if prefix else key_name)
                for sk, sv in sub.items():
                    out[sk].extend(sv)
            else:
                out[key_name].append(v)
    elif isinstance(obj, list):
        for item in obj:
            sub = _collect_leaf_values(item, prefix)
            for sk, sv in sub.items():
                out[sk].extend(sv)
    return out


def detect_dynamic_noise_fields(
    bodies: list[str] | tuple[str, ...],
    *,
    base_noise_fields: frozenset[str] = DEFAULT_NOISE_FIELDS,
) -> tuple[str, ...]:
    """在多样本间识别"结构不变但值动态变化（时间戳/UUID/高熵）"的噪声字段。"""
    detected: set[str] = set(base_noise_fields)
    per_key_vals: dict[str, list[Any]] = defaultdict(list)

    for body in bodies:
        stripped = body.strip()
        if not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        for k, vals in _collect_leaf_values(parsed).items():
            per_key_vals[k].extend(vals)

    for key, vals in per_key_vals.items():
        if len(vals) < 2:
            continue
        distinct = {json.dumps(v, sort_keys=True, ensure_ascii=False) for v in vals}
        if len(distinct) >= 2 and (
            key.lower() in base_noise_fields or all(_is_dynamic_noise_value(v) for v in vals)
        ):
            detected.add(key.lower())

    return tuple(sorted(detected))


def _extract_business_code(body: str) -> str | None:
    stripped = body.strip()
    if not stripped.startswith("{"):
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    for key in ("code", "errcode", "err_code", "error_code", "errno"):
        if key in parsed and isinstance(parsed[key], (int, str)):
            return f"{key}={parsed[key]}"
    return None


def build_host_baseline(
    origin: str,
    samples: list[BaselineSample] | tuple[BaselineSample, ...],
    *,
    similarity_threshold: float = 0.85,
) -> HostBaseline:
    """从同 origin 的 404/不存在资源样本构建 HostBaseline。"""
    sample_count = len(samples)
    confidence: Literal["HIGH", "LOW_CONFIDENCE"] = (
        "HIGH" if sample_count >= 2 else "LOW_CONFIDENCE"
    )
    bodies = [s.body for s in samples]
    noise_fields = detect_dynamic_noise_fields(bodies)
    noise_set = frozenset(noise_fields)

    templates: list[NormalizedResponse] = []
    status_codes: set[int] = set()
    biz_codes: set[str] = set()
    envelope_keys: set[str] = set()

    for s in samples:
        status_codes.add(s.status_code)
        norm = normalize_response(s.body, content_type=s.content_type, noise_fields=noise_set)
        if not any(
            response_similarity(norm, existing) >= similarity_threshold for existing in templates
        ):
            templates.append(norm)
        bc = _extract_business_code(s.body)
        if bc is not None:
            biz_codes.add(bc)
        if norm.kind == "json" and isinstance(norm.skeleton, dict):
            envelope_keys.update(norm.skeleton.keys())

    return HostBaseline(
        origin=origin,
        sample_count=sample_count,
        confidence=confidence,
        noise_fields=noise_fields,
        soft404_status_codes=tuple(sorted(status_codes)),
        soft404_templates=tuple(templates),
        soft404_business_codes=tuple(sorted(biz_codes)),
        error_envelope_keys=tuple(sorted(envelope_keys)),
    )


def matches_soft404(
    baseline: HostBaseline,
    status_code: int,
    body: str,
    *,
    content_type: str = "",
    similarity_threshold: float = 0.85,
) -> tuple[bool, float]:
    """判断给定响应是否命中软 404 / 错误基线模板，返回 (is_match, max_similarity)。"""
    if not baseline.soft404_templates:
        return False, 0.0
    norm = normalize_response(
        body, content_type=content_type, noise_fields=frozenset(baseline.noise_fields)
    )
    max_sim = max(
        response_similarity(norm, tpl) for tpl in baseline.soft404_templates
    )
    bc = _extract_business_code(body)
    if bc is not None and bc in baseline.soft404_business_codes and max_sim >= 0.7:
        return True, max_sim
    if status_code in baseline.soft404_status_codes and max_sim >= similarity_threshold:
        return True, max_sim
    return False, max_sim


def detect_auth_failure(
    status_code: int,
    headers: dict[str, str],
    body: str,
    *,
    rules: AuthFailureRuleSet | None = None,
) -> ReasonCode | None:
    """检测回执是否命中 CSRF / Nonce / 会话失效特征。"""
    rs = rules or AuthFailureRuleSet()
    haystack = (
        body.lower()
        + "\n"
        + "\n".join(f"{k.lower()}: {v.lower()}" for k, v in headers.items())
    )
    if any(kw in haystack for kw in rs.csrf_keywords):
        return ReasonCode.CSRF_DETECTED
    if any(kw in haystack for kw in rs.nonce_keywords):
        return ReasonCode.NONCE_EXPIRED
    if status_code == 401 or any(kw in haystack for kw in rs.session_expired_keywords):
        return ReasonCode.SESSION_EXPIRED
    return None
