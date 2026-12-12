"""策略引擎与运行档位（v3.2.0 Slice 1，严禁 import jinni.ledger）。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

PolicyAction = Literal["ALLOW", "DENY", "APPROVAL_REQUIRED"]
ProfileName = Literal["sandbox_full", "production_strict"]
BatchPathSource = Literal["path_set", "discovered"]

_ALL_HTTP_METHODS: tuple[str, ...] = (
    "GET",
    "HEAD",
    "OPTIONS",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
)
_READ_ONLY_HTTP_METHODS: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")


@dataclass(frozen=True)
class PolicyProfile:
    """不可变单次运行策略配置（统一驱动工具 Schema 与网关执行检查）。"""

    name: ProfileName
    allowed_methods: tuple[str, ...]
    allow_request_body: bool
    rps: float
    burst: int
    max_batch_items: int
    allow_discovered_batch_paths: bool
    id_enumeration_cap: int
    max_turns: int
    max_requests: int
    delivery_reserved_turns: int

    def policy_hash(self) -> str:
        payload = {
            "name": self.name,
            "allowed_methods": list(self.allowed_methods),
            "allow_request_body": self.allow_request_body,
            "rps": self.rps,
            "burst": self.burst,
            "max_batch_items": self.max_batch_items,
            "allow_discovered_batch_paths": self.allow_discovered_batch_paths,
            "id_enumeration_cap": self.id_enumeration_cap,
            "max_turns": self.max_turns,
            "max_requests": self.max_requests,
            "delivery_reserved_turns": self.delivery_reserved_turns,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


_BUILTIN_PROFILES: dict[str, PolicyProfile] = {
    "sandbox_full": PolicyProfile(
        name="sandbox_full",
        allowed_methods=_ALL_HTTP_METHODS,
        allow_request_body=True,
        rps=10.0,
        burst=20,
        max_batch_items=200,
        allow_discovered_batch_paths=True,
        id_enumeration_cap=50,
        max_turns=30,
        max_requests=200,
        delivery_reserved_turns=2,
    ),
    "production_strict": PolicyProfile(
        name="production_strict",
        allowed_methods=_READ_ONLY_HTTP_METHODS,
        allow_request_body=False,
        rps=1.0,
        burst=1,
        max_batch_items=20,
        allow_discovered_batch_paths=False,
        id_enumeration_cap=5,
        max_turns=20,
        max_requests=60,
        delivery_reserved_turns=2,
    ),
}


def get_policy_profile(name: str) -> PolicyProfile:
    """按名称获取内置策略档位（未知档位立即报错）。"""
    key = str(name or "").strip().lower()
    if key not in _BUILTIN_PROFILES:
        valid = ", ".join(sorted(_BUILTIN_PROFILES))
        raise ValueError(f"unknown policy profile {name!r}; expected one of: {valid}")
    return _BUILTIN_PROFILES[key]


@dataclass(frozen=True)
class PolicyDecision:
    """策略判定结果。"""

    action: PolicyAction
    code: str
    message: str
    hint: str = ""

    @property
    def allowed(self) -> bool:
        return self.action == "ALLOW"


class PolicyEngine:
    """纯函数配置驱动策略引擎（同一套逻辑驱动工具裁剪与网关 PEP）。"""

    def __init__(self, profile: PolicyProfile) -> None:
        self._profile = profile
        self._allowed_methods = frozenset(m.upper() for m in profile.allowed_methods)

    @property
    def profile(self) -> PolicyProfile:
        return self._profile

    def decide_http(self, method: str, *, has_body: bool = False) -> PolicyDecision:
        norm_method = str(method or "").strip().upper()
        if norm_method not in _ALL_HTTP_METHODS:
            return PolicyDecision(
                action="DENY",
                code="INVALID_ARGS",
                message=f"不支持的 HTTP 方法: {norm_method!r}",
                hint=f"请改用以下允许方法之一: {', '.join(self._profile.allowed_methods)}",
            )
        if norm_method not in self._allowed_methods:
            return PolicyDecision(
                action="DENY",
                code="POLICY_DENIED",
                message=(
                    f"档位 {self._profile.name} 禁止使用 HTTP {norm_method} 方法"
                ),
                hint=(
                    f"请改用只读方法 {', '.join(self._profile.allowed_methods)}，"
                    "或通过 deliver_report 申请人工审批/切换 sandbox_full 档位"
                ),
            )
        if has_body and not self._profile.allow_request_body:
            return PolicyDecision(
                action="DENY",
                code="POLICY_DENIED",
                message=f"档位 {self._profile.name} 禁止携带请求体 body",
                hint="请移除 body 后使用 GET/HEAD/OPTIONS 重试",
            )
        return PolicyDecision(
            action="ALLOW",
            code="ALLOWED",
            message="allowed",
        )

    def decide_batch_probe(
        self,
        *,
        item_count: int,
        path_source: BatchPathSource,
    ) -> PolicyDecision:
        if item_count <= 0:
            return PolicyDecision(
                action="DENY",
                code="INVALID_ARGS",
                message="batch_probe 至少需要 1 条有效路径",
                hint="请提供 path_set_id 或非空 discovered 路径列表",
            )
        if item_count > self._profile.max_batch_items:
            return PolicyDecision(
                action="DENY",
                code="POLICY_DENIED",
                message=(
                    f"单次 batch_probe 数量 {item_count} 超出档位 "
                    f"{self._profile.name} 上限 ({self._profile.max_batch_items})"
                ),
                hint=f"请将单批数量缩减至 <= {self._profile.max_batch_items}",
            )
        if path_source == "discovered" and not self._profile.allow_discovered_batch_paths:
            return PolicyDecision(
                action="APPROVAL_REQUIRED",
                code="APPROVAL_REQUIRED",
                message=(
                    f"档位 {self._profile.name} 对动态发现路径批量探测需要人工确认"
                ),
                hint="请改用预置 path_set_id，或通过 deliver_report 标记 APPROVAL_REQUIRED",
            )
        return PolicyDecision(
            action="ALLOW",
            code="ALLOWED",
            message="allowed",
        )

    def summarize_for_prompt(self) -> str:
        """生成稳定的策略提示词摘要。"""
        p = self._profile
        methods = ", ".join(p.allowed_methods)
        body_rule = "允许" if p.allow_request_body else "禁止"
        disc_rule = "允许" if p.allow_discovered_batch_paths else "需审批"
        return (
            f"策略档位={p.name} (hash={p.policy_hash()[:19]}): "
            f"允许方法=[{methods}], 请求体={body_rule}, 速率={p.rps} req/s, "
            f"批量探测上限={p.max_batch_items} (动态发现路径={disc_rule}), "
            f"总预算={p.max_turns}轮/{p.max_requests}请求(预留{p.delivery_reserved_turns}轮交付)。"
        )
