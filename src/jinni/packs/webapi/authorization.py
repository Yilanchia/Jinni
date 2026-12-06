"""M3-03: 书面授权声明校验模块（authorization.toml，Fail-Closed）。

安全边界：
- 仅允许在存在有效书面授权文件（authorization.toml）、显式授权标记（authorized = true）、
  有效期内（valid_from <= today <= valid_until）、授权域名与 scope.toml 严格一致、
  且默认保守速率（0 < max_rps <= 5.0）时放行。
- 缺授权文件、字段缺失、过期、Scope 不匹配或无授权标记一律 Fail-Closed 抛出 AuthorizationError。
- 本模块严禁 import jinni.ledger（遵守 packs/ 依赖方向铁律）。
"""

from __future__ import annotations

import datetime as dt
import tomllib
from pathlib import Path

from pydantic import Field, field_validator

from jinni.common.clock import SystemClock
from jinni.common.errors import JinniError
from jinni.contracts._base import ContractModel
from jinni.packs.webapi.har import ScopeConfig

MAX_AUTHORIZED_RPS = 5.0
DEFAULT_AUTHORIZED_RPS = 3.0


class AuthorizationError(JinniError):
    """书面授权文件缺失、过期、越权或格式不合法（Fail-Closed）。"""


class AuthorizationConfig(ContractModel):
    """书面授权声明（authorization.toml）数据模型。"""

    program_name: str
    authorized_by: str
    authorized: bool = False
    valid_from: dt.date
    valid_until: dt.date
    allowed_hosts: tuple[str, ...] = ()
    max_rps: float = Field(default=DEFAULT_AUTHORIZED_RPS, gt=0.0, le=MAX_AUTHORIZED_RPS)
    reference_id: str = ""

    @field_validator("program_name", "authorized_by")
    @classmethod
    def _non_empty_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must be a non-empty string")
        return cleaned

    @field_validator("allowed_hosts")
    @classmethod
    def _normalize_hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(h.strip().lower() for h in value if h.strip())
        if not cleaned:
            raise ValueError("allowed_hosts must not be empty")
        return cleaned


def load_authorization_toml(path: Path | str) -> AuthorizationConfig:
    """读取并解析 authorization.toml；文件缺失或格式错误一律抛 AuthorizationError。"""
    auth_path = Path(path)
    if not auth_path.is_file():
        raise AuthorizationError(f"authorization file not found: {auth_path}")
    try:
        raw = tomllib.loads(auth_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AuthorizationError(f"failed to parse authorization file: {exc}") from exc

    try:
        return AuthorizationConfig.model_validate(raw)
    except Exception as exc:
        raise AuthorizationError(f"invalid authorization config: {exc}") from exc


def validate_authorization(
    auth: AuthorizationConfig,
    scope: ScopeConfig,
    *,
    now_ms: int | None = None,
) -> AuthorizationConfig:
    """校验书面授权标记、有效期、保守速率及与 scope.toml 的一致性。"""
    if not auth.authorized:
        raise AuthorizationError("authorization denied: 'authorized = true' is required")
    if auth.valid_from > auth.valid_until:
        raise AuthorizationError(
            f"invalid authorization window: {auth.valid_from} > {auth.valid_until}"
        )
    if auth.max_rps <= 0 or auth.max_rps > MAX_AUTHORIZED_RPS:
        raise AuthorizationError(
            f"max_rps={auth.max_rps} exceeds conservative limit ({MAX_AUTHORIZED_RPS})"
        )

    ts_ms = SystemClock().now_ms() if now_ms is None else now_ms
    today = dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.UTC).date()
    if today < auth.valid_from or today > auth.valid_until:
        raise AuthorizationError(
            f"authorization expired or not yet active: today={today}, "
            f"window=[{auth.valid_from}, {auth.valid_until}]"
        )

    scope_hosts = {h.strip().lower() for h in scope.allowed_hosts if h.strip()}
    if not scope_hosts:
        raise AuthorizationError("scope.toml must specify non-empty allowed_hosts")
    auth_hosts = set(auth.allowed_hosts)
    if scope_hosts != auth_hosts:
        raise AuthorizationError(
            f"scope mismatch: scope.allowed_hosts={sorted(scope_hosts)} != "
            f"authorization.allowed_hosts={sorted(auth_hosts)}"
        )
    return auth


def require_authorized_scope(
    auth_path: Path | str | None,
    scope: ScopeConfig,
    *,
    now_ms: int | None = None,
) -> AuthorizationConfig:
    """Fail-Closed 入口：加载并校验书面授权文件与 ScopeConfig。"""
    if auth_path is None or not str(auth_path).strip():
        raise AuthorizationError("authorization file path is required (--auth)")
    auth = load_authorization_toml(auth_path)
    return validate_authorization(auth, scope, now_ms=now_ms)
