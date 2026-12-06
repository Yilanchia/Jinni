"""EgressGateway 执行契约（§3.5）。M1 回放与 M2 真实网关共用。"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Literal, Protocol, Self

from pydantic import Field, HttpUrl, model_validator

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.contracts.ids import EvidenceId, IntentId, TaskId

FORBIDDEN_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "x-forwarded-host",
        "x-original-host",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "xsrf-token",
        "x-secret",
    }
)
READ_ONLY_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
ALWAYS_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"PUT", "PATCH", "DELETE"})
_GQL_COMMENT_RE = re.compile(r"#[^\r\n]*")
_GQL_OP_RE = re.compile(r"^\s*(query|mutation|subscription)\b", re.IGNORECASE)


def _is_readonly_graphql_body(raw_bytes: bytes) -> bool:
    """判定 POST 请求体是否为明确的只读 GraphQL query（不含 mutation/subscription）。"""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    items: list[object] = parsed if isinstance(parsed, list) else [parsed]
    if not items:
        return False
    for item in items:
        if not isinstance(item, dict):
            return False
        query_val = item.get("query")
        if not isinstance(query_val, str) or not query_val.strip():
            return False
        cleaned = _GQL_COMMENT_RE.sub("", query_val).lstrip()
        if not cleaned:
            return False
        m = _GQL_OP_RE.match(cleaned)
        if m is not None:
            if m.group(1).lower() != "query":
                return False
        elif not cleaned.startswith("{"):
            return False
    return True


class ApprovalRef(ContractModel):
    """M1 预留：写操作显式批准引用（M2 追加 token 校验）。"""

    approval_id: str = Field(min_length=1)


class ExecuteRequest(ContractModel):
    task_id: TaskId
    intent_id: IntentId
    idempotency_key: str = Field(min_length=1)
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    url: HttpUrl
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str | None = None
    principal: str = Field(min_length=1)
    action_risk: ActionRisk
    approval: ApprovalRef | None = None
    follow_redirects: Literal[False] = False
    max_response_bytes: int = Field(default=1_048_576, gt=0)
    timeout_ms: int = Field(default=15_000, gt=0)

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        # E1：认证头由网关 SessionVault 注入，请求中一律拒绝
        for name in self.headers:
            if name.strip().lower() in FORBIDDEN_REQUEST_HEADERS:
                raise ValueError(f"E1: forbidden header in request: {name!r}")
        decoded_body: bytes | None = None
        if self.body_b64 is not None:
            try:
                decoded_body = base64.b64decode(self.body_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("body_b64 is not valid base64") from exc
        # E5：method 与 action_risk 双向一致性复核
        if self.method in READ_ONLY_HTTP_METHODS and self.action_risk is ActionRisk.STATE_MUTATING:
            raise ValueError(
                f"E5: read-only method {self.method} cannot be marked STATE_MUTATING"
            )
        if (
            self.method in ALWAYS_MUTATING_HTTP_METHODS
            and self.action_risk is not ActionRisk.STATE_MUTATING
        ):
            raise ValueError(
                f"E5: mutating method {self.method} must be marked STATE_MUTATING"
            )
        if self.method == "POST":
            if self.action_risk is ActionRisk.PURE:
                raise ValueError("E5: POST request cannot be marked PURE")
            if self.action_risk is ActionRisk.READ_ONLY and (
                decoded_body is None or not _is_readonly_graphql_body(decoded_body)
            ):
                raise ValueError(
                    "E5: REST POST cannot be marked READ_ONLY unless body is a GraphQL query"
                )
        return self


class ExecuteReceipt(ContractModel):
    intent_id: IntentId
    outcome: Outcome
    block_reason: PolicyBlock | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    resolved_ip: str | None = None
    tls_verified: bool | None = None
    response_headers_sanitized: dict[str, str] = Field(default_factory=dict)
    evidence_id: EvidenceId | None = None
    evidence_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    redirect_location: str | None = None
    elapsed_ms: int = Field(ge=0)
    attempt: int = Field(ge=0)

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        # E4
        if self.outcome in (Outcome.OK, Outcome.UPSTREAM_ERROR) and self.evidence_id is None:
            raise ValueError("E4: OK/UPSTREAM_ERROR receipt requires evidence_id")
        if self.outcome is Outcome.BLOCKED_BY_POLICY and self.block_reason is None:
            raise ValueError("BLOCKED_BY_POLICY receipt requires block_reason")
        return self


class EgressPort(Protocol):
    def execute(self, req: ExecuteRequest) -> ExecuteReceipt: ...
