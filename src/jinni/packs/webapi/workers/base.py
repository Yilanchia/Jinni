"""M2-13 Worker 基础数据契约与防绕过权限守卫（零 ledger 依赖）。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import Field

from jinni.common.errors import JinniError
from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import ExtractedFacts
from jinni.contracts.enums import ActionRisk, VulnClass

_FORBIDDEN_VERDICT_KEYS: frozenset[str] = frozenset(
    {"status", "verdict", "finding_status", "confirmed", "is_confirmed", "force_confirm"}
)
_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9_./{}:-]")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _sanitize_prompt_token(value: str | None, *, max_len: int = 96) -> str | None:
    """将可能来自外部流量的标识符收敛到受限字符集与长度，阻断自由文本注入。"""
    if value is None:
        return None
    cleaned = _SAFE_IDENT_RE.sub("_", value.strip())
    if not cleaned:
        return None
    return cleaned[:max_len]


def _classify_resource_id_format(sample: str | None) -> Literal["int", "uuid", "opaque", "none"]:
    if not sample:
        return "none"
    if sample.isdigit():
        return "int"
    if _UUID_RE.match(sample):
        return "uuid"
    return "opaque"


class WorkerPermissionError(JinniError):
    """Worker 试图越权直接写入 CONFIRMED 或绕过独立 Verifier 时抛出。"""


class PrincipalWhitelistError(JinniError):
    """主体不在当前任务 PrincipalsConfig 白名单内（阻止越权切换主体）。"""


def reject_confirmed_payload(payload: Any) -> None:
    """递归检查 Worker 模型输出中是否夹带任何试图直接宣称 CONFIRMED 的控制字段。"""
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            low = str(key).strip().lower()
            if low in _FORBIDDEN_VERDICT_KEYS:
                raise WorkerPermissionError(
                    f"worker is forbidden from emitting verdict/status field {key!r}={val!r}; "
                    "all verdicts must go through independent Verifier"
                )
            if isinstance(val, str) and val.strip().upper() == "CONFIRMED":
                raise WorkerPermissionError(
                    f"worker is forbidden from emitting CONFIRMED in field {key!r}"
                )
            reject_confirmed_payload(val)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            reject_confirmed_payload(item)


class EndpointCandidate(ContractModel):
    """由 Supervisor 从 EKG Delta 投影给 Worker 的受限端点摘要（不含原始不可信响应体）。"""

    node_id: str = Field(min_length=1)
    canonical_key: str = Field(min_length=1)
    method: str = Field(min_length=1)
    host: str = Field(min_length=1)
    path_template: str = Field(min_length=1)
    protocol: Literal["REST", "GRAPHQL"] = "REST"
    status_codes: tuple[int, ...] = ()
    observed_principals: tuple[str, ...] = ()
    id_param_where: Literal["path", "query", "body", "graphql_var"] | None = None
    id_param_name: str | None = None
    sample_resource_id: str | None = None
    action_risk: ActionRisk = ActionRisk.READ_ONLY
    operation_name: str | None = None
    graphql_op_type: str | None = None
    graphql_field_path: tuple[str | int, ...] = ()
    graphql_query: str | None = None
    response_field_pointers: tuple[str, ...] = ()
    extracted_facts: ExtractedFacts | None = None
    source_defined_at: str | None = None
    source_missing_auth_hint: bool = False
    source_auth_guards: tuple[str, ...] = ()

    def to_worker_prompt_dict(self) -> dict[str, Any]:
        """构造发往 WORKER 模型的安全投影字典：彻底剥离 graphql_query 与原始 sample_resource_id。"""
        out: dict[str, Any] = {
            "node_id": self.node_id,
            "method": self.method,
            "host": _sanitize_prompt_token(self.host, max_len=128),
            "path_template": _sanitize_prompt_token(self.path_template, max_len=128),
            "protocol": self.protocol,
            "status_codes": list(self.status_codes),
            "observed_principals": [
                p for p in (_sanitize_prompt_token(x, max_len=32) for x in self.observed_principals)
                if p is not None
            ],
            "id_param_where": self.id_param_where,
            "id_param_name": _sanitize_prompt_token(self.id_param_name, max_len=64),
            "has_sample_resource_id": self.sample_resource_id is not None,
            "sample_resource_id_format": _classify_resource_id_format(self.sample_resource_id),
            "action_risk": self.action_risk.value,
            "operation_name": _sanitize_prompt_token(self.operation_name, max_len=64),
            "graphql_op_type": _sanitize_prompt_token(self.graphql_op_type, max_len=32),
            "graphql_field_path_depth": len(self.graphql_field_path),
            "response_field_pointers": [
                p
                for p in (
                    _sanitize_prompt_token(x, max_len=96)
                    for x in self.response_field_pointers[:32]
                )
                if p is not None and p.startswith("/")
            ],
            "extracted_facts": (
                self.extracted_facts.model_dump(mode="json")
                if self.extracted_facts is not None
                else None
            ),
        }
        if (
            self.source_defined_at is not None
            or self.source_missing_auth_hint
            or self.source_auth_guards
        ):
            out["source_defined_at"] = _sanitize_prompt_token(self.source_defined_at, max_len=128)
            out["source_missing_auth_hint"] = self.source_missing_auth_hint
            out["source_auth_guards"] = [
                g
                for g in (
                    _sanitize_prompt_token(x, max_len=64) for x in self.source_auth_guards[:8]
                )
                if g is not None
            ]
        return out


class TriageProposal(ContractModel):
    """SurfaceTriageWorker 的受限输出：仅允许提出待验证候选，不含终态/裁决字段。"""

    endpoint_node_id: str = Field(min_length=1)
    endpoint_key: str = Field(min_length=1)
    vuln_class: VulnClass
    priority: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    rationale: str = Field(min_length=1, max_length=280)


class AuthzDiffPlan(ContractModel):
    """AuthzDiffWorker 的受限推理输出：仅用于组装 VerificationContract，无法宣称 CONFIRMED。"""

    vuln_class: VulnClass
    other_principal: str | None = None
    sensitive_fields: tuple[str, ...] = ()
    graphql_field_path: tuple[str | int, ...] = ()
