"""VerificationContract / Verdict（§3.4）。"""

from __future__ import annotations

import re
from typing import Literal, Self

from pydantic import Field, model_validator

from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import SpanRef
from jinni.contracts.enums import ActionRisk, FindingStatus, ReasonCode, VulnClass
from jinni.contracts.finding import EvidenceItem
from jinni.contracts.ids import ContractId, HypothesisId, ReceiptId

_JSON_POINTER_RE = re.compile(r"^(/([^/~]|~[01])*)+$")


class PrincipalRef(ContractModel):
    principal: str = Field(min_length=1)  # "anon"|"user_a"|"user_b"|"admin"…


class ParamLoc(ContractModel):
    where: Literal["path", "query", "body", "graphql_var"]
    name: str = Field(min_length=1)


class GraphQLTarget(ContractModel):
    operation_name: str = Field(min_length=1)
    field_path: tuple[str | int, ...] = Field(min_length=1)


class ResourceBinding(ContractModel):
    endpoint_key: str = Field(min_length=1)
    id_param: ParamLoc
    owner_principal: str = Field(min_length=1)
    resource_id_owned: str = Field(min_length=1)
    resource_id_nonexistent: str = Field(min_length=1)
    ownership_evidence: tuple[SpanRef, ...] = ()

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if self.resource_id_owned == self.resource_id_nonexistent:
            raise ValueError("nonexistent resource id must differ from owned id")
        return self


class ReplaySet(ContractModel):
    positive: ReceiptId
    negative: ReceiptId
    cross: ReceiptId | None = None
    anon: ReceiptId | None = None

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        slots = [r for r in (self.positive, self.negative, self.cross, self.anon) if r is not None]
        if len(set(slots)) != len(slots):
            raise ValueError("ReplaySet receipt_ids must be distinct across slots")
        return self


class VerificationContract(ContractModel):
    contract_id: ContractId
    hypothesis_id: HypothesisId
    vuln_class: VulnClass
    binding: ResourceBinding
    other_principal: str | None = None
    protocol: Literal["REST", "GRAPHQL"]
    graphql: GraphQLTarget | None = None
    sensitive_fields: tuple[str, ...] = ()
    shared_tenancy: Literal["NO", "YES", "UNKNOWN"] = "UNKNOWN"
    action_risk: ActionRisk
    replay: ReplaySet | None = None

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if (self.protocol == "GRAPHQL") != (self.graphql is not None):
            raise ValueError("graphql target is required iff protocol == GRAPHQL")
        for ptr in self.sensitive_fields:
            if not _JSON_POINTER_RE.match(ptr):
                raise ValueError(f"sensitive field must be a JSON Pointer: {ptr!r}")
        if self.vuln_class in (VulnClass.BOLA, VulnClass.BFLA):
            if not self.other_principal:
                raise ValueError(f"{self.vuln_class} requires other_principal")
            if self.other_principal == self.binding.owner_principal:
                raise ValueError("other_principal must differ from owner_principal")
        if self.replay is not None:
            if self.vuln_class is VulnClass.UNAUTH and self.replay.anon is None:
                raise ValueError("UNAUTH replay requires anon receipt")
            if self.vuln_class in (VulnClass.BOLA, VulnClass.BFLA) and self.replay.cross is None:
                raise ValueError(f"{self.vuln_class} replay requires cross receipt")
        return self


class Verdict(ContractModel):
    status: FindingStatus
    reason_codes: tuple[ReasonCode, ...] = ()
    evidence: tuple[EvidenceItem, ...] = ()
    questions_for_human: tuple[str, ...] = ()
    metrics: dict[str, float] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if self.status is FindingStatus.CONFIRMED and self.questions_for_human:
            raise ValueError("CONFIRMED verdict must not carry questions_for_human")
        if self.status is FindingStatus.NEEDS_HUMAN_INPUT and not self.questions_for_human:
            raise ValueError("NEEDS_HUMAN_INPUT verdict requires questions_for_human")
        return self
