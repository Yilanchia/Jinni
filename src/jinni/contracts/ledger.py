"""账本契约（§3.6）。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, JsonValue

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import ActionRisk, ActionType, Outcome
from jinni.contracts.ids import ArtifactId, HypothesisId, IntentId, ReceiptId, TaskId


class StepIntent(ContractModel):
    intent_id: IntentId
    task_id: TaskId
    step_seq: int = Field(ge=1)
    action_type: ActionType
    action_risk: ActionRisk
    idempotency_key: str = Field(min_length=1)
    request_digest: str = Field(min_length=1)
    hypothesis_id: HypothesisId | None = None


class StepReceipt(ContractModel):
    receipt_id: ReceiptId
    intent_id: IntentId
    outcome: Outcome
    evidence_artifact_id: ArtifactId | None = None
    summary: dict[str, JsonValue] = Field(default_factory=dict)


class BudgetLimits(ContractModel):
    max_steps: int = Field(ge=0)
    max_prompt_tokens: int = Field(ge=0)
    max_completion_tokens: int = Field(ge=0)
    max_http_requests: int = Field(ge=0)


class BudgetCharge(ContractModel):
    d_steps: int = Field(default=0, ge=0)
    d_prompt_tokens: int = Field(default=0, ge=0)
    d_completion_tokens: int = Field(default=0, ge=0)
    d_http_requests: int = Field(default=0, ge=0)
    reason: Literal["OK", "RETRY", "TRUNCATED", "FAILED"]
