"""M2-13: AuthzDiffWorker —— 编排跨主体越权实验并产出 VerificationContract（零 ledger 依赖）。

架构红线：
- Worker 仅输出待独立 Verifier 裁决的 `VerificationContract`（`replay=None`），
  不持有数据库写连接，无权宣称或写入 `CONFIRMED`。
- `shared_tenancy` 严格锚定于调用方传入的 `PrincipalsConfig`（缺省为 `UNKNOWN`），
  Worker 无权单方面将其改写为 `NO`。
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from jinni.common.json_util import strip_json_fence
from jinni.contracts.enums import VulnClass
from jinni.contracts.llm import LLMRouter, StructuredLLMRouter
from jinni.contracts.verification import (
    GraphQLTarget,
    ParamLoc,
    ResourceBinding,
    VerificationContract,
)
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.workers.base import (
    AuthzDiffPlan,
    EndpointCandidate,
    PrincipalWhitelistError,
    reject_confirmed_payload,
)

_AUTHZ_SYSTEM_PROMPT = (
    "You are AuthzDiffWorker. Given a structured endpoint summary and principal roles, "
    "output ONLY a raw JSON object (no markdown fences) for differential auth verification: "
    '{"vuln_class": "BOLA"|"BFLA"|"UNAUTH", '
    '"other_principal": "<pick from principals or null for UNAUTH>", '
    '"sensitive_fields": ["/data/field"], '
    '"graphql_field_path": []}. '
    "Pick sensitive_fields strictly from endpoint.response_field_pointers when available "
    "(choose private/PII/business fields like phone, address, tax_id, bank_account, item, "
    "secret_note, privateNote; exclude generic status/code/id envelope fields). "
    'For GraphQL endpoints, set graphql_field_path (e.g. ["order", "privateNote"]). '
    "NEVER output status, verdict, or CONFIRMED; only produce a contract plan for Verifier."
)


def _make_nonexistent_id(sample: str) -> str:
    if sample.isdigit():
        return "99999999" if sample != "99999999" else "88888888"
    if re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", sample, re.I):
        return "00000000-0000-0000-0000-000000000000"
    return f"{sample}_nonexistent"


class AuthzDiffWorker:
    """针对含对象 ID/多主体接口生成 VerificationContract，交由独立 Verifier 执行与裁决。"""

    def __init__(self, router: LLMRouter) -> None:
        self._router = router

    def build_contract(
        self,
        *,
        contract_id: str,
        hypothesis_id: str,
        vuln_class: VulnClass,
        candidate: EndpointCandidate,
        principals: PrincipalsConfig | None = None,
        evidence_refs: Sequence[str] = (),
    ) -> VerificationContract:
        prompt_payload = {
            "hypothesis_id": hypothesis_id,
            "vuln_class": vuln_class.value,
            # 仅发送安全投影，彻底剥离 graphql_query 与原始 sample_resource_id
            "endpoint": candidate.to_worker_prompt_dict(),
            "principals": (
                [p.principal for p in principals.principals] if principals is not None else []
            ),
        }
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _AUTHZ_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(prompt_payload, ensure_ascii=False)},
        ]

        def _validate(raw_content: str) -> AuthzDiffPlan:
            parsed = json.loads(strip_json_fence(raw_content))
            if not isinstance(parsed, dict):
                raise ValueError("authz diff output must be a JSON object")
            reject_confirmed_payload(parsed)
            return AuthzDiffPlan.model_validate(parsed)

        if isinstance(self._router, StructuredLLMRouter):
            plan, _ = self._router.complete_structured(
                "WORKER",
                messages,
                validator=_validate,
                evidence_refs=evidence_refs,
            )
            assert plan is not None
        else:
            resp = self._router.complete("WORKER", messages)
            plan = _validate(resp.content)

        # 确定性约束 + 任务主体白名单硬校验：严防模型诱导切换至任务外高权主体（如 admin）
        allowed_by_lower: dict[str, str] = {}
        if principals is not None:
            for p_cfg in principals.principals:
                low = p_cfg.principal.strip().lower()
                if low and low != "anon":
                    allowed_by_lower[low] = p_cfg.principal.strip()

        non_anon_observed = [
            p.strip()
            for p in candidate.observed_principals
            if p.strip() and p.strip().lower() != "anon"
        ]
        if principals is not None:
            whitelisted_owners = [
                allowed_by_lower[p.lower()]
                for p in non_anon_observed
                if p.lower() in allowed_by_lower
            ]
            if not whitelisted_owners:
                if not non_anon_observed and allowed_by_lower:
                    # 无 HAR 主体观测的灰盒源码/OpenAPI/测绘端点，回退至任务白名单首主体
                    owner = next(iter(allowed_by_lower.values()))
                elif plan.vuln_class is VulnClass.UNAUTH and allowed_by_lower:
                    # 仅在匿名流量观测到的 UNAUTH 端点，允许借用任务白名单首主体作正样本基线
                    owner = next(iter(allowed_by_lower.values()))
                else:
                    raise PrincipalWhitelistError(
                        "no whitelisted non-anon owner_principal observed in task PrincipalsConfig"
                    )
            else:
                owner = whitelisted_owners[0]
        else:
            if not non_anon_observed:
                raise PrincipalWhitelistError(
                    "no non-anon owner_principal observed and PrincipalsConfig is missing"
                )
            owner = non_anon_observed[0]

        if plan.vuln_class is VulnClass.UNAUTH:
            other: str | None = None
        else:
            if principals is None:
                raise PrincipalWhitelistError(
                    "PrincipalsConfig is required to authorize cross-principal verification"
                )
            if plan.other_principal is not None and plan.other_principal.strip():
                cand_other_low = plan.other_principal.strip().lower()
                if cand_other_low == "anon" or cand_other_low not in allowed_by_lower:
                    raise PrincipalWhitelistError(
                        f"other_principal {plan.other_principal!r} is outside task "
                        "PrincipalsConfig whitelist"
                    )
                if cand_other_low == owner.lower():
                    raise PrincipalWhitelistError(
                        f"other_principal {plan.other_principal!r} must differ from owner {owner!r}"
                    )
                other = allowed_by_lower[cand_other_low]
            else:
                alternatives = [
                    allowed_by_lower[p.strip().lower()]
                    for p in principals.other_principals(owner)
                    if p.strip().lower() in allowed_by_lower
                    and p.strip().lower() != owner.lower()
                ]
                if not alternatives:
                    raise PrincipalWhitelistError(
                        f"no alternative principal in PrincipalsConfig for owner {owner!r}"
                    )
                other = alternatives[0]

        id_where = candidate.id_param_where or "path"
        id_name = candidate.id_param_name or "id"
        owned_id = candidate.sample_resource_id or "1"
        nonexistent_id = _make_nonexistent_id(owned_id)

        gql_target: GraphQLTarget | None = None
        if candidate.protocol == "GRAPHQL":
            fp = plan.graphql_field_path or candidate.graphql_field_path or ("item",)
            gql_target = GraphQLTarget(
                operation_name=candidate.operation_name or "Query",
                field_path=fp,
            )

        # shared_tenancy 仅可由受信配置 PrincipalsConfig 提供，默认 UNKNOWN
        shared_tenancy = principals.shared_tenancy if principals is not None else "UNKNOWN"
        # 严格校验敏感字段必须为 JSON Pointer 形态（以 / 开头）
        clean_sensitive = tuple(
            f for f in plan.sensitive_fields if isinstance(f, str) and f.startswith("/")
        )

        return VerificationContract(
            contract_id=contract_id,
            hypothesis_id=hypothesis_id,
            vuln_class=plan.vuln_class,
            binding=ResourceBinding(
                endpoint_key=candidate.canonical_key,
                id_param=ParamLoc(where=id_where, name=id_name),
                owner_principal=owner,
                resource_id_owned=owned_id,
                resource_id_nonexistent=nonexistent_id,
            ),
            other_principal=other,
            protocol=candidate.protocol,
            graphql=gql_target,
            sensitive_fields=clean_sensitive,
            shared_tenancy=shared_tenancy,
            action_risk=candidate.action_risk,
            replay=None,
        )
