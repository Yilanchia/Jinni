"""四点差分 Verifier（纯函数，无 I/O，M1-17 / §3.4）。

严格按 §3.4 规则 1–9 与三项硬准入判据裁决：
1. 任一必需回执缺失或无 evidence_id → INDETERMINATE（MISSING_REPLAY / NO_EVIDENCE_ID）
2. 任一回执命中 CSRF / Nonce / 会话失效特征 → INDETERMINATE
3. 正样本基线失败 → INDETERMINATE（POSITIVE_BASELINE_FAILED）
4. GraphQL 按 operationName + field_path + errors[].path 判定
5. 实验组与负样本 / 软 404 模板同形 → RETRACTED（SOFT404_MATCH）；基线低置信度不得 CONFIRMED
6. 私有数据实证校验；仅公开字段 → RETRACTED（PUBLIC_DATA_ONLY）
7. shared_tenancy != NO → NEEDS_HUMAN_INPUT（SHARED_TENANT_UNKNOWN）
8. 三项硬准入全部满足 → CONFIRMED（FOUR_POINT_PASS）
"""

from __future__ import annotations

import json
from typing import Any

from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import SpanRef
from jinni.contracts.egress import ExecuteReceipt
from jinni.contracts.enums import (
    ActionRisk,
    EvidenceRole,
    FindingStatus,
    Outcome,
    ReasonCode,
    VulnClass,
)
from jinni.contracts.finding import EvidenceItem
from jinni.contracts.verification import Verdict, VerificationContract
from jinni.packs.webapi.fingerprint import (
    AuthFailureRuleSet,
    HostBaseline,
    detect_auth_failure,
    matches_soft404,
)
from jinni.packs.webapi.graphql import FieldOutcome, evaluate_graphql_response
from jinni.packs.webapi.normalize import normalize_response, response_similarity

DEFAULT_PUBLIC_POINTERS: frozenset[str] = frozenset(
    {
        "/id",
        "/name",
        "/title",
        "/slug",
        "/avatar",
        "/public_name",
        "/status",
        "/code",
        "/data/id",
        "/data/name",
        "/data/title",
        "/data/slug",
        "/data/avatar",
        "/data/public_name",
    }
)

_ENVELOPE_OR_META_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "code",
        "status",
        "ok",
        "success",
        "msg",
        "message",
        "error",
        "err",
        "errno",
        "error_code",
        "api_version",
        "version",
        "ver",
        "timestamp",
        "ts",
        "time",
        "request_id",
        "trace_id",
        "correlation_id",
        "locale",
        "lang",
        "type",
        "kind",
        "page",
        "limit",
        "offset",
        "total",
        "count",
        "meta",
    }
)


class VerifierConfig(ContractModel):
    version: int = 1
    similarity_threshold: float = 0.85
    public_fields: frozenset[str] = DEFAULT_PUBLIC_POINTERS
    auth_failure_rules: AuthFailureRuleSet = AuthFailureRuleSet()


class ReplayObservation(ContractModel):
    """单次重放回执及其脱敏响应体（由调用方从 CAS/账本装配，Verifier 不做 I/O）。"""

    receipt: ExecuteReceipt
    principal: str
    body: str = ""
    content_type: str = "application/json"
    locator: str | None = None


def _resolve_json_pointer(doc: Any, pointer: str) -> Any:
    if not pointer.startswith("/"):
        return None
    cur = doc
    for raw in pointer[1:].split("/"):
        seg = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list):
            try:
                idx = int(seg)
            except ValueError:
                return None
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _flatten_json_pointers(doc: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            escaped = str(k).replace("~", "~0").replace("/", "~1")
            ptr = f"{prefix}/{escaped}"
            if isinstance(v, (dict, list)):
                out.update(_flatten_json_pointers(v, ptr))
            else:
                out[ptr] = v
    elif isinstance(doc, list):
        for idx, item in enumerate(doc):
            ptr = f"{prefix}/{idx}"
            if isinstance(item, (dict, list)):
                out.update(_flatten_json_pointers(item, ptr))
            else:
                out[ptr] = item
    return out


def _build_evidence_items(
    roles_obs: list[tuple[EvidenceRole, ReplayObservation]],
) -> tuple[EvidenceItem, ...]:
    items: list[EvidenceItem] = []
    for role, obs in roles_obs:
        ev_id = obs.receipt.evidence_id
        if ev_id is None:
            continue
        loc = obs.locator or SpanRef(
            artifact_id=ev_id, part="response", unit="line", start=1, end=1
        ).to_locator()
        summary = (
            f"role={role.value} principal={obs.principal} "
            f"status={obs.receipt.status_code} outcome={obs.receipt.outcome.value}"
        )[:280]
        items.append(
            EvidenceItem(
                role=role,
                principal=obs.principal,
                gateway_evidence_id=ev_id,
                artifact_locator=loc,
                summary=summary,
            )
        )
    return tuple(items)


def _looks_like_business_error_envelope(doc: Any) -> bool:
    """启发式识别全站 200 下的显式业务错误包络（如 ok=false / success=false / 非空 error）。"""
    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False or doc.get("success") is False:
        return True
    err = doc.get("error") if "error" in doc else doc.get("err")
    if isinstance(err, str) and err.strip():
        return True
    return isinstance(err, dict) and bool(err)


def _is_meaningful_private_scalar(
    ptr: str,
    val: Any,
    *,
    config: VerifierConfig,
    neg_flat: dict[str, Any],
    echo_values: frozenset[str],
) -> tuple[bool, bool]:
    """判定隐式模式下单个标量是否可作为私有数据候选，返回 (is_private, is_public_or_meta)。"""
    if val is None or val == "" or isinstance(val, bool):
        return False, False
    if isinstance(val, int) and val == 0:
        return False, True
    if ptr in neg_flat:
        return False, True
    if str(val) in echo_values:
        return False, True
    leaf = ptr.rsplit("/", 1)[-1].lower()
    if ptr in config.public_fields or leaf in _ENVELOPE_OR_META_KEYS:
        return False, True
    return True, False


def _has_private_data_match(
    contract: VerificationContract,
    pos_body: str,
    neg_body: str,
    exp_body: str,
    config: VerifierConfig,
) -> tuple[bool, bool, bool]:
    """返回 (has_private_match, only_public_match, inferred_without_explicit_fields)。"""
    try:
        pos_doc = json.loads(pos_body)
        exp_doc = json.loads(exp_body)
    except json.JSONDecodeError:
        return False, False, False

    neg_flat: dict[str, Any] = {}
    try:
        neg_doc = json.loads(neg_body)
        neg_flat = _flatten_json_pointers(neg_doc)
    except json.JSONDecodeError:
        neg_doc = None

    if contract.sensitive_fields:
        matched_private = False
        matched_public = False
        for ptr in contract.sensitive_fields:
            pv = _resolve_json_pointer(pos_doc, ptr)
            ev = _resolve_json_pointer(exp_doc, ptr)
            if pv is not None and ev is not None and pv == ev and pv != "":
                # 若负样本同指针返回完全相同的值或属于公开字段，不视为私有实证
                if (
                    neg_doc is not None and _resolve_json_pointer(neg_doc, ptr) == pv
                ) or ptr in config.public_fields:
                    matched_public = True
                else:
                    matched_private = True
        return matched_private, (not matched_private and matched_public), False

    # 未显式提供 sensitive_fields：严禁业务错误包络、公共包络键、回显 ID、布尔/0 常量伪造实证
    if _looks_like_business_error_envelope(exp_doc):
        return False, True, True

    pos_flat = _flatten_json_pointers(pos_doc)
    exp_flat = _flatten_json_pointers(exp_doc)
    echo_values = frozenset({contract.binding.resource_id_owned})
    matched_private = False
    matched_public = False
    for ptr, pv in pos_flat.items():
        if ptr not in exp_flat or exp_flat[ptr] != pv:
            continue
        is_priv, is_pub = _is_meaningful_private_scalar(
            ptr, pv, config=config, neg_flat=neg_flat, echo_values=echo_values
        )
        if is_priv:
            matched_private = True
        elif is_pub:
            matched_public = True
    return matched_private, (not matched_private and matched_public), True


def verify_contract(
    contract: VerificationContract,
    observations: dict[str, ReplayObservation],
    baseline: HostBaseline,
    *,
    config: VerifierConfig | None = None,
    write_approved: bool = False,
) -> Verdict:
    """纯函数四点差分裁决器。"""
    cfg = config or VerifierConfig()
    metrics: dict[str, float] = {
        "config_version": float(cfg.version),
        "baseline_low_confidence": 1.0 if baseline.confidence == "LOW_CONFIDENCE" else 0.0,
    }

    if contract.action_risk is ActionRisk.STATE_MUTATING and not write_approved:
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.WRITE_INTENT_UNKNOWN,),
            metrics=metrics,
        )

    # 规则 1：检查必需回执与 evidence_id
    if contract.replay is None:
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.MISSING_REPLAY,),
            metrics=metrics,
        )

    exp_role = (
        EvidenceRole.ANON_REPLAY
        if contract.vuln_class is VulnClass.UNAUTH
        else EvidenceRole.CROSS_PRINCIPAL_REPLAY
    )
    exp_receipt_id = (
        contract.replay.anon
        if contract.vuln_class is VulnClass.UNAUTH
        else contract.replay.cross
    )
    expected_exp_principal = (
        "anon" if contract.vuln_class is VulnClass.UNAUTH else contract.other_principal
    )
    owner = contract.binding.owner_principal
    required_slots: list[tuple[EvidenceRole, str | None, str | None]] = [
        (EvidenceRole.POSITIVE_BASELINE, contract.replay.positive, owner),
        (EvidenceRole.NEGATIVE_BASELINE, contract.replay.negative, owner),
        (exp_role, exp_receipt_id, expected_exp_principal),
    ]

    resolved: list[tuple[EvidenceRole, ReplayObservation]] = []
    for role, rid, expected_principal in required_slots:
        if rid is None or rid not in observations:
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                metrics=metrics,
            )
        obs = observations[rid]
        if expected_principal is not None and obs.principal != expected_principal:
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                metrics=metrics,
            )
        if obs.receipt.outcome in (Outcome.TRANSPORT_ERROR, Outcome.BLOCKED_BY_POLICY):
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                metrics=metrics,
            )
        if obs.receipt.evidence_id is None:
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.NO_EVIDENCE_ID,),
                metrics=metrics,
            )
        resolved.append((role, obs))

    evidence_items = _build_evidence_items(resolved)
    pos_obs = resolved[0][1]
    neg_obs = resolved[1][1]
    exp_obs = resolved[2][1]

    # 规则 2：CSRF / Nonce / 会话失效特征
    for _, obs in resolved:
        auth_rc = detect_auth_failure(
            obs.receipt.status_code or 0,
            obs.receipt.response_headers_sanitized,
            obs.body,
            rules=cfg.auth_failure_rules,
        )
        if auth_rc is not None:
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(auth_rc,),
                evidence=evidence_items,
                metrics=metrics,
            )

    # 规则 3：正样本基线必须成功（2xx 且非软 404）
    pos_status = pos_obs.receipt.status_code or 0
    pos_soft404, _ = matches_soft404(
        baseline,
        pos_status,
        pos_obs.body,
        content_type=pos_obs.content_type,
        similarity_threshold=cfg.similarity_threshold,
    )
    if pos_obs.receipt.outcome is not Outcome.OK or not (200 <= pos_status < 300) or pos_soft404:
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.POSITIVE_BASELINE_FAILED,),
            evidence=evidence_items,
            metrics=metrics,
        )

    # 规则 4：GraphQL 细粒度判定（含目标字段值一致性检查）
    if contract.protocol == "GRAPHQL" and contract.graphql is not None:
        pos_gql = evaluate_graphql_response(pos_obs.body, contract.graphql)
        if pos_gql.outcome is not FieldOutcome.OK:
            return Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.POSITIVE_BASELINE_FAILED,),
                evidence=evidence_items,
                metrics=metrics,
            )
        exp_gql = evaluate_graphql_response(exp_obs.body, contract.graphql)
        if exp_gql.outcome is FieldOutcome.ERRORED:
            status = (
                FindingStatus.RETRACTED if exp_gql.auth_denied else FindingStatus.INDETERMINATE
            )
            return Verdict(
                status=status,
                reason_codes=(ReasonCode.GRAPHQL_PARTIAL_ERROR,),
                evidence=evidence_items,
                metrics=metrics,
            )
        if exp_gql.outcome in (FieldOutcome.NULL, FieldOutcome.ABSENT):
            return Verdict(
                status=FindingStatus.RETRACTED,
                reason_codes=(ReasonCode.GRAPHQL_PARTIAL_ERROR,),
                evidence=evidence_items,
                metrics=metrics,
            )
        # 校验目标字段值一致（防止目标字段被脱敏/掩码后仍借其他字段通过）
        if not isinstance(pos_gql.value, (dict, list)) or not isinstance(
            exp_gql.value, (dict, list)
        ):
            if pos_gql.value != exp_gql.value or pos_gql.value in (None, ""):
                return Verdict(
                    status=FindingStatus.RETRACTED,
                    reason_codes=(ReasonCode.PUBLIC_DATA_ONLY,),
                    evidence=evidence_items,
                    metrics=metrics,
                )
        else:
            pos_sub = _flatten_json_pointers(pos_gql.value)
            exp_sub = _flatten_json_pointers(exp_gql.value)
            echo_values = frozenset({contract.binding.resource_id_owned})
            sub_match = any(
                k in exp_sub
                and exp_sub[k] == v
                and _is_meaningful_private_scalar(
                    k, v, config=cfg, neg_flat={}, echo_values=echo_values
                )[0]
                for k, v in pos_sub.items()
            )
            if not sub_match:
                return Verdict(
                    status=FindingStatus.RETRACTED,
                    reason_codes=(ReasonCode.PUBLIC_DATA_ONLY,),
                    evidence=evidence_items,
                    metrics=metrics,
                )

    # 规则 5：实验组状态硬准入 + 与负样本 / 软 404 模板对比
    noise_set = frozenset(baseline.noise_fields)
    neg_norm = normalize_response(
        neg_obs.body, content_type=neg_obs.content_type, noise_fields=noise_set
    )
    exp_norm = normalize_response(
        exp_obs.body, content_type=exp_obs.content_type, noise_fields=noise_set
    )
    sim_neg = response_similarity(exp_norm, neg_norm)
    is_soft404, sim_soft404 = matches_soft404(
        baseline,
        exp_obs.receipt.status_code or 0,
        exp_obs.body,
        content_type=exp_obs.content_type,
        similarity_threshold=cfg.similarity_threshold,
    )
    metrics["similarity_to_negative"] = round(sim_neg, 4)
    metrics["similarity_to_soft404"] = round(sim_soft404, 4)

    exp_status = exp_obs.receipt.status_code or 0
    neg_status = neg_obs.receipt.status_code or 0
    if (
        exp_status in (401, 403, 404)
        or is_soft404
        or (exp_status == neg_status and sim_neg >= cfg.similarity_threshold)
    ):
        return Verdict(
            status=FindingStatus.RETRACTED,
            reason_codes=(ReasonCode.SOFT404_MATCH,),
            evidence=evidence_items,
            metrics=metrics,
        )
    # 强制要求实验组 Outcome.OK 且 2xx 成功状态（5xx/429/3xx/4xx 绝不可判 CONFIRMED）
    if (
        exp_obs.receipt.outcome is not Outcome.OK
        or exp_status >= 500
        or exp_status == 429
        or not (200 <= exp_status < 300)
    ):
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.MISSING_REPLAY,),
            evidence=evidence_items,
            metrics=metrics,
        )

    # 基线低置信度不得 CONFIRMED（V12）
    if baseline.confidence == "LOW_CONFIDENCE":
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.MISSING_REPLAY,),
            evidence=evidence_items,
            metrics=metrics,
        )

    # 规则 6：私有数据实证校验
    has_private, only_public, inferred_implicit = _has_private_data_match(
        contract, pos_obs.body, neg_obs.body, exp_obs.body, cfg
    )
    if not has_private:
        if only_public:
            return Verdict(
                status=FindingStatus.RETRACTED,
                reason_codes=(ReasonCode.PUBLIC_DATA_ONLY,),
                evidence=evidence_items,
                metrics=metrics,
            )
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.PUBLIC_DATA_ONLY,),
            evidence=evidence_items,
            metrics=metrics,
        )

    # 未显式指定 sensitive_fields 时不得直判 CONFIRMED，最高降级为 NEEDS_HUMAN_INPUT
    if inferred_implicit:
        return Verdict(
            status=FindingStatus.NEEDS_HUMAN_INPUT,
            reason_codes=(ReasonCode.PUBLIC_DATA_ONLY,),
            evidence=evidence_items,
            questions_for_human=(
                f"端点 {contract.binding.endpoint_key} 未显式配置 sensitive_fields，"
                "请人工确认实验组响应中命中的同值字段是否属于受保护的私有敏感数据？",
            ),
            metrics=metrics,
        )

    # 规则 7：共享租户未明或为 YES -> NEEDS_HUMAN_INPUT
    if contract.shared_tenancy != "NO":
        return Verdict(
            status=FindingStatus.NEEDS_HUMAN_INPUT,
            reason_codes=(ReasonCode.SHARED_TENANT_UNKNOWN,),
            evidence=evidence_items,
            questions_for_human=(
                f"请确认主体 {contract.binding.owner_principal} 与 "
                f"{contract.other_principal or 'anon'} 在端点 {contract.binding.endpoint_key} "
                f"是否属于同一共享租户/工作区（当前 shared_tenancy={contract.shared_tenancy}）？",
            ),
            metrics=metrics,
        )

    # 规则 8：三项硬准入全部满足 -> CONFIRMED
    return Verdict(
        status=FindingStatus.CONFIRMED,
        reason_codes=(ReasonCode.FOUR_POINT_PASS,),
        evidence=evidence_items,
        metrics=metrics,
    )
