"""M2-13: SurfaceTriageWorker —— 审阅增量暴露端点并提出受限待验证候选（零 ledger 依赖）。"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from jinni.common.json_util import strip_json_fence
from jinni.contracts.enums import VulnClass
from jinni.contracts.llm import LLMRouter, StructuredLLMRouter
from jinni.packs.webapi.workers.base import (
    EndpointCandidate,
    TriageProposal,
    reject_confirmed_payload,
)

_TRIAGE_SYSTEM_PROMPT = (
    "You are SurfaceTriageWorker for API authorization auditing. "
    "Given structured EKG endpoint summaries (NO raw untrusted bodies), identify endpoints "
    "worth authorization verification (BOLA, BFLA, UNAUTH). "
    "Output ONLY a raw JSON object (no markdown fences): "
    '{"proposals": [{"endpoint_node_id": "<copy node_id>", '
    '"endpoint_key": "<copy path_template>", '
    '"vuln_class": "BOLA"|"BFLA"|"UNAUTH", "priority": "HIGH"|"MEDIUM"|"LOW", '
    '"rationale": "<=280 chars"}]}. '
    "Use BOLA ONLY for endpoints that accept a resource ID parameter (id_param_name is non-null "
    "or path_template contains {id}). For routes without resource IDs (e.g. _debug/admin/export), "
    "propose UNAUTH ONLY if response_field_pointers indicate sensitive/private data; skip public "
    "collection/list endpoints without resource IDs or sensitive fields. "
    "If source_missing_auth_hint is true and source_auth_guards is empty (unauthenticated handler "
    "in source, e.g. /admin/), prefer UNAUTH and HIGH priority even if the path has an ID param. "
    "NEVER output status, verdict, or CONFIRMED; only propose candidates for independent Verifier."
)


class SurfaceTriageWorker:
    """审阅增量 EKG 端点摘要并输出受限 TriageProposal 列表。"""

    def __init__(self, router: LLMRouter) -> None:
        self._router = router

    def triage(
        self,
        candidates: Sequence[EndpointCandidate],
        *,
        evidence_refs: Sequence[str] = (),
    ) -> tuple[TriageProposal, ...]:
        # 空增量绝对 0 Token：不触发任何 LLM 调用
        if not candidates:
            return ()

        valid_nodes = {c.node_id: c for c in candidates}
        # 仅发送剥离不可信自由文本后的受限安全投影，不泄露 graphql_query/原始样本值
        summary_payload = [c.to_worker_prompt_dict() for c in candidates]
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _TRIAGE_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps({"endpoints": summary_payload}, ensure_ascii=False),
            },
        ]

        def _validate(raw_content: str) -> tuple[TriageProposal, ...]:
            parsed = json.loads(strip_json_fence(raw_content))
            if not isinstance(parsed, dict):
                raise ValueError("triage output must be a JSON object")
            reject_confirmed_payload(parsed)
            raw_list = parsed.get("proposals")
            if not isinstance(raw_list, list):
                raise ValueError("triage output missing 'proposals' list")
            out: list[TriageProposal] = []
            seen: set[tuple[str, VulnClass]] = set()
            for item in raw_list:
                if not isinstance(item, dict):
                    raise ValueError("each proposal must be a JSON object")
                reject_confirmed_payload(item)
                prop = TriageProposal.model_validate(item)
                # 防幻觉：仅接受真实存在于本次增量中的端点节点
                ep = valid_nodes.get(prop.endpoint_node_id)
                if ep is None:
                    continue
                dedup_key = (ep.node_id, prop.vuln_class)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                out.append(
                    TriageProposal(
                        endpoint_node_id=ep.node_id,
                        endpoint_key=ep.canonical_key,
                        vuln_class=prop.vuln_class,
                        priority=prop.priority,
                        rationale=prop.rationale,
                    )
                )
            return tuple(out)

        if isinstance(self._router, StructuredLLMRouter):
            proposals, _ = self._router.complete_structured(
                "WORKER",
                messages,
                validator=_validate,
                evidence_refs=evidence_refs,
            )
            assert proposals is not None
            return proposals

        resp = self._router.complete("WORKER", messages)
        return _validate(resp.content)
