"""M2-13: LLM 驱动的 Supervisor 编排内核（EKG Delta → Workers → 独立 Verifier → FindingRecord）。

核心安全与成本铁律：
1. 空 GraphDelta（`delta.is_empty == True`）绝对 0 Token：直接短路返回，不调用任何 LLM 或 Worker。
2. 独立 Verifier 不可绕过：Worker 仅持有受限权限（`WorkerPtgHandle` 禁止转移至 `CONFIRMED`），
   仅产出候选提案与 `VerificationContract`；终态 `CONFIRMED` 必经独立 `verify_contract` 裁决。
3. 延续 M2-10 双键约定：账本 intent 键按步唯一，网关 `ExecuteRequest` 使用逻辑操作键，
   无缝兼容 `ReplayEgress` 与 `HttpGatewayClient`。
4. 降级与预算守卫：`LLMDegradedToHuman` → `NEEDS_HUMAN_INPUT`（保留证据引用）；
   `LLMBudgetExhausted` / 预算触顶 → `BUDGET_EXHAUSTED`。
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from jinni.common.clock import Clock
from jinni.common.idgen import IdGen
from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import Artifact, ExtractedFacts
from jinni.contracts.egress import ApprovalRef, ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import (
    ActionRisk,
    ActionType,
    ArtifactKind,
    FindingStatus,
    HypothesisStatus,
    Outcome,
    ReasonCode,
    Trust,
    VulnClass,
)
from jinni.contracts.finding import CostMetrics, FindingRecord
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.contracts.verification import (
    ParamLoc,
    ReplaySet,
    Verdict,
)
from jinni.gateway.port import EgressPort
from jinni.gateway.server import compute_http_request_digest
from jinni.gateway.vault import normalize_origin
from jinni.graph.delta import GraphDelta
from jinni.graph.ptg import PtgStore
from jinni.kernel.approvals import get_approved_ref
from jinni.kernel.orchestrator import (
    _action_risk_for_method,
    _build_graphql_body_b64,
    _build_url,
    _load_body_from_cas,
    _pick_id_param,
    load_host_baseline,
    register_artifact,
    save_host_baseline,
)
from jinni.ledger.cas import Cas
from jinni.ledger.errors import IllegalTransition
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.llm.router import (
    LLMBudgetExhausted,
    LLMDegradedToHuman,
    LLMRouter,
    TieredLLMRouter,
)
from jinni.materials.taint import UnprivilegedExtractor
from jinni.packs.webapi.fingerprint import BaselineSample, HostBaseline, build_host_baseline
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.verifier import ReplayObservation, VerifierConfig, verify_contract
from jinni.packs.webapi.workers.authz_diff import AuthzDiffWorker
from jinni.packs.webapi.workers.base import (
    EndpointCandidate,
    PrincipalWhitelistError,
    WorkerPermissionError,
)
from jinni.packs.webapi.workers.triage import SurfaceTriageWorker
from jinni.report.render import assert_no_credentials

RESUMABLE_INDETERMINATE_REASONS: frozenset[str] = frozenset(
    {
        ReasonCode.SESSION_EXPIRED.value,
        ReasonCode.CSRF_DETECTED.value,
    }
)


def list_resumable_hypotheses(
    db_path: Path | str,
    task_id: str | None = None,
    *,
    hypothesis_id: str | None = None,
) -> list[dict[str, Any]]:
    """查询因 SESSION_EXPIRED / CSRF_DETECTED 挂起为 INDETERMINATE 的可续跑假设。"""
    sql = (
        "SELECT node_id, task_id, vuln_class, target_endpoint_node, title"
        " FROM ptg_nodes WHERE type='Hypothesis' AND status='INDETERMINATE'"
    )
    params: list[Any] = []
    if task_id is not None:
        sql += " AND task_id=?"
        params.append(task_id)
    if hypothesis_id is not None:
        sql += " AND node_id=?"
        params.append(hypothesis_id)
    sql += " ORDER BY created_at ASC, node_id ASC"

    items: list[dict[str, Any]] = []
    for row in read_all(db_path, sql, tuple(params)):
        hid = str(row["node_id"])
        latest = read_one(
            db_path,
            "SELECT to_status, reason_code FROM hypothesis_transitions"
            " WHERE hypothesis_id=? ORDER BY tr_id DESC LIMIT 1",
            (hid,),
        )
        if latest is None:
            continue
        if (
            str(latest["to_status"]) != HypothesisStatus.INDETERMINATE.value
            or str(latest["reason_code"]) not in RESUMABLE_INDETERMINATE_REASONS
        ):
            continue
        cnt_row = read_one(
            db_path,
            "SELECT COUNT(*) FROM hypothesis_transitions"
            " WHERE hypothesis_id=? AND to_status='INVESTIGATING'",
            (hid,),
        )
        resume_epoch = max(1, int(cnt_row[0]) if cnt_row is not None else 1)
        items.append(
            {
                "task_id": str(row["task_id"]),
                "hypothesis_id": hid,
                "vuln_class": str(row["vuln_class"]),
                "target_endpoint_node": str(row["target_endpoint_node"]),
                "title": str(row["title"]),
                "reason_code": str(latest["reason_code"]),
                "resume_epoch": resume_epoch,
            }
        )
    return items


def _build_rest_body_b64(
    id_param: ParamLoc,
    resource_id: str,
    *,
    base_payload: Mapping[str, Any] | None = None,
) -> str | None:
    if base_payload is None and id_param.where != "body":
        return None
    doc: dict[str, Any] = dict(base_payload or {})
    if id_param.where == "body":
        doc[id_param.name] = resource_id
    encoded = json.dumps(doc, ensure_ascii=False, sort_keys=True)
    assert_no_credentials(encoded)
    return base64.b64encode(encoded.encode("utf-8")).decode("ascii")


class WorkerPtgHandle:
    """授予 Worker 的受限 PTG 写入句柄：架构层面禁止直接转移至 CONFIRMED。"""

    def __init__(self, ptg: PtgStore) -> None:
        self._ptg = ptg

    def transition(
        self,
        hypothesis_id: str,
        to_status: HypothesisStatus,
        reason_code: ReasonCode | str,
        *,
        refresh_credentials: bool = False,
    ) -> None:
        if to_status is HypothesisStatus.CONFIRMED:
            raise WorkerPermissionError(
                "Worker is strictly forbidden from transitioning a hypothesis to CONFIRMED; "
                "only independent Verifier may produce CONFIRMED verdicts"
            )
        self._ptg.transition(
            hypothesis_id,
            to_status,
            reason_code,
            refresh_credentials=refresh_credentials,
        )


class SupervisorRunResult(ContractModel):
    delta_id: str
    skipped_empty_delta: bool = False
    proposed_hypotheses: tuple[str, ...] = ()
    verdicts: dict[str, FindingStatus] = {}
    finding_ids: tuple[str, ...] = ()
    llm_calls: int = 0
    http_requests_sent: int = 0


class Supervisor:
    """M2-13 LLM 驱动编排器：串联 EKG Delta、Workers、EgressPort 与独立 Verifier。"""

    def __init__(
        self,
        *,
        db_path: Path | str,
        writer: Writer,
        cas: Cas,
        clock: Clock,
        idgen: IdGen,
        router: LLMRouter,
        extractor: UnprivilegedExtractor | None = None,
        triage_worker: SurfaceTriageWorker | None = None,
        authz_worker: AuthzDiffWorker | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.writer = writer
        self.cas = cas
        self.clock = clock
        self.idgen = idgen
        self.router = router
        self.extractor = extractor
        self.ptg = PtgStore(writer, clock, idgen)
        self.worker_ptg = WorkerPtgHandle(self.ptg)
        self.intents = IntentStore(writer, clock, cas)
        self.triage_worker = triage_worker or SurfaceTriageWorker(router)
        self.authz_worker = authz_worker or AuthzDiffWorker(router)

    def _router_call_count(self) -> int:
        if isinstance(self.router, TieredLLMRouter):
            return self.router.total_calls
        return 0

    def _router_tokens(self) -> tuple[int, int]:
        if isinstance(self.router, TieredLLMRouter):
            return self.router.total_prompt_tokens, self.router.total_completion_tokens
        return 0, 0

    def _next_step_seq(self, task_id: str) -> int:
        row = read_one(
            self.db_path,
            "SELECT COALESCE(MAX(step_seq), 0) FROM step_intents WHERE task_id=?",
            (task_id,),
        )
        return (int(row[0]) if row else 0) + 1

    def _load_candidate_by_node_id(
        self,
        task_id: str,
        ep_id: str,
        *,
        extraction_schema: dict[str, Any] | None = None,
        endpoint_artifacts: dict[str, Artifact] | None = None,
    ) -> EndpointCandidate | None:
        ep = read_one(
            self.db_path,
            "SELECT node_id, canonical_key, attrs_json FROM ekg_nodes"
            " WHERE task_id=? AND node_id=? AND type='Endpoint'",
            (task_id, ep_id),
        )
        if ep is None:
            return None
        ep_key = str(ep["canonical_key"])
        ep_attrs = json.loads(str(ep["attrs_json"]))
        method = str(ep_attrs.get("method", "GET")).upper()
        risk = _action_risk_for_method(method, ep_attrs)
        status_codes = tuple(
            int(c) for c in ep_attrs.get("status_codes", []) if isinstance(c, int)
        )
        param_rows = read_all(
            self.db_path,
            "SELECT n.attrs_json FROM ekg_edges e"
            " JOIN ekg_nodes n ON e.dst = n.node_id"
            " WHERE e.task_id=? AND e.src=? AND e.rel='HAS_PARAM'"
            " ORDER BY n.canonical_key ASC",
            (task_id, ep_id),
        )
        picked = _pick_id_param(param_rows)
        prin_rows = read_all(
            self.db_path,
            "SELECT n.canonical_key FROM ekg_edges e"
            " JOIN ekg_nodes n ON e.src = n.node_id"
            " WHERE e.task_id=? AND e.dst=? AND e.rel='OBSERVED_AS'"
            " ORDER BY n.canonical_key ASC",
            (task_id, ep_id),
        )
        observed_principals = tuple(str(r[0]) for r in prin_rows)

        # 若配置了无权提取器且关联了 UNTRUSTED_EXTERNAL Artifact，先经 L3 提取受限事实
        facts: ExtractedFacts | None = None
        if (
            self.extractor is not None
            and endpoint_artifacts is not None
            and ep_id in endpoint_artifacts
            and extraction_schema is not None
        ):
            facts = self.extractor.extract(endpoint_artifacts[ep_id], extraction_schema)

        raw_fp = ep_attrs.get("graphql_field_path") or []
        gql_fp = tuple(p for p in raw_fp if isinstance(p, (str, int)))
        raw_ptrs = ep_attrs.get("response_field_pointers") or []
        resp_ptrs = tuple(str(p) for p in raw_ptrs if isinstance(p, str))[:32]
        src_hints = ep_attrs.get("source_hints")
        src_defined_at: str | None = None
        src_missing_auth = False
        src_guards: tuple[str, ...] = ()
        if isinstance(src_hints, dict):
            rel = src_hints.get("rel_path")
            line = src_hints.get("line")
            if isinstance(rel, str) and rel:
                src_defined_at = f"{rel}:{line}" if isinstance(line, int) else rel
            src_missing_auth = bool(src_hints.get("missing_auth_hint", False))
            raw_guards = src_hints.get("auth_decorators") or []
            src_guards = tuple(str(g) for g in raw_guards if isinstance(g, str))[:8]
        return EndpointCandidate(
            node_id=ep_id,
            canonical_key=ep_key,
            method=method,
            host=str(ep_attrs.get("host", "api.example.com")),
            path_template=str(ep_attrs.get("path_template", "/")),
            protocol="GRAPHQL"
            if str(ep_attrs.get("protocol", "REST")).upper() == "GRAPHQL"
            else "REST",
            status_codes=status_codes,
            observed_principals=observed_principals,
            id_param_where=picked[0].where if picked is not None else None,
            id_param_name=picked[0].name if picked is not None else None,
            sample_resource_id=picked[1] if picked is not None else None,
            action_risk=risk,
            operation_name=(
                str(ep_attrs["operation_name"])
                if ep_attrs.get("operation_name") is not None
                else None
            ),
            graphql_op_type=(
                str(ep_attrs["graphql_op_type"])
                if ep_attrs.get("graphql_op_type") is not None
                else None
            ),
            graphql_field_path=gql_fp,
            graphql_query=(
                str(ep_attrs["graphql_query"])
                if ep_attrs.get("graphql_query") is not None
                else None
            ),
            response_field_pointers=resp_ptrs,
            extracted_facts=facts,
            source_defined_at=src_defined_at,
            source_missing_auth_hint=src_missing_auth,
            source_auth_guards=src_guards,
        )

    def _load_delta_candidates(
        self,
        task_id: str,
        delta: GraphDelta,
        *,
        extraction_schema: dict[str, Any] | None = None,
        endpoint_artifacts: dict[str, Artifact] | None = None,
    ) -> tuple[EndpointCandidate, ...]:
        """仅加载本次 GraphDelta 涉及的新增/变更 Endpoint 节点并构建受限摘要。"""
        ep_ids: list[str] = []
        seen: set[str] = set()
        for item in (*delta.added, *delta.changed):
            if item.get("kind") == "node" and item.get("type") == "Endpoint":
                nid = str(item.get("node_id", ""))
                if nid and nid not in seen:
                    seen.add(nid)
                    ep_ids.append(nid)

        candidates: list[EndpointCandidate] = []
        for ep_id in ep_ids:
            cand = self._load_candidate_by_node_id(
                task_id,
                ep_id,
                extraction_schema=extraction_schema,
                endpoint_artifacts=endpoint_artifacts,
            )
            if cand is not None:
                candidates.append(cand)
        return tuple(candidates)

    def _execute_slot(
        self,
        *,
        task_id: str,
        hypothesis_id: str,
        egress: EgressPort,
        method: str,
        url: str,
        principal: str,
        slot_name: str,
        principals: PrincipalsConfig | None = None,
        body_b64: str | None = None,
        action_risk: ActionRisk = ActionRisk.READ_ONLY,
        approval: ApprovalRef | None = None,
        resume_epoch: int = 0,
    ) -> tuple[str | None, ExecuteReceipt | None, str, bool]:
        """双键约定执行单个重放槽位：账本按步唯一 intent 键，网关按逻辑操作键去重。"""
        if action_risk is ActionRisk.STATE_MUTATING and approval is None:
            raise ValueError("STATE_MUTATING execution requires a valid ApprovalRef")
        # P0-3 双重硬校验：非 anon 主体必须严格属于当前任务 PrincipalsConfig 白名单
        p_norm = principal.strip().lower()
        if not p_norm:
            raise PrincipalWhitelistError("empty principal is forbidden")
        if p_norm != "anon":
            if principals is None:
                raise PrincipalWhitelistError(
                    f"principal {principal!r} rejected: task PrincipalsConfig is not provided"
                )
            allowed_set = {pr.principal.strip().lower() for pr in principals.principals}
            if p_norm not in allowed_set:
                raise PrincipalWhitelistError(
                    f"principal {principal!r} is outside task PrincipalsConfig whitelist"
                )

        seq = self._next_step_seq(task_id)
        intent_id = self.idgen.new_id("int")
        # 先构造规范化 ExecuteRequest 以对齐 str(req.url) 与网关侧 request_digest 校验
        probe_req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent_id,
            idempotency_key="pending",
            method=method,  # type: ignore[arg-type]
            url=url,  # type: ignore[arg-type]
            headers={"Content-Type": "application/json"} if body_b64 is not None else {},
            body_b64=body_b64,
            principal=principal,
            action_risk=action_risk,
            approval=approval,
        )
        digest = compute_http_request_digest(
            method=probe_req.method,
            url=str(probe_req.url),
            principal=probe_req.principal,
            body_b64=probe_req.body_b64,
        )
        ledger_key = f"{hypothesis_id}:{slot_name}:seq{seq}"
        if resume_epoch > 0:
            gateway_op_key = f"{hypothesis_id}:r{resume_epoch}:{slot_name}:{digest[:16]}"
        else:
            gateway_op_key = f"{hypothesis_id}:{slot_name}:{digest[:16]}"
        req = probe_req.model_copy(update={"idempotency_key": gateway_op_key})

        intent = StepIntent(
            intent_id=intent_id,
            task_id=task_id,
            step_seq=seq,
            action_type=ActionType.HTTP_EXECUTE,
            action_risk=action_risk,
            idempotency_key=ledger_key,
            request_digest=digest,
            hypothesis_id=hypothesis_id,
        )
        precheck = BudgetCharge(d_steps=1, d_http_requests=1, reason="OK")
        begin_res = self.intents.begin(intent, precheck_charge=precheck)
        if begin_res.budget_outcome is not None and not begin_res.budget_outcome.ok:
            return None, None, "", False

        self.intents.mark_sent(intent_id)
        exec_rcp = egress.execute(req)

        rcp_id = self.idgen.new_id("rcp")
        art_id: str | None = None
        if exec_rcp.evidence_sha256 is not None:
            sha = exec_rcp.evidence_sha256
            size_bytes = len(self.cas.get(sha))
            art_model = Artifact(
                artifact_id=self.idgen.new_id("art"),
                kind=ArtifactKind.HTTP_RAW,
                trust=Trust.UNTRUSTED_EXTERNAL,
                sha256=sha,
                size_bytes=size_bytes,
                media_type="application/json",
                parent_id=None,
                sanitized=True,
            )
            art_id = register_artifact(self.writer, self.clock, task_id=task_id, artifact=art_model)

        step_rcp = StepReceipt(
            receipt_id=rcp_id,
            intent_id=intent_id,
            outcome=exec_rcp.outcome,
            evidence_artifact_id=art_id,
            summary={
                "status_code": exec_rcp.status_code,
                "evidence_id": exec_rcp.evidence_id,
                "slot": slot_name,
                "gateway_op_key": gateway_op_key,
                "attempt": exec_rcp.attempt,
                "block_reason": (
                    exec_rcp.block_reason.value if exec_rcp.block_reason is not None else None
                ),
            },
        )
        has_budget = (
            read_one(
                self.db_path,
                "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
                (task_id, task_id),
            )
            is not None
        )
        # P0-4 扣费边界对齐：若 egress 已挂载独立预算记录器，HTTP 请求（含重试）已实时扣减，
        # 此处仅原子扣减 d_steps=1；否则由 intents.commit 按实际 attempt 一次性补齐 HTTP 扣减。
        egress_charges_http = bool(getattr(egress, "has_budget_recorder", False))
        d_http = 0 if egress_charges_http else max(1, exec_rcp.attempt)
        charge_reason = "OK" if exec_rcp.outcome is Outcome.OK else "FAILED"
        charge = (
            BudgetCharge(d_steps=1, d_http_requests=d_http, reason=charge_reason)  # type: ignore[arg-type]
            if has_budget
            else None
        )
        commit_res = self.intents.commit(
            step_rcp,
            (),
            charge=charge,
            evidence_sha256=exec_rcp.evidence_sha256,
        )
        budget_ok = True if commit_res.budget_outcome is None else commit_res.budget_outcome.ok
        if egress_charges_http and exec_rcp.attempt == 0 and exec_rcp.block_reason is None:
            budget_ok = False
        body = _load_body_from_cas(self.cas, exec_rcp)
        return rcp_id, exec_rcp, body, budget_ok

    def _save_finding(
        self,
        *,
        task_id: str,
        hypothesis_id: str,
        title: str,
        vuln_class: VulnClass,
        target: str,
        verdict: Verdict,
        unverified_boundaries: tuple[str, ...] = (),
        llm_calls: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        http_requests_sent: int = 0,
    ) -> str:
        fid = self.idgen.new_id("fnd")
        now = self.clock.now_ms()
        record = FindingRecord(
            finding_id=fid,
            status=verdict.status,
            title=title,
            vuln_class=vuln_class,
            target=target,
            evidence_chain=verdict.evidence,
            reason_codes=verdict.reason_codes,
            reasoning_summary=(
                f"Supervisor 编排与独立 Verifier 裁决完成：{verdict.status.value}，"
                f"依据={','.join(r.value for r in verdict.reason_codes) or 'NONE'}。"
            ),
            unverified_boundaries=unverified_boundaries,
            questions_for_human=verdict.questions_for_human,
            cost_metrics=CostMetrics(
                llm_calls=llm_calls,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                http_requests_sent=http_requests_sent,
            ),
        )
        rec_json = record.model_dump_json()

        def _cmd(conn: Any) -> None:
            conn.execute(
                "INSERT OR REPLACE INTO findings"
                "(finding_id, task_id, hypothesis_id, status, record_json, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (fid, task_id, hypothesis_id, record.status.value, rec_json, now),
            )

        self.writer.run(_cmd, name="supervisor.save_finding")
        return fid

    def _record_triage_event(
        self,
        *,
        task_id: str,
        kind: str,
        delta_id: str,
        payload: dict[str, Any],
    ) -> None:
        now = self.clock.now_ms()
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)

        def _cmd(conn: Any) -> None:
            conn.execute(
                "INSERT INTO events(task_id, ts, kind, ref_id, payload) VALUES (?,?,?,?,?)",
                (task_id, now, kind, delta_id, payload_json),
            )

        self.writer.run(_cmd, name=f"supervisor.{kind.lower()}")

    def run_delta(
        self,
        task_id: str,
        delta: GraphDelta,
        *,
        egress: EgressPort,
        principals: PrincipalsConfig | None = None,
        baseline: HostBaseline | None = None,
        verifier_config: VerifierConfig | None = None,
        scheme: str = "https",
        extraction_schema: dict[str, Any] | None = None,
        endpoint_artifacts: dict[str, Artifact] | None = None,
    ) -> SupervisorRunResult:
        """执行完整闭环：空 Delta 0 Token 短路 → Triage → AuthzDiff → Egress → 独立 Verifier。"""
        # 1. 硬铁律：空 GraphDelta 绝对 0 Token，绝不调用 LLM
        if delta.is_empty:
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=True,
                llm_calls=0,
                http_requests_sent=0,
            )

        unknown_intent = read_one(
            self.db_path,
            "SELECT intent_id FROM step_intents WHERE task_id=? AND status='UNKNOWN' LIMIT 1",
            (task_id,),
        )
        if unknown_intent is not None:
            raise IllegalTransition(
                f"task {task_id} has UNKNOWN write intent {unknown_intent[0]}, "
                "manual recovery required"
            )

        start_calls = self._router_call_count()
        total_http_sent = 0

        try:
            candidates = self._load_delta_candidates(
                task_id,
                delta,
                extraction_schema=extraction_schema,
                endpoint_artifacts=endpoint_artifacts,
            )
        except LLMDegradedToHuman as exc:
            self._record_triage_event(
                task_id=task_id,
                kind="EXTRACTOR_DEGRADED",
                delta_id=delta.delta_id,
                payload={
                    "delta_id": delta.delta_id,
                    "reason": exc.reason,
                    "attempts": exc.attempts,
                    "last_error": exc.last_error,
                    "evidence_refs": list(exc.evidence_refs),
                },
            )
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=False,
                llm_calls=self._router_call_count() - start_calls,
                http_requests_sent=0,
            )
        except LLMBudgetExhausted as exc:
            self._record_triage_event(
                task_id=task_id,
                kind="EXTRACTOR_BUDGET_EXHAUSTED",
                delta_id=delta.delta_id,
                payload={
                    "delta_id": delta.delta_id,
                    "detail": str(exc),
                },
            )
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=False,
                llm_calls=self._router_call_count() - start_calls,
                http_requests_sent=0,
            )
        if not candidates:
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=False,
                llm_calls=self._router_call_count() - start_calls,
                http_requests_sent=0,
            )

        cand_by_id = {c.node_id: c for c in candidates}
        try:
            proposals = self.triage_worker.triage(candidates)
        except LLMDegradedToHuman as exc:
            self._record_triage_event(
                task_id=task_id,
                kind="TRIAGE_DEGRADED",
                delta_id=delta.delta_id,
                payload={
                    "delta_id": delta.delta_id,
                    "reason": exc.reason,
                    "attempts": exc.attempts,
                    "last_error": exc.last_error,
                    "evidence_refs": list(exc.evidence_refs),
                    "candidate_count": len(candidates),
                },
            )
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=False,
                llm_calls=self._router_call_count() - start_calls,
                http_requests_sent=0,
            )
        except LLMBudgetExhausted as exc:
            self._record_triage_event(
                task_id=task_id,
                kind="TRIAGE_BUDGET_EXHAUSTED",
                delta_id=delta.delta_id,
                payload={
                    "delta_id": delta.delta_id,
                    "detail": str(exc),
                    "candidate_count": len(candidates),
                },
            )
            return SupervisorRunResult(
                delta_id=delta.delta_id,
                skipped_empty_delta=False,
                llm_calls=self._router_call_count() - start_calls,
                http_requests_sent=0,
            )

        proposed_ids: list[str] = []
        verdicts: dict[str, FindingStatus] = {}
        finding_ids: list[str] = []

        for prop in proposals:
            cand = cand_by_id.get(prop.endpoint_node_id)
            if cand is None:
                continue
            # 每个假设独立统计 CostMetrics，避免跨假设累加失真
            hyp_start_calls = self._router_call_count()
            hyp_start_pt, hyp_start_ct = self._router_tokens()
            hyp_http_sent = 0

            detail = {
                "endpoint_key": cand.canonical_key,
                "method": cand.method,
                "host": cand.host,
                "path_template": cand.path_template,
                "protocol": cand.protocol,
                "action_risk": cand.action_risk.value,
                "triage_priority": prop.priority,
            }
            hid = self.ptg.create(
                task_id=task_id,
                vuln_class=prop.vuln_class,
                target_endpoint_node=cand.node_id,
                title=f"[{prop.priority}] {cand.canonical_key} ({prop.vuln_class.value})",
                detail=detail,
            )
            if hid is None:
                continue
            proposed_ids.append(hid)
            title = f"[{prop.priority}] {cand.canonical_key} ({prop.vuln_class.value})"

            # 写操作门禁：不自动重放，保守标 INDETERMINATE
            if cand.action_risk is ActionRisk.STATE_MUTATING:
                self.ptg.transition(
                    hid, HypothesisStatus.INVESTIGATING, ReasonCode.WRITE_INTENT_UNKNOWN
                )
                self.ptg.transition(
                    hid, HypothesisStatus.INDETERMINATE, ReasonCode.WRITE_INTENT_UNKNOWN
                )
                v = Verdict(
                    status=FindingStatus.INDETERMINATE,
                    reason_codes=(ReasonCode.WRITE_INTENT_UNKNOWN, ReasonCode.MISSING_REPLAY),
                )
                verdicts[hid] = v.status
                cur_pt, cur_ct = self._router_tokens()
                finding_ids.append(
                    self._save_finding(
                        task_id=task_id,
                        hypothesis_id=hid,
                        title=title,
                        vuln_class=prop.vuln_class,
                        target=cand.canonical_key,
                        verdict=v,
                        unverified_boundaries=("STATE_MUTATING 端点暂不自动执行实验，待人工审批",),
                        llm_calls=self._router_call_count() - hyp_start_calls,
                        prompt_tokens=cur_pt - hyp_start_pt,
                        completion_tokens=cur_ct - hyp_start_ct,
                        http_requests_sent=hyp_http_sent,
                    )
                )
                continue

            self.ptg.transition(hid, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
            status, fid, hyp_http_sent = self._verify_investigating_hypothesis(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=prop.vuln_class,
                cand=cand,
                egress=egress,
                principals=principals,
                baseline=baseline,
                verifier_config=verifier_config,
                scheme=scheme,
                hyp_start_calls=hyp_start_calls,
                hyp_start_pt=hyp_start_pt,
                hyp_start_ct=hyp_start_ct,
                action_risk=ActionRisk.READ_ONLY,
                approval=None,
                write_approved=False,
            )
            verdicts[hid] = status
            total_http_sent += hyp_http_sent
            finding_ids.append(fid)

        return SupervisorRunResult(
            delta_id=delta.delta_id,
            skipped_empty_delta=False,
            proposed_hypotheses=tuple(proposed_ids),
            verdicts=verdicts,
            finding_ids=tuple(finding_ids),
            llm_calls=self._router_call_count() - start_calls,
            http_requests_sent=total_http_sent,
        )

    def _verify_investigating_hypothesis(
        self,
        *,
        task_id: str,
        hypothesis_id: str,
        title: str,
        vuln_class: VulnClass,
        cand: EndpointCandidate,
        egress: EgressPort,
        principals: PrincipalsConfig | None,
        baseline: HostBaseline | None,
        verifier_config: VerifierConfig | None,
        scheme: str,
        hyp_start_calls: int,
        hyp_start_pt: int,
        hyp_start_ct: int,
        action_risk: ActionRisk,
        approval: ApprovalRef | None,
        write_approved: bool,
        write_payload: Mapping[str, Any] | None = None,
        resume_epoch: int = 0,
    ) -> tuple[FindingStatus, str, int]:
        """在假设已进入 INVESTIGATING 后执行 Contract 构建、三槽位重放与独立 Verifier 裁决。"""
        hid = hypothesis_id
        hyp_http_sent = 0

        # 2. AuthzDiffWorker 产出 VerificationContract（绝不可直接写 CONFIRMED）
        try:
            contract = self.authz_worker.build_contract(
                contract_id=self.idgen.new_id("ctr"),
                hypothesis_id=hid,
                vuln_class=vuln_class,
                candidate=cand,
                principals=principals,
            )
        except PrincipalWhitelistError as exc:
            self.ptg.transition(hid, HypothesisStatus.NEEDS_HUMAN_INPUT, ReasonCode.MISSING_REPLAY)
            v = Verdict(
                status=FindingStatus.NEEDS_HUMAN_INPUT,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                questions_for_human=(
                    f"主体白名单校验未通过（{exc}），请核对任务 PrincipalsConfig 配置。",
                ),
            )
            cur_pt, cur_ct = self._router_tokens()
            fid = self._save_finding(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=vuln_class,
                target=cand.canonical_key,
                verdict=v,
                unverified_boundaries=(f"主体白名单门禁拦截: {exc}",),
                llm_calls=self._router_call_count() - hyp_start_calls,
                prompt_tokens=cur_pt - hyp_start_pt,
                completion_tokens=cur_ct - hyp_start_ct,
                http_requests_sent=hyp_http_sent,
            )
            return v.status, fid, hyp_http_sent
        except LLMDegradedToHuman as exc:
            self.ptg.transition(hid, HypothesisStatus.NEEDS_HUMAN_INPUT, ReasonCode.MISSING_REPLAY)
            v = Verdict(
                status=FindingStatus.NEEDS_HUMAN_INPUT,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                questions_for_human=(
                    f"AuthzDiffWorker 推理降级（{exc.reason}），"
                    f"请人工核查端点 {cand.canonical_key}。",
                ),
            )
            cur_pt, cur_ct = self._router_tokens()
            fid = self._save_finding(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=vuln_class,
                target=cand.canonical_key,
                verdict=v,
                unverified_boundaries=exc.evidence_refs or (f"LLM 降级原因: {exc.reason}",),
                llm_calls=self._router_call_count() - hyp_start_calls,
                prompt_tokens=cur_pt - hyp_start_pt,
                completion_tokens=cur_ct - hyp_start_ct,
                http_requests_sent=hyp_http_sent,
            )
            return v.status, fid, hyp_http_sent
        except LLMBudgetExhausted:
            self.ptg.transition(hid, HypothesisStatus.BUDGET_EXHAUSTED, ReasonCode.BUDGET_HIT)
            v = Verdict(
                status=FindingStatus.BUDGET_EXHAUSTED,
                reason_codes=(ReasonCode.BUDGET_HIT,),
            )
            cur_pt, cur_ct = self._router_tokens()
            fid = self._save_finding(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=vuln_class,
                target=cand.canonical_key,
                verdict=v,
                unverified_boundaries=("触发 LLM 预算上限，假设提前终止",),
                llm_calls=self._router_call_count() - hyp_start_calls,
                prompt_tokens=cur_pt - hyp_start_pt,
                completion_tokens=cur_ct - hyp_start_ct,
                http_requests_sent=hyp_http_sent,
            )
            return v.status, fid, hyp_http_sent

        # 3. 经 EgressPort 执行四点对照重放槽位（双键约定 + 主体白名单二次硬校验）
        b = contract.binding
        pos_url = _build_url(
            cand.host, cand.path_template, b.id_param, b.resource_id_owned, scheme=scheme
        )
        neg_url = _build_url(
            cand.host,
            cand.path_template,
            b.id_param,
            b.resource_id_nonexistent,
            scheme=scheme,
        )
        if contract.vuln_class is VulnClass.UNAUTH and neg_url == pos_url:
            neg_url = f"{scheme}://{cand.host}/__jinni_nonexistent_unauth_baseline"
        gql_detail = {
            "operation_name": cand.operation_name,
            "graphql_query": cand.graphql_query,
            "graphql_field_path": list(cand.graphql_field_path),
        }
        pos_body_b64 = (
            _build_graphql_body_b64(gql_detail, b.id_param, b.resource_id_owned)
            if contract.protocol == "GRAPHQL"
            else _build_rest_body_b64(b.id_param, b.resource_id_owned, base_payload=write_payload)
        )
        neg_body_b64 = (
            _build_graphql_body_b64(gql_detail, b.id_param, b.resource_id_nonexistent)
            if contract.protocol == "GRAPHQL"
            else _build_rest_body_b64(
                b.id_param, b.resource_id_nonexistent, base_payload=write_payload
            )
        )

        try:
            pos_rid, pos_rcp, pos_body, ok1 = self._execute_slot(
                task_id=task_id,
                hypothesis_id=hid,
                egress=egress,
                method=cand.method,
                url=pos_url,
                principal=b.owner_principal,
                slot_name="positive",
                principals=principals,
                body_b64=pos_body_b64,
                action_risk=action_risk,
                approval=approval,
                resume_epoch=resume_epoch,
            )
            if pos_rcp is not None and pos_rcp.attempt > 0:
                hyp_http_sent += pos_rcp.attempt
            http_budget_hit = not ok1 or pos_rid is None or pos_rcp is None

            neg_rid: str | None = None
            neg_rcp: ExecuteReceipt | None = None
            neg_body = ""
            if not http_budget_hit:
                neg_rid, neg_rcp, neg_body, ok2 = self._execute_slot(
                    task_id=task_id,
                    hypothesis_id=hid,
                    egress=egress,
                    method=cand.method,
                    url=neg_url,
                    principal=b.owner_principal,
                    slot_name="negative",
                    principals=principals,
                    body_b64=neg_body_b64,
                    action_risk=action_risk,
                    approval=approval,
                    resume_epoch=resume_epoch,
                )
                if neg_rcp is not None and neg_rcp.attempt > 0:
                    hyp_http_sent += neg_rcp.attempt
                http_budget_hit = not ok2 or neg_rid is None or neg_rcp is None

            exp_principal = "anon"
            exp_rid: str | None = None
            exp_rcp: ExecuteReceipt | None = None
            exp_body = ""
            if not http_budget_hit:
                if contract.vuln_class is VulnClass.UNAUTH:
                    exp_principal = "anon"
                else:
                    if not contract.other_principal:
                        raise PrincipalWhitelistError(
                            "missing other_principal for cross-principal verification"
                        )
                    exp_principal = contract.other_principal
                exp_slot = "anon" if contract.vuln_class is VulnClass.UNAUTH else "cross"
                exp_rid, exp_rcp, exp_body, ok3 = self._execute_slot(
                    task_id=task_id,
                    hypothesis_id=hid,
                    egress=egress,
                    method=cand.method,
                    url=pos_url,
                    principal=exp_principal,
                    slot_name=exp_slot,
                    principals=principals,
                    body_b64=pos_body_b64,
                    action_risk=action_risk,
                    approval=approval,
                    resume_epoch=resume_epoch,
                )
                if exp_rcp is not None and exp_rcp.attempt > 0:
                    hyp_http_sent += exp_rcp.attempt
                http_budget_hit = not ok3 or exp_rid is None or exp_rcp is None

            if http_budget_hit:
                self.ptg.transition(hid, HypothesisStatus.BUDGET_EXHAUSTED, ReasonCode.BUDGET_HIT)
                v_bh = Verdict(
                    status=FindingStatus.BUDGET_EXHAUSTED,
                    reason_codes=(ReasonCode.BUDGET_HIT,),
                )
                cur_pt_b, cur_ct_b = self._router_tokens()
                fid = self._save_finding(
                    task_id=task_id,
                    hypothesis_id=hid,
                    title=title,
                    vuln_class=contract.vuln_class,
                    target=cand.canonical_key,
                    verdict=v_bh,
                    unverified_boundaries=("触发 HTTP 发包预算上限，假设提前终止",),
                    llm_calls=self._router_call_count() - hyp_start_calls,
                    prompt_tokens=cur_pt_b - hyp_start_pt,
                    completion_tokens=cur_ct_b - hyp_start_ct,
                    http_requests_sent=hyp_http_sent,
                )
                return FindingStatus.BUDGET_EXHAUSTED, fid, hyp_http_sent
            assert pos_rid is not None and pos_rcp is not None
            assert neg_rid is not None and neg_rcp is not None
            assert exp_rid is not None and exp_rcp is not None
        except PrincipalWhitelistError as exc:
            self.ptg.transition(hid, HypothesisStatus.NEEDS_HUMAN_INPUT, ReasonCode.MISSING_REPLAY)
            v_pw = Verdict(
                status=FindingStatus.NEEDS_HUMAN_INPUT,
                reason_codes=(ReasonCode.MISSING_REPLAY,),
                questions_for_human=(
                    f"执行槽位主体白名单校验未通过（{exc}），请核对任务 PrincipalsConfig。",
                ),
            )
            cur_pt_p, cur_ct_p = self._router_tokens()
            fid = self._save_finding(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=contract.vuln_class,
                target=cand.canonical_key,
                verdict=v_pw,
                unverified_boundaries=(f"主体白名单门禁拦截: {exc}",),
                llm_calls=self._router_call_count() - hyp_start_calls,
                prompt_tokens=cur_pt_p - hyp_start_pt,
                completion_tokens=cur_ct_p - hyp_start_ct,
                http_requests_sent=hyp_http_sent,
            )
            return v_pw.status, fid, hyp_http_sent

        # 规范化站点源站（含端口），且严禁将单样本低置信度基线持久化污染全站
        raw_origin = f"{scheme}://{cand.host}"
        try:
            norm_s, norm_h, norm_p = normalize_origin(raw_origin)
            origin = f"{norm_s}://{norm_h}:{norm_p}"
        except ValueError:
            origin = raw_origin

        resolved_baseline = (
            baseline
            or load_host_baseline(self.db_path, task_id, origin)
            or load_host_baseline(self.db_path, task_id, raw_origin)
        )
        if resolved_baseline is None:
            resolved_baseline = build_host_baseline(
                origin,
                [
                    BaselineSample(
                        status_code=neg_rcp.status_code or 404,
                        headers=neg_rcp.response_headers_sanitized,
                        body=neg_body,
                    )
                ],
            )
        elif resolved_baseline.sample_count >= 2 or baseline is not None:
            save_host_baseline(self.writer, self.clock, task_id, origin, resolved_baseline)

        full_contract = contract.model_copy(
            update={
                "replay": ReplaySet(
                    positive=pos_rid,
                    negative=neg_rid,
                    cross=exp_rid if contract.vuln_class is not VulnClass.UNAUTH else None,
                    anon=exp_rid if contract.vuln_class is VulnClass.UNAUTH else None,
                )
            }
        )
        obs_map = {
            pos_rid: ReplayObservation(
                receipt=pos_rcp, principal=b.owner_principal, body=pos_body
            ),
            neg_rid: ReplayObservation(
                receipt=neg_rcp, principal=b.owner_principal, body=neg_body
            ),
            exp_rid: ReplayObservation(
                receipt=exp_rcp, principal=exp_principal, body=exp_body
            ),
        }

        # 4. 移交独立 Verifier 裁决（零 LLM 历史上下文偏见）
        self.ptg.transition(hid, HypothesisStatus.PENDING_VERIFICATION, ReasonCode.FOUR_POINT_PASS)
        verdict = verify_contract(
            full_contract,
            obs_map,
            resolved_baseline,
            config=verifier_config,
            write_approved=write_approved,
        )
        target_status = HypothesisStatus(verdict.status.value)
        rc = verdict.reason_codes[0] if verdict.reason_codes else ReasonCode.MISSING_REPLAY
        self.ptg.transition(hid, target_status, rc)

        cur_pt, cur_ct = self._router_tokens()
        fid = self._save_finding(
            task_id=task_id,
            hypothesis_id=hid,
            title=title,
            vuln_class=contract.vuln_class,
            target=cand.canonical_key,
            verdict=verdict,
            llm_calls=self._router_call_count() - hyp_start_calls,
            prompt_tokens=cur_pt - hyp_start_pt,
            completion_tokens=cur_ct - hyp_start_ct,
            http_requests_sent=hyp_http_sent,
        )
        return verdict.status, fid, hyp_http_sent

    def run_approved_write_hypothesis(
        self,
        task_id: str,
        hypothesis_id: str,
        *,
        egress: EgressPort,
        principals: PrincipalsConfig | None = None,
        baseline: HostBaseline | None = None,
        verifier_config: VerifierConfig | None = None,
        scheme: str = "https",
        write_payload: Mapping[str, Any] | None = None,
    ) -> tuple[FindingStatus, str]:
        """受控执行已获有效人工审批的 STATE_MUTATING 假设。"""
        if write_payload is not None:
            if not isinstance(write_payload, Mapping) or not write_payload:
                raise ValueError("write_payload must be a non-empty JSON object")
            assert_no_credentials(json.dumps(dict(write_payload), ensure_ascii=False))

        approval = get_approved_ref(self.db_path, task_id, hypothesis_id)
        if approval is None:
            raise ValueError(f"hypothesis {hypothesis_id!r} has no active write approval")

        row = read_one(
            self.db_path,
            "SELECT status, vuln_class, target_endpoint_node, title FROM ptg_nodes "
            "WHERE task_id=? AND node_id=? AND type='Hypothesis'",
            (task_id, hypothesis_id),
        )
        if row is None:
            raise ValueError(f"hypothesis {hypothesis_id!r} not found in task {task_id!r}")
        if str(row["status"]) != HypothesisStatus.INDETERMINATE.value:
            raise ValueError(
                f"hypothesis {hypothesis_id!r} must be in INDETERMINATE state, "
                f"got {row['status']!r}"
            )
        unknown_intent = read_one(
            self.db_path,
            "SELECT intent_id FROM step_intents WHERE task_id=? AND status='UNKNOWN' LIMIT 1",
            (task_id,),
        )
        if unknown_intent is not None:
            raise IllegalTransition(
                f"task {task_id} has UNKNOWN write intent {unknown_intent[0]}, "
                "manual recovery required"
            )

        target_ep_id = str(row["target_endpoint_node"])
        cand = self._load_candidate_by_node_id(task_id, target_ep_id)
        if cand is None:
            raise ValueError(f"target endpoint {target_ep_id!r} not found for hypothesis")
        if cand.action_risk is not ActionRisk.STATE_MUTATING:
            raise ValueError(f"hypothesis {hypothesis_id!r} target is not STATE_MUTATING")

        vuln_class = VulnClass(str(row["vuln_class"]))
        title = str(row["title"])
        hyp_start_calls = self._router_call_count()
        hyp_start_pt, hyp_start_ct = self._router_tokens()

        self.ptg.transition(
            hypothesis_id,
            HypothesisStatus.INVESTIGATING,
            ReasonCode.FOUR_POINT_PASS,
            write_approved=True,
        )
        self._record_triage_event(
            task_id=task_id,
            kind="WRITE_VERIFICATION_STARTED",
            delta_id=hypothesis_id,
            payload={
                "approval_id": approval.approval_id,
                "hypothesis_id": hypothesis_id,
                "target": cand.canonical_key,
            },
        )
        status, fid, _ = self._verify_investigating_hypothesis(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            title=title,
            vuln_class=vuln_class,
            cand=cand,
            egress=egress,
            principals=principals,
            baseline=baseline,
            verifier_config=verifier_config,
            scheme=scheme,
            hyp_start_calls=hyp_start_calls,
            hyp_start_pt=hyp_start_pt,
            hyp_start_ct=hyp_start_ct,
            action_risk=ActionRisk.STATE_MUTATING,
            approval=approval,
            write_approved=True,
            write_payload=write_payload,
        )
        self._record_triage_event(
            task_id=task_id,
            kind="WRITE_VERIFICATION_COMPLETED",
            delta_id=hypothesis_id,
            payload={
                "approval_id": approval.approval_id,
                "hypothesis_id": hypothesis_id,
                "status": status.value,
                "finding_id": fid,
            },
        )
        return status, fid

    def resume_indeterminate_hypotheses(
        self,
        task_id: str,
        *,
        egress: EgressPort,
        principals: PrincipalsConfig | None = None,
        baseline: HostBaseline | None = None,
        verifier_config: VerifierConfig | None = None,
        scheme: str = "https",
        hypothesis_id: str | None = None,
    ) -> dict[str, Any]:
        """凭据刷新后仅复测 SESSION_EXPIRED / CSRF_DETECTED 的 INDETERMINATE 假设。"""
        unknown_intent = read_one(
            self.db_path,
            "SELECT intent_id FROM step_intents WHERE task_id=? AND status='UNKNOWN' LIMIT 1",
            (task_id,),
        )
        if unknown_intent is not None:
            raise IllegalTransition(
                f"task {task_id} has UNKNOWN write intent {unknown_intent[0]}, "
                "manual recovery required"
            )

        items = list_resumable_hypotheses(self.db_path, task_id, hypothesis_id=hypothesis_id)
        if hypothesis_id is not None and not items:
            raise ValueError(
                f"hypothesis {hypothesis_id!r} is not resumable in task {task_id!r}"
            )
        if not items:
            return {
                "task_id": task_id,
                "resumed_hypotheses": [],
                "verdicts": {},
                "finding_ids": [],
                "llm_calls": 0,
                "http_requests_sent": 0,
            }

        start_calls = self._router_call_count()
        total_http = 0
        resumed_ids: list[str] = []
        verdicts: dict[str, str] = {}
        finding_ids: list[str] = []

        for item in items:
            hid = str(item["hypothesis_id"])
            cand = self._load_candidate_by_node_id(task_id, str(item["target_endpoint_node"]))
            if cand is None or cand.action_risk is ActionRisk.STATE_MUTATING:
                continue
            vuln_class = VulnClass(str(item["vuln_class"]))
            title = str(item["title"])
            epoch = int(item["resume_epoch"])
            hyp_start_calls = self._router_call_count()
            hyp_start_pt, hyp_start_ct = self._router_tokens()

            self.ptg.transition(
                hid,
                HypothesisStatus.INVESTIGATING,
                ReasonCode.FOUR_POINT_PASS,
                refresh_credentials=True,
            )
            self._record_triage_event(
                task_id=task_id,
                kind="CREDENTIAL_RESUME_STARTED",
                delta_id=hid,
                payload={
                    "hypothesis_id": hid,
                    "previous_reason": item["reason_code"],
                    "resume_epoch": epoch,
                },
            )
            status, fid, hyp_http = self._verify_investigating_hypothesis(
                task_id=task_id,
                hypothesis_id=hid,
                title=title,
                vuln_class=vuln_class,
                cand=cand,
                egress=egress,
                principals=principals,
                baseline=baseline,
                verifier_config=verifier_config,
                scheme=scheme,
                hyp_start_calls=hyp_start_calls,
                hyp_start_pt=hyp_start_pt,
                hyp_start_ct=hyp_start_ct,
                action_risk=ActionRisk.READ_ONLY,
                approval=None,
                write_approved=False,
                resume_epoch=epoch,
            )
            self._record_triage_event(
                task_id=task_id,
                kind="CREDENTIAL_RESUME_COMPLETED",
                delta_id=hid,
                payload={
                    "hypothesis_id": hid,
                    "status": status.value,
                    "finding_id": fid,
                    "resume_epoch": epoch,
                },
            )
            resumed_ids.append(hid)
            verdicts[hid] = status.value
            finding_ids.append(fid)
            total_http += hyp_http

        return {
            "task_id": task_id,
            "resumed_hypotheses": resumed_ids,
            "verdicts": verdicts,
            "finding_ids": finding_ids,
            "llm_calls": self._router_call_count() - start_calls,
            "http_requests_sent": total_http,
        }
