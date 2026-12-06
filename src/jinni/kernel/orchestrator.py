"""M1 确定性编排器：HAR/EKG → authz_diff 假设 → ReplayEgress 两阶段重放 → Verifier（M1-19）。"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jinni.common.clock import Clock
from jinni.common.idgen import IdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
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
    GraphQLTarget,
    ParamLoc,
    ReplaySet,
    ResourceBinding,
    Verdict,
    VerificationContract,
)
from jinni.gateway.port import EgressPort
from jinni.graph.ptg import PtgStore
from jinni.ledger.cas import Cas
from jinni.ledger.errors import IllegalTransition
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.webapi.fingerprint import BaselineSample, HostBaseline, build_host_baseline
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.verifier import ReplayObservation, VerifierConfig, verify_contract

_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_GENERIC_PATH_NAME_RE = re.compile(r"^id(?:_\d+)?$")


def _action_risk_for_method(method: str, ep_attrs: dict[str, Any] | None = None) -> ActionRisk:
    if ep_attrs is not None and str(ep_attrs.get("protocol", "REST")).upper() == "GRAPHQL":
        op_type = str(ep_attrs.get("graphql_op_type") or "query").lower()
        return ActionRisk.READ_ONLY if op_type == "query" else ActionRisk.STATE_MUTATING
    return (
        ActionRisk.READ_ONLY if method.upper() in _READ_ONLY_METHODS else ActionRisk.STATE_MUTATING
    )


def _infer_graphql_field_path(
    detail: dict[str, Any],
    sensitive_fields: tuple[str, ...],
    pos_body: str,
) -> tuple[str | int, ...]:
    raw_fp = detail.get("graphql_field_path")
    if isinstance(raw_fp, list) and raw_fp:
        return tuple(p for p in raw_fp if isinstance(p, (str, int)))
    for ptr in sensitive_fields:
        if ptr.startswith("/data/"):
            segs = [s.replace("~1", "/").replace("~0", "~") for s in ptr[6:].split("/") if s]
            if segs:
                return tuple(int(s) if s.isdigit() else s for s in segs)
    try:
        parsed = json.loads(pos_body)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
        for k, v in parsed["data"].items():
            if v is not None:
                return (str(k),)
        if parsed["data"]:
            return (str(next(iter(parsed["data"]))),)
    return (str(detail.get("operation_name") or "root"),)


def _build_graphql_body_b64(
    detail: dict[str, Any],
    id_param: ParamLoc,
    resource_id: str,
) -> str:
    op_name = str(detail.get("operation_name") or "Query")
    raw_query = detail.get("graphql_query")
    if not isinstance(raw_query, str) or not raw_query.strip():
        fp = detail.get("graphql_field_path")
        root = str(fp[0]) if isinstance(fp, list) and fp else "item"
        raw_query = (
            f"query {op_name}(${id_param.name}: ID!) "
            f"{{ {root}({id_param.name}: ${id_param.name}) {{ id }} }}"
        )
    payload = {
        "operationName": op_name,
        "query": raw_query,
        "variables": {id_param.name: resource_id},
    }
    return base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")


def _pick_id_param(param_rows: list[sqlite3.Row]) -> tuple[ParamLoc, str | None] | None:
    """优先按 attrs.where == 'path' 匹配参数（有 OpenAPI/语义名优先，否则取 id/id_1）。"""
    path_candidates: list[tuple[int, str, str, str | None]] = []
    other_candidates: list[tuple[int, str, str, str | None]] = []

    for row in param_rows:
        attrs = json.loads(str(row["attrs_json"]))
        where = str(attrs.get("where", ""))
        name = str(attrs.get("name", ""))
        pkind = str(attrs.get("param_kind", ""))
        if not name or pkind not in ("object_id", "uuid"):
            continue
        sources = attrs.get("sources", [])
        samples = attrs.get("sample_values", [])
        sample = str(samples[0]) if samples else None
        is_openapi = isinstance(sources, list) and "OPENAPI" in sources
        is_semantic = not _GENERIC_PATH_NAME_RE.match(name)
        # 优先级：0=OpenAPI+语义名, 1=OpenAPI或语义名, 2=通用 id/id_1
        priority = 0 if (is_openapi and is_semantic) else (1 if (is_openapi or is_semantic) else 2)
        item = (priority, name, where, sample)
        if where == "path":
            path_candidates.append(item)
        elif where in ("query", "body", "graphql_var"):
            other_candidates.append(item)

    pool = path_candidates or other_candidates
    if not pool:
        return None
    pool.sort(key=lambda x: (x[0], x[1]))
    _, best_name, best_where, sample = pool[0]
    if sample is None:
        sample = next((x[3] for x in pool if x[3] is not None), None)
    return ParamLoc(where=best_where, name=best_name), sample  # type: ignore[arg-type]


def _make_nonexistent_id(sample: str) -> str:
    if sample.isdigit():
        return "99999999" if sample != "99999999" else "88888888"
    if re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", sample, re.I):
        return "00000000-0000-0000-0000-000000000000"
    return f"{sample}_nonexistent"


def _build_url(
    host: str,
    path_template: str,
    id_param: ParamLoc,
    resource_id: str,
    *,
    scheme: str = "https",
) -> str:
    clean_path = path_template.split("#", 1)[0]
    if id_param.where == "path":
        # 替换第一个 {id} 或 {name} 占位符
        replaced = re.sub(r"\{[^}]+\}", quote(resource_id, safe=""), clean_path, count=1)
        return f"{scheme}://{host}{replaced}"
    if id_param.where == "query":
        sep = "&" if "?" in clean_path else "?"
        return f"{scheme}://{host}{clean_path}{sep}{quote(id_param.name)}={quote(resource_id)}"
    return f"{scheme}://{host}{clean_path}"


def save_host_baseline(
    writer: Writer,
    clock: Clock,
    task_id: str,
    origin: str,
    baseline: HostBaseline,
    evidence_artifact_ids: list[str] | tuple[str, ...] = (),
) -> None:
    now = clock.now_ms()
    b_json = baseline.model_dump_json()
    ev_json = json.dumps(list(evidence_artifact_ids))

    def _cmd(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO host_baselines"
            "(task_id, origin, baseline_json, evidence_artifact_ids, created_at)"
            " VALUES (?,?,?,?,?)"
            " ON CONFLICT(task_id, origin) DO UPDATE SET"
            " baseline_json=excluded.baseline_json,"
            " evidence_artifact_ids=excluded.evidence_artifact_ids",
            (task_id, origin, b_json, ev_json, now),
        )

    writer.run(_cmd, name="save_host_baseline")


def load_host_baseline(
    db_path: Path | str, task_id: str, origin: str
) -> HostBaseline | None:
    row = read_one(
        db_path,
        "SELECT baseline_json FROM host_baselines WHERE task_id=? AND origin=?",
        (task_id, origin),
    )
    if row is None:
        return None
    return HostBaseline.model_validate_json(str(row[0]))


def register_artifact(
    writer: Writer,
    clock: Clock,
    *,
    task_id: str,
    artifact: Artifact,
) -> str:
    """经 Artifact 契约校验后单写者原子登记制品，无 TOCTOU 竞态，返回权威 artifact_id。"""
    validated = Artifact.model_validate(artifact.model_dump())
    now = clock.now_ms()

    def _cmd(conn: sqlite3.Connection) -> str:
        conn.execute(
            "INSERT OR IGNORE INTO artifacts"
            "(artifact_id, task_id, kind, trust, sha256, size_bytes,"
            " media_type, parent_id, sanitized, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                validated.artifact_id,
                task_id,
                validated.kind.value,
                validated.trust.value,
                validated.sha256,
                validated.size_bytes,
                validated.media_type,
                validated.parent_id,
                1 if validated.sanitized else 0,
                now,
            ),
        )
        row = conn.execute(
            "SELECT artifact_id FROM artifacts WHERE task_id=? AND sha256=? AND kind=?",
            (task_id, validated.sha256, validated.kind.value),
        ).fetchone()
        assert row is not None
        return str(row[0])

    return writer.run(_cmd, name="register_artifact")


def _load_body_from_cas(cas: Cas, receipt: ExecuteReceipt) -> str:
    """严格从 CAS 读取脱敏响应体，不使用 ReplayEgress 内存快捷方式。"""
    if receipt.evidence_sha256 is None:
        return ""
    raw = cas.get(receipt.evidence_sha256).decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    if isinstance(parsed, dict) and isinstance(parsed.get("response"), dict):
        content = parsed["response"].get("content")
        if isinstance(content, dict) and "text" in content:
            return str(content["text"])
    return raw


class Orchestrator:
    """M1 确定性编排器。"""

    def __init__(
        self,
        *,
        db_path: Path | str,
        writer: Writer,
        cas: Cas,
        clock: Clock,
        idgen: IdGen,
    ) -> None:
        self.db_path = Path(db_path)
        self.writer = writer
        self.cas = cas
        self.clock = clock
        self.idgen = idgen
        self.ptg = PtgStore(writer, clock, idgen)
        self.intents = IntentStore(writer, clock, cas)

    def hypothesize(
        self,
        task_id: str,
        *,
        rule: str = "authz_diff",
        principals: PrincipalsConfig | None = None,
    ) -> list[str]:
        if rule != "authz_diff":
            raise ValueError(f"unsupported rule in M1: {rule!r}")

        endpoints = read_all(
            self.db_path,
            "SELECT node_id, canonical_key, attrs_json FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint' ORDER BY canonical_key ASC",
            (task_id,),
        )
        created_ids: list[str] = []

        for ep in endpoints:
            ep_id = str(ep["node_id"])
            ep_key = str(ep["canonical_key"])
            ep_attrs = json.loads(str(ep["attrs_json"]))
            method = str(ep_attrs.get("method", "GET")).upper()
            risk = _action_risk_for_method(method, ep_attrs)
            status_codes = [int(c) for c in ep_attrs.get("status_codes", []) if isinstance(c, int)]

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
            observed_principals = [str(r[0]) for r in prin_rows]

            has_2xx = any(200 <= c < 300 for c in status_codes)
            if not has_2xx:
                continue

            # 1. UNAUTH：未带凭据（anon）即成功访问
            if "anon" in observed_principals and picked is not None:
                id_loc, sample = picked
                detail = {
                    "endpoint_key": ep_key,
                    "method": method,
                    "host": ep_attrs.get("host", ""),
                    "path_template": ep_attrs.get("path_template", ""),
                    "protocol": ep_attrs.get("protocol", "REST"),
                    "operation_name": ep_attrs.get("operation_name"),
                    "graphql_op_type": ep_attrs.get("graphql_op_type"),
                    "graphql_query": ep_attrs.get("graphql_query"),
                    "graphql_field_path": ep_attrs.get("graphql_field_path") or [],
                    "id_param": {"where": id_loc.where, "name": id_loc.name},
                    "owner_principal": "anon",
                    "other_principal": None,
                    "resource_id_owned": sample or "1",
                    "action_risk": risk.value,
                    "unverified_boundaries": (
                        ["STATE_MUTATING 端点暂不自动执行实验，待人工审批"]
                        if risk is ActionRisk.STATE_MUTATING
                        else []
                    ),
                }
                hid = self.ptg.create(
                    task_id=task_id,
                    vuln_class=VulnClass.UNAUTH,
                    target_endpoint_node=ep_id,
                    title=f"端点 {ep_key} 匿名访问即返回 2xx（UNAUTH 候选）",
                    detail=detail,
                )
                if hid is not None:
                    created_ids.append(hid)

            # 2. BOLA：存在 object_id/uuid 参数且有非 anon owner 成功访问
            non_anon = [p for p in observed_principals if p != "anon"]
            if picked is not None and non_anon:
                id_loc, sample = picked
                owner = non_anon[0]
                others = (
                    principals.other_principals(owner)
                    if principals is not None
                    else tuple(p for p in non_anon if p != owner)
                )
                other = others[0] if others else "user_b"
                detail = {
                    "endpoint_key": ep_key,
                    "method": method,
                    "host": ep_attrs.get("host", ""),
                    "path_template": ep_attrs.get("path_template", ""),
                    "protocol": ep_attrs.get("protocol", "REST"),
                    "operation_name": ep_attrs.get("operation_name"),
                    "graphql_op_type": ep_attrs.get("graphql_op_type"),
                    "graphql_query": ep_attrs.get("graphql_query"),
                    "graphql_field_path": ep_attrs.get("graphql_field_path") or [],
                    "id_param": {"where": id_loc.where, "name": id_loc.name},
                    "owner_principal": owner,
                    "other_principal": other,
                    "resource_id_owned": sample or "1",
                    "action_risk": risk.value,
                    "unverified_boundaries": (
                        ["STATE_MUTATING 端点暂不自动执行实验，待人工审批"]
                        if risk is ActionRisk.STATE_MUTATING
                        else []
                    ),
                }
                hid = self.ptg.create(
                    task_id=task_id,
                    vuln_class=VulnClass.BOLA,
                    target_endpoint_node=ep_id,
                    title=f"端点 {ep_key} 疑似跨主体水平越权读取（BOLA 候选）",
                    detail=detail,
                )
                if hid is not None:
                    created_ids.append(hid)

        return created_ids

    def _next_step_seq(self, task_id: str) -> int:
        row = read_one(
            self.db_path,
            "SELECT COALESCE(MAX(step_seq), 0) FROM step_intents WHERE task_id=?",
            (task_id,),
        )
        return (int(row[0]) if row else 0) + 1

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
        body_b64: str | None = None,
    ) -> tuple[str | None, ExecuteReceipt | None, str, bool]:
        """执行单个对照重放槽位（发包前预算预检 + 两阶段 StepIntent + CAS 落盘 + 预算实扣）。"""
        seq = self._next_step_seq(task_id)
        intent_id = self.idgen.new_id("int")
        digest = hashlib.sha256(
            f"{principal}:{method}:{url}:{body_b64 or ''}".encode()
        ).hexdigest()
        intent = StepIntent(
            intent_id=intent_id,
            task_id=task_id,
            step_seq=seq,
            action_type=ActionType.HTTP_EXECUTE,
            action_risk=ActionRisk.READ_ONLY,
            idempotency_key=f"{hypothesis_id}:{slot_name}:{seq}",
            request_digest=digest,
            hypothesis_id=hypothesis_id,
        )
        # 发包前同事务预算预检：预算已耗尽或本步将超限时直接拒绝，绝不先发包
        precheck = BudgetCharge(d_steps=1, d_http_requests=1, reason="OK")
        begin_res = self.intents.begin(intent, precheck_charge=precheck)
        if begin_res.budget_outcome is not None and not begin_res.budget_outcome.ok:
            return None, None, "", False

        self.intents.mark_sent(intent_id)

        req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent_id,
            idempotency_key=intent.idempotency_key,
            method=method,  # type: ignore[arg-type]
            url=url,  # type: ignore[arg-type]
            body_b64=body_b64,
            principal=principal,
            action_risk=ActionRisk.READ_ONLY,
        )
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
            },
        )
        # 检查是否存在预算行，若存在则按真实结果扣减（失败也如实记账）
        has_budget = (
            read_one(
                self.db_path,
                "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
                (task_id, task_id),
            )
            is not None
        )
        charge_reason = "OK" if exec_rcp.outcome is Outcome.OK else "FAILED"
        charge = (
            BudgetCharge(d_steps=1, d_http_requests=1, reason=charge_reason)  # type: ignore[arg-type]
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
        body = _load_body_from_cas(self.cas, exec_rcp)
        return rcp_id, exec_rcp, body, budget_ok

    def run_verification(
        self,
        task_id: str,
        hypothesis_id: str,
        *,
        egress: EgressPort,
        principals: PrincipalsConfig | None = None,
        baseline: HostBaseline | None = None,
        verifier_config: VerifierConfig | None = None,
        sensitive_fields: tuple[str, ...] = (),
        scheme: str = "https",
    ) -> Verdict:
        row = read_one(
            self.db_path,
            "SELECT status, vuln_class, title, detail_json FROM ptg_nodes"
            " WHERE node_id=? AND task_id=? AND type='Hypothesis'",
            (hypothesis_id, task_id),
        )
        if row is None:
            raise KeyError(f"hypothesis not found: {hypothesis_id!r}")

        cur_status = HypothesisStatus(str(row["status"]))
        vuln_class = VulnClass(str(row["vuln_class"]))
        title = str(row["title"])
        detail = json.loads(str(row["detail_json"]))
        risk = ActionRisk(str(detail.get("action_risk", ActionRisk.READ_ONLY.value)))

        # P0-4：入口严格拦截非 PROPOSED/INVESTIGATING 状态及存在 UNKNOWN 意图的任务，绝不先发后报错
        if cur_status not in (HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING):
            raise IllegalTransition(
                f"hypothesis {hypothesis_id} is in status {cur_status.value}, cannot verify"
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

        # STATE_MUTATING 不自动发实验：记录 unverified_boundaries 并直接保守终止
        if risk is ActionRisk.STATE_MUTATING:
            if cur_status is HypothesisStatus.PROPOSED:
                self.ptg.transition(
                    hypothesis_id, HypothesisStatus.INVESTIGATING, ReasonCode.WRITE_INTENT_UNKNOWN
                )
            self.ptg.transition(
                hypothesis_id, HypothesisStatus.INDETERMINATE, ReasonCode.WRITE_INTENT_UNKNOWN
            )
            verdict = Verdict(
                status=FindingStatus.INDETERMINATE,
                reason_codes=(ReasonCode.WRITE_INTENT_UNKNOWN, ReasonCode.MISSING_REPLAY),
            )
            self._save_finding(
                task_id=task_id,
                hypothesis_id=hypothesis_id,
                title=title,
                vuln_class=vuln_class,
                target=str(detail["endpoint_key"]),
                verdict=verdict,
                unverified_boundaries=tuple(
                    detail.get("unverified_boundaries")
                    or ["STATE_MUTATING 端点暂不自动执行实验，待人工审批"]
                ),
            )
            return verdict

        if cur_status is HypothesisStatus.PROPOSED:
            self.ptg.transition(
                hypothesis_id, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS
            )

        host = str(detail["host"])
        origin = f"{scheme}://{host}"
        path_tpl = str(detail["path_template"])
        method = str(detail["method"])
        id_loc = ParamLoc(**detail["id_param"])
        owner = str(detail["owner_principal"])
        other = detail.get("other_principal")
        owned_id = str(detail["resource_id_owned"])
        nonexistent_id = _make_nonexistent_id(owned_id)

        pos_url = _build_url(host, path_tpl, id_loc, owned_id, scheme=scheme)
        neg_url = _build_url(host, path_tpl, id_loc, nonexistent_id, scheme=scheme)
        protocol = str(detail.get("protocol", "REST"))
        pos_body_b64 = (
            _build_graphql_body_b64(detail, id_loc, owned_id) if protocol == "GRAPHQL" else None
        )
        neg_body_b64 = (
            _build_graphql_body_b64(detail, id_loc, nonexistent_id)
            if protocol == "GRAPHQL"
            else None
        )

        pos_rid, pos_rcp, pos_body, ok1 = self._execute_slot(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            egress=egress,
            method=method,
            url=pos_url,
            principal=owner,
            slot_name="positive",
            body_b64=pos_body_b64,
        )
        if not ok1 or pos_rid is None or pos_rcp is None:
            return self._abort_budget(task_id, hypothesis_id, title, vuln_class, detail)

        neg_rid, neg_rcp, neg_body, ok2 = self._execute_slot(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            egress=egress,
            method=method,
            url=neg_url,
            principal=owner,
            slot_name="negative",
            body_b64=neg_body_b64,
        )
        if not ok2 or neg_rid is None or neg_rcp is None:
            return self._abort_budget(task_id, hypothesis_id, title, vuln_class, detail)

        exp_principal = "anon" if vuln_class is VulnClass.UNAUTH else str(other or "user_b")
        exp_rid, exp_rcp, exp_body, ok3 = self._execute_slot(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            egress=egress,
            method=method,
            url=pos_url,
            principal=exp_principal,
            slot_name="anon" if vuln_class is VulnClass.UNAUTH else "cross",
            body_b64=pos_body_b64,
        )
        if not ok3 or exp_rid is None or exp_rcp is None:
            return self._abort_budget(task_id, hypothesis_id, title, vuln_class, detail)

        # HostBaseline：优先使用传入或已落库基线，否则从负样本构造并经 Writer 持久化
        resolved_baseline = baseline or load_host_baseline(self.db_path, task_id, origin)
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
        save_host_baseline(self.writer, self.clock, task_id, origin, resolved_baseline)

        op_name = detail.get("operation_name") or "Op"
        gql_target = (
            GraphQLTarget(
                operation_name=str(op_name),
                field_path=_infer_graphql_field_path(detail, sensitive_fields, pos_body),
            )
            if protocol == "GRAPHQL"
            else None
        )
        shared_tenancy = principals.shared_tenancy if principals is not None else "UNKNOWN"
        contract = VerificationContract(
            contract_id=self.idgen.new_id("ctr"),
            hypothesis_id=hypothesis_id,
            vuln_class=vuln_class,
            binding=ResourceBinding(
                endpoint_key=str(detail["endpoint_key"]),
                id_param=id_loc,
                owner_principal=owner,
                resource_id_owned=owned_id,
                resource_id_nonexistent=nonexistent_id,
            ),
            other_principal=other if vuln_class in (VulnClass.BOLA, VulnClass.BFLA) else None,
            protocol=protocol,  # type: ignore[arg-type]
            graphql=gql_target,
            sensitive_fields=sensitive_fields,
            shared_tenancy=shared_tenancy,
            action_risk=ActionRisk.READ_ONLY,
            replay=ReplaySet(
                positive=pos_rid,
                negative=neg_rid,
                cross=exp_rid if vuln_class is not VulnClass.UNAUTH else None,
                anon=exp_rid if vuln_class is VulnClass.UNAUTH else None,
            ),
        )
        obs_map = {
            pos_rid: ReplayObservation(receipt=pos_rcp, principal=owner, body=pos_body),
            neg_rid: ReplayObservation(receipt=neg_rcp, principal=owner, body=neg_body),
            exp_rid: ReplayObservation(receipt=exp_rcp, principal=exp_principal, body=exp_body),
        }

        self.ptg.transition(
            hypothesis_id, HypothesisStatus.PENDING_VERIFICATION, ReasonCode.FOUR_POINT_PASS
        )
        verdict = verify_contract(
            contract, obs_map, resolved_baseline, config=verifier_config
        )
        target_status = HypothesisStatus(verdict.status.value)
        rc = verdict.reason_codes[0] if verdict.reason_codes else ReasonCode.MISSING_REPLAY
        self.ptg.transition(hypothesis_id, target_status, rc)
        self._save_finding(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            title=title,
            vuln_class=vuln_class,
            target=str(detail["endpoint_key"]),
            verdict=verdict,
            unverified_boundaries=tuple(detail.get("unverified_boundaries") or ()),
        )
        return verdict

    def _abort_budget(
        self,
        task_id: str,
        hypothesis_id: str,
        title: str,
        vuln_class: VulnClass,
        detail: dict[str, Any],
    ) -> Verdict:
        self.ptg.transition(
            hypothesis_id, HypothesisStatus.BUDGET_EXHAUSTED, ReasonCode.BUDGET_HIT
        )
        verdict = Verdict(
            status=FindingStatus.BUDGET_EXHAUSTED,
            reason_codes=(ReasonCode.BUDGET_HIT,),
        )
        self._save_finding(
            task_id=task_id,
            hypothesis_id=hypothesis_id,
            title=title,
            vuln_class=vuln_class,
            target=str(detail["endpoint_key"]),
            verdict=verdict,
            unverified_boundaries=("触发预算上限，实验提前终止",),
        )
        return verdict

    def _count_http_requests_sent(self, task_id: str, hypothesis_id: str) -> int:
        row = read_one(
            self.db_path,
            "SELECT COUNT(*) FROM step_receipts r"
            " JOIN step_intents i ON r.intent_id = i.intent_id"
            " WHERE i.task_id=? AND i.hypothesis_id=? AND i.action_type='HTTP_EXECUTE'",
            (task_id, hypothesis_id),
        )
        return int(row[0]) if row is not None else 0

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
        http_requests_sent: int | None = None,
    ) -> None:
        fid = self.idgen.new_id("fnd")
        now = self.clock.now_ms()
        actual_sent = (
            self._count_http_requests_sent(task_id, hypothesis_id)
            if http_requests_sent is None
            else http_requests_sent
        )
        record = FindingRecord(
            finding_id=fid,
            status=verdict.status,
            title=title,
            vuln_class=vuln_class,
            target=target,
            evidence_chain=verdict.evidence,
            reason_codes=verdict.reason_codes,
            reasoning_summary=(
                f"确定性四点差分裁决完成：status={verdict.status.value}, "
                f"reasons={[r.value for r in verdict.reason_codes]}"
            ),
            unverified_boundaries=unverified_boundaries,
            questions_for_human=verdict.questions_for_human,
            cost_metrics=CostMetrics(http_requests_sent=actual_sent),
        )
        rec_json = record.model_dump_json()

        def _cmd(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO findings"
                "(finding_id, task_id, hypothesis_id, status, record_json, created_at)"
                " VALUES (?,?,?,?,?,?)"
                " ON CONFLICT(hypothesis_id) DO UPDATE SET"
                " status=excluded.status, record_json=excluded.record_json",
                (fid, task_id, hypothesis_id, verdict.status.value, rec_json, now),
            )

        self.writer.run(_cmd, name="save_finding")
