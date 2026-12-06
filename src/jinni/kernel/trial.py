"""Authorized live trial execution via out-of-process EgressGateway."""

from __future__ import annotations

import json
import sqlite3
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import Any

from jinni.common.config import ConfigError, RuntimeConfig, validate_url
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import ExecuteRequest
from jinni.contracts.enums import ActionRisk, ActionType, ArtifactKind, Outcome, Trust
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.eval.thresholds import require_real_mode
from jinni.gateway.server import compute_http_request_digest
from jinni.gateway.vault import normalize_origin
from jinni.graph.delta import GraphDelta
from jinni.kernel.approvals import get_approved_ref
from jinni.kernel.orchestrator import (
    _load_body_from_cas,
    load_host_baseline,
    register_artifact,
    save_host_baseline,
)
from jinni.kernel.runtime import Runtime, build_runtime
from jinni.kernel.supervisor import list_resumable_hypotheses
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all, read_one
from jinni.packs.webapi.authorization import require_authorized_scope
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalsConfig


def _record_event(rt: Runtime, task_id: str, kind: str, payload: dict[str, Any]) -> None:
    now = rt.clock.now_ms()
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)

    def _txn(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT INTO events(task_id, ts, kind, payload) VALUES (?,?,?,?)",
            (task_id, now, kind, encoded),
        )

    rt.writer.run(_txn, name=f"trial.{kind.lower()}")


def _next_step_seq(db_path: Path, task_id: str) -> int:
    row = read_one(
        db_path,
        "SELECT COALESCE(MAX(step_seq), 0) FROM step_intents WHERE task_id=?",
        (task_id,),
    )
    return (int(row[0]) if row is not None else 0) + 1


def _ensure_host_baselines(
    rt: Runtime,
    task_id: str,
    delta: GraphDelta,
    *,
    scheme: str,
) -> None:
    """Ensure every newly touched host has >= 2 harmless baseline samples before verification."""
    node_ids = [
        str(item["node_id"])
        for item in (*delta.added, *delta.changed)
        if item.get("kind") == "node" and item.get("type") == "Endpoint" and item.get("node_id")
    ]
    hosts: list[str] = []
    if node_ids:
        placeholders = ",".join("?" for _ in node_ids)
        rows = read_all(
            rt.db_path,
            f"SELECT DISTINCT json_extract(attrs_json, '$.host') FROM ekg_nodes"
            f" WHERE task_id=? AND type='Endpoint' AND node_id IN ({placeholders})",
            (task_id, *node_ids),
        )
        hosts = [str(r[0]) for r in rows if r[0]]
    if not hosts:
        rows = read_all(
            rt.db_path,
            "SELECT DISTINCT json_extract(attrs_json, '$.host') FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint'",
            (task_id,),
        )
        hosts = [str(r[0]) for r in rows if r[0]]

    intents = IntentStore(rt.writer, rt.clock, rt.cas)
    has_budget = (
        read_one(
            rt.db_path,
            "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
            (task_id, task_id),
        )
        is not None
    )
    egress_charges_http = bool(getattr(rt.egress, "has_budget_recorder", False))

    for host in hosts:
        raw_origin = f"{scheme}://{host}"
        try:
            norm_s, norm_h, norm_p = normalize_origin(raw_origin)
            origin = f"{norm_s}://{norm_h}:{norm_p}"
        except ValueError:
            origin = raw_origin
        if load_host_baseline(rt.db_path, task_id, origin) is not None:
            continue

        samples: list[BaselineSample] = []
        evidence_ids: list[str] = []
        probe_paths = (
            "/__jinni_baseline_probe_a?q=nonexistent_1",
            "/__jinni_baseline_probe_b?q=nonexistent_2",
        )
        for idx, probe_path in enumerate(probe_paths):
            seq = _next_step_seq(rt.db_path, task_id)
            intent_id = rt.idgen.new_id("int")
            url = f"{scheme}://{host}{probe_path}"
            probe_req = ExecuteRequest(
                task_id=task_id,
                intent_id=intent_id,
                idempotency_key="pending",
                method="GET",
                url=url,  # type: ignore[arg-type]
                principal="anon",
                action_risk=ActionRisk.READ_ONLY,
            )
            digest = compute_http_request_digest(
                method=probe_req.method,
                url=str(probe_req.url),
                principal=probe_req.principal,
                body_b64=probe_req.body_b64,
            )
            op_key = f"baseline:{delta.delta_id}:{idx}:{digest[:16]}"
            req = probe_req.model_copy(update={"idempotency_key": op_key})
            intent = StepIntent(
                intent_id=intent_id,
                task_id=task_id,
                step_seq=seq,
                action_type=ActionType.HTTP_EXECUTE,
                action_risk=ActionRisk.READ_ONLY,
                idempotency_key=f"baseline:{delta.delta_id}:seq{seq}",
                request_digest=digest,
            )
            begin_res = intents.begin(
                intent,
                precheck_charge=BudgetCharge(d_steps=1, d_http_requests=1, reason="OK"),
            )
            if begin_res.budget_outcome is not None and not begin_res.budget_outcome.ok:
                break
            intents.mark_sent(intent_id)
            exec_rcp = rt.egress.execute(req)
            art_id: str | None = None
            if exec_rcp.evidence_sha256 is not None:
                sha = exec_rcp.evidence_sha256
                size_bytes = len(rt.cas.get(sha))
                art_model = Artifact(
                    artifact_id=rt.idgen.new_id("art"),
                    kind=ArtifactKind.HTTP_RAW,
                    trust=Trust.UNTRUSTED_EXTERNAL,
                    sha256=sha,
                    size_bytes=size_bytes,
                    media_type="application/json",
                    parent_id=None,
                    sanitized=True,
                )
                art_id = register_artifact(rt.writer, rt.clock, task_id=task_id, artifact=art_model)
                evidence_ids.append(art_id)
            step_rcp = StepReceipt(
                receipt_id=rt.idgen.new_id("rcp"),
                intent_id=intent_id,
                outcome=exec_rcp.outcome,
                evidence_artifact_id=art_id,
                summary={
                    "status_code": exec_rcp.status_code,
                    "evidence_id": exec_rcp.evidence_id,
                    "slot": "host_baseline",
                    "gateway_op_key": op_key,
                    "attempt": exec_rcp.attempt,
                },
            )
            d_http = 0 if egress_charges_http else max(1, exec_rcp.attempt)
            charge_reason = "OK" if exec_rcp.outcome is Outcome.OK else "FAILED"
            charge = (
                BudgetCharge(d_steps=1, d_http_requests=d_http, reason=charge_reason)  # type: ignore[arg-type]
                if has_budget
                else None
            )
            commit_res = intents.commit(
                step_rcp,
                (),
                charge=charge,
                evidence_sha256=exec_rcp.evidence_sha256,
            )
            if exec_rcp.outcome is Outcome.OK and exec_rcp.status_code is not None:
                body = _load_body_from_cas(rt.cas, exec_rcp)
                samples.append(
                    BaselineSample(
                        status_code=exec_rcp.status_code,
                        headers=exec_rcp.response_headers_sanitized,
                        body=body,
                    )
                )
            if commit_res.budget_outcome is not None and not commit_res.budget_outcome.ok:
                break

        if len(samples) >= 2:
            hb = build_host_baseline(origin, samples)
            save_host_baseline(rt.writer, rt.clock, task_id, origin, hb, evidence_ids)


def run_authorized_trial(
    config: RuntimeConfig,
    task_id: str,
    auth_path: Path | str,
    *,
    thresholds_path: Path | str = Path("eval/thresholds.toml"),
    llm_mode: str = "live",
    scheme: str = "https",
    write_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a fail-closed authorized trial against an existing task's latest delta."""
    if llm_mode not in ("fake", "live"):
        raise ConfigError("trial llm_mode must be fake or live")
    if scheme not in ("https", "http"):
        raise ConfigError("trial scheme must be https or http")
    if not config.gateway_url:
        raise ConfigError("gateway_url must be configured for authorized trial execution")
    validate_url(config.gateway_url)

    db_path = config.data_dir / "jinni.db"
    require_real_mode(db_path, task_id, thresholds_path=thresholds_path)

    task_row = read_one(
        db_path, "SELECT scope_json, config_json FROM tasks WHERE task_id=?", (task_id,)
    )
    if task_row is None:
        raise ValueError(f"task not found: {task_id!r}")
    scope = ScopeConfig.model_validate_json(str(task_row[0]))
    auth = require_authorized_scope(auth_path, scope)

    delta_row = read_one(
        db_path,
        "SELECT delta_id, task_id, from_snapshot, to_snapshot, added_json, changed_json,"
        " removed_json, is_empty FROM graph_deltas WHERE task_id=? ORDER BY rowid DESC LIMIT 1",
        (task_id,),
    )
    if delta_row is None or int(delta_row["is_empty"]) == 1:
        return {
            "status": "no_delta",
            "task_id": task_id,
            "program_name": auth.program_name,
            "authorized_by": auth.authorized_by,
            "max_rps": auth.max_rps,
            "llm_calls": 0,
            "http_requests": 0,
            "findings_created": 0,
        }

    delta = GraphDelta(
        delta_id=str(delta_row["delta_id"]),
        task_id=str(delta_row["task_id"]),
        from_snapshot=(
            str(delta_row["from_snapshot"]) if delta_row["from_snapshot"] is not None else None
        ),
        to_snapshot=str(delta_row["to_snapshot"]),
        added=tuple(json.loads(str(delta_row["added_json"]))),
        changed=tuple(json.loads(str(delta_row["changed_json"]))),
        removed=tuple(json.loads(str(delta_row["removed_json"]))),
        is_empty=False,
    )

    raw_cfg = json.loads(str(task_row[1] or "{}"))
    if isinstance(raw_cfg, dict) and "principals" in raw_cfg:
        principals = PrincipalsConfig.model_validate(raw_cfg["principals"])
    else:
        principals = PrincipalsConfig(principals=())

    effective = replace(
        config,
        llm=replace(config.llm, mode="fake" if llm_mode == "fake" else "openai_compatible"),
    )
    with ExitStack() as stack:
        rt = stack.enter_context(build_runtime(effective))
        rt.bind_task(task_id)
        _record_event(
            rt,
            task_id,
            "TRIAL_RUN_STARTED",
            {
                "program_name": auth.program_name,
                "max_rps": auth.max_rps,
                "llm_mode": llm_mode,
                "delta_id": delta.delta_id,
            },
        )
        _ensure_host_baselines(rt, task_id, delta, scheme=scheme)
        result = rt.supervisor.run_delta(
            task_id,
            delta,
            egress=rt.egress,
            principals=principals,
            scheme=scheme,
        )
        _record_event(
            rt,
            task_id,
            "TRIAL_RUN_COMPLETED",
            {
                "program_name": auth.program_name,
                "delta_id": delta.delta_id,
                "finding_ids": list(result.finding_ids),
                "llm_calls": rt.router.total_calls,
                "http_requests": getattr(rt.egress, "total_attempts", 0),
            },
        )
        return {
            "status": "completed",
            "task_id": task_id,
            "program_name": auth.program_name,
            "authorized_by": auth.authorized_by,
            "max_rps": auth.max_rps,
            "llm_mode": llm_mode,
            "llm_calls": rt.router.total_calls,
            "http_requests": getattr(rt.egress, "total_attempts", 0),
            "run_result": result.model_dump(mode="json"),
        }


def run_approved_write_trial(
    config: RuntimeConfig,
    task_id: str,
    hypothesis_id: str,
    auth_path: Path | str,
    *,
    thresholds_path: Path | str = Path("eval/thresholds.toml"),
    llm_mode: str = "live",
    scheme: str = "https",
    write_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a fail-closed human-approved STATE_MUTATING hypothesis verification."""
    if llm_mode not in ("fake", "live"):
        raise ConfigError("trial llm_mode must be fake or live")
    if scheme not in ("https", "http"):
        raise ConfigError("trial scheme must be https or http")
    if not config.gateway_url:
        raise ConfigError("gateway_url must be configured for authorized write verification")
    validate_url(config.gateway_url)

    db_path = config.data_dir / "jinni.db"
    if llm_mode == "live":
        require_real_mode(db_path, task_id, thresholds_path=thresholds_path)

    task_row = read_one(
        db_path, "SELECT scope_json, config_json FROM tasks WHERE task_id=?", (task_id,)
    )
    if task_row is None:
        raise ValueError(f"task not found: {task_id!r}")
    scope = ScopeConfig.model_validate_json(str(task_row[0]))
    auth = require_authorized_scope(auth_path, scope)

    approval = get_approved_ref(db_path, task_id, hypothesis_id)
    if approval is None:
        raise ValueError(f"hypothesis {hypothesis_id!r} has no active write approval")

    hyp_row = read_one(
        db_path,
        "SELECT target_endpoint_node FROM ptg_nodes "
        "WHERE task_id=? AND node_id=? AND type='Hypothesis'",
        (task_id, hypothesis_id),
    )
    if hyp_row is None:
        raise ValueError(f"hypothesis not found: {hypothesis_id!r}")

    raw_cfg = json.loads(str(task_row[1] or "{}"))
    if isinstance(raw_cfg, dict) and "principals" in raw_cfg:
        principals = PrincipalsConfig.model_validate(raw_cfg["principals"])
    else:
        principals = PrincipalsConfig(principals=())

    effective = replace(
        config,
        llm=replace(config.llm, mode="fake" if llm_mode == "fake" else "openai_compatible"),
    )
    probe_delta = GraphDelta(
        delta_id=f"write_{hypothesis_id}",
        task_id=task_id,
        from_snapshot=None,
        to_snapshot=f"write_{hypothesis_id}",
        added=(
            {"kind": "node", "type": "Endpoint", "node_id": str(hyp_row["target_endpoint_node"])},
        ),
        changed=(),
        removed=(),
        is_empty=False,
    )
    with ExitStack() as stack:
        rt = stack.enter_context(build_runtime(effective))
        rt.bind_task(task_id)
        _ensure_host_baselines(rt, task_id, probe_delta, scheme=scheme)
        status, fid = rt.supervisor.run_approved_write_hypothesis(
            task_id,
            hypothesis_id,
            egress=rt.egress,
            principals=principals,
            scheme=scheme,
            write_payload=write_payload,
        )
        return {
            "task_id": task_id,
            "hypothesis_id": hypothesis_id,
            "approval_id": approval.approval_id,
            "program_name": auth.program_name,
            "authorized_by": auth.authorized_by,
            "status": status.value,
            "finding_id": fid,
        }


def resume_indeterminate_trial(
    config: RuntimeConfig,
    task_id: str,
    auth_path: Path | str,
    *,
    hypothesis_id: str | None = None,
    thresholds_path: Path | str = Path("eval/thresholds.toml"),
    llm_mode: str = "live",
    scheme: str = "https",
) -> dict[str, Any]:
    """Fail-closed resume of SESSION_EXPIRED / CSRF_DETECTED INDETERMINATE hypotheses."""
    if llm_mode not in ("fake", "live"):
        raise ConfigError("trial llm_mode must be fake or live")
    if scheme not in ("https", "http"):
        raise ConfigError("trial scheme must be https or http")
    if not config.gateway_url:
        raise ConfigError("gateway_url must be configured for authorized resume execution")
    validate_url(config.gateway_url)

    db_path = config.data_dir / "jinni.db"
    if llm_mode == "live":
        require_real_mode(db_path, task_id, thresholds_path=thresholds_path)

    task_row = read_one(
        db_path, "SELECT scope_json, config_json FROM tasks WHERE task_id=?", (task_id,)
    )
    if task_row is None:
        raise ValueError(f"task not found: {task_id!r}")
    scope = ScopeConfig.model_validate_json(str(task_row[0]))
    auth = require_authorized_scope(auth_path, scope)

    items = list_resumable_hypotheses(db_path, task_id, hypothesis_id=hypothesis_id)
    if hypothesis_id is not None and not items:
        raise ValueError(f"hypothesis {hypothesis_id!r} is not resumable in task {task_id!r}")
    if not items:
        return {
            "status": "no_resumable",
            "task_id": task_id,
            "program_name": auth.program_name,
            "authorized_by": auth.authorized_by,
            "max_rps": auth.max_rps,
            "llm_mode": llm_mode,
            "resumed_hypotheses": [],
            "verdicts": {},
            "finding_ids": [],
            "llm_calls": 0,
            "http_requests": 0,
        }

    raw_cfg = json.loads(str(task_row[1] or "{}"))
    if isinstance(raw_cfg, dict) and "principals" in raw_cfg:
        principals = PrincipalsConfig.model_validate(raw_cfg["principals"])
    else:
        principals = PrincipalsConfig(principals=())

    effective = replace(
        config,
        llm=replace(config.llm, mode="fake" if llm_mode == "fake" else "openai_compatible"),
    )
    probe_delta = GraphDelta(
        delta_id=f"resume_{task_id}",
        task_id=task_id,
        from_snapshot=None,
        to_snapshot=f"resume_{task_id}",
        added=tuple(
            {"kind": "node", "type": "Endpoint", "node_id": str(item["target_endpoint_node"])}
            for item in items
        ),
        changed=(),
        removed=(),
        is_empty=False,
    )
    with ExitStack() as stack:
        rt = stack.enter_context(build_runtime(effective))
        rt.bind_task(task_id)
        _ensure_host_baselines(rt, task_id, probe_delta, scheme=scheme)
        res = rt.supervisor.resume_indeterminate_hypotheses(
            task_id,
            egress=rt.egress,
            principals=principals,
            scheme=scheme,
            hypothesis_id=hypothesis_id,
        )
        return {
            "status": "completed",
            "program_name": auth.program_name,
            "authorized_by": auth.authorized_by,
            "max_rps": auth.max_rps,
            "llm_mode": llm_mode,
            **res,
            "http_requests": getattr(rt.egress, "total_attempts", 0),
        }
