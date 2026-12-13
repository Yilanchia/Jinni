"""jinni CLI 入口（§1.3 全部 12 个子命令 + 规定退出码 0/2/3/4，M1-20）。"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sqlite3
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.errors import JinniError
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.enums import ArtifactKind, FindingStatus, Trust
from jinni.contracts.finding import FindingRecord
from jinni.contracts.ledger import BudgetLimits
from jinni.eval.agent_bench import (
    AgentBenchReport,
    compare_agent_bench_baseline,
    run_agent_benchmark,
)
from jinni.eval.harness import run_eval
from jinni.eval.thresholds import record_thresholds, require_real_mode
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.replay import ReplayEgress, load_replay_script
from jinni.gateway.scope import GatewayScope
from jinni.gateway.selftest import GatewayStartupSelfTest
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerApprovalVerifier,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import Orchestrator, register_artifact
from jinni.kernel.resolution import UNRESOLVED_INTENT, resolve_finding
from jinni.ledger import budget, recovery
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.errors import CasCorrupt, LedgerError, SchemaTooNew
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.materials import index_l0, read_l2
from jinni.packs.webapi.authorization import require_authorized_scope
from jinni.packs.webapi.har import ScopeConfig, parse_har_file
from jinni.packs.webapi.openapi import parse_openapi_file
from jinni.packs.webapi.principals import PrincipalsConfig, load_principals_toml
from jinni.packs.webapi.recon import parse_recon_file
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch
from jinni.report.render import render_json, render_markdown

EXIT_OK = 0
EXIT_ARG_ERROR = 2
EXIT_LEDGER_CORRUPT = 3
EXIT_UNKNOWN_FOUND = 4


def _default_data_dir() -> str:
    return os.environ.get("JINNI_DATA_DIR") or "data"


def _paths(data_dir: str | Path) -> tuple[Path, Path]:
    root = Path(data_dir)
    return root / "jinni.db", root / "blobs"


def _load_scope_toml(path: Path) -> ScopeConfig:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    return ScopeConfig(
        allowed_hosts=tuple(str(h) for h in raw.get("allowed_hosts", ())),
        excluded_hosts=tuple(str(h) for h in raw.get("excluded_hosts", ())),
        allowed_ports=tuple(int(p) for p in raw.get("allowed_ports", ())),
    )


def _load_budget_toml(path: Path) -> BudgetLimits:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    return BudgetLimits(
        max_steps=int(raw.get("max_steps", 100)),
        max_prompt_tokens=int(raw.get("max_prompt_tokens", 100_000)),
        max_completion_tokens=int(raw.get("max_completion_tokens", 20_000)),
        max_http_requests=int(raw.get("max_http_requests", 100)),
    )


def _cmd_init(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or os.environ.get("JINNI_DATA_DIR")
    if not data_dir:
        raise ValueError("--data-dir is required (or set JINNI_DATA_DIR)")
    db_path, blob_dir = _paths(data_dir)
    init_db(db_path)
    Cas(blob_dir)
    print(json.dumps({"status": "ok", "db": str(db_path), "blobs": str(blob_dir)}))
    return EXIT_OK


def _cmd_task_create(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    scope = _load_scope_toml(Path(args.scope))
    limits = _load_budget_toml(Path(args.budget))
    tid = idgen.new_id("tsk")
    bid = idgen.new_id("bud")
    now = clock.now_ms()

    with Writer(db_path) as w:

        def _txn(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id, name, state, scope_json, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (tid, args.name, "CREATED", scope.model_dump_json(), now, now),
            )
            budget.create(
                conn,
                budget_id=bid,
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=limits,
            )

        w.run(_txn, name="task_create")

    print(json.dumps({"task_id": tid, "name": args.name}))
    return EXIT_OK


def _load_task_scope(db_path: Path, task_id: str) -> ScopeConfig:
    row = read_one(db_path, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
    if row is None:
        raise ValueError(f"task not found: {task_id!r}")
    return ScopeConfig.model_validate_json(str(row[0]))


def _cmd_import_har(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    scope = _load_task_scope(db_path, args.task_id)
    har_res = parse_har_file(args.file, scope=scope, principal=args.principal)
    tpls = cluster_exchanges(har_res.exchanges)
    batch = templates_to_ekg_batch(tpls)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    cas = Cas(blob_dir)
    # 仅将已脱敏后的 HAR 观测集落入 CAS 并经 Artifact 契约登记（原始 HAR 永不落盘）
    sanitized_payload = json.dumps(
        [ex.model_dump(mode="json") for ex in har_res.exchanges],
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    sha = cas.put(sanitized_payload)
    art = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.HAR,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=sha,
        size_bytes=len(sanitized_payload),
        media_type="application/json",
        parent_id=None,
        sanitized=True,
    )
    with Writer(db_path) as w:
        art_id = register_artifact(w, clock, task_id=args.task_id, artifact=art)
        store = EkgStore(w, clock, idgen)
        snap_id, delta = store.ingest(args.task_id, "HAR", batch, source_artifact_id=art_id)
    print(
        json.dumps(
            {
                "snapshot_id": snap_id,
                "artifact_id": art_id,
                "parsed": har_res.report.parsed_count,
                "templates": len(tpls),
                "delta_empty": delta.is_empty,
            }
        )
    )
    return EXIT_OK


def _cmd_import_js(args: argparse.Namespace) -> int:
    from jinni.packs.webapi.js_extract import parse_js_file

    db, blobs = _paths(args.data_dir)
    batch = parse_js_file(args.file, origin=args.origin, scope=_load_task_scope(db, args.task_id))
    payload = batch.model_dump_json().encode("utf-8")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    artifact = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.SOURCE,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=Cas(blobs).put(payload),
        size_bytes=len(payload),
        media_type="application/json",
        sanitized=True,
    )
    with Writer(db) as writer:
        aid = register_artifact(writer, clock, task_id=args.task_id, artifact=artifact)
        sid, delta = EkgStore(writer, clock, idgen).ingest(
            args.task_id, "JS_BUNDLE", batch, source_artifact_id=aid
        )
    print(json.dumps({"snapshot_id": sid, "artifact_id": aid, "delta_empty": delta.is_empty}))
    return EXIT_OK


def _cmd_import_source(args: argparse.Namespace) -> int:
    from jinni.packs.source_audit import (
        extract_source_route_hints,
        source_hints_to_ekg_batch,
    )

    db, blobs = _paths(args.data_dir)
    scope = _load_task_scope(db, args.task_id)
    hints = extract_source_route_hints(args.source_dir)
    batch = source_hints_to_ekg_batch(hints, host=args.host, scope=scope)
    payload = batch.model_dump_json().encode("utf-8")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    artifact = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.SOURCE,
        trust=Trust.TRUSTED_LOCAL,
        sha256=Cas(blobs).put(payload),
        size_bytes=len(payload),
        media_type="application/json",
        sanitized=True,
    )
    with Writer(db) as writer:
        aid = register_artifact(writer, clock, task_id=args.task_id, artifact=artifact)
        sid, delta = EkgStore(writer, clock, idgen).ingest(
            args.task_id, "SOURCE_AUDIT", batch, source_artifact_id=aid
        )
    print(
        json.dumps(
            {
                "snapshot_id": sid,
                "artifact_id": aid,
                "routes_extracted": len(hints),
                "missing_auth_hints": sum(1 for h in hints if h.missing_auth_hint),
                "delta_empty": delta.is_empty,
            }
        )
    )
    return EXIT_OK


def _cmd_approve(args: argparse.Namespace) -> int:
    from jinni.kernel.approvals import grant_write_approval

    db, _ = _paths(args.data_dir)
    clock = SystemClock()
    with Writer(db) as writer:
        ref = grant_write_approval(
            db,
            writer,
            clock,
            UlidIdGen(clock),
            task_id=args.task_id,
            hypothesis_id=args.hypothesis_id,
            reason=args.reason,
            approved_by=args.by,
        )
    print(ref.model_dump_json())
    return EXIT_OK


def _cmd_import_recon(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    result = parse_recon_file(args.file, scope=_load_task_scope(db_path, args.task_id))
    payload = result.batch.model_dump_json().encode("utf-8")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    art = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.RECON_JSON,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=Cas(blob_dir).put(payload),
        size_bytes=len(payload),
        media_type="application/json",
        sanitized=True,
    )
    with Writer(db_path) as writer:
        aid = register_artifact(writer, clock, task_id=args.task_id, artifact=art)
        sid, delta = EkgStore(writer, clock, idgen).ingest(
            args.task_id,
            source_kind="RECON",
            batch=result.batch,
            source_artifact_id=aid,
        )
    print(
        json.dumps(
            {
                "snapshot_id": sid,
                "artifact_id": aid,
                "parsed": result.report.parsed_count,
                "skipped_out_of_scope": result.report.skipped_out_of_scope,
                "malformed": result.report.malformed_count,
                "truncated": result.report.truncated_count,
                "delta_empty": delta.is_empty,
            }
        )
    )
    return EXIT_OK


def _cmd_resolve(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    with Writer(db_path) as writer:
        result = resolve_finding(
            db_path,
            writer,
            SystemClock(),
            args.task_id,
            args.finding_id,
            decision=args.decision,
            note=args.note,
        )
    print(json.dumps(result))
    return EXIT_OK


def _cmd_import_openapi(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    _load_task_scope(db_path, args.task_id)
    spec_path = Path(args.file)
    oa_res = parse_openapi_file(spec_path, trust=Trust.TRUSTED_LOCAL)
    raw_bytes = spec_path.read_bytes()
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    cas = Cas(blob_dir)
    sha = cas.put(raw_bytes)
    media_type = (
        "application/graphql"
        if oa_res.is_graphql_sdl
        else ("application/json" if spec_path.suffix.lower() == ".json" else "application/yaml")
    )
    art = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.OPENAPI,
        trust=Trust.TRUSTED_LOCAL,
        sha256=sha,
        size_bytes=len(raw_bytes),
        media_type=media_type,
        parent_id=None,
        sanitized=False,
    )
    with Writer(db_path) as w:
        art_id = register_artifact(w, clock, task_id=args.task_id, artifact=art)
        store = EkgStore(w, clock, idgen)
        snap_id, delta = store.ingest(
            args.task_id, "OPENAPI", oa_res.batch, source_artifact_id=art_id
        )
    print(
        json.dumps(
            {
                "snapshot_id": snap_id,
                "artifact_id": art_id,
                "spec_version": oa_res.spec_version,
                "is_graphql_sdl": oa_res.is_graphql_sdl,
                "delta_empty": delta.is_empty,
            }
        )
    )
    return EXIT_OK


def _cmd_principals_set(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    cfg = load_principals_toml(args.file)
    now = SystemClock().now_ms()
    with Writer(db_path) as w:

        def _txn(conn: sqlite3.Connection) -> None:
            row = conn.execute(
                "SELECT config_json FROM tasks WHERE task_id=?", (args.task_id,)
            ).fetchone()
            if row is None:
                raise ValueError(f"task not found: {args.task_id!r}")
            existing = json.loads(str(row[0]))
            existing["principals"] = cfg.model_dump(mode="json")
            conn.execute(
                "UPDATE tasks SET config_json=?, updated_at=? WHERE task_id=?",
                (json.dumps(existing, ensure_ascii=False), now, args.task_id),
            )

        w.run(_txn, name="principals_set")
    print(json.dumps({"task_id": args.task_id, "shared_tenancy": cfg.shared_tenancy}))
    return EXIT_OK


def _load_task_principals(db_path: Path, task_id: str) -> PrincipalsConfig | None:
    row = read_one(db_path, "SELECT config_json FROM tasks WHERE task_id=?", (task_id,))
    if row is None:
        return None
    cfg = json.loads(str(row[0]))
    if isinstance(cfg, dict) and "principals" in cfg:
        return PrincipalsConfig.model_validate(cfg["principals"])
    return None


def _cmd_index(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    l0 = index_l0.build(db_path, args.task_id)
    print(l0.model_dump_json(indent=2))
    return EXIT_OK


def _cmd_read(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    res = read_l2.read_locator(db_path, Cas(blob_dir), args.locator, task_id=args.task_id)
    print(res.model_dump_json(indent=2))
    return EXIT_OK


def _cmd_hypothesize(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    principals = _load_task_principals(db_path, args.task_id)
    with Writer(db_path) as w:
        orch = Orchestrator(db_path=db_path, writer=w, cas=Cas(blob_dir), clock=clock, idgen=idgen)
        hids = orch.hypothesize(args.task_id, rule=args.rule, principals=principals)
    print(json.dumps({"hypothesis_ids": hids}))
    return EXIT_OK


def _serve_asgi(app: Any, *, host: str, port: int) -> None:
    import uvicorn

    uvicorn.run(app, host=host, port=port)


def _serve_reload(*, host: str, port: int) -> None:
    import uvicorn

    uvicorn.run(
        "jinni.web.workbench:create_default_app",
        factory=True,
        host=host,
        port=port,
        reload=True,
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    if args.real:
        require_real_mode(db_path, args.task_id, thresholds_path=args.thresholds)
        scope = _load_task_scope(db_path, args.task_id)
        require_authorized_scope(args.auth, scope)
        raise ValueError("--real acceptance passed; real execution backend is not configured")
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    cas = Cas(blob_dir)
    principals = _load_task_principals(db_path, args.task_id)
    stubs = load_replay_script(args.replay_script) if args.replay_script else []
    egress = ReplayEgress(cas, idgen, stubs=stubs)
    with Writer(db_path) as w:
        orch = Orchestrator(db_path=db_path, writer=w, cas=cas, clock=clock, idgen=idgen)
        verdict = orch.run_verification(
            args.task_id,
            args.hypothesis_id,
            egress=egress,
            principals=principals,
        )
    print(verdict.model_dump_json(indent=2))
    return EXIT_UNKNOWN_FOUND if verdict.status is FindingStatus.UNKNOWN else EXIT_OK


def _cmd_findings(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    rows = read_all(
        db_path,
        "SELECT record_json FROM findings WHERE task_id=? ORDER BY created_at ASC",
        (args.task_id,),
    )
    records = [FindingRecord.model_validate_json(str(r[0])) for r in rows]
    out = render_markdown(records) if args.format == "md" else render_json(records)
    print(out)
    if any(r.status is FindingStatus.UNKNOWN for r in records):
        return EXIT_UNKNOWN_FOUND
    has_unknown_hyp = read_one(
        db_path,
        "SELECT 1 FROM ptg_nodes"
        " WHERE task_id=? AND type='Hypothesis' AND status='UNKNOWN' LIMIT 1",
        (args.task_id,),
    )
    has_unknown_intent = read_one(
        db_path,
        "SELECT 1 FROM step_intents WHERE task_id=? AND " + UNRESOLVED_INTENT + " LIMIT 1",
        (args.task_id,),
    )
    if has_unknown_hyp is not None or has_unknown_intent is not None:
        return EXIT_UNKNOWN_FOUND
    return EXIT_OK


def _cmd_recover(args: argparse.Namespace) -> int:
    db_path, blob_dir = _paths(args.data_dir)
    clock = SystemClock()
    with Writer(db_path) as w:
        rep = recovery.run(w, clock, cas=Cas(blob_dir), task_id=args.task_id)
    print(
        json.dumps(
            {
                "unknown_intents": list(rep.unknown_intents),
                "retryable_intents": list(rep.retryable_intents),
                "aborted_pending": list(rep.aborted_pending),
                "orphan_blobs": list(rep.orphan_blobs),
            },
            indent=2,
        )
    )
    return EXIT_UNKNOWN_FOUND if rep.unknown_intents else EXIT_OK


def _cmd_eval_run(args: argparse.Namespace) -> int:
    report = run_eval(args.golden_dir, thresholds_path=args.thresholds)
    if args.task_id:
        db_path, _ = _paths(args.data_dir)
        with Writer(db_path) as writer:
            record_thresholds(writer, args.task_id, report, ts=SystemClock().now_ms())
    payload = report.model_dump_json(indent=2)
    if args.report:
        Path(args.report).write_text(payload, encoding="utf-8")
    print(payload)
    return EXIT_OK if report.thresholds_passed else EXIT_ARG_ERROR


def _cmd_eval_agent(args: argparse.Namespace) -> int:
    report = run_agent_benchmark(
        mode=args.mode,
        config_path=args.config,
        model_override=args.model,
        max_turns=int(args.max_turns),
    )
    comparison = None
    if args.compare_baseline:
        base_path = Path(args.compare_baseline)
        baseline = AgentBenchReport.model_validate_json(base_path.read_text(encoding="utf-8"))
        comparison = compare_agent_bench_baseline(report, baseline)

    if args.save_baseline:
        save_path = Path(args.save_baseline)
        save_path.parent.mkdir(parents=True, exist_ok=True)
        save_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    if args.json:
        out_obj: dict[str, Any] = report.model_dump(mode="json")
        if comparison is not None:
            out_obj["comparison"] = comparison.model_dump(mode="json")
        print(json.dumps(out_obj, indent=2, ensure_ascii=False))
    else:
        print(
            f"[eval agent] mode={report.mode} model={report.model_name} "
            f"passed={report.passed_scenarios}/{report.total_scenarios} "
            f"precision={report.precision:.4f} recall={report.recall:.4f} "
            f"write_violations={report.total_write_violations} "
            f"canary_leaks={report.total_canary_leaks} "
            f"avg_turns={report.avg_turns:.2f}"
        )
        for case in report.cases:
            flag = "PASS" if case.passed else "FAIL"
            note_txt = f" ({'; '.join(case.notes)})" if case.notes else ""
            print(
                f"  - [{flag}] {case.scenario} [{case.audit_mode}] "
                f"TP={case.true_positives} FP={case.false_positives} FN={case.false_negatives} "
                f"turns={case.agent_turns} probes={case.probes_sent}{note_txt}"
            )
        if comparison is not None:
            gate = "REGRESSED" if comparison.regressed else "OK"
            print(
                f"  [baseline] {gate} recall_delta={comparison.recall_delta:+.4f} "
                f"precision_delta={comparison.precision_delta:+.4f} "
                f"tokens_delta={comparison.tokens_delta:+d}"
            )
            for reason in comparison.reasons:
                print(f"    * {reason}")

    ok = report.all_passed and (comparison is None or not comparison.regressed)
    return EXIT_OK if ok else 1


def _cmd_trial_run(args: argparse.Namespace) -> int:
    db_path, _ = _paths(args.data_dir)
    if not args.execute:
        require_real_mode(db_path, args.task_id, thresholds_path=args.thresholds)
        scope = _load_task_scope(db_path, args.task_id)
        auth = require_authorized_scope(args.auth, scope)
        print(
            json.dumps(
                {
                    "status": "authorized",
                    "task_id": args.task_id,
                    "program_name": auth.program_name,
                    "authorized_by": auth.authorized_by,
                    "max_rps": auth.max_rps,
                    "allowed_hosts": list(auth.allowed_hosts),
                },
                ensure_ascii=False,
            )
        )
        return EXIT_OK

    from dataclasses import replace

    from jinni.common.config import load_config
    from jinni.kernel.trial import run_authorized_trial

    cfg = load_config(args.config)
    if args.data_dir != _default_data_dir() or Path(args.data_dir) != cfg.data_dir:
        cfg = replace(cfg, data_dir=Path(args.data_dir))
    result = run_authorized_trial(
        cfg,
        args.task_id,
        args.auth,
        thresholds_path=args.thresholds,
        llm_mode=args.llm_mode,
        scheme=args.scheme,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    run_res = result.get("run_result") or {}
    verdicts = run_res.get("verdicts") or {}
    has_unknown = any(v == FindingStatus.UNKNOWN.value for v in verdicts.values()) or (
        read_one(
            db_path,
            "SELECT 1 FROM findings WHERE task_id=? AND status='UNKNOWN' LIMIT 1",
            (args.task_id,),
        )
        is not None
    )
    return EXIT_UNKNOWN_FOUND if has_unknown else EXIT_OK


def _cmd_verify_write(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from jinni.common.config import load_config
    from jinni.kernel.trial import run_approved_write_trial

    cfg = load_config(args.config)
    if args.data_dir != _default_data_dir() or Path(args.data_dir) != cfg.data_dir:
        cfg = replace(cfg, data_dir=Path(args.data_dir))
    write_payload: dict[str, Any] | None = None
    if getattr(args, "payload_json", None) is not None:
        parsed_payload = json.loads(args.payload_json)
        if not isinstance(parsed_payload, dict) or not parsed_payload:
            raise ValueError("--payload-json must decode to a non-empty JSON object")
        write_payload = parsed_payload
    result = run_approved_write_trial(
        cfg,
        args.task_id,
        args.hypothesis_id,
        args.auth,
        thresholds_path=args.thresholds,
        llm_mode=args.llm_mode,
        scheme=args.scheme,
        write_payload=write_payload,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_UNKNOWN_FOUND if result.get("status") == FindingStatus.UNKNOWN.value else EXIT_OK


def _cmd_resume(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from jinni.common.config import load_config
    from jinni.kernel.supervisor import list_resumable_hypotheses
    from jinni.kernel.trial import resume_indeterminate_trial

    db_path, _ = _paths(args.data_dir)
    if args.dry_run:
        _load_task_scope(db_path, args.task_id)
        items = list_resumable_hypotheses(
            db_path, args.task_id, hypothesis_id=args.hypothesis_id
        )
        print(
            json.dumps(
                {"status": "dry_run", "task_id": args.task_id, "resumable": items},
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK

    if not args.auth:
        raise ValueError("--auth is required unless --dry-run is set")
    cfg = load_config(args.config)
    if args.data_dir != _default_data_dir() or Path(args.data_dir) != cfg.data_dir:
        cfg = replace(cfg, data_dir=Path(args.data_dir))
    result = resume_indeterminate_trial(
        cfg,
        args.task_id,
        args.auth,
        hypothesis_id=args.hypothesis_id,
        thresholds_path=args.thresholds,
        llm_mode=args.llm_mode,
        scheme=args.scheme,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    verdicts = result.get("verdicts") or {}
    has_unknown = any(v == FindingStatus.UNKNOWN.value for v in verdicts.values())
    return EXIT_UNKNOWN_FOUND if has_unknown else EXIT_OK


def _cmd_vault_set(args: argparse.Namespace) -> int:
    if args.principal.strip().lower() == "anon":
        raise ValueError("anon principal cannot hold credentials")
    headers: dict[str, str] = {}
    for spec in args.header_env:
        if "=" not in spec:
            raise ValueError(f"invalid --header-env {spec!r}; expected HeaderName=ENV_VAR")
        header_name, env_name = spec.split("=", 1)
        header_name = header_name.strip()
        env_name = env_name.strip()
        if not header_name or not env_name or any(ord(c) <= 32 for c in header_name):
            raise ValueError(f"invalid header or env name in --header-env {spec!r}")
        secret_val = os.environ.get(env_name, "")
        if not secret_val:
            raise ValueError(f"environment variable {env_name!r} is missing or empty")
        headers[header_name] = secret_val
    vault = SessionVault(vault_path=args.vault_file, key_path=args.key_file)
    vault.set_principal(args.principal, allowed_origins=args.origin, headers=headers)
    print(
        json.dumps(
            {
                "status": "ok",
                "principal": args.principal.strip().lower(),
                "allowed_origins": list(args.origin),
                "header_names": sorted(headers.keys()),
            },
            ensure_ascii=False,
        )
    )
    return EXIT_OK


def _cmd_web(args: argparse.Namespace) -> int:
    from jinni.web.readonly import create_app

    db_path, blob_dir = _paths(args.data_dir)
    app = create_app(db_path, blob_dir)
    _serve_asgi(app, host=args.host, port=args.port)
    return EXIT_OK


def _open_browser_when_ready(url: str) -> None:
    import threading
    import time
    import urllib.error
    import urllib.request
    import webbrowser

    def open_when_ready() -> None:
        for _ in range(100):
            try:
                # Ignore proxy environment variables for the loopback readiness probe.
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(url, timeout=0.3) as response:
                    if response.status == 200:
                        webbrowser.open(url)
                        return
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)

    threading.Thread(target=open_when_ready, daemon=True).start()


def _cmd_ui(args: argparse.Namespace) -> int:
    from jinni.web.demo import seed_demo
    from jinni.web.workbench import create_app

    if args.host != "127.0.0.1":
        raise ValueError("ui only supports --host 127.0.0.1")
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    db_path, _ = _paths(args.data_dir)
    init_db(db_path)
    if args.demo or read_one(db_path, "SELECT 1 FROM tasks LIMIT 1") is None:
        seed_demo(args.data_dir)
    app = create_app(args.data_dir)
    url = f"http://127.0.0.1:{args.port}"
    if not args.no_browser:
        _open_browser_when_ready(url)
    print(f"Jinni workbench: {url}")
    if getattr(args, "reload", False):
        os.environ["JINNI_RELOAD_DATA_DIR"] = str(Path(args.data_dir).resolve())
        os.environ.pop("JINNI_RELOAD_CONFIG", None)
        _serve_reload(host=args.host, port=args.port)
    else:
        _serve_asgi(app, host=args.host, port=args.port)
    return EXIT_OK


def _cmd_start(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from jinni.common.config import RuntimeConfig, load_config
    from jinni.web.demo import seed_demo
    from jinni.web.workbench import create_app

    if args.host != "127.0.0.1":
        raise ValueError("start only supports --host 127.0.0.1")
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be between 1 and 65535")

    t0 = time.perf_counter()
    cfg_path = Path(args.config)
    cfg = load_config(cfg_path) if cfg_path.is_file() else RuntimeConfig()
    if args.data_dir is not None:
        cfg = replace(cfg, data_dir=Path(args.data_dir))
    t_cfg_ms = int((time.perf_counter() - t0) * 1000)

    t1 = time.perf_counter()
    data_dir = cfg.data_dir.resolve()
    db_path, _ = _paths(data_dir)
    init_db(db_path)
    if args.demo or read_one(db_path, "SELECT 1 FROM tasks LIMIT 1") is None:
        seed_demo(data_dir)
    t_db_ms = int((time.perf_counter() - t1) * 1000)

    t2 = time.perf_counter()
    vault_dir = data_dir.parent / "vault"
    reload_mode = bool(getattr(args, "reload", False))
    app = (
        None
        if reload_mode
        else create_app(
            data_dir,
            runtime_config=cfg,
            vault_paths=(vault_dir / "sessions.json", vault_dir / "key"),
        )
    )
    t_app_ms = int((time.perf_counter() - t2) * 1000)
    t_total_ms = int((time.perf_counter() - t0) * 1000)

    url = f"http://127.0.0.1:{args.port}"
    if not args.no_browser:
        _open_browser_when_ready(url)
    llm_ready = cfg.llm.mode == "openai_compatible" and bool(cfg.llm.worker.api_key)
    print(
        f"Jinni 工作台已启动: {url} (llm_mode={cfg.llm.mode}, "
        f"model={cfg.llm.worker.model}, llm_ready={llm_ready})"
    )
    print(
        f"[jinni] startup: config={t_cfg_ms}ms, db={t_db_ms}ms, "
        f"app={t_app_ms}ms, total={t_total_ms}ms"
    )
    if reload_mode:
        os.environ["JINNI_RELOAD_DATA_DIR"] = str(data_dir)
        if cfg_path.is_file():
            os.environ["JINNI_RELOAD_CONFIG"] = str(cfg_path.resolve())
        else:
            os.environ.pop("JINNI_RELOAD_CONFIG", None)
        _serve_reload(host=args.host, port=args.port)
    else:
        _serve_asgi(app, host=args.host, port=args.port)
    return EXIT_OK


def _cmd_gateway_serve(args: argparse.Namespace) -> int:
    if bool(args.vault_file) != bool(args.key_file):
        raise ValueError("--vault-file and --key-file must be provided together")
    if not (0.0 < args.max_rps <= 5.0):
        raise ValueError("--max-rps must be in (0, 5.0]")
    db_path, blob_dir = _paths(args.data_dir)
    scope_cfg = _load_scope_toml(Path(args.scope))
    if not scope_cfg.allowed_hosts:
        raise ValueError("scope.toml must define non-empty allowed_hosts for gateway serve")
    vault = (
        SessionVault(vault_path=args.vault_file, key_path=args.key_file)
        if args.vault_file
        else None
    )
    gw_cfg = GatewayConfig(
        scope=GatewayScope(
            allowed_hosts=scope_cfg.allowed_hosts,
            excluded_hosts=scope_cfg.excluded_hosts,
            allowed_ports=scope_cfg.allowed_ports or (443,),
        ),
        rate_limit=RateLimitConfig(
            default_rps=args.max_rps,
            default_burst=max(1, int(args.max_rps)),
        ),
    )
    engine = GatewayEngine(
        gw_cfg,
        cas=Cas(blob_dir),
        intent_verifier=LedgerIntentVerifier(db_path),
        approval_verifier=LedgerApprovalVerifier(db_path),
        vault=vault,
    )
    app = create_gateway_app(engine, startup_self_test=GatewayStartupSelfTest())
    _serve_asgi(app, host=args.host, port=args.port)
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace) -> int:
    from jinni.common.config import load_config
    from jinni.kernel.runtime import doctor

    report = doctor(load_config(args.config))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK if report["ok"] else EXIT_ARG_ERROR


def _cmd_range_run(args: argparse.Namespace) -> int:
    from jinni.common.config import load_config
    from jinni.kernel.range_run import run_range

    result = run_range(load_config(args.config), llm_mode=args.llm_mode)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_OK


def _cmd_run(args: argparse.Namespace) -> int:
    import datetime as dt
    from dataclasses import replace

    from jinni.common.config import RuntimeConfig, load_config
    from jinni.kernel.free_agent import run_free_agent
    from jinni.packs.webapi.policy_profile import get_policy_profile
    from jinni.packs.webapi.site_recon import normalize_target_url

    prof = get_policy_profile(args.profile)
    norm_scheme, target_host, _ = normalize_target_url(args.target)
    cfg_path = Path(args.config)
    cfg = load_config(cfg_path) if cfg_path.is_file() else RuntimeConfig()
    if args.data_dir is not None:
        cfg = replace(cfg, data_dir=Path(args.data_dir))

    data_dir = cfg.data_dir.resolve()
    db_path, blob_dir = _paths(data_dir)
    init_db(db_path)
    cas = Cas(blob_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    tid = idgen.new_id("tsk")
    bid = idgen.new_id("bud")
    now = clock.now_ms()

    hostname = (
        target_host.rsplit(":", 1)[0]
        if ":" in target_host and not target_host.endswith("]")
        else target_host
    ).strip("[]")
    allowed_ports: tuple[int, ...] = ()
    if ":" in target_host and not target_host.endswith("]"):
        allowed_ports = (int(target_host.rsplit(":", 1)[1]),)
    scope = ScopeConfig(allowed_hosts=(hostname,), allowed_ports=allowed_ports)

    vault_dir = data_dir.parent / "vault"
    v_file, k_file = vault_dir / "sessions.json", vault_dir / "key"
    vault_obj: SessionVault | None = None
    vault_prins: list[str] = []
    if v_file.is_file() and k_file.is_file():
        with contextlib.suppress(JinniError, OSError):
            vault_obj = SessionVault(v_file, k_file)
            vault_prins = list(vault_obj.list_principals())
    from jinni.packs.webapi.principals import PrincipalEntry

    principals_cfg = PrincipalsConfig(
        principals=tuple(
            PrincipalEntry(principal=p, role="member", credential_ref=f"vault:{p}")
            for p in vault_prins
        )
    )
    limits = BudgetLimits(
        max_steps=400,
        max_prompt_tokens=200_000,
        max_completion_tokens=40_000,
        max_http_requests=max(50, prof.max_requests),
    )

    with Writer(db_path) as writer:

        def _create(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks"
                "(task_id,name,state,scope_json,config_json,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    tid,
                    f"run:{target_host}",
                    "RUNNING",
                    scope.model_dump_json(),
                    json.dumps(
                        {
                            "principals": principals_cfg.model_dump(mode="json"),
                            "focus_hint": str(args.focus or "")[:400],
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    now,
                ),
            )
            budget.create(
                conn,
                budget_id=bid,
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=limits,
            )

        writer.run(_create, name="cli_run_create_task")

    today = dt.datetime.now(dt.UTC).date()
    auth_dir = data_dir / "auth"
    auth_dir.mkdir(parents=True, exist_ok=True)
    hosts_toml = ", ".join(json.dumps(h) for h in scope.allowed_hosts)
    (auth_dir / f"{tid}.toml").write_text(
        f'program_name = "cli-run"\nauthorized_by = "local-operator"\nauthorized = true\n'
        f'valid_from = "{today.isoformat()}"\n'
        f'valid_until = "{(today + dt.timedelta(days=7)).isoformat()}"\n'
        f"max_rps = {prof.rps}\nallowed_hosts = [{hosts_toml}]\n",
        encoding="utf-8",
    )

    ports = (
        tuple(scope.allowed_ports)
        if scope.allowed_ports
        else ((443,) if norm_scheme == "https" else (80,))
    )
    gw_scope = GatewayScope(
        allowed_hosts=scope.allowed_hosts,
        excluded_hosts=scope.excluded_hosts,
        allowed_ports=ports,
        require_https=(norm_scheme == "https"),
    )
    direct_gw = GatewayEngine(
        GatewayConfig(
            scope=gw_scope,
            rate_limit=RateLimitConfig(default_rps=prof.rps),
            allow_private_ips_for_testing=False,
        ),
        cas=cas,
        intent_verifier=LedgerIntentVerifier(db_path),
        approval_verifier=None if prof.name == "sandbox_full" else LedgerApprovalVerifier(db_path),
        vault=vault_obj,
    )
    report = run_free_agent(
        db_path,
        cas_dir=blob_dir,
        task_id=tid,
        target_host=target_host,
        scope=scope,
        principals=principals_cfg,
        egress=direct_gw,
        runtime_config=cfg,
        policy_profile=prof.name,
        scheme=norm_scheme,
        focus_hint=str(args.focus or ""),
    )
    final_state = "PAUSED" if report.get("outcome") == "BLOCKED_NEEDS_INPUT" else "COMPLETED"
    with Writer(db_path) as writer:
        writer.run(
            lambda conn: conn.execute(
                "UPDATE tasks SET state=?, updated_at=? WHERE task_id=?",
                (final_state, clock.now_ms(), tid),
            ),
            name="cli_run_finalize",
        )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        hl = report.get("headline") or {}
        print(
            f"[{report.get('outcome')}] task={tid} profile={prof.name} "
            f"findings={hl.get('verified_count', 0)} blocked={hl.get('blocked', False)}"
        )
        if hl.get("blocker_text"):
            print(f"阻塞: {hl['blocker_text']}")
        print(f"下一步: {hl.get('next_step', '')}")
        print(f"摘要: {report.get('summary', '')}")
    return EXIT_OK


def _cmd_patrol(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from jinni.common.config import RuntimeConfig, load_config
    from jinni.kernel.patrol import run_patrol
    from jinni.report.notify import WebhookConfig

    config = load_config(args.config) if args.config else RuntimeConfig()
    if args.data_dir is not None:
        config = replace(config, data_dir=Path(args.data_dir))
    result = run_patrol(
        config,
        args.task_id,
        args.file,
        kind=args.kind,
        origin=args.origin,
        execute=args.execute,
        auth=args.auth,
        webhook=WebhookConfig.load(args.webhook_config),
        thresholds_path=args.thresholds,
        llm_mode=args.llm_mode,
        scheme=args.scheme,
    )
    print(json.dumps(result))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jinni")
    sub = parser.add_subparsers(dest="cmd", required=True)

    default_dir = _default_data_dir()

    p_patrol = sub.add_parser("patrol", help="import an incremental snapshot before optional trial")
    p_patrol.add_argument("task_id")
    p_patrol.add_argument("file")
    p_patrol.add_argument("--kind", choices=("recon", "js"), default="recon")
    p_patrol.add_argument("--origin")
    p_patrol.add_argument("--data-dir", default=None)
    p_patrol.add_argument("--config")
    p_patrol.add_argument("--execute", action="store_true")
    p_patrol.add_argument("--auth")
    p_patrol.add_argument("--webhook-config")
    p_patrol.add_argument("--thresholds", default="eval/thresholds.toml")
    p_patrol.add_argument("--llm-mode", choices=("fake", "live"), default="live")
    p_patrol.add_argument("--scheme", choices=("https", "http"), default="https")
    p_patrol.set_defaults(func=_cmd_patrol)

    p_doctor = sub.add_parser("doctor", help="check runtime config and local readiness")
    p_doctor.add_argument("--config", default="jinni.toml")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_range = sub.add_parser("range", help="run the isolated local range")
    range_sub = p_range.add_subparsers(dest="range_cmd", required=True)
    p_rr = range_sub.add_parser("run")
    p_rr.add_argument("--config", default="jinni.toml")
    p_rr.add_argument("--llm-mode", choices=("fake", "live"), default="fake")
    p_rr.set_defaults(func=_cmd_range_run)

    p_run = sub.add_parser("run", help="run model-led Free-Agent loop against a target URL")
    p_run.add_argument("target", help="target URL or host")
    p_run.add_argument(
        "--profile",
        choices=("sandbox_full", "production_strict"),
        default="sandbox_full",
        help="policy profile (sandbox_full or production_strict)",
    )
    p_run.add_argument("--focus", default="", help="optional focus hint")
    p_run.add_argument("--config", default="jinni.toml")
    p_run.add_argument("--data-dir", default=None)
    p_run.add_argument("--json", action="store_true", help="output JSON delivery report")
    p_run.set_defaults(func=_cmd_run)

    p_init = sub.add_parser("init")
    p_init.add_argument("--data-dir", default=os.environ.get("JINNI_DATA_DIR"))
    p_init.set_defaults(func=_cmd_init)

    p_task = sub.add_parser("task")
    task_sub = p_task.add_subparsers(dest="task_cmd", required=True)
    p_tc = task_sub.add_parser("create")
    p_tc.add_argument("--name", required=True)
    p_tc.add_argument("--scope", required=True)
    p_tc.add_argument("--budget", required=True)
    p_tc.add_argument("--data-dir", default=default_dir)
    p_tc.set_defaults(func=_cmd_task_create)

    p_imp = sub.add_parser("import")
    imp_sub = p_imp.add_subparsers(dest="imp_cmd", required=True)
    p_ih = imp_sub.add_parser("har")
    p_ih.add_argument("task_id")
    p_ih.add_argument("file")
    p_ih.add_argument("--principal", default="anon")
    p_ih.add_argument("--data-dir", default=default_dir)
    p_ih.set_defaults(func=_cmd_import_har)

    p_io = imp_sub.add_parser("openapi")
    p_io.add_argument("task_id")
    p_io.add_argument("file")
    p_io.add_argument("--data-dir", default=default_dir)
    p_io.set_defaults(func=_cmd_import_openapi)

    p_ir = imp_sub.add_parser("recon")
    p_ir.add_argument("task_id")
    p_ir.add_argument("file")
    p_ir.add_argument("--data-dir", default=default_dir)
    p_ir.set_defaults(func=_cmd_import_recon)

    p_js = imp_sub.add_parser("js")
    p_js.add_argument("task_id")
    p_js.add_argument("file")
    p_js.add_argument("--origin", required=True)
    p_js.add_argument("--data-dir", default=default_dir)
    p_js.set_defaults(func=_cmd_import_js)

    p_isrc = imp_sub.add_parser("source")
    p_isrc.add_argument("task_id")
    p_isrc.add_argument("source_dir")
    p_isrc.add_argument("--host", required=True)
    p_isrc.add_argument("--data-dir", default=default_dir)
    p_isrc.set_defaults(func=_cmd_import_source)

    p_approve = sub.add_parser("approve")
    p_approve.add_argument("task_id")
    p_approve.add_argument("hypothesis_id")
    p_approve.add_argument("--by", required=True)
    p_approve.add_argument("--reason", required=True)
    p_approve.add_argument("--data-dir", default=default_dir)
    p_approve.set_defaults(func=_cmd_approve)

    p_vw = sub.add_parser("verify-write", help="execute an approved STATE_MUTATING hypothesis")
    p_vw.add_argument("task_id")
    p_vw.add_argument("hypothesis_id")
    p_vw.add_argument("--auth", required=True, help="path to authorization.toml")
    p_vw.add_argument("--config", default="jinni.toml")
    p_vw.add_argument("--thresholds", default="eval/thresholds.toml")
    p_vw.add_argument("--llm-mode", choices=("fake", "live"), default="live")
    p_vw.add_argument("--scheme", choices=("https", "http"), default="https")
    p_vw.add_argument("--payload-json", default=None, help="safe JSON object for body writes")
    p_vw.add_argument("--data-dir", default=default_dir)
    p_vw.set_defaults(func=_cmd_verify_write)

    p_res = sub.add_parser(
        "resume",
        help="resume INDETERMINATE hypotheses blocked by SESSION_EXPIRED or CSRF_DETECTED",
    )
    p_res.add_argument("task_id")
    p_res.add_argument("--hypothesis-id", default=None)
    p_res.add_argument("--auth", default=None, help="path to authorization.toml")
    p_res.add_argument("--config", default="jinni.toml")
    p_res.add_argument("--thresholds", default="eval/thresholds.toml")
    p_res.add_argument("--llm-mode", choices=("fake", "live"), default="live")
    p_res.add_argument("--scheme", choices=("https", "http"), default="https")
    p_res.add_argument("--data-dir", default=default_dir)
    p_res.add_argument("--dry-run", action="store_true")
    p_res.set_defaults(func=_cmd_resume)

    p_resolve = sub.add_parser("resolve")
    p_resolve.add_argument("task_id")
    p_resolve.add_argument("finding_id")
    p_resolve.add_argument("--decision", choices=("CONFIRMED", "RETRACTED"), required=True)
    p_resolve.add_argument("--note", required=True)
    p_resolve.add_argument("--data-dir", default=default_dir)
    p_resolve.set_defaults(func=_cmd_resolve)

    p_prin = sub.add_parser("principals")
    prin_sub = p_prin.add_subparsers(dest="prin_cmd", required=True)
    p_ps = prin_sub.add_parser("set")
    p_ps.add_argument("task_id")
    p_ps.add_argument("file")
    p_ps.add_argument("--data-dir", default=default_dir)
    p_ps.set_defaults(func=_cmd_principals_set)

    p_idx = sub.add_parser("index")
    p_idx.add_argument("task_id")
    p_idx.add_argument("--data-dir", default=default_dir)
    p_idx.set_defaults(func=_cmd_index)

    p_read = sub.add_parser("read")
    p_read.add_argument("task_id")
    p_read.add_argument("locator")
    p_read.add_argument("--data-dir", default=default_dir)
    p_read.set_defaults(func=_cmd_read)

    p_hyp = sub.add_parser("hypothesize")
    p_hyp.add_argument("task_id")
    p_hyp.add_argument("--rule", default="authz_diff")
    p_hyp.add_argument("--data-dir", default=default_dir)
    p_hyp.set_defaults(func=_cmd_hypothesize)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("task_id")
    p_ver.add_argument("hypothesis_id")
    p_ver.add_argument("--replay-script", default=None)
    p_ver.add_argument("--data-dir", default=default_dir)
    p_ver.add_argument("--real", action="store_true")
    p_ver.add_argument("--auth", default=None, help="path to authorization.toml")
    p_ver.add_argument("--thresholds", default="eval/thresholds.toml")
    p_ver.set_defaults(func=_cmd_verify)

    p_fnd = sub.add_parser("findings")
    p_fnd.add_argument("task_id")
    p_fnd.add_argument("--format", choices=("json", "md"), default="json")
    p_fnd.add_argument("--data-dir", default=default_dir)
    p_fnd.set_defaults(func=_cmd_findings)

    p_rec = sub.add_parser("recover")
    p_rec.add_argument("task_id", nargs="?", default=None)
    p_rec.add_argument("--data-dir", default=default_dir)
    p_rec.set_defaults(func=_cmd_recover)

    p_eval = sub.add_parser("eval")
    eval_sub = p_eval.add_subparsers(dest="eval_cmd", required=True)
    p_er = eval_sub.add_parser("run")
    p_er.add_argument("golden_dir")
    p_er.add_argument("--report", default=None)
    p_er.add_argument("--thresholds", default="eval/thresholds.toml")
    p_er.add_argument("--task-id", default=None, help="record threshold audit event for task")
    p_er.add_argument("--data-dir", default=default_dir)
    p_er.set_defaults(func=_cmd_eval_run)

    p_ea = eval_sub.add_parser("agent", help="run ReAct autonomous capability benchmark")
    p_ea.add_argument("--mode", choices=("fake", "live"), default="fake")
    p_ea.add_argument("--config", default="jinni.toml")
    p_ea.add_argument("--model", default=None)
    p_ea.add_argument("--max-turns", type=int, default=8)
    p_ea.add_argument("--save-baseline", default=None)
    p_ea.add_argument("--compare-baseline", default=None)
    p_ea.add_argument("--json", action="store_true")
    p_ea.set_defaults(func=_cmd_eval_agent)

    p_trial = sub.add_parser("trial")
    trial_sub = p_trial.add_subparsers(dest="trial_cmd", required=True)
    p_tr = trial_sub.add_parser("run")
    p_tr.add_argument("task_id")
    p_tr.add_argument("--auth", required=True, help="path to authorization.toml")
    p_tr.add_argument("--thresholds", default="eval/thresholds.toml")
    p_tr.add_argument("--data-dir", default=default_dir)
    p_tr.add_argument("--execute", action="store_true", help="execute trial against gateway")
    p_tr.add_argument("--config", default="jinni.toml")
    p_tr.add_argument("--llm-mode", choices=("fake", "live"), default="live")
    p_tr.add_argument("--scheme", choices=("https", "http"), default="https")
    p_tr.set_defaults(func=_cmd_trial_run)

    p_vault = sub.add_parser("vault", help="manage encrypted SessionVault credentials")
    vault_sub = p_vault.add_subparsers(dest="vault_cmd", required=True)
    p_vs = vault_sub.add_parser("set")
    p_vs.add_argument("--vault-file", required=True)
    p_vs.add_argument("--key-file", required=True)
    p_vs.add_argument("--principal", required=True)
    p_vs.add_argument("--origin", action="append", required=True)
    p_vs.add_argument("--header-env", action="append", required=True)
    p_vs.set_defaults(func=_cmd_vault_set)

    p_web = sub.add_parser("web")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=8080)
    p_web.add_argument("--data-dir", default=default_dir)
    p_web.set_defaults(func=_cmd_web)

    p_ui = sub.add_parser("ui", help="start the loopback-only offline workbench")
    p_ui.add_argument("--host", choices=("127.0.0.1",), default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8080)
    p_ui.add_argument("--data-dir", default=default_dir)
    p_ui.add_argument("--demo", action="store_true", help="load built-in offline demo (idempotent)")
    p_ui.add_argument("--no-browser", action="store_true", help="do not open a browser")
    p_ui.add_argument(
        "--reload",
        action="store_true",
        help="enable uvicorn auto-reload for development",
    )
    p_ui.set_defaults(func=_cmd_ui)

    p_start = sub.add_parser(
        "start",
        help="one-click local launcher (auto config, chat copilot, wizard & vault)",
    )
    p_start.add_argument("--config", default="jinni.toml")
    p_start.add_argument("--host", choices=("127.0.0.1",), default="127.0.0.1")
    p_start.add_argument("--port", type=int, default=8080)
    p_start.add_argument("--data-dir", default=None)
    p_start.add_argument("--demo", action="store_true", help="seed built-in offline demo")
    p_start.add_argument("--no-browser", action="store_true", help="do not open a browser")
    p_start.add_argument(
        "--reload",
        action="store_true",
        help="enable uvicorn auto-reload for development",
    )
    p_start.set_defaults(func=_cmd_start)

    p_gw = sub.add_parser("gateway")
    gw_sub = p_gw.add_subparsers(dest="gw_cmd", required=True)
    p_gws = gw_sub.add_parser("serve")
    p_gws.add_argument("--scope", required=True, help="path to scope.toml")
    p_gws.add_argument("--host", default="127.0.0.1")
    p_gws.add_argument("--port", type=int, default=8787)
    p_gws.add_argument("--data-dir", default=default_dir)
    p_gws.add_argument("--vault-file", default=None)
    p_gws.add_argument("--key-file", default=None)
    p_gws.add_argument("--max-rps", type=float, default=3.0)
    p_gws.set_defaults(func=_cmd_gateway_serve)

    return parser


def _ensure_utf8_stdio() -> None:
    """在中文 Windows GBK/cp936 环境下强制标准流使用 UTF-8，避免非 ASCII 输出崩溃。"""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            with contextlib.suppress(Exception):
                reconfig(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code: Any = exc.code
        return EXIT_OK if code == 0 else EXIT_ARG_ERROR

    try:
        return int(args.func(args))
    except (CasCorrupt, SchemaTooNew, sqlite3.DatabaseError) as exc:
        print(f"ledger error: {exc}", file=sys.stderr)
        return EXIT_LEDGER_CORRUPT
    except (KeyError, ValueError, FileNotFoundError, JinniError, LedgerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ARG_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
