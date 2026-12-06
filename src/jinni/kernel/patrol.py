"""Deterministic import/diff gate before any optional live execution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.enums import ArtifactKind, Trust
from jinni.contracts.finding import FindingRecord
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.trial import run_authorized_trial
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.js_extract import parse_js_file
from jinni.packs.webapi.recon import parse_recon_file
from jinni.report.notify import WebhookConfig, notify_finding


def run_patrol(
    config: RuntimeConfig,
    task_id: str,
    source: Path | str,
    *,
    kind: str = "recon",
    origin: str | None = None,
    execute: bool = False,
    auth: Path | str | None = None,
    webhook: WebhookConfig | None = None,
    thresholds_path: Path | str = "eval/thresholds.toml",
    llm_mode: str = "live",
) -> dict[str, Any]:
    if kind not in ("recon", "js"):
        raise ValueError("Patrol input must be recon or js")
    if execute and auth is None:
        raise ValueError("--execute requires --auth")
    db = config.data_dir / "jinni.db"
    row = read_one(db, "SELECT scope_json FROM tasks WHERE task_id=?", (task_id,))
    if row is None:
        raise ValueError("Task not found")
    scope = ScopeConfig.model_validate_json(row[0])
    if kind == "js":
        if origin is None:
            raise ValueError("JS patrol requires --origin")
        batch = parse_js_file(source, origin=origin, scope=scope)
    else:
        batch = parse_recon_file(source, scope=scope).batch
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    payload = batch.model_dump_json().encode("utf-8")
    artifact = Artifact(
        artifact_id=idgen.new_id("art"),
        kind=ArtifactKind.SOURCE if kind == "js" else ArtifactKind.RECON_JSON,
        trust=Trust.UNTRUSTED_EXTERNAL,
        sha256=Cas(config.data_dir / "blobs").put(payload),
        size_bytes=len(payload),
        media_type="application/json",
        sanitized=True,
    )
    with Writer(db) as writer:
        aid = register_artifact(writer, clock, task_id=task_id, artifact=artifact)
        sid, delta = EkgStore(writer, clock, idgen).ingest(
            task_id, "JS_BUNDLE" if kind == "js" else "RECON", batch, source_artifact_id=aid
        )
    result: dict[str, Any] = {
        "task_id": task_id,
        "snapshot_id": sid,
        "delta_empty": delta.is_empty,
        "llm_calls": 0,
        "http_requests": 0,
        "notifications": 0,
        "status": "no_delta" if delta.is_empty else "imported",
    }
    if delta.is_empty or not execute:
        return result
    before = {
        r[0]: r[1]
        for r in read_all(
            db, "SELECT finding_id,record_json FROM findings WHERE task_id=?", (task_id,)
        )
    }
    trial = run_authorized_trial(
        config, task_id, auth, thresholds_path=thresholds_path, llm_mode=llm_mode
    )
    result.update(
        status=trial.get("status", "completed"),
        trial=trial,
        llm_calls=trial.get("llm_calls", 0),
        http_requests=trial.get("http_requests", 0),
    )
    if webhook is not None:
        for row in read_all(
            db, "SELECT finding_id,record_json FROM findings WHERE task_id=?", (task_id,)
        ):
            if before.get(row[0]) != row[1]:
                record = FindingRecord.model_validate_json(row[1])
                result["notifications"] += int(notify_finding(webhook, record))
    return result
