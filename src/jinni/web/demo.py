"""Offline workbench ingestion and deterministic, idempotent demo seeding."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.common.idgen import UlidIdGen
from jinni.contracts.artifact import Artifact
from jinni.contracts.ledger import BudgetLimits
from jinni.gateway.replay import ReplayEgress, ReplayStub
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import Orchestrator, register_artifact
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.db import init_db
from jinni.ledger.reader import read_one
from jinni.ledger.writer import Writer
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.har import ScopeConfig, parse_har_dict
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch
from jinni.report.render import assert_no_credentials

DEMO_NAME = "Jinni · 离线演示 / 四类裁决"


def import_har(data_dir: Path | str, har: dict[str, Any], *, demo: bool = False) -> str:
    """Raw HAR stays in memory; only sanitizer output enters CAS and Writer."""
    root = Path(data_dir)
    db = root / "jinni.db"
    init_db(db)
    parsed = parse_har_dict(har, scope=ScopeConfig(), principal="user_a")
    if not parsed.exchanges:
        raise ValueError("HAR contains no usable HTTP exchanges")
    clock = SystemClock()
    ids = UlidIdGen(clock)
    cas = Cas(root / "blobs")
    task_id = ids.new_id("tsk")
    now = clock.now_ms()
    payload = json.dumps([e.model_dump(mode="json") for e in parsed.exchanges], ensure_ascii=False)
    assert_no_credentials(payload)
    raw = payload.encode("utf-8")
    artifact = Artifact(
        artifact_id=ids.new_id("art"),
        kind="HAR",
        trust="UNTRUSTED_EXTERNAL",
        sha256=cas.put(raw),
        size_bytes=len(raw),
        media_type="application/json",
        sanitized=True,
    )
    with Writer(db) as writer:

        def create(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,'RUNNING',?,?,?)",
                (task_id, DEMO_NAME if demo else "本地 HAR 离线导入", "{}", now, now),
            )
            budget.create(
                conn,
                budget_id=ids.new_id("bud"),
                task_id=task_id,
                level=BudgetLevel.TASK,
                owner_id=task_id,
                limits=BudgetLimits(
                    max_steps=300,
                    max_prompt_tokens=100000,
                    max_completion_tokens=20000,
                    max_http_requests=300,
                ),
            )

        writer.run(create, name="workbench_task")
        aid = register_artifact(writer, clock, task_id=task_id, artifact=artifact)
        EkgStore(writer, clock, ids).ingest(
            task_id,
            "HAR",
            templates_to_ekg_batch(cluster_exchanges(parsed.exchanges)),
            source_artifact_id=aid,
        )
        orch = Orchestrator(db_path=db, writer=writer, cas=cas, clock=clock, idgen=ids)
        hids = orch.hypothesize(task_id)
        for hid in hids:
            row = read_one(db, "SELECT detail_json FROM ptg_nodes WHERE node_id=?", (hid,))
            assert row is not None
            detail = json.loads(row[0])
            path = detail["path_template"]
            stubs = []
            if demo:
                url = "https://demo.invalid" + path.replace("{id}", "1001")
                body = '{"data":{"id":1001,"private_note":"demo protected delivery note"}}'
                stubs = [
                    ReplayStub(principal="user_a", method="GET", url=url, body=body),
                    ReplayStub(
                        principal="user_a",
                        method="GET",
                        url=url.replace("1001", "99999999"),
                        status_code=404,
                        body='{"error":"not found"}',
                    ),
                    ReplayStub(
                        principal="user_b",
                        method="GET",
                        url=url,
                        status_code=403 if "retracted" in path else 200,
                        body='{"error":"denied"}' if "retracted" in path else body,
                    ),
                ]
            egress = ReplayEgress(cas, ids, exchanges=parsed.exchanges, stubs=stubs)
            baseline = None
            if demo:
                baseline = build_host_baseline(
                    "https://demo.invalid",
                    [
                        BaselineSample(status_code=404, body='{"error":"not found"}'),
                        BaselineSample(status_code=200, body='{"code":40401}'),
                    ],
                )
            orch.run_verification(
                task_id,
                hid,
                egress=egress,
                principals=PrincipalsConfig(
                    shared_tenancy="UNKNOWN" if not demo or "human" in path else "NO"
                ),
                baseline=baseline,
                sensitive_fields=("/data/private_note",) if demo else (),
            )

        def finish(conn: sqlite3.Connection) -> None:
            conn.execute(
                "UPDATE tasks SET state='COMPLETED',updated_at=? WHERE task_id=?",
                (clock.now_ms(), task_id),
            )
            conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (
                    task_id,
                    clock.now_ms(),
                    "DEMO_LOADED" if demo else "HAR_IMPORTED",
                    aid,
                    json.dumps({"parsed": parsed.report.parsed_count, "hypotheses": len(hids)}),
                ),
            )

        writer.run(finish, name="workbench_complete")
    return task_id


def seed_demo(data_dir: Path | str) -> str:
    """Seed once per database; repeated startup never duplicates demo tasks."""
    db = Path(data_dir) / "jinni.db"
    init_db(db)
    row = read_one(db, "SELECT task_id FROM tasks WHERE name=? AND state='COMPLETED'", (DEMO_NAME,))
    if row is not None:
        return str(row[0])
    entries = []
    for index, label in enumerate(("confirmed", "human", "indeterminate", "retracted"), 1):
        entries.append(
            {
                "request": {
                    "method": "DELETE" if label == "indeterminate" else "GET",
                    "url": f"https://demo.invalid/v{index}/{label}/1001",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {
                        "mimeType": "application/json",
                        "text": (
                            '{"data":{"id":1001,"private_note":"demo protected delivery note"}}'
                        ),
                    },
                },
            }
        )
    return import_har(data_dir, {"log": {"entries": entries}}, demo=True)
