"""Tests for E1: SessionVault hot-reload and credential-refresh resume loop."""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.common.config import LLMConfig, RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import FindingStatus, HypothesisStatus, ReasonCode, VulnClass
from jinni.gateway.client import HttpGatewayClient, make_ledger_budget_recorder
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault, VaultCorruptError
from jinni.graph.ekg import EkgStore
from jinni.graph.ptg import PtgStore
from jinni.kernel.range_app import create_range_app
from jinni.kernel.range_run import _AsgiTransport
from jinni.kernel.runtime import build_runtime
from jinni.kernel.supervisor import list_resumable_hypotheses
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.web.demo import seed_demo
from jinni.web.workbench import STATIC, create_app


def _write_auth_toml(path: Path, host: str = "127.0.0.1") -> Path:
    today = dt.datetime.now(dt.UTC).date()
    path.write_text(
        f'program_name = "resume-test"\n'
        f'authorized_by = "sec@example.com"\n'
        f"authorized = true\n"
        f'valid_from = "{(today - dt.timedelta(days=1)).isoformat()}"\n'
        f'valid_until = "{(today + dt.timedelta(days=7)).isoformat()}"\n'
        f'allowed_hosts = ["{host}"]\n'
        f"max_rps = 5.0\n",
        encoding="utf-8",
    )
    return path


def test_vault_reload_if_changed_and_fail_closed_on_corrupt(tmp_path: Path) -> None:
    vault_path = tmp_path / "sessions.json"
    key_path = tmp_path / "vault.key"

    writer_vault = SessionVault(vault_path, key_path)
    writer_vault.set_principal(
        "user_a",
        allowed_origins=["http://127.0.0.1:8000"],
        headers={"Authorization": "Bearer expired_tok_1"},
    )

    reader_vault = SessionVault(vault_path, key_path)
    res1 = reader_vault.resolve_headers("user_a", "http://127.0.0.1:8000")
    assert res1.injected and res1.headers["Authorization"] == "Bearer expired_tok_1"
    assert not reader_vault.reload_if_changed()

    # Rotate credentials via another instance (simulating jinni vault set CLI)
    updater_vault = SessionVault(vault_path, key_path)
    updater_vault.set_principal(
        "user_a",
        allowed_origins=["http://127.0.0.1:8000"],
        headers={"Authorization": "Bearer token_user_a_refreshed"},
    )
    # Bump mtime explicitly in case filesystem granularity is coarse
    st = vault_path.stat()
    os.utime(vault_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

    res2 = reader_vault.resolve_headers("user_a", "http://127.0.0.1:8000")
    assert res2.injected and res2.headers["Authorization"] == "Bearer token_user_a_refreshed"
    assert "Bearer token_user_a_refreshed" in reader_vault.secret_values()

    # Corrupting the vault on disk must fail closed while preserving prior records
    vault_path.write_bytes(b"corrupted-data")
    st2 = vault_path.stat()
    os.utime(vault_path, ns=(st2.st_atime_ns, st2.st_mtime_ns + 2_000_000))
    with pytest.raises(VaultCorruptError):
        reader_vault.reload_if_changed()


def test_resume_end_to_end_with_gateway_hot_reload_and_selective_skip(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault" / "sessions.json"
    key_path = tmp_path / "vault" / "key"
    init_vault = SessionVault(vault_path, key_path)
    init_vault.set_principal(
        "user_a",
        allowed_origins=["http://127.0.0.1:80"],
        headers={"Authorization": "Bearer expired_token_value"},
    )
    init_vault.set_principal(
        "user_b",
        allowed_origins=["http://127.0.0.1:80"],
        headers={"Authorization": "Bearer token_user_b"},
    )

    cfg = RuntimeConfig(
        data_dir=tmp_path / "data",
        llm=LLMConfig(mode="fake"),
    )
    with build_runtime(cfg) as rt:
        task_id = rt.start_task("resume-e2e")
        rt.writer.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?",
                (
                    ScopeConfig(
                        allowed_hosts=("127.0.0.1",), allowed_ports=(80,)
                    ).model_dump_json(),
                    task_id,
                ),
            )
        )
        principals = PrincipalsConfig(
            shared_tenancy="NO",
            principals=(
                PrincipalEntry(principal="user_a", role="member"),
                PrincipalEntry(principal="user_b", role="member"),
            ),
        )

        # Ingest 3 endpoints: GET BOLA, GET UNAUTH, PATCH STATE_MUTATING
        batch = EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="ScopeAsset", canonical_key="127.0.0.1", attrs={"host": "127.0.0.1"}
                ),
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    attrs={
                        "method": "GET",
                        "host": "127.0.0.1",
                        "path_template": "/api/v2/orders/{id}",
                        "protocol": "REST",
                        "response_field_pointers": ["/receiver_phone", "/address"],
                    },
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key="GET 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    attrs={
                        "where": "path",
                        "name": "order_id",
                        "param_kind": "object_id",
                        "sample_values": ["1001"],
                    },
                ),
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key="GET 127.0.0.1 /api/v2/admin/billing/{id}",
                    attrs={
                        "method": "GET",
                        "host": "127.0.0.1",
                        "path_template": "/api/v2/admin/billing/{id}",
                        "protocol": "REST",
                        "response_field_pointers": ["/tax_id", "/bank_account"],
                    },
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key="GET 127.0.0.1 /api/v2/admin/billing/{id}::path:invoice_id",
                    attrs={
                        "where": "path",
                        "name": "invoice_id",
                        "param_kind": "object_id",
                        "sample_values": ["3001"],
                    },
                ),
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key="PATCH 127.0.0.1 /api/v2/orders/{id}",
                    attrs={
                        "method": "PATCH",
                        "host": "127.0.0.1",
                        "path_template": "/api/v2/orders/{id}",
                        "protocol": "REST",
                    },
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key="PATCH 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    attrs={
                        "where": "path",
                        "name": "order_id",
                        "param_kind": "object_id",
                        "sample_values": ["1001"],
                    },
                ),
                EkgNodeSpec(
                    type="Principal",
                    canonical_key="user_a",
                    attrs={"principal": "user_a"},
                ),
            ),
            edges=(
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="user_a",
                    dst_type="Endpoint",
                    dst_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    rel="OBSERVED_AS",
                ),
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="user_a",
                    dst_type="Endpoint",
                    dst_key="PATCH 127.0.0.1 /api/v2/orders/{id}",
                    rel="OBSERVED_AS",
                ),
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    dst_type="Parameter",
                    dst_key="GET 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    rel="HAS_PARAM",
                ),
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key="GET 127.0.0.1 /api/v2/admin/billing/{id}",
                    dst_type="Parameter",
                    dst_key="GET 127.0.0.1 /api/v2/admin/billing/{id}::path:invoice_id",
                    rel="HAS_PARAM",
                ),
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key="PATCH 127.0.0.1 /api/v2/orders/{id}",
                    dst_type="Parameter",
                    dst_key="PATCH 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    rel="HAS_PARAM",
                ),
            ),
        )
        _, delta = EkgStore(rt.writer, rt.clock, rt.idgen).ingest(task_id, "OPENAPI", batch)

        # Customize range app so 401 returns unauthenticated body (detected as SESSION_EXPIRED)
        range_app = create_range_app()
        range_client = TestClient(range_app)
        gw_vault = SessionVault(vault_path, key_path)
        engine = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(80,),
                    require_https=False,
                ),
                allow_private_ips_for_testing=True,
                rate_limit=RateLimitConfig(default_rps=100, default_burst=100),
            ),
            cas=rt.cas,
            intent_verifier=LedgerIntentVerifier(rt.db_path),
            vault=gw_vault,
            clock=rt.clock,
            idgen=rt.idgen,
            transport_factory=lambda _ip: _AsgiTransport(range_client),
        )
        gw_client = TestClient(create_gateway_app(engine))
        egress = HttpGatewayClient(
            "http://127.0.0.1:8787",
            transport=_AsgiTransport(gw_client),
            max_readonly_retries=0,
            clock=rt.clock,
            budget_recorder=make_ledger_budget_recorder(rt.writer, rt.clock),
        )

        # Wait: range_app 401 returns {"error": "unauthorized"}; ensure baseline has 2 samples
        baseline = build_host_baseline(
            "http://127.0.0.1:80",
            [
                BaselineSample(status_code=404, body='{"error":"not found"}'),
                BaselineSample(status_code=404, body='{"error":"not found"}'),
            ],
        )

        # range_app 401 returns {"error": "unauthorized"}; rewrite 401 body to match
        # session_expired_keywords so Verifier emits SESSION_EXPIRED.
        class _Auth401Transport(_AsgiTransport):
            def handle_request(self, request):
                resp = super().handle_request(request)
                if resp.status_code == 401:
                    return resp.__class__(
                        401,
                        headers={"content-type": "application/json"},
                        content=b'{"error": "unauthenticated", "message": "session expired"}',
                    )
                return resp

        engine._transport_factory = lambda _ip: _Auth401Transport(range_client)

        triage_calls_seen = 0
        orig_triage = rt.supervisor.triage_worker.triage

        def _counting_triage(*args, **kwargs):
            nonlocal triage_calls_seen
            triage_calls_seen += 1
            return orig_triage(*args, **kwargs)

        rt.supervisor.triage_worker.triage = _counting_triage  # type: ignore[method-assign]

        run1 = rt.supervisor.run_delta(
            task_id,
            delta,
            egress=egress,
            principals=principals,
            baseline=baseline,
            scheme="http",
        )
        assert triage_calls_seen == 1
        assert len(run1.proposed_hypotheses) == 3

        resumable = list_resumable_hypotheses(rt.db_path, task_id)
        assert len(resumable) == 1
        assert resumable[0]["reason_code"] == ReasonCode.SESSION_EXPIRED.value
        bola_hid = resumable[0]["hypothesis_id"]
        assert run1.verdicts[bola_hid] == FindingStatus.INDETERMINATE

        # Rotate user_a credential on disk WITHOUT restarting GatewayEngine
        cli_vault = SessionVault(vault_path, key_path)
        cli_vault.set_principal(
            "user_a",
            allowed_origins=["http://127.0.0.1:80"],
            headers={"Authorization": "Bearer token_user_a"},
        )
        st = vault_path.stat()
        os.utime(vault_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        # Resume must skip triage, bypass gateway _idemp_cache, skip write-gated/confirmed hyps
        res2 = rt.supervisor.resume_indeterminate_hypotheses(
            task_id,
            egress=egress,
            principals=principals,
            baseline=baseline,
            scheme="http",
        )
        assert triage_calls_seen == 1  # Triage NOT re-invoked
        assert res2["resumed_hypotheses"] == [bola_hid]
        assert res2["verdicts"][bola_hid] == FindingStatus.CONFIRMED.value
        assert list_resumable_hypotheses(rt.db_path, task_id) == []

        events = [
            r["kind"]
            for r in read_all(
                rt.db_path, "SELECT kind FROM events WHERE task_id=? ORDER BY event_id", (task_id,)
            )
        ]
        assert "CREDENTIAL_RESUME_STARTED" in events
        assert "CREDENTIAL_RESUME_COMPLETED" in events


def test_cli_resume_dry_run_and_live_execution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "data"
    cfg = RuntimeConfig(data_dir=data_dir, llm=LLMConfig(mode="fake"))
    with build_runtime(cfg) as rt:
        task_id = rt.start_task("cli-resume")
        principals = PrincipalsConfig(
            shared_tenancy="NO",
            principals=(
                PrincipalEntry(principal="user_a", role="member"),
                PrincipalEntry(principal="user_b", role="member"),
            ),
        )
        # Set scope and principals in tasks table
        rt.writer.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=?, config_json=? WHERE task_id=?",
                (
                    ScopeConfig(
                        allowed_hosts=("127.0.0.1",), allowed_ports=(80,)
                    ).model_dump_json(),
                    json.dumps({"principals": principals.model_dump(mode="json")}),
                    task_id,
                ),
            )
        )
        batch = EkgIngestBatch(
            nodes=(
                EkgNodeSpec(
                    type="ScopeAsset", canonical_key="127.0.0.1", attrs={"host": "127.0.0.1"}
                ),
                EkgNodeSpec(
                    type="Endpoint",
                    canonical_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    attrs={
                        "method": "GET",
                        "host": "127.0.0.1",
                        "path_template": "/api/v2/orders/{id}",
                        "protocol": "REST",
                        "response_field_pointers": ["/receiver_phone"],
                    },
                ),
                EkgNodeSpec(
                    type="Parameter",
                    canonical_key="GET 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    attrs={
                        "where": "path",
                        "name": "order_id",
                        "param_kind": "object_id",
                        "sample_values": ["1001"],
                    },
                ),
                EkgNodeSpec(
                    type="Principal",
                    canonical_key="user_a",
                    attrs={"principal": "user_a"},
                ),
            ),
            edges=(
                EkgEdgeSpec(
                    src_type="Principal",
                    src_key="user_a",
                    dst_type="Endpoint",
                    dst_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    rel="OBSERVED_AS",
                ),
                EkgEdgeSpec(
                    src_type="Endpoint",
                    src_key="GET 127.0.0.1 /api/v2/orders/{id}",
                    dst_type="Parameter",
                    dst_key="GET 127.0.0.1 /api/v2/orders/{id}::path:order_id",
                    rel="HAS_PARAM",
                ),
            ),
        )
        EkgStore(rt.writer, rt.clock, rt.idgen).ingest(task_id, "OPENAPI", batch)
        ep = read_one(rt.db_path, "SELECT node_id FROM ekg_nodes WHERE type='Endpoint'")
        assert ep is not None
        ptg = PtgStore(rt.writer, rt.clock, rt.idgen)
        hid = ptg.create(
            task_id=task_id,
            vuln_class=VulnClass.BOLA,
            target_endpoint_node=str(ep["node_id"]),
            title="[HIGH] GET 127.0.0.1 /api/v2/orders/{id} (BOLA)",
        )
        assert hid is not None
        ptg.transition(hid, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
        ptg.transition(hid, HypothesisStatus.INDETERMINATE, ReasonCode.SESSION_EXPIRED)

    # Dry run lists resumable hypothesis without needing --auth
    rc_dry = cli.main(["resume", task_id, "--data-dir", str(data_dir), "--dry-run"])
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["status"] == "dry_run"
    assert len(dry_out["resumable"]) == 1
    assert dry_out["resumable"][0]["hypothesis_id"] == hid

    # Live CLI execution against an in-process uvicorn gateway + range server
    import socket

    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    range_port = _free_port()
    gw_port = _free_port()
    vault_path = tmp_path / "vault" / "sessions.json"
    key_path = tmp_path / "vault" / "key"
    v = SessionVault(vault_path, key_path)
    v.set_principal(
        "user_a",
        allowed_origins=[f"http://127.0.0.1:{range_port}"],
        headers={"Authorization": "Bearer token_user_a"},
    )
    v.set_principal(
        "user_b",
        allowed_origins=[f"http://127.0.0.1:{range_port}"],
        headers={"Authorization": "Bearer token_user_b"},
    )
    with Writer(data_dir / "jinni.db") as w:
        w.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?",
                (
                    ScopeConfig(
                        allowed_hosts=("127.0.0.1",), allowed_ports=(range_port,)
                    ).model_dump_json(),
                    task_id,
                ),
            )
        )
        w.run(
            lambda c: c.execute(
                "UPDATE ekg_nodes SET attrs_json=json_set(attrs_json,'$.host',?)"
                " WHERE type='Endpoint'",
                (f"127.0.0.1:{range_port}",),
            )
        )

    range_srv = uvicorn.Server(
        uvicorn.Config(create_range_app(), host="127.0.0.1", port=range_port, log_level="error")
    )
    t_range = threading.Thread(target=range_srv.run, daemon=True)
    t_range.start()
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(
                allowed_hosts=("127.0.0.1",),
                allowed_ports=(range_port,),
                require_https=False,
            ),
            allow_private_ips_for_testing=True,
            rate_limit=RateLimitConfig(default_rps=100, default_burst=100),
        ),
        cas=Cas(data_dir / "blobs"),
        intent_verifier=LedgerIntentVerifier(data_dir / "jinni.db"),
        vault=SessionVault(vault_path, key_path),
    )
    gw_srv = uvicorn.Server(
        uvicorn.Config(
            create_gateway_app(engine), host="127.0.0.1", port=gw_port, log_level="error"
        )
    )
    t_gw = threading.Thread(target=gw_srv.run, daemon=True)
    t_gw.start()
    try:
        for _ in range(50):
            if range_srv.started and gw_srv.started:
                break
            time.sleep(0.05)

        auth_toml = _write_auth_toml(tmp_path / "auth.toml", "127.0.0.1")
        cfg_toml = tmp_path / "jinni.toml"
        cfg_toml.write_text(
            f'data_dir = "{data_dir.as_posix()}"\n'
            f'gateway_url = "http://127.0.0.1:{gw_port}"\n'
            f"[llm]\n"
            f'mode = "fake"\n',
            encoding="utf-8",
        )
        rc = cli.main(
            [
                "resume",
                task_id,
                "--auth",
                str(auth_toml),
                "--config",
                str(cfg_toml),
                "--llm-mode",
                "fake",
                "--scheme",
                "http",
                "--data-dir",
                str(data_dir),
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "completed"
        assert out["verdicts"][hid] == FindingStatus.CONFIRMED.value
    finally:
        gw_srv.should_exit = True
        range_srv.should_exit = True
        t_gw.join(timeout=2)
        t_range.join(timeout=2)


def test_workbench_resume_inbox_and_endpoint(tmp_path: Path) -> None:
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"

    # Add one CSRF_DETECTED (resumable) and one WRITE_INTENT_UNKNOWN (not resumable)
    ep = read_one(db, "SELECT node_id FROM ekg_nodes WHERE task_id=? AND type='Endpoint'", (tid,))
    assert ep is not None
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    with Writer(db) as w:
        ptg = PtgStore(w, clock, idgen)
        w.run(
            lambda c: c.execute(
                "INSERT INTO ekg_nodes("
                "node_id,task_id,type,canonical_key,attrs_json,trust,"
                "first_seen_snapshot,last_seen_snapshot)"
                " SELECT 'ekg_csrf_ep', task_id, 'Endpoint', 'GET demo.invalid /csrf-orders',"
                " '{}', 'TRUSTED_LOCAL', first_seen_snapshot, last_seen_snapshot"
                " FROM ekg_nodes WHERE node_id=?",
                (str(ep["node_id"]),),
            )
        )
        csrf_hid = ptg.create(
            task_id=tid,
            vuln_class=VulnClass.BOLA,
            target_endpoint_node="ekg_csrf_ep",
            title="[HIGH] GET /csrf-orders (BOLA)",
        )
        assert csrf_hid is not None
        ptg.transition(csrf_hid, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
        ptg.transition(csrf_hid, HypothesisStatus.INDETERMINATE, ReasonCode.CSRF_DETECTED)

        # Create a second Endpoint for write-gated hypothesis
        w.run(
            lambda c: c.execute(
                "INSERT INTO ekg_nodes("
                "node_id,task_id,type,canonical_key,attrs_json,trust,"
                "first_seen_snapshot,last_seen_snapshot)"
                " SELECT 'ekg_write_ep', task_id, 'Endpoint', 'PATCH demo.invalid /write-gated',"
                " '{}', 'TRUSTED_LOCAL', first_seen_snapshot, last_seen_snapshot"
                " FROM ekg_nodes WHERE node_id=?",
                (str(ep["node_id"]),),
            )
        )
        write_hid = ptg.create(
            task_id=tid,
            vuln_class=VulnClass.BOLA,
            target_endpoint_node="ekg_write_ep",
            title="[HIGH] PATCH /write-gated (BOLA)",
        )
        assert write_hid is not None
        ptg.transition(write_hid, HypothesisStatus.INVESTIGATING, ReasonCode.WRITE_INTENT_UNKNOWN)
        ptg.transition(write_hid, HypothesisStatus.INDETERMINATE, ReasonCode.WRITE_INTENT_UNKNOWN)

    # 1. Without resume_runner (isolated production mode): returns cli_required
    with TestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        inbox = client.get("/api/inbox").json()
        resumables = inbox["resumable_hypotheses"]
        assert len(resumables) == 1
        assert resumables[0]["reason_code"] == "CSRF_DETECTED"
        hid = resumables[0]["hypothesis_id"]
        assert all(item["hypothesis_id"] != write_hid for item in resumables)

        resp = client.post(
            f"/api/tasks/{tid}/resume",
            headers={"X-Jinni-Action": "local-workbench"},
            json={"hypothesis_id": hid},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "cli_required"
        assert body["hypothesis_id"] == hid
        assert f"jinni resume {tid}" in body["command"]

        # Non-resumable write-gated hypothesis must be rejected 400
        bad = client.post(
            f"/api/tasks/{tid}/resume",
            headers={"X-Jinni-Action": "local-workbench"},
            json={"hypothesis_id": write_hid},
        )
        assert bad.status_code == 400

    # 2. With injected resume_runner
    called: list[tuple[str, str | None]] = []

    def fake_runner(task_id: str, hypothesis_id: str | None) -> dict[str, object]:
        called.append((task_id, hypothesis_id))
        return {"status": "completed", "resumed_hypotheses": [hypothesis_id]}

    with TestClient(
        create_app(tmp_path, resume_runner=fake_runner), base_url="http://127.0.0.1"
    ) as client:
        resp2 = client.post(
            f"/api/tasks/{tid}/resume",
            headers={"X-Jinni-Action": "local-workbench"},
            json={"hypothesis_id": hid},
        )
        assert resp2.status_code == 200
        assert resp2.json()["status"] == "completed"
        assert called == [(tid, hid)]

    # 3. Workbench JS remains innerHTML-free
    js_src = (STATIC / "workbench.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js_src
