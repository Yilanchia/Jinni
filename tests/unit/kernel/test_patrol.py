import json

import httpx
import pytest

from jinni import cli
from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.contracts.enums import (
    EvidenceRole,
    FindingStatus,
    HypothesisStatus,
    ReasonCode,
    VulnClass,
)
from jinni.contracts.finding import CostMetrics, EvidenceItem, FindingRecord
from jinni.graph.ptg import PtgStore
from jinni.kernel import patrol
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.report.notify import WebhookConfig
from jinni.web.demo import seed_demo


@pytest.mark.parametrize("kind", ["js", "recon"])
def test_empty_delta_zero_calls(tmp_path, monkeypatch, kind):
    tid = seed_demo(tmp_path)
    with Writer(tmp_path / "jinni.db") as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?",
                (json.dumps({"allowed_hosts": ["target.example"]}), tid),
            )
        )
    source = tmp_path / ("input.js" if kind == "js" else "input.jsonl")
    source.write_text(
        "fetch('/api/new');"
        if kind == "js"
        else json.dumps({"url": "https://target.example/api/new"})
    )
    config = RuntimeConfig(data_dir=tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("No trial or webhook allowed for empty delta")

    monkeypatch.setattr(patrol, "run_authorized_trial", forbidden)
    monkeypatch.setattr(patrol, "notify_finding", forbidden)
    first = patrol.run_patrol(config, tid, source, kind=kind, origin="https://target.example")
    assert not first["delta_empty"]
    second = patrol.run_patrol(
        config,
        tid,
        source,
        kind=kind,
        origin="https://target.example",
        execute=True,
        auth="unused.toml",
        webhook=WebhookConfig(url="https://notify.example"),
    )
    assert second["delta_empty"]
    assert second["llm_calls"] == second["http_requests"] == second["notifications"] == 0


def test_execute_notifications_only_changed(tmp_path, monkeypatch):
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    source = tmp_path / "recon.jsonl"
    source.write_text(json.dumps({"url": "https://new.example/api/new"}))
    row = read_one(db, "SELECT finding_id,record_json FROM findings WHERE status='CONFIRMED'")
    called = []

    def trial(config, task_id, auth, **kwargs):
        assert auth == "auth.toml" and task_id == tid
        with Writer(db) as writer:
            data = json.loads(row[1])
            data["title"] = "Updated result"
            writer.run(
                lambda c: c.execute(
                    "UPDATE findings SET record_json=? WHERE finding_id=?",
                    (json.dumps(data), row[0]),
                )
            )
        return {"status": "completed", "llm_calls": 1, "http_requests": 2}

    monkeypatch.setattr(patrol, "run_authorized_trial", trial)
    monkeypatch.setattr(patrol, "notify_finding", lambda cfg, record: called.append(record) or True)
    result = patrol.run_patrol(
        RuntimeConfig(data_dir=tmp_path),
        tid,
        source,
        execute=True,
        auth="auth.toml",
        webhook=WebhookConfig(url="https://notify.example"),
    )
    assert result["notifications"] == 1 and len(called) == 1
    assert result["llm_calls"] == 1 and result["http_requests"] == 2


def test_cli_validation_and_smoke(tmp_path, capsys):
    tid = seed_demo(tmp_path)
    source = tmp_path / "snapshot.jsonl"
    source.write_text(json.dumps({"url": "https://new.example/api/new"}))
    args = ["patrol", tid, str(source), "--data-dir", str(tmp_path)]
    assert cli.main(args + ["--execute"]) == 2
    capsys.readouterr()
    assert cli.main(args) == 0
    assert not json.loads(capsys.readouterr().out)["delta_empty"]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["delta_empty"]


def test_multi_round_patrol_dedup_and_mock_webhook(tmp_path, monkeypatch) -> None:
    tid = seed_demo(tmp_path)
    db = tmp_path / "jinni.db"
    with Writer(db) as writer:
        writer.run(
            lambda c: c.execute(
                "UPDATE tasks SET scope_json=? WHERE task_id=?",
                (json.dumps({"allowed_hosts": ["target.example"]}), tid),
            )
        )

    clock = SystemClock()
    idgen = UlidIdGen(clock)

    deliveries: list[tuple[str, dict[str, object]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        payload = json.loads(request.content.decode("utf-8"))
        deliveries.append((str(request.url), payload))
        return httpx.Response(200, json={"code": 0})

    mock_transport = httpx.MockTransport(handler)
    webhook = WebhookConfig(provider="feishu", url="https://hooks.example.test/bot")
    config = RuntimeConfig(data_dir=tmp_path)

    round_num = 0
    created_f1: list[str] = []

    def _evidence_chain(is_unauth: bool = False) -> tuple[EvidenceItem, ...]:
        ev_pos = idgen.new_id("ev")
        ev_neg = idgen.new_id("ev")
        ev_exp = idgen.new_id("ev")
        exp_role = EvidenceRole.ANON_REPLAY if is_unauth else EvidenceRole.CROSS_PRINCIPAL_REPLAY
        exp_prin = "anon" if is_unauth else "user_b"
        return (
            EvidenceItem(
                role=EvidenceRole.POSITIVE_BASELINE,
                principal="user_a",
                gateway_evidence_id=ev_pos,
                artifact_locator=f"http_raw://{ev_pos}#response:L1-L5",
                summary="200 OK baseline",
            ),
            EvidenceItem(
                role=EvidenceRole.NEGATIVE_BASELINE,
                principal="user_a",
                gateway_evidence_id=ev_neg,
                artifact_locator=f"http_raw://{ev_neg}#response:L1-L5",
                summary="404 baseline",
            ),
            EvidenceItem(
                role=exp_role,
                principal=exp_prin,
                gateway_evidence_id=ev_exp,
                artifact_locator=f"http_raw://{ev_exp}#response:L1-L5",
                summary="200 OK replay",
            ),
        )

    def fake_trial(cfg, task_id, auth, *, scheme="https", **kwargs):
        nonlocal round_num
        round_num += 1
        assert scheme == "http"
        with Writer(db) as writer:
            ptg = PtgStore(writer, clock, idgen)
            if round_num == 1:
                ep1 = read_one(
                    db,
                    "SELECT node_id FROM ekg_nodes WHERE task_id=? AND type='Endpoint'"
                    " AND canonical_key='GET target.example /api/v1/a'",
                    (task_id,),
                )
                assert ep1 is not None
                h1 = ptg.create(
                    task_id=task_id,
                    vuln_class=VulnClass.BOLA,
                    target_endpoint_node=str(ep1["node_id"]),
                    title="[HIGH] GET /api/v1/a",
                )
                assert h1 is not None
                ptg.transition(h1, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
                ptg.transition(
                    h1, HypothesisStatus.PENDING_VERIFICATION, ReasonCode.FOUR_POINT_PASS
                )
                ptg.transition(h1, HypothesisStatus.CONFIRMED, ReasonCode.FOUR_POINT_PASS)
                f1 = idgen.new_id("fnd")
                created_f1.append(f1)
                rec1 = FindingRecord(
                    finding_id=f1,
                    status=FindingStatus.CONFIRMED,
                    title="[HIGH] GET /api/v1/a",
                    vuln_class=VulnClass.BOLA,
                    target="GET target.example /api/v1/a",
                    evidence_chain=_evidence_chain(is_unauth=False),
                    reason_codes=(ReasonCode.FOUR_POINT_PASS,),
                    reasoning_summary="Confirmed BOLA on /api/v1/a",
                    cost_metrics=CostMetrics(),
                )
                writer.run(
                    lambda c: c.execute(
                        "INSERT INTO findings"
                        "(finding_id,task_id,hypothesis_id,status,record_json,created_at)"
                        " VALUES (?,?,?,?,?,?)",
                        (
                            f1,
                            task_id,
                            h1,
                            rec1.status.value,
                            rec1.model_dump_json(),
                            clock.now_ms(),
                        ),
                    )
                )
            elif round_num == 2:
                # Re-touch f1's record_json with identical status/vuln_class (must deduplicate)
                old_row = read_one(
                    db, "SELECT record_json FROM findings WHERE finding_id=?", (created_f1[0],)
                )
                assert old_row is not None
                old_rec = FindingRecord.model_validate_json(old_row[0])
                updated = old_rec.model_copy(update={"reasoning_summary": "Re-evaluated summary"})
                writer.run(
                    lambda c: c.execute(
                        "UPDATE findings SET record_json=? WHERE finding_id=?",
                        (updated.model_dump_json(), created_f1[0]),
                    )
                )
                ep2 = read_one(
                    db,
                    "SELECT node_id FROM ekg_nodes WHERE task_id=? AND type='Endpoint'"
                    " AND canonical_key='GET target.example /api/v1/b'",
                    (task_id,),
                )
                assert ep2 is not None
                h2 = ptg.create(
                    task_id=task_id,
                    vuln_class=VulnClass.UNAUTH,
                    target_endpoint_node=str(ep2["node_id"]),
                    title="[HIGH] GET /api/v1/b",
                )
                assert h2 is not None
                ptg.transition(h2, HypothesisStatus.INVESTIGATING, ReasonCode.FOUR_POINT_PASS)
                ptg.transition(
                    h2, HypothesisStatus.PENDING_VERIFICATION, ReasonCode.FOUR_POINT_PASS
                )
                ptg.transition(h2, HypothesisStatus.CONFIRMED, ReasonCode.FOUR_POINT_PASS)
                f2 = idgen.new_id("fnd")
                rec2 = FindingRecord(
                    finding_id=f2,
                    status=FindingStatus.CONFIRMED,
                    title="[HIGH] GET /api/v1/b",
                    vuln_class=VulnClass.UNAUTH,
                    target="GET target.example /api/v1/b",
                    evidence_chain=_evidence_chain(is_unauth=True),
                    reason_codes=(ReasonCode.FOUR_POINT_PASS,),
                    reasoning_summary="Confirmed UNAUTH on /api/v1/b",
                    cost_metrics=CostMetrics(),
                )
                writer.run(
                    lambda c: c.execute(
                        "INSERT INTO findings"
                        "(finding_id,task_id,hypothesis_id,status,record_json,created_at)"
                        " VALUES (?,?,?,?,?,?)",
                        (
                            f2,
                            task_id,
                            h2,
                            rec2.status.value,
                            rec2.model_dump_json(),
                            clock.now_ms(),
                        ),
                    )
                )
        return {"status": "completed", "llm_calls": 2, "http_requests": 4}

    monkeypatch.setattr(patrol, "run_authorized_trial", fake_trial)

    snap1 = tmp_path / "recon1.jsonl"
    snap1.write_text(json.dumps({"url": "https://target.example/api/v1/a"}) + "\n")

    # Round 1: new endpoint -> 1 notification sent via Mock Webhook
    r1 = patrol.run_patrol(
        config,
        tid,
        snap1,
        execute=True,
        auth="auth.toml",
        webhook=webhook,
        scheme="http",
        transport=mock_transport,
    )
    assert r1["delta_empty"] is False
    assert r1["notifications"] == 1
    assert r1["deduplicated"] == 0
    assert len(deliveries) == 1
    sent_meta = json.loads(str(deliveries[0][1]["content"]["text"]))
    assert set(sent_meta.keys()) == {"finding_id", "status", "vuln_class"}
    assert sent_meta["finding_id"] == created_f1[0]

    # Round 2: identical snapshot -> empty delta, 0 LLM/HTTP/notifications
    r2 = patrol.run_patrol(
        config,
        tid,
        snap1,
        execute=True,
        auth="auth.toml",
        webhook=webhook,
        scheme="http",
        transport=mock_transport,
    )
    assert r2["delta_empty"] is True
    assert r2["llm_calls"] == r2["http_requests"] == r2["notifications"] == 0
    assert len(deliveries) == 1

    # Round 3: incremental snapshot adding /api/v1/b -> old f1 deduplicated, only f2 sent
    snap2 = tmp_path / "recon2.jsonl"
    snap2.write_text(
        json.dumps({"url": "https://target.example/api/v1/a"})
        + "\n"
        + json.dumps({"url": "https://target.example/api/v1/b"})
        + "\n"
    )
    r3 = patrol.run_patrol(
        config,
        tid,
        snap2,
        execute=True,
        auth="auth.toml",
        webhook=webhook,
        scheme="http",
        transport=mock_transport,
    )
    assert r3["delta_empty"] is False
    assert r3["deduplicated"] == 1
    assert r3["notifications"] == 1
    assert len(deliveries) == 2

    sent_events = read_all(
        db,
        "SELECT ref_id FROM events WHERE task_id=? AND kind='WEBHOOK_NOTIFICATION_SENT'",
        (tid,),
    )
    assert len(sent_events) == 2


def test_patrol_cli_scheme_passthrough(tmp_path, monkeypatch, capsys) -> None:
    tid = seed_demo(tmp_path)
    snap = tmp_path / "snap.jsonl"
    snap.write_text(json.dumps({"url": "https://new.example/api/new"}) + "\n")
    seen_schemes: list[str] = []

    def fake_run_patrol(*args, **kwargs):
        seen_schemes.append(str(kwargs.get("scheme")))
        return {"status": "completed", "delta_empty": False, "notifications": 0}

    monkeypatch.setattr("jinni.kernel.patrol.run_patrol", fake_run_patrol)
    rc = cli.main(
        [
            "patrol",
            tid,
            str(snap),
            "--data-dir",
            str(tmp_path),
            "--execute",
            "--auth",
            "auth.toml",
            "--scheme",
            "http",
        ]
    )
    assert rc == 0
    assert seen_schemes == ["http"]
    capsys.readouterr()
