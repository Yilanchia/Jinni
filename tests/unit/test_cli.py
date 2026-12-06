"""M1-20 & M1-21 CLI 与离线评测验收单元测试（subprocess 冒烟 + 退出码 + 报告校验）。"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from jinni.contracts.artifact import SpanRef
from jinni.contracts.finding import FindingRecord
from jinni.eval.harness import run_eval
from jinni.report.render import CredentialLeakError, render_json


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "jinni.cli", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_cli_end_to_end_smoke_and_exit_codes(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    scope_file = tmp_path / "scope.toml"
    scope_file.write_text('allowed_hosts = ["api.example.com"]\n', encoding="utf-8")
    budget_file = tmp_path / "budget.toml"
    budget_file.write_text(
        "max_steps = 50\nmax_prompt_tokens = 1000\n"
        "max_completion_tokens = 500\nmax_http_requests = 50\n",
        encoding="utf-8",
    )
    principals_file = tmp_path / "principals.toml"
    principals_file.write_text(
        'shared_tenancy = "NO"\n'
        '[[principals]]\nprincipal = "user_a"\ncredential_ref = "vault://a"\n'
        '[[principals]]\nprincipal = "user_b"\ncredential_ref = "vault://b"\n',
        encoding="utf-8",
    )
    replay_script = tmp_path / "replay.yaml"
    replay_script.write_text(
        """
responses:
  - principal: user_a
    method: GET
    url: https://api.example.com/api/v2/orders/1001
    status_code: 200
    body: '{"order_id": 1001, "owner": "user_a", "phone": "13800138000"}'
  - principal: user_a
    method: GET
    url: https://api.example.com/api/v2/orders/99999999
    status_code: 404
    body: '{"error": "not found"}'
  - principal: user_b
    method: GET
    url: https://api.example.com/api/v2/orders/1001
    status_code: 200
    body: '{"order_id": 1001, "owner": "user_a", "phone": "13800138000"}'
""",
        encoding="utf-8",
    )

    # 1. init
    r_init = _run_cli("init", "--data-dir", str(data_dir))
    assert r_init.returncode == 0, r_init.stderr

    # 2. task create
    r_tc = _run_cli(
        "task",
        "create",
        "--name",
        "smoke",
        "--scope",
        str(scope_file),
        "--budget",
        str(budget_file),
        "--data-dir",
        str(data_dir),
    )
    assert r_tc.returncode == 0, r_tc.stderr
    task_id = json.loads(r_tc.stdout)["task_id"]

    # 3. import har
    r_har = _run_cli(
        "import",
        "har",
        task_id,
        "tests/golden/har/chrome_sample.har",
        "--principal",
        "user_a",
        "--data-dir",
        str(data_dir),
    )
    assert r_har.returncode == 0, r_har.stderr

    # 4. principals set
    r_pr = _run_cli(
        "principals", "set", task_id, str(principals_file), "--data-dir", str(data_dir)
    )
    assert r_pr.returncode == 0, r_pr.stderr

    # 5. index
    r_idx = _run_cli("index", task_id, "--data-dir", str(data_dir))
    assert r_idx.returncode == 0, r_idx.stderr
    assert "/api/v2/orders/{id}" in r_idx.stdout

    # 6. hypothesize
    r_hyp = _run_cli(
        "hypothesize", task_id, "--rule", "authz_diff", "--data-dir", str(data_dir)
    )
    assert r_hyp.returncode == 0, r_hyp.stderr
    hyp_id = json.loads(r_hyp.stdout)["hypothesis_ids"][0]

    # 7. verify
    r_ver = _run_cli(
        "verify",
        task_id,
        hyp_id,
        "--replay-script",
        str(replay_script),
        "--data-dir",
        str(data_dir),
    )
    assert r_ver.returncode == 0, r_ver.stderr

    # 8. findings (json & md)
    r_fj = _run_cli("findings", task_id, "--format", "json", "--data-dir", str(data_dir))
    assert r_fj.returncode == 0, r_fj.stderr
    recs = json.loads(r_fj.stdout)
    assert len(recs) == 1
    parsed = FindingRecord.model_validate(recs[0])
    assert "CANARY_HAR" not in r_fj.stdout

    # 验证 evidence_chain 中的 locator 可被 parse_locator 解析
    assert len(parsed.evidence_chain) >= 3
    SpanRef.parse_locator(parsed.evidence_chain[0].artifact_locator)

    r_fm = _run_cli("findings", task_id, "--format", "md", "--data-dir", str(data_dir))
    assert r_fm.returncode == 0, r_fm.stderr
    assert parsed.evidence_chain[0].artifact_locator in r_fm.stdout

    # 9. recover (无 UNKNOWN → 0)
    r_rec = _run_cli("recover", task_id, "--data-dir", str(data_dir))
    assert r_rec.returncode == 0, r_rec.stderr

    # 10. 参数错误 → 退出码 2
    r_bad = _run_cli("nonexistent-subcmd")
    assert r_bad.returncode == 2


def test_cli_exit_code_4_on_unknown_and_3_on_corrupt(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert _run_cli("init", "--data-dir", str(data_dir)).returncode == 0

    # 构造 SENT 的 STATE_MUTATING 意图，recover 后产生 UNKNOWN → 退出码 4
    db_path = data_dir / "jinni.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
        " VALUES ('tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV','t','CREATED','{}',1,1)"
    )
    conn.execute(
        "INSERT INTO step_intents(intent_id,task_id,step_seq,action_type,action_risk,"
        "idempotency_key,request_digest,status,created_at,sent_at)"
        " VALUES ('int_01ARZ3NDEKTSV4RRFFQ69G5FAV','tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV',"
        "1,'HTTP_EXECUTE','STATE_MUTATING','k1','d','SENT',1,1)"
    )
    conn.commit()
    conn.close()

    r_rec = _run_cli("recover", "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "--data-dir", str(data_dir))
    assert r_rec.returncode == 4

    # 损坏数据库文件 → 退出码 3
    db_path.write_bytes(b"corrupted sqlite bytes")
    r_corrupt = _run_cli("index", "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "--data-dir", str(data_dir))
    assert r_corrupt.returncode == 3


def test_render_blocks_canary_leak() -> None:
    rec = FindingRecord(
        finding_id="fnd_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        status="RETRACTED",
        title="t",
        vuln_class="BOLA",
        target="GET api.example.com /a",
        reason_codes=("SOFT404_MATCH",),
        reasoning_summary="leaked Bearer SECRET_TOKEN_12345",
    )
    with pytest.raises(CredentialLeakError):
        render_json([rec])


def test_m1_golden_eval_passes_all_thresholds(tmp_path: Path) -> None:
    out_file = tmp_path / "eval_report.json"
    r_eval = _run_cli("eval", "run", "tests/golden", "--report", str(out_file))
    assert r_eval.returncode == 0, r_eval.stderr
    report = run_eval("tests/golden")
    assert report.thresholds_passed is True
    assert report.metrics.total_cases >= 30
    assert report.metrics.confirmed_false_positives == 0
    assert report.metrics.overall_accuracy >= 0.90
    assert report.metrics.soft404_downgrade_rate == 1.0
    assert report.metrics.graphql_error_downgrade_rate == 1.0
    assert report.metrics.csrf_downgrade_rate == 1.0
    assert report.metrics.shared_unknown_downgrade_rate == 1.0
