"""M2-10 真实网关强杀恢复测试框架（复用 M1-07 强杀基础设施，兼容 Windows）。

提供两个独立子进程模式：
1. `serve`：在 `127.0.0.1:<port>` 启动真实 `uvicorn` + `EgressGateway` 进程，
   使用 `LedgerIntentVerifier` 读取同一 SQLite 账本、写入同一 CAS 目录，
   并将每次真实上游请求记录到 `upstream_calls.log`（每行 1 次，精确计数）。
2. `agent`：在独立 Agent 子进程中走完整两阶段协议（`begin → mark_sent → commit`），
   支持 `JINNI_FAULT=<point>:kill`（网关响应后/提交前强杀）及 `--kill-in-flight-ms <ms>`
   （网关尚未响应、请求在途时通过 `os._exit(137)` 强杀）。
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import uvicorn

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen, UlidIdGen
from jinni.contracts.egress import ApprovalRef, ExecuteRequest
from jinni.contracts.enums import ActionRisk, ActionType
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.gateway.client import HttpGatewayClient
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    compute_http_request_digest,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.ledger import faults, recovery
from jinni.ledger.cas import Cas
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from tests.crash.harness import (
    KILL_EXIT_CODE,
    _init_fixture_task,
    _next_step_seq,
    integrity_ok,
)

__all__ = [
    "KILL_EXIT_CODE",
    "integrity_ok",
    "read_upstream_count",
    "run_agent",
    "running_gateway",
]


class _PublicResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def read_upstream_count(root: Path) -> int:
    log_path = root / "upstream_calls.log"
    if not log_path.exists():
        return 0
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return len(lines)


def _record_upstream_call(root: Path, method: str, url: str) -> None:
    log_path = root / "upstream_calls.log"
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"{method} {url}\n")
        f.flush()
        os.fsync(f.fileno())


def _wait_tcp_ready(
    host: str, port: int, proc: subprocess.Popen[str], timeout_s: float = 15.0
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"gateway exited early (code={proc.returncode}): "
                f"stdout={out!r} stderr={err!r}"
            )
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"gateway did not become ready on {host}:{port} within {timeout_s}s")


@contextmanager
def running_gateway(root: Path, *, upstream_delay_ms: int = 0) -> Iterator[str]:
    """启动真实本地 EgressGateway 子进程，返回其 base_url，退出时确保清理。"""
    port = _free_local_port()
    cmd = [
        sys.executable,
        "-m",
        "tests.crash.gateway_harness",
        "--root",
        str(root),
        "serve",
        "--port",
        str(port),
        "--upstream-delay-ms",
        str(upstream_delay_ms),
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_tcp_ready("127.0.0.1", port, proc)
        yield f"http://127.0.0.1:{port}"
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def run_agent(
    root: Path,
    gateway_url: str,
    *,
    risk: str,
    method: str,
    url: str,
    ledger_key: str,
    gateway_key: str,
    principal: str = "user_a",
    approval_id: str | None = None,
    skip_if_unknown: bool = False,
    fault: str | None = None,
    kill_in_flight_ms: int | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    """在独立 Agent 子进程中运行一步真实网关执行。"""
    env = os.environ.copy()
    if fault:
        env[faults.ENV_VAR] = fault
    else:
        env.pop(faults.ENV_VAR, None)

    cmd = [
        sys.executable,
        "-m",
        "tests.crash.gateway_harness",
        "--root",
        str(root),
        "agent",
        "--gateway-url",
        gateway_url,
        "--risk",
        risk,
        "--method",
        method,
        "--url",
        url,
        "--ledger-key",
        ledger_key,
        "--gateway-key",
        gateway_key,
        "--principal",
        principal,
    ]
    if approval_id is not None:
        cmd.extend(["--approval-id", approval_id])
    if skip_if_unknown:
        cmd.append("--skip-if-unknown")
    if kill_in_flight_ms is not None:
        cmd.extend(["--kill-in-flight-ms", str(kill_in_flight_ms)])

    return subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _serve(root: Path, port: int, upstream_delay_ms: int) -> None:
    db_path = root / "jinni.db"
    cas = Cas(root / "blobs")

    # 确保账本 schema 已就绪（LedgerIntentVerifier 只读查询）
    with Writer(db_path) as writer:
        _init_fixture_task(writer, FixedClock(1_700_000_000_000), SeqIdGen(start=1))

    vault = SessionVault()
    vault.set_principal(
        "user_a",
        allowed_origins=["https://api.example.com:443"],
        headers={"Authorization": "Bearer CANARY_GW_CRASH_TOKEN_001"},
    )

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        if upstream_delay_ms > 0:
            time.sleep(upstream_delay_ms / 1000.0)
        _record_upstream_call(root, request.method, str(request.url))
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            text=json.dumps({"ok": True, "method": request.method, "path": request.url.path}),
        )

    gw_clock = FixedClock(1_700_000_000_000)
    engine = GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=cas,
        intent_verifier=LedgerIntentVerifier(db_path),
        vault=vault,
        resolver=_PublicResolver(),
        clock=gw_clock,
        idgen=UlidIdGen(gw_clock),
        transport_factory=lambda _ip: httpx.MockTransport(upstream_handler),
    )
    app = create_gateway_app(engine)
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.run()


def _agent_step(
    root: Path,
    gateway_url: str,
    *,
    risk: str,
    method: str,
    url: str,
    ledger_key: str,
    gateway_key: str,
    principal: str,
    approval_id: str | None,
    skip_if_unknown: bool,
    kill_in_flight_ms: int | None,
) -> None:
    db_path = root / "jinni.db"
    cas = Cas(root / "blobs")
    clock = FixedClock(1_700_000_000_000)

    with Writer(db_path) as writer:
        tid, hid = _init_fixture_task(writer, clock, SeqIdGen(start=1))
        if skip_if_unknown:
            recovery.run(writer, clock, cas=cas, task_id=tid, orphan_grace_s=0.0)
            h_status = str(
                read_all(db_path, "SELECT status FROM ptg_nodes WHERE node_id=?", (hid,))[0][0]
            )
            if h_status == "UNKNOWN":
                return  # 已熔断：禁止自动重发

        seq = _next_step_seq(writer, tid)
        step_idgen = SeqIdGen(start=2000 + seq * 10)
        intents = IntentStore(writer, clock, cas)
        intent_id = step_idgen.new_id("int")
        exec_req = ExecuteRequest(
            task_id=tid,
            intent_id=intent_id,
            idempotency_key=gateway_key,
            method=method,  # type: ignore[arg-type]
            url=url,  # type: ignore[arg-type]
            principal=principal,
            action_risk=ActionRisk(risk),
            approval=ApprovalRef(approval_id=approval_id) if approval_id else None,
        )
        intent = StepIntent(
            intent_id=intent_id,
            task_id=tid,
            step_seq=seq,
            action_type=ActionType.HTTP_EXECUTE,
            action_risk=ActionRisk(risk),
            idempotency_key=ledger_key,
            request_digest=compute_http_request_digest(
                method=exec_req.method,
                url=str(exec_req.url),
                principal=exec_req.principal,
                body_b64=exec_req.body_b64,
            ),
            hypothesis_id=hid,
        )
        res = intents.begin(intent)
        if not res.created:
            return
        intents.mark_sent(intent.intent_id)

        # 若配置了在途强杀：在等待网关响应期间触发 os._exit(137)
        timer: threading.Timer | None = None
        if kill_in_flight_ms is not None:
            timer = threading.Timer(kill_in_flight_ms / 1000.0, os._exit, args=(KILL_EXIT_CODE,))
            timer.daemon = True
            timer.start()

        try:
            with HttpGatewayClient(
                gateway_url,
                max_readonly_retries=0,
                clock=clock,
            ) as client:
                exec_rcp = client.execute(exec_req)
        finally:
            if timer is not None:
                timer.cancel()

        art_id = step_idgen.new_id("art") if exec_rcp.evidence_sha256 is not None else None
        step_rcp = StepReceipt(
            receipt_id=step_idgen.new_id("rcp"),
            intent_id=intent.intent_id,
            outcome=exec_rcp.outcome,
            evidence_artifact_id=art_id,
            summary={
                "status_code": exec_rcp.status_code,
                "evidence_id": exec_rcp.evidence_id,
                "attempt": exec_rcp.attempt,
            },
        )

        def mutate(conn: sqlite3.Connection) -> None:
            now = clock.now_ms()
            if art_id is not None and exec_rcp.evidence_sha256 is not None:
                raw_bytes = cas.get(exec_rcp.evidence_sha256)
                conn.execute(
                    "INSERT OR IGNORE INTO artifacts(artifact_id,task_id,kind,trust,sha256,"
                    "size_bytes,media_type,sanitized,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        art_id,
                        tid,
                        "HTTP_RAW",
                        "UNTRUSTED_EXTERNAL",
                        exec_rcp.evidence_sha256,
                        len(raw_bytes),
                        "application/json",
                        1,
                        now,
                    ),
                )
            conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (tid, now, "GATEWAY_STEP_COMMITTED", intent.intent_id, json.dumps({"seq": seq})),
            )

        intents.commit(
            step_rcp,
            mutations=[mutate],
            charge=BudgetCharge(d_steps=1, d_http_requests=1, reason="OK"),
            evidence_sha256=exec_rcp.evidence_sha256,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    sub = parser.add_subparsers(dest="mode", required=True)

    p_serve = sub.add_parser("serve")
    p_serve.add_argument("--port", type=int, required=True)
    p_serve.add_argument("--upstream-delay-ms", type=int, default=0)

    p_agent = sub.add_parser("agent")
    p_agent.add_argument("--gateway-url", required=True)
    p_agent.add_argument("--risk", required=True)
    p_agent.add_argument("--method", required=True)
    p_agent.add_argument("--url", required=True)
    p_agent.add_argument("--ledger-key", required=True)
    p_agent.add_argument("--gateway-key", required=True)
    p_agent.add_argument("--principal", default="user_a")
    p_agent.add_argument("--approval-id", default=None)
    p_agent.add_argument("--skip-if-unknown", action="store_true")
    p_agent.add_argument("--kill-in-flight-ms", type=int, default=None)

    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.mode == "serve":
        _serve(root, args.port, args.upstream_delay_ms)
    elif args.mode == "agent":
        _agent_step(
            root,
            args.gateway_url,
            risk=args.risk,
            method=args.method,
            url=args.url,
            ledger_key=args.ledger_key,
            gateway_key=args.gateway_key,
            principal=args.principal,
            approval_id=args.approval_id,
            skip_if_unknown=bool(args.skip_if_unknown),
            kill_in_flight_ms=args.kill_in_flight_ms,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
