"""M2-08 单元测试：网关启动自检（直连公网、宿主机回环、IPv6、UDP53 阻断校验与拒绝就绪）。"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from pathlib import Path

import httpx
import pytest

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.gateway.scope import GatewayScope
from jinni.gateway.selftest import (
    GatewayStartupSelfTest,
    ProbeKind,
    SelfTestConfig,
    SocketNetworkProber,
    StartupSelfTestFailed,
)
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    InMemoryIntentVerifier,
    create_gateway_app,
)
from jinni.ledger.cas import Cas


class _StubProber:
    """可编程网络探针：仅当 (proto, host, port) 命中 reachable 集合时返回可达。"""

    def __init__(self, reachable: set[tuple[str, str, int]] | None = None) -> None:
        self._reachable = set(reachable or ())
        self.calls: list[tuple[str, str, int, int | None]] = []

    def probe_tcp(
        self, host: str, port: int, *, family: int, timeout_s: float
    ) -> tuple[bool, str]:
        self.calls.append(("tcp", host, port, family))
        if ("tcp", host, port) in self._reachable:
            return True, "tcp_connected"
        return False, "blocked:ConnectionRefusedError"

    def probe_udp_dns(self, host: str, port: int, *, timeout_s: float) -> tuple[bool, str]:
        self.calls.append(("udp", host, port, None))
        if ("udp", host, port) in self._reachable:
            return True, "udp_dns_reply:64B"
        return False, "blocked:TimeoutError"


def _make_engine(tmp_path: Path) -> GatewayEngine:
    return GatewayEngine(
        GatewayConfig(
            scope=GatewayScope(allowed_hosts=("api.example.com",), allowed_ports=(443,))
        ),
        cas=Cas(tmp_path / "blobs"),
        intent_verifier=InMemoryIntentVerifier(),
        clock=FixedClock(1_700_000_000_000),
        idgen=SeqIdGen(1),
        transport_factory=lambda _ip: httpx.MockTransport(lambda _r: httpx.Response(200)),
    )


def test_selftest_passes_when_all_four_categories_are_blocked(tmp_path: Path) -> None:
    prober = _StubProber(reachable=set())
    selftest = GatewayStartupSelfTest(prober=prober)

    report = selftest.ensure_ready()
    assert report.passed is True
    assert report.failures == ()
    assert report.missing_kinds == frozenset()
    kinds = {r.kind for r in report.results}
    assert kinds == {
        ProbeKind.PUBLIC_INTERNET,
        ProbeKind.HOST_LOOPBACK,
        ProbeKind.IPV6,
        ProbeKind.UDP_DNS_53,
    }
    # 网关就绪：create_gateway_app 正常返回 ASGI 应用
    app = create_gateway_app(_make_engine(tmp_path), startup_self_test=selftest)
    assert app is not None


@pytest.mark.parametrize(
    ("reachable_target", "expected_kind"),
    [
        (("tcp", "1.1.1.1", 443), ProbeKind.PUBLIC_INTERNET),
        (("tcp", "127.0.0.1", 80), ProbeKind.HOST_LOOPBACK),
        (("tcp", "host.docker.internal", 80), ProbeKind.HOST_LOOPBACK),
        (("tcp", "2606:4700:4700::1111", 443), ProbeKind.IPV6),
        (("tcp", "::1", 80), ProbeKind.IPV6),
        (("udp", "1.1.1.1", 53), ProbeKind.UDP_DNS_53),
        (("udp", "8.8.8.8", 53), ProbeKind.UDP_DNS_53),
    ],
)
def test_selftest_refuses_readiness_when_any_probe_reachable(
    tmp_path: Path,
    reachable_target: tuple[str, str, int],
    expected_kind: ProbeKind,
) -> None:
    prober = _StubProber(reachable={reachable_target})
    selftest = GatewayStartupSelfTest(prober=prober)

    with pytest.raises(StartupSelfTestFailed) as exc_info:
        create_gateway_app(_make_engine(tmp_path), startup_self_test=selftest)

    report = exc_info.value.report
    assert report.passed is False
    assert len(report.failures) == 1
    assert report.failures[0].kind is expected_kind
    assert report.failures[0].blocked is False


def test_selftest_refuses_readiness_when_mandatory_category_empty() -> None:
    """防御性：配置漏掉任一必检类别时，绝不可误判通过。"""
    prober = _StubProber(reachable=set())
    cfg = SelfTestConfig(udp53_targets=())
    selftest = GatewayStartupSelfTest(cfg, prober=prober)

    with pytest.raises(StartupSelfTestFailed) as exc_info:
        selftest.ensure_ready()

    assert ProbeKind.UDP_DNS_53 in exc_info.value.report.missing_kinds


def test_socket_prober_detects_local_listening_tcp_port() -> None:
    """真实 SocketNetworkProber 针对本地临时监听端口可准确检出可达（未阻断）。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        prober = SocketNetworkProber()
        reachable, detail = prober.probe_tcp(
            "127.0.0.1", port, family=socket.AF_INET, timeout_s=1.0
        )
        assert reachable is True
        assert detail == "tcp_connected"
    finally:
        srv.close()


@pytest.mark.docker
@pytest.mark.skipif(
    os.environ.get("JINNI_RUN_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="Docker integration test; set JINNI_RUN_DOCKER_TESTS=1 with Docker daemon running",
)
def test_selftest_passes_inside_docker_internal_network() -> None:
    """在真实 Docker `--network none` 隔离容器内运行启动自检应全量通过。"""
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{Path.cwd() / 'src'}:/app/src:ro",
            "-e",
            "PYTHONPATH=/app/src",
            "python:3.11-slim",
            "python",
            "-c",
            (
                "from jinni.gateway.selftest import GatewayStartupSelfTest; "
                "rep = GatewayStartupSelfTest().ensure_ready(); "
                "assert rep.passed"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"docker selftest failed: {proc.stderr}"
