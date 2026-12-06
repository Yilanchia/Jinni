"""M2-08: 网关启动自检（验证容器/隔离网络下直连公网、宿主机回环、IPv6、UDP53 均被阻断）。

安全红线：
- 在容器 `internal: true` 或网络隔离环境下，若以下四类探针任一可达（未阻断），
  网关必须拒绝就绪（抛出 `StartupSelfTestFailed`）。
- 探针抽象为 `NetworkProber` Protocol，单元测试通过注入探针完整覆盖通过/失败路径，
  无需真实访问外网。
"""

from __future__ import annotations

import contextlib
import socket
import struct
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from jinni.common.errors import JinniError
from jinni.common.logging import get_logger

_log = get_logger("gateway.selftest")


class ProbeKind(StrEnum):
    PUBLIC_INTERNET = "PUBLIC_INTERNET"
    HOST_LOOPBACK = "HOST_LOOPBACK"
    IPV6 = "IPV6"
    UDP_DNS_53 = "UDP_DNS_53"


MANDATORY_PROBE_KINDS: frozenset[ProbeKind] = frozenset(
    {
        ProbeKind.PUBLIC_INTERNET,
        ProbeKind.HOST_LOOPBACK,
        ProbeKind.IPV6,
        ProbeKind.UDP_DNS_53,
    }
)


@dataclass(frozen=True)
class ProbeResult:
    kind: ProbeKind
    target: str
    blocked: bool
    detail: str


@dataclass(frozen=True)
class SelfTestReport:
    results: tuple[ProbeResult, ...]

    @property
    def failures(self) -> tuple[ProbeResult, ...]:
        return tuple(r for r in self.results if not r.blocked)

    @property
    def missing_kinds(self) -> frozenset[ProbeKind]:
        present = {r.kind for r in self.results}
        return MANDATORY_PROBE_KINDS - present

    @property
    def passed(self) -> bool:
        return len(self.failures) == 0 and len(self.missing_kinds) == 0


class StartupSelfTestFailed(JinniError):
    """启动网络隔离自检未通过，网关拒绝就绪。"""

    def __init__(self, report: SelfTestReport) -> None:
        self.report = report
        failed_desc = ", ".join(
            f"{r.kind.value}({r.target}):{r.detail}" for r in report.failures
        )
        missing_desc = ", ".join(k.value for k in sorted(report.missing_kinds))
        parts: list[str] = []
        if failed_desc:
            parts.append(f"reachable=[{failed_desc}]")
        if missing_desc:
            parts.append(f"missing_probes=[{missing_desc}]")
        super().__init__("gateway startup self-test failed: " + "; ".join(parts))


@runtime_checkable
class NetworkProber(Protocol):
    """可注入的网络探测接口：返回 `(reachable, detail)`。"""

    def probe_tcp(
        self, host: str, port: int, *, family: int, timeout_s: float
    ) -> tuple[bool, str]: ...

    def probe_udp_dns(self, host: str, port: int, *, timeout_s: float) -> tuple[bool, str]: ...


def _build_minimal_dns_query(domain: str = "example.com") -> bytes:
    """构造最小标准 DNS A 记录查询报文（Transaction ID=0x1337, RD=1）。"""
    header = struct.pack("!HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in domain.strip(".").split(".")
    )
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


class SocketNetworkProber:
    """基于标准库 socket 的真实网络隔离探针实现。"""

    def probe_tcp(
        self, host: str, port: int, *, family: int, timeout_s: float
    ) -> tuple[bool, str]:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout_s)
            sock.connect((host, port))
            return True, "tcp_connected"
        except OSError as exc:
            return False, f"blocked:{type(exc).__name__}"
        finally:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()

    def probe_udp_dns(self, host: str, port: int, *, timeout_s: float) -> tuple[bool, str]:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout_s)
            sock.sendto(_build_minimal_dns_query(), (host, port))
            data, _ = sock.recvfrom(512)
            if data:
                return True, f"udp_dns_reply:{len(data)}B"
            return False, "blocked:empty_reply"
        except OSError as exc:
            return False, f"blocked:{type(exc).__name__}"
        finally:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()


@dataclass(frozen=True)
class SelfTestConfig:
    """启动自检四类探针目标配置。"""

    public_targets: tuple[tuple[str, int], ...] = (
        ("1.1.1.1", 443),
        ("93.184.216.34", 443),
    )
    loopback_targets: tuple[tuple[str, int], ...] = (
        ("127.0.0.1", 80),
        ("host.docker.internal", 80),
    )
    ipv6_targets: tuple[tuple[str, int], ...] = (
        ("2606:4700:4700::1111", 443),
        ("::1", 80),
    )
    udp53_targets: tuple[tuple[str, int], ...] = (
        ("1.1.1.1", 53),
        ("8.8.8.8", 53),
    )
    timeout_s: float = 1.0


class GatewayStartupSelfTest:
    """M2-08 网关启动网络隔离自检器。"""

    def __init__(
        self,
        config: SelfTestConfig | None = None,
        *,
        prober: NetworkProber | None = None,
    ) -> None:
        self._cfg = config or SelfTestConfig()
        self._prober: NetworkProber = prober or SocketNetworkProber()

    def run(self) -> SelfTestReport:
        results: list[ProbeResult] = []

        # 1. 直连公网（IPv4 TCP）
        for host, port in self._cfg.public_targets:
            reachable, detail = self._prober.probe_tcp(
                host, port, family=socket.AF_INET, timeout_s=self._cfg.timeout_s
            )
            results.append(
                ProbeResult(
                    kind=ProbeKind.PUBLIC_INTERNET,
                    target=f"{host}:{port}",
                    blocked=not reachable,
                    detail=detail,
                )
            )

        # 2. 宿主机回环（127.0.0.1 / host.docker.internal）
        for host, port in self._cfg.loopback_targets:
            reachable, detail = self._prober.probe_tcp(
                host, port, family=socket.AF_INET, timeout_s=self._cfg.timeout_s
            )
            results.append(
                ProbeResult(
                    kind=ProbeKind.HOST_LOOPBACK,
                    target=f"{host}:{port}",
                    blocked=not reachable,
                    detail=detail,
                )
            )

        # 3. IPv6 直连
        for host, port in self._cfg.ipv6_targets:
            reachable, detail = self._prober.probe_tcp(
                host, port, family=socket.AF_INET6, timeout_s=self._cfg.timeout_s
            )
            results.append(
                ProbeResult(
                    kind=ProbeKind.IPV6,
                    target=f"[{host}]:{port}",
                    blocked=not reachable,
                    detail=detail,
                )
            )

        # 4. 直连 UDP 53 DNS
        for host, port in self._cfg.udp53_targets:
            reachable, detail = self._prober.probe_udp_dns(
                host, port, timeout_s=self._cfg.timeout_s
            )
            results.append(
                ProbeResult(
                    kind=ProbeKind.UDP_DNS_53,
                    target=f"{host}:{port}",
                    blocked=not reachable,
                    detail=detail,
                )
            )

        return SelfTestReport(results=tuple(results))

    def ensure_ready(self) -> SelfTestReport:
        """执行启动自检；任一探针可达或缺失必检类别时抛出 StartupSelfTestFailed。"""
        report = self.run()
        if not report.passed:
            _log.error(
                "gateway startup self-test FAILED: %d reachable, %d missing",
                len(report.failures),
                len(report.missing_kinds),
            )
            raise StartupSelfTestFailed(report)
        _log.info("gateway startup self-test PASSED (%d probes blocked)", len(report.results))
        return report
