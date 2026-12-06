"""M2-02 单元测试：Scope Guard、IP 黑名单、严格后缀通配、URL 混淆、DNS 重绑定模拟。"""

from __future__ import annotations

import pytest

from jinni.contracts.enums import PolicyBlock
from jinni.gateway.scope import (
    DnsResolutionError,
    GatewayScope,
    ScopeGuard,
    ScopeViolation,
    is_ip_blocked,
    match_host_pattern,
)
from jinni.gateway.tls import PinnedIpNetworkBackend


class StaticResolver:
    def __init__(self, table: dict[str, list[str]]) -> None:
        self._table = table
        self.calls: list[tuple[str, int]] = []

    def resolve(self, host: str, port: int) -> list[str]:
        self.calls.append((host, port))
        if host not in self._table:
            raise DnsResolutionError(f"NXDOMAIN: {host}")
        return list(self._table[host])


class SequenceResolver:
    """模拟 DNS Rebinding：每次解析返回序列中的下一组 IP。"""

    def __init__(self, responses: list[list[str]]) -> None:
        self._responses = list(responses)
        self.call_count = 0

    def resolve(self, host: str, port: int) -> list[str]:
        idx = min(self.call_count, len(self._responses) - 1)
        self.call_count += 1
        return list(self._responses[idx])


@pytest.mark.parametrize(
    ("ip", "expected_blocked"),
    [
        # 环回
        ("127.0.0.1", True),
        ("127.255.255.254", True),
        ("::1", True),
        # RFC1918
        ("10.0.0.1", True),
        ("10.255.255.254", True),
        ("172.16.0.1", True),
        ("172.31.255.254", True),
        ("192.168.0.1", True),
        ("192.168.1.100", True),
        # 链路本地 & 云元数据 IMDS
        ("169.254.169.254", True),
        ("169.254.0.1", True),
        ("fe80::1", True),
        # IPv4 映射 IPv6（::ffff:0:0/96 全部严拒，即使映射公网 IP）
        ("::ffff:127.0.0.1", True),
        ("::ffff:169.254.169.254", True),
        ("::ffff:10.0.0.1", True),
        ("::ffff:93.184.216.34", True),
        # IPv6 ULA
        ("fc00::1", True),
        ("fd12:3456:789a::1", True),
        # 未指定 / CGNAT / 组播 / 保留
        ("0.0.0.0", True),
        ("::", True),
        ("100.64.0.1", True),
        ("224.0.0.1", True),
        ("255.255.255.255", True),
        ("ff02::1", True),
        ("2001:db8::1", True),
        # 合法公网 IPv4 / IPv6
        ("93.184.216.34", False),
        ("1.1.1.1", False),
        ("8.8.8.8", False),
        ("172.15.0.1", False),
        ("172.32.0.1", False),
        ("2606:2800:220:1:248:1893:25c8:1946", False),
    ],
)
def test_ip_blacklist_table(ip: str, expected_blocked: bool) -> None:
    assert is_ip_blocked(ip) is expected_blocked


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        ("api.x.com", "*.x.com", True),
        ("a.b.x.com", "*.x.com", True),
        ("evil-x.com", "*.x.com", False),
        ("x.com", "*.x.com", False),
        ("x.com", "x.com", True),
        ("API.X.COM.", "*.x.com", True),
        ("api.x.com", "api.*.com", False),
        ("api.x.com", "*x.com", False),
    ],
)
def test_strict_wildcard_matching(host: str, pattern: str, expected: bool) -> None:
    assert match_host_pattern(host, pattern) is expected


@pytest.mark.parametrize(
    "confused_url",
    [
        "https://api.x.com@127.0.0.1/secret",
        "https://user:pass@api.x.com/v1/items",
        "https://api.x.com\\@evil.com/v1",
        "https://evil.com\\api.x.com/v1",
        "https://api.x.com/path\\..\\admin",
        "https://api.x.com/v1\r\nX-Injected: 1",
        "http://api.x.com/v1",  # 默认强制 HTTPS
        "ftp://api.x.com/v1",
        "https://evil-x.com/v1",
        "https://x.com/v1",  # 仅允许 *.x.com 时不匹配裸域
        "https://admin.x.com/v1",  # 在 excluded_hosts 中
        "https://api.x.com:8443/v1",  # 非允许端口
    ],
)
def test_url_confusion_and_scope_rejections(confused_url: str) -> None:
    scope = GatewayScope(
        allowed_hosts=("*.x.com",),
        excluded_hosts=("admin.x.com",),
        allowed_ports=(443,),
    )
    resolver = StaticResolver({"api.x.com": ["93.184.216.34"]})
    guard = ScopeGuard(scope, resolver=resolver)

    with pytest.raises(ScopeViolation) as exc_info:
        guard.validate_and_resolve(confused_url)
    assert exc_info.value.reason is PolicyBlock.OUT_OF_SCOPE


def test_empty_allowed_hosts_is_fail_closed() -> None:
    guard = ScopeGuard(
        GatewayScope(allowed_hosts=()),
        resolver=StaticResolver({"api.x.com": ["93.184.216.34"]}),
    )
    with pytest.raises(ScopeViolation) as exc_info:
        guard.validate_and_resolve("https://api.x.com/v1")
    assert exc_info.value.reason is PolicyBlock.OUT_OF_SCOPE


def test_multi_record_dns_rejects_if_any_ip_is_private() -> None:
    """全部 A/AAAA 记录中只要有一条是内网/映射 IP，必须整体拒绝。"""
    scope = GatewayScope(allowed_hosts=("api.x.com",), allowed_ports=(443,))
    resolver = StaticResolver(
        {"api.x.com": ["93.184.216.34", "::ffff:169.254.169.254"]}
    )
    guard = ScopeGuard(scope, resolver=resolver)

    with pytest.raises(ScopeViolation) as exc_info:
        guard.validate_and_resolve("https://api.x.com/orders")
    assert exc_info.value.reason is PolicyBlock.PRIVATE_IP


def test_dns_rebinding_pinned_ip_never_connects_second_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """模拟 DNS Rebinding：首解合法公网 IP，次解内网 127.0.0.1；
    校验后连接层锁定首解 IP，不会触发二次 DNS 解析，且直连首解 IP。
    """
    scope = GatewayScope(allowed_hosts=("rebind.x.com",), allowed_ports=(443,))
    resolver = SequenceResolver([["93.184.216.34"], ["127.0.0.1"]])
    guard = ScopeGuard(scope, resolver=resolver)

    target = guard.validate_and_resolve("https://rebind.x.com/v1/data")
    assert target.resolved_ip == "93.184.216.34"
    assert target.host == "rebind.x.com"
    assert target.host_header == "rebind.x.com"
    assert resolver.call_count == 1

    # 验证自定义 PinnedIpNetworkBackend.connect_tcp 强制连接 pinned_ip 而忽略传入的域名
    captured_tcp_args: list[tuple[str, int]] = []

    def fake_super_connect_tcp(
        self: PinnedIpNetworkBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> object:
        captured_tcp_args.append((host, port))
        return object()

    monkeypatch.setattr("httpcore.SyncBackend.connect_tcp", fake_super_connect_tcp)
    backend = PinnedIpNetworkBackend(target.resolved_ip)
    backend.connect_tcp(host="rebind.x.com", port=443)

    # 即使传入域名 rebind.x.com，底层 TCP 连接目标仍是首解已校验 IP
    assert captured_tcp_args == [("93.184.216.34", 443)]
    assert backend.connected_endpoints == [("93.184.216.34", 443)]
    # 确认第二次再解析时（若发新请求）会被 ScopeGuard 拦截为 PRIVATE_IP
    with pytest.raises(ScopeViolation) as exc_info:
        guard.validate_and_resolve("https://rebind.x.com/v1/data")
    assert exc_info.value.reason is PolicyBlock.PRIVATE_IP
