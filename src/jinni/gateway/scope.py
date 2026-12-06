"""M2-02: Scope Guard 与防 DNS 重绑定守卫。

职责：
1. 严格解析并拒绝混淆 URL（反斜杠、@ userinfo、控制字符、非法端口、非 HTTPS）。
2. 域名白名单与排除列表严格后缀匹配（*.example.com 仅匹配子域，严防 evil-example.com）。
3. 解析目标全部 A/AAAA 记录，严拒环回 / RFC1918 / 链路本地 / 169.254.169.254 /
   ::ffff:0:0/96 / ULA / 未指定 / 组播 / CGNAT / 保留网段。
4. 锁定已校验 IP 输出 ResolvedTarget，供下游自定义 transport 直连该 IP（杜绝 DNS Rebinding）。
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from jinni.common.errors import JinniError
from jinni.contracts._base import ContractModel
from jinni.contracts.enums import PolicyBlock

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

# 显式高危/保留 CIDR 黑名单（与 ipaddress 属性校验双重兜底）
BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),          # This network / unspecified
    ipaddress.IPv4Network("10.0.0.0/8"),         # RFC1918
    ipaddress.IPv4Network("100.64.0.0/10"),      # RFC6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-local & AWS/GCP/Azure IMDS 169.254.169.254
    ipaddress.IPv4Network("172.16.0.0/12"),      # RFC1918
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),     # RFC1918
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved / broadcast
)

BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),             # Unspecified
    ipaddress.IPv6Network("::1/128"),            # Loopback
    ipaddress.IPv6Network("::/96"),              # Deprecated IPv4-compatible
    ipaddress.IPv6Network("::ffff:0:0/96"),      # IPv4-mapped IPv6（文档明确严拒）
    ipaddress.IPv6Network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # NAT64 local-use
    ipaddress.IPv6Network("100::/64"),           # Discard-only
    ipaddress.IPv6Network("2001::/32"),          # Teredo
    ipaddress.IPv6Network("2001:db8::/32"),      # Documentation
    ipaddress.IPv6Network("2002::/16"),          # 6to4
    ipaddress.IPv6Network("fc00::/7"),           # ULA（Unique Local Address）
    ipaddress.IPv6Network("fe80::/10"),          # Link-local
    ipaddress.IPv6Network("fec0::/10"),          # Deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),           # Multicast
)

_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeViolation(JinniError):
    """请求目标违反 Scope Guard 策略。"""

    def __init__(self, reason: PolicyBlock, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class DnsResolutionError(JinniError):
    """目标域名 DNS 解析失败或无有效记录。"""


@runtime_checkable
class DnsResolver(Protocol):
    """可注入 DNS 解析器，便于测试 DNS 重绑定与 IPv4/IPv6 黑名单。"""

    def resolve(self, host: str, port: int) -> list[str]: ...


class SystemDnsResolver:
    """使用系统 socket.getaddrinfo 解析全部 A/AAAA 记录。"""

    def resolve(self, host: str, port: int) -> list[str]:
        try:
            infos = socket.getaddrinfo(
                host,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise DnsResolutionError(f"DNS resolution failed for {host!r}: {exc}") from exc

        ips: list[str] = []
        seen: set[str] = set()
        for family, _socktype, _proto, _canonname, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            raw_ip = str(sockaddr[0])
            # 去掉 IPv6 scope id（如 fe80::1%eth0）
            ip_str = raw_ip.split("%", 1)[0]
            if ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
        if not ips:
            raise DnsResolutionError(f"DNS resolution returned no A/AAAA records for {host!r}")
        return ips


def _normalize_hostname(host: str) -> str:
    """规范化主机名：去尾点、IDNA ASCII 编码、小写，并拒绝非法标签。"""
    raw = host.strip()
    if not raw or "\\" in raw or "@" in raw or _CONTROL_OR_SPACE_RE.search(raw):
        raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"malformed host: {host!r}")

    # IP 字面量直接规范化返回
    stripped_brackets = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        ip_obj = ipaddress.ip_address(stripped_brackets.split("%", 1)[0])
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        return str(ip_obj)

    # 域名去除 FQDN 尾点（仅允许单个尾点，拒绝 "a..b" 或 "."）
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or raw.startswith(".") or ".." in raw:
        raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"invalid domain syntax: {host!r}")

    try:
        ascii_host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"invalid IDNA host: {host!r}") from exc

    if len(ascii_host) > 253:
        raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"host too long: {host!r}")
    for label in ascii_host.split("."):
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"invalid host label {label!r}")
    return ascii_host


def match_host_pattern(host: str, pattern: str) -> bool:
    """严格域名匹配。

    - `example.com`：仅精确匹配 `example.com`。
    - `*.example.com`：仅匹配严格子域（如 `api.example.com`、`a.b.example.com`），
      绝不匹配 `example.com` 本身或 `evil-example.com`。
    """
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        if not base or "*" in base:
            return False
        suffix = "." + base
        return h.endswith(suffix) and len(h) > len(suffix)
    if "*" in p:
        # 禁止任意位置通配符（如 *example.com / api.*.com）以防绕过
        return False
    return h == p


def is_ip_blocked(ip_str: str) -> bool:
    """判定 IP 是否命中黑名单（环回/RFC1918/链路本地/IMDS/::ffff:0:0/96/ULA 等）。"""
    clean = ip_str.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in BLOCKED_IPV4_NETWORKS):
            return True
    else:
        # ::ffff:0:0/96 即使映射到公网 IPv4 也一律严拒
        if ip.ipv4_mapped is not None:
            return True
        if any(ip in net for net in BLOCKED_IPV6_NETWORKS):
            return True

    # 兜底检查 Python 标准库保留属性
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


class GatewayScope(ContractModel):
    """网关侧强制范围策略（fail-closed：allowed_hosts 为空默认拒绝一切）。"""

    allowed_hosts: tuple[str, ...] = ()
    excluded_hosts: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (443,)
    allowed_cidrs: tuple[str, ...] = ()
    require_https: bool = True

    def is_host_allowed(self, host: str, port: int) -> bool:
        if self.allowed_ports and port not in self.allowed_ports:
            return False
        for ex in self.excluded_hosts:
            if match_host_pattern(host, ex):
                return False
        if not self.allowed_hosts:
            return False
        return any(match_host_pattern(host, pat) for pat in self.allowed_hosts)

    def is_ip_in_allowed_cidrs(self, ip_str: str) -> bool:
        if not self.allowed_cidrs:
            return True
        ip = ipaddress.ip_address(ip_str)
        for cidr in self.allowed_cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip.version == net.version and ip in net:
                return True
        return False


@dataclass(frozen=True)
class ResolvedTarget:
    """通过 Scope Guard 校验并锁定连接 IP 的目标描述。"""

    scheme: str
    host: str
    port: int
    path: str
    query: str
    resolved_ip: str
    all_ips: tuple[str, ...]

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    @property
    def origin_str(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def host_header(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        return host_fmt if self.port == default_port else f"{host_fmt}:{self.port}"

    @property
    def canonical_url(self) -> str:
        """规范化出站 URL（已去尾点/IDNA/压缩 IPv6），避免 TLS SNI 携带非法尾点。"""
        base = f"{self.scheme}://{self.host_header}{self.path or '/'}"
        return f"{base}?{self.query}" if self.query else base


class ScopeGuard:
    """进程外网关范围守卫与防 DNS 重绑定校验器。"""

    def __init__(
        self,
        scope: GatewayScope,
        *,
        resolver: DnsResolver | None = None,
        allow_private_ips_for_testing: bool = False,
    ) -> None:
        self._scope = scope
        self._resolver: DnsResolver = resolver or SystemDnsResolver()
        # 仅限内部测试显式构造本地回环靶机时绕过私有 IP 检查；生产默认严格 False
        self._allow_private_ips_for_testing = allow_private_ips_for_testing

    @property
    def scope(self) -> GatewayScope:
        return self._scope

    def validate_and_resolve(self, raw_url: str) -> ResolvedTarget:
        """校验 URL 格式、防混淆、域名白名单、端口、全量 DNS 记录并锁定首个合法 IP。"""
        if not isinstance(raw_url, str) or not raw_url:
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, "empty URL")
        if _CONTROL_OR_SPACE_RE.search(raw_url):
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, "URL contains control/whitespace chars")
        if "\\" in raw_url:
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, "URL contains backslash confusion")

        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("https", "http"):
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"unsupported scheme: {scheme!r}")
        if self._scope.require_https and scheme != "https":
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"HTTPS required, got {scheme!r}")

        # 拒绝任意形式的 userinfo / @ 混淆（包括 netloc 中残留 @）
        if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, "URL userinfo/@ is forbidden")

        if not parsed.hostname:
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, "URL missing hostname")

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"invalid port in URL: {exc}") from exc

        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
        if not (1 <= port <= 65535):
            raise ScopeViolation(PolicyBlock.OUT_OF_SCOPE, f"port out of range: {port}")

        host = _normalize_hostname(parsed.hostname)

        if not self._scope.is_host_allowed(host, port):
            raise ScopeViolation(
                PolicyBlock.OUT_OF_SCOPE,
                f"target {host}:{port} is not in allowed scope",
            )

        # 若 host 本身是 IP 字面量，直接作为唯一解析结果，仍走完整黑名单校验
        ips: list[str]
        try:
            literal_ip = ipaddress.ip_address(host)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            ips = [str(literal_ip)]
        else:
            ips = self._resolver.resolve(host, port)
            if not ips:
                raise DnsResolutionError(f"DNS returned empty IP list for {host!r}")

        # 必须校验全部 A/AAAA 记录：任一记录命中黑名单即整体拒绝
        normalized_ips: list[str] = []
        for ip_str in ips:
            clean_ip = ip_str.strip().split("%", 1)[0]
            try:
                ip_obj = ipaddress.ip_address(clean_ip)
            except ValueError as exc:
                raise ScopeViolation(
                    PolicyBlock.PRIVATE_IP,
                    f"invalid IP returned by DNS: {ip_str!r}",
                ) from exc

            if not self._allow_private_ips_for_testing and is_ip_blocked(clean_ip):
                raise ScopeViolation(
                    PolicyBlock.PRIVATE_IP,
                    f"resolved IP {clean_ip} for {host} is blocked",
                )
            if not self._scope.is_ip_in_allowed_cidrs(clean_ip):
                raise ScopeViolation(
                    PolicyBlock.OUT_OF_SCOPE,
                    f"resolved IP {clean_ip} for {host} is outside allowed CIDRs",
                )
            normalized_ips.append(str(ip_obj))

        return ResolvedTarget(
            scheme=scheme,
            host=host,
            port=port,
            path=parsed.path or "/",
            query=parsed.query,
            resolved_ip=normalized_ips[0],
            all_ips=tuple(normalized_ips),
        )
