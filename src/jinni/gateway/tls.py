"""M2-04 & M2-02: 严格 TLS 校验与锁定已校验 IP 的自定义 httpx Transport。

安全红线：
1. 严禁提供任何关闭证书校验（verify=False / check_hostname=False）的开关。
2. 底层 TCP Socket 直连 ScopeGuard 锁定的 `pinned_ip`，绝不触发二次 DNS 解析；
   同时 TLS SNI（server_hostname）与 HTTP Host 头始终保持原域名。
"""

from __future__ import annotations

import ssl
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import httpcore
import httpx


def build_strict_ssl_context(
    *,
    cafile: str | Path | None = None,
    cadata: str | bytes | None = None,
) -> ssl.SSLContext:
    """构造严格校验证书的 SSLContext（无关闭校验开关）。"""
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(cafile) if cafile is not None else None,
        cadata=cadata,
    )
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def assert_strict_ssl_context(ctx: ssl.SSLContext) -> ssl.SSLContext:
    """防御性断言：确保外部传入的 SSLContext 未被弱化。"""
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("TLS verify_mode must be ssl.CERT_REQUIRED")
    if not ctx.check_hostname:
        raise ValueError("TLS check_hostname must be enabled")
    return ctx


class PinnedIpNetworkBackend(httpcore.SyncBackend):
    """覆盖 connect_tcp，使底层连接强制直连已校验 IP，杜绝 DNS Rebinding。

    注意：start_tls 仍接收 httpcore 传入的原始域名作为 server_hostname（SNI 与证书匹配）。
    """

    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip
        self.connected_endpoints: list[tuple[str, int]] = []

    @property
    def pinned_ip(self) -> str:
        return self._pinned_ip

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        # 故意忽略调用方传入的域名 host，严格连接到已通过 ScopeGuard 校验的 pinned_ip
        self.connected_endpoints.append((self._pinned_ip, port))
        return super().connect_tcp(
            host=self._pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class _SyncByteStream(httpx.SyncByteStream):
    def __init__(self, httpcore_stream: Any) -> None:
        self._stream = httpcore_stream

    def __iter__(self) -> Iterator[bytes]:
        yield from self._stream

    def close(self) -> None:
        self._stream.close()


class PinnedIpTransport(httpx.BaseTransport):
    """绑定单一已校验 IP 与严格 TLS 上下文的自定义 httpx Transport。"""

    def __init__(
        self,
        pinned_ip: str,
        *,
        ssl_context: ssl.SSLContext | None = None,
        cafile: str | Path | None = None,
        cadata: str | bytes | None = None,
    ) -> None:
        if ssl_context is not None:
            ctx = assert_strict_ssl_context(ssl_context)
        else:
            ctx = build_strict_ssl_context(cafile=cafile, cadata=cadata)
        self._ssl_context = ctx
        self._backend = PinnedIpNetworkBackend(pinned_ip)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ctx,
            http1=True,
            http2=False,
            retries=0,
            network_backend=self._backend,
        )

    @property
    def pinned_ip(self) -> str:
        return self._backend.pinned_ip

    @property
    def connected_endpoints(self) -> list[tuple[str, int]]:
        return self._backend.connected_endpoints

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_SyncByteStream(core_resp.stream),
            extensions=core_resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


def is_tls_error(exc: BaseException) -> bool:
    """判定异常链中是否包含 TLS/SSL 证书校验错误。"""
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return True
        cur = cur.__cause__ or cur.__context__
    return False
