"""M2-04 单元测试：严格 TLS 校验、无忽略开关、自签/主机名不符拦截及 SNI/Host 保持。"""

from __future__ import annotations

import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from jinni.common.clock import FixedClock
from jinni.common.idgen import SeqIdGen
from jinni.contracts.egress import ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import GatewayConfig, GatewayEngine, InMemoryIntentVerifier
from jinni.gateway.tls import (
    PinnedIpTransport,
    assert_strict_ssl_context,
    build_strict_ssl_context,
)
from jinni.ledger.cas import Cas


def _run_openssl(args: list[str], cwd: Path) -> None:
    openssl = shutil.which("openssl")
    assert openssl is not None, "openssl binary is required for TLS tests"
    subprocess.run(
        [openssl, *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _generate_pki(tmp_path: Path) -> dict[str, Path]:
    """用 openssl 生成本地测试 CA、合法证书、自签证书、主机名不符证书。"""
    # 1. CA
    ca_key = tmp_path / "ca.key"
    ca_crt = tmp_path / "ca.crt"
    _run_openssl(
        [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt),
            "-days", "1", "-subj", "/CN=JinniTestCA",
        ],
        tmp_path,
    )

    def _issue_leaf(name: str, san_dns: str, *, self_signed: bool = False) -> tuple[Path, Path]:
        key = tmp_path / f"{name}.key"
        crt = tmp_path / f"{name}.crt"
        ext = tmp_path / f"{name}.ext"
        ext.write_text(
            f"subjectAltName=DNS:{san_dns}\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        if self_signed:
            _run_openssl(
                [
                    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", f"/CN={san_dns}",
                    "-addext", f"subjectAltName=DNS:{san_dns}",
                ],
                tmp_path,
            )
            return key, crt

        csr = tmp_path / f"{name}.csr"
        _run_openssl(
            [
                "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(csr),
                "-subj", f"/CN={san_dns}",
            ],
            tmp_path,
        )
        _run_openssl(
            [
                "x509", "-req", "-in", str(csr),
                "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
                "-out", str(crt), "-days", "1", "-extfile", str(ext),
            ],
            tmp_path,
        )
        return key, crt

    valid_key, valid_crt = _issue_leaf("valid", "api.example.test")
    self_key, self_crt = _issue_leaf("selfsigned", "api.example.test", self_signed=True)
    mismatch_key, mismatch_crt = _issue_leaf("mismatch", "other.example.test")
    return {
        "ca_crt": ca_crt,
        "valid_key": valid_key,
        "valid_crt": valid_crt,
        "self_key": self_key,
        "self_crt": self_crt,
        "mismatch_key": mismatch_key,
        "mismatch_crt": mismatch_crt,
    }


class _LocalHttpsServer:
    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.received_hosts: list[str] = []
        self.received_sni: list[str | None] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.received_hosts.append(self.headers.get("Host", ""))
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))

        def _sni_cb(sock: ssl.SSLSocket, server_name: str | None, _ctx: ssl.SSLContext) -> None:
            outer.received_sni.append(server_name)

        ctx.sni_callback = _sni_cb
        self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LocalHttpsServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3)


class _LoopbackResolver:
    def resolve(self, host: str, port: int) -> list[str]:
        return ["127.0.0.1"]


def test_strict_ssl_context_cannot_be_weakened() -> None:
    ctx = build_strict_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    weak1 = ssl.create_default_context()
    weak1.check_hostname = False
    with pytest.raises(ValueError, match="check_hostname"):
        assert_strict_ssl_context(weak1)

    weak2 = ssl.create_default_context()
    weak2.check_hostname = False
    weak2.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="CERT_REQUIRED"):
        assert_strict_ssl_context(weak2)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary not available")
def test_tls_valid_cert_pins_ip_and_preserves_sni_and_host(tmp_path: Path) -> None:
    pki = _generate_pki(tmp_path)
    with _LocalHttpsServer(pki["valid_crt"], pki["valid_key"]) as srv:
        transport = PinnedIpTransport("127.0.0.1", cafile=pki["ca_crt"])
        with httpx.Client(transport=transport, follow_redirects=False, trust_env=False) as client:
            resp = client.get(f"https://api.example.test:{srv.port}/ping")
        assert resp.status_code == 200
        assert transport.connected_endpoints == [("127.0.0.1", srv.port)]
        assert srv.received_sni == ["api.example.test"]
        assert srv.received_hosts == [f"api.example.test:{srv.port}"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary not available")
@pytest.mark.parametrize("cert_kind", ["self", "mismatch"])
def test_gateway_rejects_self_signed_and_hostname_mismatch_tls(
    tmp_path: Path, cert_kind: str
) -> None:
    pki = _generate_pki(tmp_path)
    crt_path = pki[f"{cert_kind}_crt"]
    key_path = pki[f"{cert_kind}_key"]

    with _LocalHttpsServer(crt_path, key_path) as srv:
        idgen = SeqIdGen(1)
        task_id = idgen.new_id("tsk")
        intent_id = idgen.new_id("int")
        intents = InMemoryIntentVerifier()
        intents.register(task_id, intent_id, status="SENT", action_risk=ActionRisk.READ_ONLY)
        engine = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(
                    allowed_hosts=("api.example.test",),
                    allowed_ports=(srv.port,),
                ),
                cafile=pki["ca_crt"],
                allow_private_ips_for_testing=True,
            ),
            cas=Cas(tmp_path / "blobs"),
            intent_verifier=intents,
            resolver=_LoopbackResolver(),
            clock=FixedClock(1_700_000_000_000),
            idgen=idgen,
        )
        req = ExecuteRequest(
            task_id=task_id,
            intent_id=intent_id,
            idempotency_key=f"tls-{cert_kind}",
            method="GET",
            url=f"https://api.example.test:{srv.port}/secret",  # type: ignore[arg-type]
            principal="anon",
            action_risk=ActionRisk.READ_ONLY,
        )
        receipt = engine.execute(req)
        assert receipt.outcome is Outcome.TRANSPORT_ERROR
        assert receipt.tls_verified is False
        assert receipt.resolved_ip == "127.0.0.1"
        assert receipt.evidence_id is None
