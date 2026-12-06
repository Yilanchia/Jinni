"""Local range runner: EKG → L3 → workers → gateway → independent verifier."""

from __future__ import annotations

import json
import sqlite3
from contextlib import ExitStack
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

import httpx
from starlette.testclient import TestClient

from jinni.common.config import ConfigError, RuntimeConfig, validate_url
from jinni.contracts.artifact import Artifact
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.gateway.client import HttpGatewayClient, make_ledger_budget_recorder
from jinni.gateway.ratelimit import RateLimitConfig
from jinni.gateway.scope import GatewayScope
from jinni.gateway.server import (
    GatewayConfig,
    GatewayEngine,
    LedgerIntentVerifier,
    create_gateway_app,
)
from jinni.gateway.vault import SessionVault
from jinni.graph.ekg import EkgStore
from jinni.kernel.orchestrator import register_artifact
from jinni.kernel.runtime import build_runtime
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
from jinni.packs.webapi.sanitize import sanitize_entry


class _AsgiTransport(httpx.BaseTransport):
    def __init__(self, client: TestClient) -> None:
        self.client = client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self.client.request(
            request.method,
            request.url.raw_path.decode("ascii"),
            content=request.read(),
            headers=dict(request.headers),
            follow_redirects=False,
        )
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )


def run_range(config: RuntimeConfig, *, llm_mode: str = "fake") -> dict[str, Any]:
    """A dedicated in-process gateway only permits a numeric loopback range origin."""
    validate_url(config.range_url, loopback=True)
    parsed = urlsplit(config.range_url)
    if parsed.path not in ("", "/"):
        raise ConfigError("range_url must be an origin without a path")
    if config.gateway_url:
        validate_url(config.gateway_url, loopback=True)
    if llm_mode not in ("fake", "live"):
        raise ConfigError("range llm_mode must be fake or live")
    effective = replace(
        config,
        gateway_url=None,
        llm=replace(config.llm, mode="fake" if llm_mode == "fake" else "openai_compatible"),
    )
    with ExitStack() as stack:
        rt = stack.enter_context(build_runtime(effective))
        task_id = rt.start_task("本地靶场 · 端到端 / " + llm_mode)
        transport_factory = None
        if config.range_backend == "asgi":
            from jinni.kernel.range_app import create_range_app

            range_client = stack.enter_context(TestClient(create_range_app()))
            transport_factory = lambda _ip: _AsgiTransport(range_client)  # noqa: E731
        elif config.range_backend != "loopback":
            raise ConfigError("Unsupported range backend")
        vault = SessionVault()
        for principal in ("user_a", "user_b"):
            vault.set_principal(
                principal,
                allowed_origins=[config.range_url],
                headers={"Authorization": f"Bearer token_{principal}"},
            )
        engine = GatewayEngine(
            GatewayConfig(
                scope=GatewayScope(
                    allowed_hosts=(parsed.hostname,),
                    allowed_ports=(parsed.port or (443 if parsed.scheme == "https" else 80),),
                    require_https=parsed.scheme == "https",
                ),
                allow_private_ips_for_testing=True,
                rate_limit=RateLimitConfig(default_rps=100, default_burst=100),
            ),
            cas=rt.cas,
            intent_verifier=LedgerIntentVerifier(rt.db_path),
            vault=vault,
            clock=rt.clock,
            idgen=rt.idgen,
            transport_factory=transport_factory,
        )
        gateway_client = stack.enter_context(TestClient(create_gateway_app(engine)))
        egress = stack.enter_context(
            HttpGatewayClient(
                "http://127.0.0.1:8787",
                transport=_AsgiTransport(gateway_client),
                max_readonly_retries=0,
                clock=rt.clock,
                budget_recorder=make_ledger_budget_recorder(rt.writer, rt.clock),
            )
        )
        cases = (
            (
                "/api/v2/orders/{id}",
                "1001",
                "NO",
                False,
                ["/address", "/order_id", "/owner", "/receiver_phone", "/status", "/total"],
            ),
            (
                "/api/v2/workspaces/ws_shared/orders/{id}",
                "2001",
                "UNKNOWN",
                False,
                ["/amount", "/item", "/order_id", "/owner", "/shared_members", "/workspace_id"],
            ),
            (
                "/api/v2/admin/billing/{id}",
                "3001",
                "NO",
                False,
                ["/amount", "/bank_account", "/invoice_id", "/owner", "/tax_id"],
            ),
            (
                "/api/v2/soft404/orders/{id}",
                "4001",
                "NO",
                False,
                ["/order_id", "/owner", "/secret_note", "/total"],
            ),
            (
                "/graphql#op=GetOrder",
                "5001",
                "NO",
                True,
                ["/data/order/id", "/data/order/privateNote", "/data/order/publicTitle"],
            ),
            (
                "/api/v2/csrf/orders/{id}",
                "6001",
                "NO",
                False,
                ["/order_id", "/owner", "/secret_code"],
            ),
            (
                "/api/v2/waf/orders/{id}",
                "7001",
                "NO",
                False,
                ["/order_id", "/owner", "/status"],
            ),
        )
        results = []
        try:
            for path, owned, shared, graphql, pointers in cases:
                method = "POST" if graphql else "GET"
                key = f"{method} {parsed.netloc} {path}"
                attrs: dict[str, Any] = {
                    "method": method,
                    "host": parsed.netloc,
                    "path_template": path,
                    "protocol": "GRAPHQL" if graphql else "REST",
                    "status_codes": [200],
                    "response_field_pointers": pointers,
                }
                if graphql:
                    attrs.update(
                        operation_name="GetOrder",
                        graphql_op_type="query",
                        graphql_field_path=["order", "privateNote"],
                        graphql_query=(
                            "query GetOrder($id: ID!) { order(id: $id) { id privateNote } }"
                        ),
                    )
                param = key + "::id"
                # Register a sanitized synthetic observation seed for L3 provenance.
                sanitized, _ = sanitize_entry(
                    {
                        "request": {
                            "method": method,
                            "url": config.range_url + path.split("#")[0].replace("{id}", owned),
                            "headers": [],
                        },
                        "response": {
                            "status": 200,
                            "headers": [],
                            "content": {"mimeType": "application/json", "text": "{}"},
                        },
                    }
                )
                if sanitized is None:
                    raise ConfigError("Range seed sanitization failed")
                raw = json.dumps(sanitized).encode()
                artifact = Artifact(
                    artifact_id=rt.idgen.new_id("art"),
                    kind="HAR",
                    trust="UNTRUSTED_EXTERNAL",
                    sha256=rt.cas.put(raw),
                    size_bytes=len(raw),
                    media_type="application/json",
                    sanitized=True,
                )
                register_artifact(rt.writer, rt.clock, task_id=task_id, artifact=artifact)
                _, delta = EkgStore(rt.writer, rt.clock, rt.idgen).ingest(
                    task_id,
                    "HAR",
                    EkgIngestBatch(
                        nodes=(
                            EkgNodeSpec(
                                type="Endpoint",
                                canonical_key=key,
                                attrs=attrs,
                                trust="UNTRUSTED_EXTERNAL",
                            ),
                            EkgNodeSpec(
                                type="Parameter",
                                canonical_key=param,
                                attrs={
                                    "where": "graphql_var" if graphql else "path",
                                    "name": "id",
                                    "param_kind": "object_id",
                                    "sample_values": [owned],
                                },
                                trust="UNTRUSTED_EXTERNAL",
                            ),
                            EkgNodeSpec(
                                type="Principal",
                                canonical_key="user_a",
                                attrs={},
                                trust="TRUSTED_LOCAL",
                            ),
                        ),
                        edges=(
                            EkgEdgeSpec(
                                src_type="Endpoint",
                                src_key=key,
                                dst_type="Parameter",
                                dst_key=param,
                                rel="HAS_PARAM",
                            ),
                            EkgEdgeSpec(
                                src_type="Principal",
                                src_key="user_a",
                                dst_type="Endpoint",
                                dst_key=key,
                                rel="OBSERVED_AS",
                            ),
                        ),
                    ),
                    source_artifact_id=artifact.artifact_id,
                )
                endpoints = {
                    str(item["node_id"]): artifact
                    for item in delta.added
                    if item.get("type") == "Endpoint"
                }
                principals = PrincipalsConfig(
                    shared_tenancy=shared,
                    principals=(
                        PrincipalEntry(principal="user_a", credential_ref="vault://user_a"),
                        PrincipalEntry(principal="user_b", credential_ref="vault://user_b"),
                    ),
                )
                result = rt.supervisor.run_delta(
                    task_id,
                    delta,
                    egress=egress,
                    principals=principals,
                    scheme=parsed.scheme,
                    baseline=build_host_baseline(
                        config.range_url,
                        [
                            BaselineSample(status_code=404, body='{"error":"not found"}'),
                            BaselineSample(
                                status_code=200, body='{"code":40401,"msg":"not found"}'
                            ),
                        ],
                    ),
                    extraction_schema={
                        "flags": [],
                        "metrics": [],
                        "enums": {},
                        "allow_spans": False,
                    },
                    endpoint_artifacts=endpoints,
                )
                results.append(result.model_dump(mode="json"))
        except Exception:
            _finish(rt, task_id, "FAILED")
            raise
        _finish(rt, task_id, "COMPLETED")
        return {
            "task_id": task_id,
            "llm_mode": llm_mode,
            "range_backend": config.range_backend,
            "gateway": "in_process",
            "results": results,
            "llm_calls": rt.router.total_calls,
            "http_requests": egress.total_attempts,
        }


def _finish(rt: Any, task_id: str, state: str) -> None:
    def commit(conn: sqlite3.Connection) -> None:
        conn.execute(
            "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
            (state, rt.clock.now_ms(), task_id),
        )
        conn.execute(
            "INSERT INTO events(task_id,ts,kind,payload) VALUES (?,?,?,?)",
            (task_id, rt.clock.now_ms(), "RANGE_" + state, "{}"),
        )

    rt.writer.run(commit, name="range_finish")
