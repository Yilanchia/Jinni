"""M1-13 OpenAPI / Swagger 导入器单元测试。"""

from __future__ import annotations

import json

import pytest
from tests.conftest import TmpLedger

from jinni.contracts.enums import Trust
from jinni.graph.ekg import EkgStore, make_node_id
from jinni.packs.webapi.har import ObservedExchange
from jinni.packs.webapi.openapi import (
    CircularRefError,
    OpenApiError,
    parse_openapi_text,
)
from jinni.packs.webapi.template import cluster_exchanges, templates_to_ekg_batch


def test_openapi_v3_and_swagger_v2_parsing() -> None:
    v3_yaml = """
openapi: "3.0.3"
servers:
  - url: https://api.example.com/v1
paths:
  /orders/{orderId}:
    get:
      parameters:
        - $ref: "#/components/parameters/OrderIdParam"
components:
  parameters:
    OrderIdParam:
      name: orderId
      in: path
      required: true
      schema:
        type: string
        format: uuid
"""
    res_v3 = parse_openapi_text(v3_yaml, trust=Trust.TRUSTED_LOCAL)
    assert res_v3.spec_version == "3.0.3"
    assert res_v3.is_graphql_sdl is False
    ep_keys = [n.canonical_key for n in res_v3.batch.nodes if n.type == "Endpoint"]
    assert ep_keys == ["GET api.example.com /v1/orders/{id}"]
    param_nodes = [n for n in res_v3.batch.nodes if n.type == "Parameter"]
    assert len(param_nodes) == 1
    assert param_nodes[0].attrs["param_kind"] == "uuid"

    v2_json = json.dumps(
        {
            "swagger": "2.0",
            "host": "shop.example.com",
            "basePath": "/api",
            "paths": {
                "/items/{id}": {
                    "delete": {
                        "parameters": [{"name": "id", "in": "path", "type": "integer"}]
                    }
                }
            },
        }
    )
    res_v2 = parse_openapi_text(v2_json, trust=Trust.UNTRUSTED_EXTERNAL)
    assert res_v2.spec_version == "2.0"
    ep_v2 = [n for n in res_v2.batch.nodes if n.type == "Endpoint"][0]
    assert ep_v2.canonical_key == "DELETE shop.example.com /api/items/{id}"
    assert ep_v2.trust == Trust.UNTRUSTED_EXTERNAL


def test_circular_ref_rejected() -> None:
    spec = """
openapi: "3.0.0"
paths:
  /loop:
    get:
      parameters:
        - $ref: "#/components/parameters/A"
components:
  parameters:
    A:
      $ref: "#/components/parameters/B"
    B:
      $ref: "#/components/parameters/A"
"""
    with pytest.raises(CircularRefError):
        parse_openapi_text(spec)


def test_malicious_yaml_rejected() -> None:
    evil_yaml = """
openapi: "3.0.0"
paths:
  /pwn:
    get:
      description: !!python/object/apply:os.system ["echo pwned"]
"""
    with pytest.raises(OpenApiError):
        parse_openapi_text(evil_yaml)


def test_missing_paths_and_graphql_sdl() -> None:
    with pytest.raises(OpenApiError, match="paths"):
        parse_openapi_text('openapi: "3.0.0"\ninfo:\n  title: empty\n')

    sdl = "type Query {\n  order(id: ID!): Order\n}\n"
    res = parse_openapi_text(sdl, filename="schema.graphql")
    assert res.is_graphql_sdl is True
    assert res.batch.nodes == ()


def test_merge_openapi_with_har_endpoint(tmp_ledger: TmpLedger) -> None:
    task_id = tmp_ledger.add_task()
    store = EkgStore(tmp_ledger.writer, tmp_ledger.clock, tmp_ledger.idgen)

    har_ex = ObservedExchange(
        har_entry_index=0,
        method="GET",
        url="https://api.example.com/api/v2/orders/1001",
        scheme="https",
        host="api.example.com",
        port=443,
        path="/api/v2/orders/1001",
        status_code=200,
        principal="user_a",
    )
    store.ingest(task_id, "HAR", templates_to_ekg_batch(cluster_exchanges([har_ex])))

    spec = """
openapi: "3.0.3"
servers:
  - url: https://api.example.com
paths:
  /api/v2/orders/{orderId}:
    get:
      parameters:
        - name: orderId
          in: path
          schema:
            type: string
"""
    oa_res = parse_openapi_text(spec, trust=Trust.TRUSTED_LOCAL)
    store.ingest(task_id, "OPENAPI", oa_res.batch)

    ep_id = make_node_id("Endpoint", "GET api.example.com /api/v2/orders/{id}", task_id=task_id)
    rows = tmp_ledger.query("SELECT attrs_json, trust FROM ekg_nodes WHERE node_id=?", (ep_id,))
    assert len(rows) == 1
    attrs = json.loads(str(rows[0][0]))
    assert attrs["sources"] == ["HAR", "OPENAPI"]
    # 信任取更低者（HAR 为 UNTRUSTED_EXTERNAL）
    assert rows[0][1] == Trust.UNTRUSTED_EXTERNAL.value
