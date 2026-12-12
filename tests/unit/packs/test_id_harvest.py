"""Unit tests for v3.1.0 Slice 2 Harvest-then-Diff JSON ID & neighbor extraction."""

from __future__ import annotations

import json

from jinni.packs.webapi.id_harvest import (
    extract_resource_ids_from_json,
    generate_neighbor_ids,
)


def test_extract_resource_ids_and_sensitive_pointers() -> None:
    payload = json.dumps(
        {
            "request_id": "req_998877",
            "trace_id": "111222333",
            "sk_api": "sk_live_should_never_harvest",
            "orders": [
                {
                    "order_id": "ord_7782",
                    "receiver_phone": "13800138000",
                    "total_amount": "299.00",
                    "status": "paid",
                },
                {
                    "invoice_uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "tax_id": "TAX-8899",
                },
            ],
            "next_user_id": 42,
            "zero_id": 0,
            "flag_id": True,
        }
    )

    items = extract_resource_ids_from_json(
        payload, principal="user_a", source_path="/api/v2/orders"
    )
    extracted = {(i.field_name, i.resource_id, i.id_kind): i for i in items}
    assert ("order_id", "ord_7782", "prefixed") in extracted
    assert ("invoice_uuid", "550e8400-e29b-41d4-a716-446655440000", "uuid") in extracted
    assert ("next_user_id", "42", "numeric") in extracted

    ord_item = extracted[("order_id", "ord_7782", "prefixed")]
    assert "/receiver_phone" in ord_item.sensitive_pointers
    assert "/total_amount" in ord_item.sensitive_pointers

    # Metadata/secret/zero/bool IDs must be excluded
    all_fields = {i.field_name for i in items}
    assert "request_id" not in all_fields
    assert "trace_id" not in all_fields
    assert "sk_api" not in all_fields
    assert "zero_id" not in all_fields
    assert "flag_id" not in all_fields


def test_generate_neighbor_ids() -> None:
    assert generate_neighbor_ids("1001") == ["1000", "1002"]
    assert generate_neighbor_ids("1") == ["2"]
    assert generate_neighbor_ids("ord_7782") == ["ord_7781", "ord_7783"]
    assert generate_neighbor_ids("550e8400-e29b-41d4-a716-446655440000") == []
