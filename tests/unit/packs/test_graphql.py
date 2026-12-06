"""M1-16 GraphQL 细粒度比对单元测试。"""

from __future__ import annotations

import json

from jinni.contracts.verification import GraphQLTarget
from jinni.packs.webapi.graphql import FieldOutcome, evaluate_graphql_response


def test_partial_data_and_errors_target_hit() -> None:
    target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "receiverPhone"))
    resp = {
        "data": {"order": {"id": "ord_1", "receiverPhone": None}},
        "errors": [
            {
                "message": "forbidden",
                "path": ["order", "receiverPhone"],
                "extensions": {"code": "FORBIDDEN"},
            }
        ],
    }
    res = evaluate_graphql_response(resp, target)
    assert res.outcome == FieldOutcome.ERRORED
    assert res.auth_denied is True
    assert res.all_extension_codes == ("FORBIDDEN",)
    assert len(res.matched_errors) == 1


def test_target_null_with_prefix_error_path() -> None:
    target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "items", 0, "price"))
    resp = {
        "data": {"order": None},
        "errors": [
            {
                "message": "unauthorized",
                "path": ["order"],
                "extensions": {"code": "UNAUTHENTICATED"},
            }
        ],
    }
    res = evaluate_graphql_response(resp, target)
    assert res.outcome == FieldOutcome.ERRORED
    assert res.auth_denied is True


def test_nested_alias_and_array_index_ok() -> None:
    target = GraphQLTarget(
        operation_name="GetOrders", field_path=("aliasedOrders", 1, "owner", "email")
    )
    resp = json.dumps(
        {
            "data": {
                "aliasedOrders": [
                    {"owner": {"email": "other@example.com"}},
                    {"owner": {"email": "alice@example.com"}},
                ]
            }
        }
    )
    res = evaluate_graphql_response(resp, target)
    assert res.outcome == FieldOutcome.OK
    assert res.value == "alice@example.com"


def test_http200_all_errors_no_data() -> None:
    target = GraphQLTarget(operation_name="Viewer", field_path=("viewer", "secret"))
    resp = {
        "data": None,
        "errors": [{"message": "internal error"}],
    }
    res = evaluate_graphql_response(resp, target)
    assert res.outcome == FieldOutcome.ERRORED


def test_sibling_error_does_not_fail_target_and_batch_alignment() -> None:
    target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "receiverPhone"))
    batch_resp = [
        {
            "operationName": "OtherOp",
            "data": {"other": 1},
            "errors": [{"message": "boom", "path": ["other"]}],
        },
        {
            "operationName": "GetOrder",
            "data": {"order": {"receiverPhone": "13800138000", "auditNote": None}},
            "errors": [
                {
                    "message": "denied",
                    "path": ["order", "auditNote"],
                    "extensions": {"code": "FORBIDDEN"},
                }
            ],
        },
    ]
    res = evaluate_graphql_response(batch_resp, target)
    assert res.outcome == FieldOutcome.OK
    assert res.value == "13800138000"
    assert res.auth_denied is True

    # 无 error 但值为 null -> NULL
    null_target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "missingPhone"))
    res_null = evaluate_graphql_response(
        {"data": {"order": {"missingPhone": None}}}, null_target
    )
    assert res_null.outcome == FieldOutcome.NULL

    # 路径不存在 -> ABSENT
    abs_target = GraphQLTarget(operation_name="GetOrder", field_path=("order", "nope"))
    res_abs = evaluate_graphql_response({"data": {"order": {"id": 1}}}, abs_target)
    assert res_abs.outcome == FieldOutcome.ABSENT
