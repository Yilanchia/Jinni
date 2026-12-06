"""GraphQL 细粒度字段级比对器（M1-16）。

按 operationName、field_path、errors[].path 与 extensions.code 独立判定目标字段结果：
- 仅当目标字段路径未命中 error 且值非 null 时才判为 OK；
- 兄弟字段报错不影响目标字段；
- 支持数组下标、批量数组响应对齐与 UNAUTHENTICATED/FORBIDDEN 识别。
"""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

from jinni.contracts._base import ContractModel
from jinni.contracts.verification import GraphQLTarget

AUTH_DENIED_CODES: frozenset[str] = frozenset({"UNAUTHENTICATED", "FORBIDDEN"})


class FieldOutcome(StrEnum):
    OK = "OK"
    NULL = "NULL"
    ERRORED = "ERRORED"
    ABSENT = "ABSENT"


class GraphqlErrorSummary(ContractModel):
    message: str = ""
    path: tuple[str | int, ...] = ()
    extension_code: str | None = None


class GraphqlEvalResult(ContractModel):
    outcome: FieldOutcome
    value: Any = None
    matched_errors: tuple[GraphqlErrorSummary, ...] = ()
    all_extension_codes: tuple[str, ...] = ()
    auth_denied: bool = False


_ABSENT = object()


def _resolve_field_path(data: Any, field_path: tuple[str | int, ...]) -> Any:
    cur = data
    for seg in field_path:
        if isinstance(seg, int):
            if isinstance(cur, list) and 0 <= seg < len(cur):
                cur = cur[seg]
            else:
                return _ABSENT
        else:
            if isinstance(cur, dict) and seg in cur:
                cur = cur[seg]
            else:
                return _ABSENT
    return cur


def _is_path_prefix(err_path: tuple[str | int, ...], target_path: tuple[str | int, ...]) -> bool:
    """双向路径前缀匹配：顶层错误、祖先错误或目标容器内的子字段错误均视为命中。"""
    if not err_path:
        return True
    if len(err_path) <= len(target_path):
        return err_path == target_path[: len(err_path)]
    return err_path[: len(target_path)] == target_path


def _select_batch_item(
    parsed: list[Any],
    target: GraphQLTarget,
    *,
    batch_id: str | int | None = None,
    batch_index: int | None = None,
) -> dict[str, Any] | None:
    for item in parsed:
        if not isinstance(item, dict):
            continue
        if batch_id is not None and item.get("id") == batch_id:
            return item
        if item.get("operationName") == target.operation_name:
            return item
    if batch_index is not None and 0 <= batch_index < len(parsed):
        item = parsed[batch_index]
        if isinstance(item, dict):
            return item
    # 按包含目标字段的项匹配
    for item in parsed:
        if (
            isinstance(item, dict)
            and _resolve_field_path(item.get("data"), target.field_path) is not _ABSENT
        ):
            return item
    # 单项批量响应可直接选中；多项时若存在命中 target.field_path 的错误项则优先选中
    dict_items = [item for item in parsed if isinstance(item, dict)]
    if len(dict_items) == 1:
        return dict_items[0]
    for item in dict_items:
        raw_errors = item.get("errors")
        if isinstance(raw_errors, list):
            for err in raw_errors:
                if not isinstance(err, dict):
                    continue
                raw_path = err.get("path")
                err_path: tuple[str | int, ...] = (
                    tuple(p for p in raw_path if isinstance(p, (str, int)))
                    if isinstance(raw_path, list)
                    else ()
                )
                if _is_path_prefix(err_path, target.field_path):
                    return item
    return None


def evaluate_graphql_response(
    response: str | dict[str, Any] | list[Any],
    target: GraphQLTarget,
    *,
    batch_id: str | int | None = None,
    batch_index: int | None = None,
) -> GraphqlEvalResult:
    """对 GraphQL 响应执行字段级细粒度判定。"""
    parsed: Any
    if isinstance(response, str):
        stripped = response.strip()
        if not stripped:
            return GraphqlEvalResult(outcome=FieldOutcome.ABSENT)
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return GraphqlEvalResult(outcome=FieldOutcome.ABSENT)
    else:
        parsed = response

    payload: dict[str, Any] | None
    if isinstance(parsed, list):
        payload = _select_batch_item(parsed, target, batch_id=batch_id, batch_index=batch_index)
    elif isinstance(parsed, dict):
        payload = parsed
    else:
        payload = None

    if payload is None:
        return GraphqlEvalResult(outcome=FieldOutcome.ABSENT)

    raw_errors = payload.get("errors")
    matched_errors: list[GraphqlErrorSummary] = []
    ext_codes: list[str] = []
    auth_denied = False

    if isinstance(raw_errors, list):
        for err in raw_errors:
            if not isinstance(err, dict):
                continue
            raw_path = err.get("path")
            err_path: tuple[str | int, ...] = (
                tuple(p for p in raw_path if isinstance(p, (str, int)))
                if isinstance(raw_path, list)
                else ()
            )
            ext = err.get("extensions")
            ext_code = (
                str(ext["code"])
                if isinstance(ext, dict) and ext.get("code") is not None
                else None
            )
            if ext_code is not None:
                if ext_code not in ext_codes:
                    ext_codes.append(ext_code)
                if ext_code.upper() in AUTH_DENIED_CODES:
                    auth_denied = True
            if _is_path_prefix(err_path, target.field_path):
                matched_errors.append(
                    GraphqlErrorSummary(
                        message=str(err.get("message", "")),
                        path=err_path,
                        extension_code=ext_code,
                    )
                )

    if matched_errors:
        return GraphqlEvalResult(
            outcome=FieldOutcome.ERRORED,
            value=None,
            matched_errors=tuple(matched_errors),
            all_extension_codes=tuple(ext_codes),
            auth_denied=auth_denied,
        )

    data = payload.get("data")
    if data is None:
        return GraphqlEvalResult(
            outcome=FieldOutcome.ABSENT,
            all_extension_codes=tuple(ext_codes),
            auth_denied=auth_denied,
        )

    val = _resolve_field_path(data, target.field_path)
    if val is _ABSENT:
        return GraphqlEvalResult(
            outcome=FieldOutcome.ABSENT,
            all_extension_codes=tuple(ext_codes),
            auth_denied=auth_denied,
        )
    if val is None:
        return GraphqlEvalResult(
            outcome=FieldOutcome.NULL,
            value=None,
            all_extension_codes=tuple(ext_codes),
            auth_denied=auth_denied,
        )
    return GraphqlEvalResult(
        outcome=FieldOutcome.OK,
        value=val,
        all_extension_codes=tuple(ext_codes),
        auth_denied=auth_denied,
    )
