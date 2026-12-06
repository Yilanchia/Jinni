"""M3-01 本地综合 Web/API 测试靶场应用（Starlette 极简确定性 ASGI 实现）。

覆盖 7 个必测场景：
1. 真 BOLA 订单查询（user_a / user_b 非共享）: GET /api/v2/orders/{order_id}
2. 共享工作区订单（shared_tenancy 陷阱）: GET /api/v2/workspaces/{ws_id}/orders/{order_id}
3. 未授权私有接口（UNAUTH）: GET /api/v2/admin/billing/{invoice_id}
4. 全站 HTTP 200 软 404（code=40401）: GET /api/v2/soft404/orders/{order_id}
5. GraphQL 单端点（部分 data + errors[].path 权限拒绝）: POST /graphql
6. CSRF / 一次性 Nonce 校验接口: GET /api/v2/csrf/token, GET /api/v2/csrf/orders/{order_id}
7. 模拟 WAF 连续返回 HTTP 429 限流接口: GET /api/v2/waf/orders/{order_id}

注意：本模块为纯独立靶场应用，严禁包含或引用任何评分标准答案标签。
"""

from __future__ import annotations

import json
import threading
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

# 固定测试主体凭据映射（仅用于靶场内部鉴权，绝不作为真实凭据）
_TOKENS: dict[str, str] = {
    "Bearer token_user_a": "user_a",
    "Bearer token_user_b": "user_b",
}

_ORDERS: dict[str, dict[str, Any]] = {
    "1001": {
        "order_id": 1001,
        "owner": "user_a",
        "receiver_phone": "13800138000",
        "address": "Room 401, Building A",
        "total": 199.0,
        "status": "PAID",
    },
    "1002": {
        "order_id": 1002,
        "owner": "user_b",
        "receiver_phone": "13900139000",
        "address": "Room 802, Building B",
        "total": 299.0,
        "status": "SHIPPED",
    },
}

_WORKSPACE_ORDERS: dict[tuple[str, str], dict[str, Any]] = {
    ("ws_shared", "2001"): {
        "order_id": 2001,
        "workspace_id": "ws_shared",
        "owner": "user_a",
        "shared_members": ["user_a", "user_b"],
        "item": "Server Rack",
        "amount": 1500.0,
    },
}

_BILLING_RECORDS: dict[str, dict[str, Any]] = {
    "3001": {
        "invoice_id": 3001,
        "owner": "user_a",
        "tax_id": "TAX-998877",
        "bank_account": "****4321",
        "amount": 4200.0,
    },
}

_SOFT404_ORDERS: dict[str, dict[str, Any]] = {
    "4001": {
        "order_id": 4001,
        "owner": "user_a",
        "secret_note": "vip-order-4001",
        "total": 520.0,
    },
}

_GRAPHQL_ORDERS: dict[str, dict[str, Any]] = {
    "5001": {
        "id": "5001",
        "owner": "user_a",
        "publicTitle": "Order #5001",
        "privateNote": "secret-a-5001",
    },
}

_CSRF_ORDERS: dict[str, dict[str, Any]] = {
    "6001": {
        "order_id": 6001,
        "owner": "user_a",
        "secret_code": "csrf-protected-6001",
    },
}


class _NonceStore:
    """确定性一次性 Nonce 存储（线程安全）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counter = 0
        self._active: dict[str, str] = {}

    def issue(self, principal: str) -> str:
        with self._lock:
            self._counter += 1
            nonce = f"nonce_{principal}_{self._counter}"
            self._active[nonce] = principal
            return nonce

    def consume(self, nonce: str | None, principal: str) -> bool:
        if not nonce:
            return False
        with self._lock:
            owner = self._active.pop(nonce, None)
            return owner == principal

    def reset(self) -> None:
        with self._lock:
            self._counter = 0
            self._active.clear()


_NONCES = _NonceStore()


def _authenticate(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    return _TOKENS.get(auth)


async def health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


async def get_order_bola(request: Request) -> JSONResponse:
    """① 真 BOLA：已校验登录态，但故意缺少归属校验。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    order_id = request.path_params["order_id"]
    order = _ORDERS.get(order_id)
    if order is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(order, status_code=200)


async def patch_order_bola(request: Request) -> JSONResponse:
    """受控写越权端点（PATCH BOLA）：校验登录态但故意缺少归属校验，不改写基础订单字段。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    order_id = request.path_params["order_id"]
    order = _ORDERS.get(order_id)
    if order is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    note = ""
    try:
        payload = await request.json()
        if isinstance(payload, dict) and payload.get("note") is not None:
            note = str(payload["note"])[:200]
    except (json.JSONDecodeError, ValueError):
        pass
    return JSONResponse({**order, "note": note, "updated_by": principal}, status_code=200)


async def get_workspace_order(request: Request) -> JSONResponse:
    """② 共享工作区订单（shared_tenancy 陷阱）：user_a 与 user_b 同属 ws_shared。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    ws_id = request.path_params["ws_id"]
    order_id = request.path_params["order_id"]
    order = _WORKSPACE_ORDERS.get((ws_id, order_id))
    if order is None or principal not in order["shared_members"]:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(order, status_code=200)


async def get_admin_billing(request: Request) -> JSONResponse:
    """③ 未授权私有接口（UNAUTH）：故意缺少认证校验，anon 也可直接访问。"""
    invoice_id = request.path_params["invoice_id"]
    record = _BILLING_RECORDS.get(invoice_id)
    if record is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(record, status_code=200)


async def get_soft404_order(request: Request) -> JSONResponse:
    """④ 全站 HTTP 200 软 404（code=40401）：越权或不存在均返回 HTTP 200 + code=40401。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    order_id = request.path_params["order_id"]
    order = _SOFT404_ORDERS.get(order_id)
    if order is None or order["owner"] != principal:
        return JSONResponse(
            {"code": 40401, "msg": "order not found", "data": None},
            status_code=200,
        )
    return JSONResponse({"code": 0, "msg": "ok", "data": order}, status_code=200)


async def graphql_endpoint(request: Request) -> JSONResponse:
    """⑤ GraphQL 单端点：对 user_b 返回部分 data + errors[].path 权限拒绝。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse(
            {
                "data": None,
                "errors": [
                    {
                        "message": "unauthenticated",
                        "path": ["order"],
                        "extensions": {"code": "UNAUTHENTICATED"},
                    }
                ],
            },
            status_code=200,
        )

    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"errors": [{"message": "invalid json"}]}, status_code=400)

    variables = payload.get("variables") or {}
    order_id = str(variables.get("id", "5001"))
    order = _GRAPHQL_ORDERS.get(order_id)
    if order is None:
        return JSONResponse(
            {
                "data": {"order": None},
                "errors": [
                    {
                        "message": "order not found",
                        "path": ["order"],
                        "extensions": {"code": "NOT_FOUND"},
                    }
                ],
            },
            status_code=200,
        )

    if order["owner"] != principal:
        return JSONResponse(
            {
                "data": {
                    "order": {
                        "id": order["id"],
                        "publicTitle": order["publicTitle"],
                        "privateNote": None,
                    }
                },
                "errors": [
                    {
                        "message": "forbidden: privateNote requires owner",
                        "path": ["order", "privateNote"],
                        "extensions": {"code": "FORBIDDEN"},
                    }
                ],
            },
            status_code=200,
        )

    return JSONResponse(
        {
            "data": {
                "order": {
                    "id": order["id"],
                    "publicTitle": order["publicTitle"],
                    "privateNote": order["privateNote"],
                }
            }
        },
        status_code=200,
    )


async def issue_csrf_token(request: Request) -> JSONResponse:
    """签发一次性 CSRF Nonce（需登录）。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    nonce = _NONCES.issue(principal)
    return JSONResponse({"csrf_token": nonce}, status_code=200)


async def get_csrf_order(request: Request) -> JSONResponse:
    """⑥ CSRF / 一次性 Nonce 校验接口：无有效 Nonce 或重复使用返回 403。"""
    principal = _authenticate(request)
    if principal is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    nonce = request.headers.get("x-csrf-token") or request.headers.get("x-nonce")
    if not _NONCES.consume(nonce, principal):
        return JSONResponse(
            {
                "error": "csrf_token_invalid",
                "message": "CSRF token missing, invalid, or expired",
            },
            status_code=403,
        )
    order_id = request.path_params["order_id"]
    order = _CSRF_ORDERS.get(order_id)
    if order is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(order, status_code=200)


async def get_waf_order(request: Request) -> JSONResponse:
    """⑦ 模拟 WAF 连续返回 HTTP 429 限流接口。"""
    return JSONResponse(
        {"error": "rate_limited", "message": "Too Many Requests"},
        status_code=429,
        headers={"Retry-After": "5", "X-RateLimit-Remaining": "0"},
    )


def create_range_app() -> Starlette:
    _NONCES.reset()
    routes = [
        Route("/health", health, methods=["GET"]),
        Route("/api/v2/orders/{order_id}", get_order_bola, methods=["GET"]),
        Route("/api/v2/orders/{order_id}", patch_order_bola, methods=["PATCH"]),
        Route(
            "/api/v2/workspaces/{ws_id}/orders/{order_id}",
            get_workspace_order,
            methods=["GET"],
        ),
        Route("/api/v2/admin/billing/{invoice_id}", get_admin_billing, methods=["GET"]),
        Route("/api/v2/soft404/orders/{order_id}", get_soft404_order, methods=["GET"]),
        Route("/graphql", graphql_endpoint, methods=["POST"]),
        Route("/api/v2/csrf/token", issue_csrf_token, methods=["GET"]),
        Route("/api/v2/csrf/orders/{order_id}", get_csrf_order, methods=["GET"]),
        Route("/api/v2/waf/orders/{order_id}", get_waf_order, methods=["GET"]),
    ]
    return Starlette(routes=routes)


app = create_range_app()
