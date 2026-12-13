"""M2-01, M2-03, M2-07: 进程外安全网关核心引擎与 Starlette HTTP 服务。

核心契约与安全边界：
- 仅暴露 `POST /v1/execute`（输入 ExecuteRequest，输出 ExecuteReceipt）；
  显式拒绝 `CONNECT` 方法并返回 405 Method Not Allowed。
- 校验 intent 状态：必须存在于账本且状态为 PENDING 或 SENT，否则拒绝执行。
- 网关侧按 `(task_id, idempotency_key)` 去重，相同请求直接返回缓存回执，不重复发包。
- M2-07 写操作门禁：无 ApprovalRef 的 STATE_MUTATING 请求硬拦截为
  BLOCKED_BY_POLICY / WRITE_NOT_APPROVED；method 与 action_risk 不一致一律拒绝。
- M2-02 & M2-04：ScopeGuard 全量 DNS 校验 + PinnedIpTransport 直连已校验 IP + 严格 TLS。
- M2-03：强制 follow_redirects=False，3xx 仅将脱敏后的 Location 作为数据返回。
- M2-05：SessionVault 仅在 (scheme, host, port) 精确命中 allowed_origins 时注入凭据，
  报文响应头/体与 CAS 落盘前双重脱敏，日志零凭据。
- M2-06：按主机令牌桶限流、全局并发上限、连续 429/WAF 熔断与账本告警。
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import threading
import zlib
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from jinni.common.clock import Clock, SystemClock
from jinni.common.errors import JinniError
from jinni.common.idgen import IdGen, UlidIdGen
from jinni.common.logging import get_logger
from jinni.contracts.egress import (
    ALWAYS_MUTATING_HTTP_METHODS,
    READ_ONLY_HTTP_METHODS,
    ApprovalRef,
    ExecuteReceipt,
    ExecuteRequest,
    _is_readonly_graphql_body,
)
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.gateway.ratelimit import HostRateLimiter, RateLimitConfig
from jinni.gateway.scope import (
    DnsResolutionError,
    DnsResolver,
    GatewayScope,
    ScopeGuard,
    ScopeViolation,
)
from jinni.gateway.selftest import GatewayStartupSelfTest
from jinni.gateway.tls import PinnedIpTransport, is_tls_error
from jinni.gateway.vault import SessionVault, VaultInjectionResult
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all, read_one
from jinni.packs.webapi.sanitize import sanitize_entry

_log = get_logger("gateway.server")
_ACTIVE_INTENT_STATUSES: frozenset[str] = frozenset({"PENDING", "SENT"})


class IntentRejectedError(JinniError):
    """请求引用的 intent 不存在、状态不允许执行或风险级别不匹配。"""


class IdempotencyConflictError(JinniError):
    """同一 (task_id, idempotency_key) 复用于不同请求载荷。"""


class PolicyValidationError(JinniError):
    """请求违反网关侧 method 与 action_risk 一致性策略。"""


@dataclass(frozen=True)
class IntentRecord:
    task_id: str
    intent_id: str
    status: str
    action_risk: ActionRisk
    idempotency_key: str
    action_type: str = "HTTP_EXECUTE"
    request_digest: str | None = None


def compute_http_request_digest(
    *,
    method: str,
    url: str,
    principal: str,
    body_b64: str | None = None,
) -> str:
    """计算 HTTP_EXECUTE 意图的规范化请求摘要，供 Supervisor/Ledger/Gateway 统一核验。"""
    return hashlib.sha256(
        f"{principal}:{method.upper()}:{url}:{body_b64 or ''}".encode()
    ).hexdigest()


@runtime_checkable
class IntentVerifier(Protocol):
    """校验 intent 状态的可注入接口（只读，绝不持有 SQLite 写连接）。"""

    def get_intent(self, task_id: str, intent_id: str) -> IntentRecord | None: ...


class LedgerIntentVerifier:
    """基于只读 SQLite 连接校验 step_intents 状态、动作类型与请求摘要。"""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    def get_intent(self, task_id: str, intent_id: str) -> IntentRecord | None:
        row = read_one(
            self._db_path,
            "SELECT task_id, intent_id, status, action_type, action_risk, "
            "idempotency_key, request_digest "
            "FROM step_intents WHERE task_id=? AND intent_id=?",
            (task_id, intent_id),
        )
        if row is None:
            return None
        return IntentRecord(
            task_id=str(row["task_id"]),
            intent_id=str(row["intent_id"]),
            status=str(row["status"]),
            action_type=str(row["action_type"]),
            action_risk=ActionRisk(str(row["action_risk"])),
            idempotency_key=str(row["idempotency_key"]),
            request_digest=str(row["request_digest"]),
        )


class LedgerApprovalVerifier:
    """基于只读 SQLite 连接核验 STATE_MUTATING 审批归属与未撤销状态。"""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    def __call__(self, req: ExecuteRequest, approval: ApprovalRef) -> bool:
        intent_row = read_one(
            self._db_path,
            "SELECT hypothesis_id FROM step_intents WHERE task_id=? AND intent_id=?",
            (req.task_id, req.intent_id),
        )
        if intent_row is None or not intent_row["hypothesis_id"]:
            return False
        hid = str(intent_row["hypothesis_id"])
        active: dict[str, str] = {}
        for row in read_all(
            self._db_path,
            "SELECT kind, ref_id, payload FROM events WHERE task_id=? "
            "AND kind IN ('WRITE_APPROVAL_GRANTED','WRITE_APPROVAL_REVOKED') "
            "ORDER BY event_id",
            (req.task_id,),
        ):
            data = json.loads(row["payload"])
            aid = str(data.get("approval_id", row["ref_id"] or ""))
            if not aid:
                continue
            if row["kind"] == "WRITE_APPROVAL_REVOKED":
                active.pop(aid, None)
            else:
                active[aid] = str(row["ref_id"] or "")
        return active.get(approval.approval_id) == hid


class InMemoryIntentVerifier:
    """内存版 IntentVerifier，便于单元测试构造各种 intent 状态。"""

    def __init__(self, records: dict[tuple[str, str], IntentRecord] | None = None) -> None:
        self._records: dict[tuple[str, str], IntentRecord] = dict(records or {})

    def register(
        self,
        task_id: str,
        intent_id: str,
        *,
        status: str = "SENT",
        action_risk: ActionRisk = ActionRisk.READ_ONLY,
        idempotency_key: str = "",
        action_type: str = "HTTP_EXECUTE",
        request_digest: str | None = None,
    ) -> None:
        self._records[(task_id, intent_id)] = IntentRecord(
            task_id=task_id,
            intent_id=intent_id,
            status=status,
            action_risk=action_risk,
            idempotency_key=idempotency_key,
            action_type=action_type,
            request_digest=request_digest,
        )

    def get_intent(self, task_id: str, intent_id: str) -> IntentRecord | None:
        return self._records.get((task_id, intent_id))


ApprovalVerifier = Callable[[ExecuteRequest, ApprovalRef], bool]
TransportFactory = Callable[[str], httpx.BaseTransport]


def _request_fingerprint(req: ExecuteRequest) -> str:
    """计算规范化请求指纹（不含凭据），用于幂等键冲突校验。"""
    payload = {
        "task_id": req.task_id,
        "method": req.method,
        "url": str(req.url),
        "headers": sorted((k.lower(), v) for k, v in req.headers.items()),
        "body_b64": req.body_b64,
        "principal": req.principal,
        "action_risk": req.action_risk.value,
        "approval_id": req.approval.approval_id if req.approval is not None else None,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _check_method_risk_consistency(req: ExecuteRequest, decoded_body: bytes | None) -> None:
    """M2-07: 网关侧独立复核 method 与 action_risk 双向一致性。"""
    if req.method in READ_ONLY_HTTP_METHODS and req.action_risk is ActionRisk.STATE_MUTATING:
        raise PolicyValidationError(
            f"read-only method {req.method} cannot be marked STATE_MUTATING"
        )
    if (
        req.method in ALWAYS_MUTATING_HTTP_METHODS
        and req.action_risk is not ActionRisk.STATE_MUTATING
    ):
        raise PolicyValidationError(
            f"mutating method {req.method} must be marked STATE_MUTATING"
        )
    if req.method == "POST":
        if req.action_risk is ActionRisk.PURE:
            raise PolicyValidationError("POST request cannot be marked PURE")
        if req.action_risk is ActionRisk.READ_ONLY and (
            decoded_body is None or not _is_readonly_graphql_body(decoded_body)
        ):
            raise PolicyValidationError(
                "REST POST cannot be marked READ_ONLY unless body is a GraphQL query"
            )


def _decode_body(body_b64: str | None) -> bytes | None:
    if body_b64 is None:
        return None
    try:
        return base64.b64decode(body_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PolicyValidationError("invalid base64 body") from exc


def _read_bounded_response(resp: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    """流式增量限长读取上游响应，防止高压缩比 Gzip/Deflate 载荷单块解压膨胀 OOM。"""
    if resp.is_stream_consumed:
        # 兼容 MockTransport 等已预读入内存的 Response 对象
        raw_content = resp.content
        if len(raw_content) > max_bytes:
            return raw_content[:max_bytes], True
        return raw_content, False

    encoding = resp.headers.get("content-encoding", "").strip().lower()
    is_gzip = encoding in ("gzip", "x-gzip")
    is_deflate = encoding == "deflate"
    chunks: list[bytes] = []
    total = 0
    truncated = False

    if is_gzip or is_deflate:
        max_raw_bytes = max(max_bytes * 2, 2 * 1024 * 1024)
        raw_total = 0
        wbits = (16 + zlib.MAX_WBITS) if is_gzip else zlib.MAX_WBITS
        decomp = zlib.decompressobj(wbits)
        retried_raw_deflate = False

        for raw_chunk in resp.iter_raw(chunk_size=16384):
            if not raw_chunk:
                continue
            raw_total += len(raw_chunk)
            if raw_total > max_raw_bytes:
                truncated = True
                break
            remaining = max_bytes - total
            if remaining <= 0:
                truncated = True
                break
            try:
                out = decomp.decompress(raw_chunk, remaining + 1)
            except zlib.error:
                if is_deflate and not retried_raw_deflate and total == 0:
                    retried_raw_deflate = True
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    try:
                        out = decomp.decompress(raw_chunk, remaining + 1)
                    except zlib.error:
                        # 上游伪造了非法 Content-Encoding：退回限长原始字节
                        out = raw_chunk[: remaining + 1]
                elif total == 0:
                    out = raw_chunk[: remaining + 1]
                else:
                    truncated = True
                    break

            if len(out) > remaining or decomp.unconsumed_tail:
                chunks.append(out[:remaining])
                total = max_bytes
                truncated = True
                break
            if out:
                chunks.append(out)
                total += len(out)

        if not truncated:
            remaining = max_bytes - total
            if remaining >= 0:
                with contextlib.suppress(zlib.error):
                    tail = decomp.flush(remaining + 1)
                    if len(tail) > remaining:
                        chunks.append(tail[:remaining])
                        total = max_bytes
                        truncated = True
                    elif tail:
                        chunks.append(tail)
                        total += len(tail)
        return b"".join(chunks), truncated

    for raw_chunk in resp.iter_raw(chunk_size=16384):
        if not raw_chunk:
            continue
        remaining = max_bytes - total
        if len(raw_chunk) > remaining:
            chunks.append(raw_chunk[:remaining])
            total = max_bytes
            truncated = True
            break
        chunks.append(raw_chunk)
        total += len(raw_chunk)
    return b"".join(chunks), truncated


@dataclass(frozen=True)
class GatewayConfig:
    scope: GatewayScope
    rate_limit: RateLimitConfig = RateLimitConfig()
    cafile: str | Path | None = None
    cadata: str | bytes | None = None
    allow_private_ips_for_testing: bool = False
    idempotency_max_entries: int = 10_000
    idempotency_ttl_ms: int = 3_600_000


@dataclass
class _IdempEntry:
    fingerprint: str
    receipt: ExecuteReceipt
    stored_at_ms: int


@dataclass
class _InFlightWaiter:
    fingerprint: str
    event: threading.Event
    receipt: ExecuteReceipt | None = None
    error: BaseException | None = None


def _extract_set_cookie_pairs(raw_resp_headers: list[tuple[str, str]]) -> dict[str, str]:
    """从响应头提取有效的 Set-Cookie 键值对（绝不记录属性或明文到日志）。"""
    cookies: dict[str, str] = {}
    for hdr_name, hdr_val in raw_resp_headers:
        if hdr_name.strip().lower() != "set-cookie":
            continue
        parts = [p.strip() for p in hdr_val.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        k, v = parts[0].split("=", 1)
        name = k.strip()
        val = v.strip()
        if not name:
            continue
        is_delete = val.lower() in ("", "deleted", '""') or any(
            attr.lower().replace(" ", "") in ("max-age=0", "expires=thu,01jan197000:00:00gmt")
            for attr in parts[1:]
        )
        if not is_delete:
            cookies[name] = val
    return cookies


class GatewayEngine:
    """进程外安全网关核心执行引擎（实现 EgressPort.execute 语义）。"""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        cas: Cas,
        intent_verifier: IntentVerifier,
        vault: SessionVault | None = None,
        rate_limiter: HostRateLimiter | None = None,
        resolver: DnsResolver | None = None,
        clock: Clock | None = None,
        idgen: IdGen | None = None,
        approval_verifier: ApprovalVerifier | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        self._cfg = config
        self._cas = cas
        self._intent_verifier = intent_verifier
        self._vault = vault or SessionVault()
        self._clock: Clock = clock or SystemClock()
        self._idgen: IdGen = idgen or UlidIdGen(self._clock)
        self._scope_guard = ScopeGuard(
            config.scope,
            resolver=resolver,
            allow_private_ips_for_testing=config.allow_private_ips_for_testing,
        )
        self._rate_limiter = rate_limiter or HostRateLimiter(
            config.rate_limit,
            clock=self._clock,
        )
        self._approval_verifier = approval_verifier
        self._transport_factory = transport_factory
        self._idemp_lock = threading.Lock()
        self._idemp_cache: OrderedDict[tuple[str, str], _IdempEntry] = OrderedDict()
        self._in_flight: dict[tuple[str, str], _InFlightWaiter] = {}
        self._session_lock = threading.Lock()
        self._session_cookies: dict[tuple[str, tuple[str, str, int]], dict[str, str]] = {}
        self._upstream_call_count = 0

    @property
    def upstream_call_count(self) -> int:
        return self._upstream_call_count

    @property
    def idemp_cache_size(self) -> int:
        with self._idemp_lock:
            return len(self._idemp_cache)

    def _build_transport(self, pinned_ip: str) -> httpx.BaseTransport:
        if self._transport_factory is not None:
            return self._transport_factory(pinned_ip)
        return PinnedIpTransport(
            pinned_ip,
            cafile=self._cfg.cafile,
            cadata=self._cfg.cadata,
        )

    def _verify_intent(self, req: ExecuteRequest) -> None:
        rec = self._intent_verifier.get_intent(req.task_id, req.intent_id)
        if rec is None:
            raise IntentRejectedError(
                f"intent {req.intent_id} not found for task {req.task_id}"
            )
        if rec.status not in _ACTIVE_INTENT_STATUSES:
            raise IntentRejectedError(
                f"intent {req.intent_id} has non-executable status {rec.status!r}"
            )
        if rec.action_type != "HTTP_EXECUTE":
            raise IntentRejectedError(
                f"intent {req.intent_id} has non-HTTP action_type {rec.action_type!r}"
            )
        if rec.action_risk is not req.action_risk:
            raise IntentRejectedError(
                f"intent {req.intent_id} action_risk mismatch: "
                f"ledger={rec.action_risk.value} request={req.action_risk.value}"
            )
        if rec.request_digest is not None:
            expected_digest = compute_http_request_digest(
                method=req.method,
                url=str(req.url),
                principal=req.principal,
                body_b64=req.body_b64,
            )
            if rec.request_digest != expected_digest:
                raise IntentRejectedError(
                    f"intent {req.intent_id} request_digest mismatch"
                )

    def _check_write_gate(self, req: ExecuteRequest) -> ExecuteReceipt | None:
        if req.action_risk is not ActionRisk.STATE_MUTATING:
            return None
        if req.approval is None or not req.approval.approval_id.strip():
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.WRITE_NOT_APPROVED,
                elapsed_ms=0,
                attempt=0,
            )
        if self._approval_verifier is not None and not self._approval_verifier(req, req.approval):
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.WRITE_NOT_APPROVED,
                elapsed_ms=0,
                attempt=0,
            )
        return None

    def _evict_expired_unlocked(self, now_ms: int) -> None:
        ttl = self._cfg.idempotency_ttl_ms
        if ttl <= 0:
            return
        expired = [
            k for k, entry in self._idemp_cache.items() if (now_ms - entry.stored_at_ms) > ttl
        ]
        for k in expired:
            del self._idemp_cache[k]

    def _store_idempotent(
        self, cache_key: tuple[str, str], fingerprint: str, receipt: ExecuteReceipt
    ) -> None:
        now_ms = self._clock.now_ms()
        max_entries = max(1, self._cfg.idempotency_max_entries)
        with self._idemp_lock:
            self._evict_expired_unlocked(now_ms)
            self._idemp_cache[cache_key] = _IdempEntry(
                fingerprint=fingerprint,
                receipt=receipt,
                stored_at_ms=now_ms,
            )
            self._idemp_cache.move_to_end(cache_key)
            while len(self._idemp_cache) > max_entries:
                self._idemp_cache.popitem(last=False)

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        start_ms = self._clock.now_ms()

        # 1. 校验 intent 状态、动作类型与请求摘要
        self._verify_intent(req)

        # 2. 网关侧按 (task_id, idempotency_key) 幂等去重 + 在途单飞互斥等待（Singleflight）
        cache_key = (req.task_id, req.idempotency_key)
        fingerprint = _request_fingerprint(req)
        my_waiter: _InFlightWaiter | None = None

        while True:
            wait_target: _InFlightWaiter | None = None
            now_ms = self._clock.now_ms()
            with self._idemp_lock:
                self._evict_expired_unlocked(now_ms)
                cached = self._idemp_cache.get(cache_key)
                if cached is not None:
                    if cached.fingerprint != fingerprint:
                        raise IdempotencyConflictError(
                            f"idempotency_key {req.idempotency_key!r} reused with different payload"
                        )
                    self._idemp_cache.move_to_end(cache_key)
                    if cached.receipt.intent_id != req.intent_id:
                        return cached.receipt.model_copy(update={"intent_id": req.intent_id})
                    return cached.receipt

                in_flight = self._in_flight.get(cache_key)
                if in_flight is not None:
                    if in_flight.fingerprint != fingerprint:
                        raise IdempotencyConflictError(
                            f"idempotency_key {req.idempotency_key!r} reused with different payload"
                        )
                    wait_target = in_flight
                else:
                    my_waiter = _InFlightWaiter(
                        fingerprint=fingerprint,
                        event=threading.Event(),
                    )
                    self._in_flight[cache_key] = my_waiter
                    break

            # 在锁外等待前序同键在途请求完成，杜绝并发击穿幂等缓存
            assert wait_target is not None
            wait_target.event.wait()
            if wait_target.error is not None:
                raise wait_target.error
            if wait_target.receipt is not None:
                if wait_target.receipt.intent_id != req.intent_id:
                    return wait_target.receipt.model_copy(update={"intent_id": req.intent_id})
                return wait_target.receipt

        assert my_waiter is not None
        try:
            receipt, should_cache = self._execute_singleflight(req, start_ms)
            if should_cache:
                self._store_idempotent(cache_key, fingerprint, receipt)
            my_waiter.receipt = receipt
            return receipt
        except BaseException as exc:
            my_waiter.error = exc
            raise
        finally:
            with self._idemp_lock:
                self._in_flight.pop(cache_key, None)
            my_waiter.event.set()

    def _execute_singleflight(
        self, req: ExecuteRequest, start_ms: int
    ) -> tuple[ExecuteReceipt, bool]:
        """单飞领跑者执行路径，返回 (receipt, should_cache)。"""
        # 3. 网关侧复核 method 与 action_risk 一致性（M2-07）
        decoded_body = _decode_body(req.body_b64)
        _check_method_risk_consistency(req, decoded_body)

        # 4. E3 写操作门禁（M2-07）
        write_blocked = self._check_write_gate(req)
        if write_blocked is not None:
            return write_blocked, True

        # 5. M2-02 Scope Guard + DNS 全量校验并锁定连接 IP
        try:
            target = self._scope_guard.validate_and_resolve(str(req.url))
        except ScopeViolation as exc:
            _log.warning(
                "gateway blocked request intent=%s reason=%s",
                req.intent_id,
                exc.reason.value,
            )
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=exc.reason,
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=0,
            )
            return receipt, True
        except DnsResolutionError:
            _log.warning("gateway DNS resolution failed intent=%s", req.intent_id)
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.TRANSPORT_ERROR,
                response_headers_sanitized={"x-jinni-transport-error": "DnsResolutionError"},
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=1,
            )
            # 瞬态 DNS 失败不永久毒化幂等缓存
            return receipt, False

        # 6. M2-05 SessionVault 源站精确绑定凭据解析（Fail-Closed：非 anon 未登记一律拒绝）
        # 对托管会话主体 req.principal == "session"，仅从当前 (task_id, origin) 捕获的 Cookie 注入
        if req.principal == "session":
            with self._session_lock:
                session_jar = dict(
                    self._session_cookies.get((req.task_id, target.origin)) or {}
                )
            if session_jar:
                cookie_header = "; ".join(f"{k}={v}" for k, v in session_jar.items())
                vault_res = VaultInjectionResult(
                    headers={"Cookie": cookie_header},
                    injected=True,
                )
            else:
                vault_res = VaultInjectionResult(
                    headers={},
                    injected=False,
                    credential_not_found=True,
                )
        else:
            vault_res = self._vault.resolve_headers(req.principal, target.origin)
        if vault_res.credential_not_found:
            _log.warning(
                "gateway credential not found (fail-closed) intent=%s principal=%s origin=%s",
                req.intent_id,
                req.principal,
                target.origin_str,
            )
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.CREDENTIAL_NOT_FOUND,
                resolved_ip=target.resolved_ip,
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=0,
            )
            return receipt, True
        if vault_res.origin_mismatch:
            _log.warning(
                "gateway credential origin mismatch intent=%s principal=%s origin=%s",
                req.intent_id,
                req.principal,
                target.origin_str,
            )
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.CREDENTIAL_ORIGIN_MISMATCH,
                resolved_ip=target.resolved_ip,
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=0,
            )
            return receipt, True

        # 7. M2-06 按主机限流、全局并发与熔断检查
        decision = self._rate_limiter.acquire(target.host)
        if not decision.allowed:
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=decision.block_reason or PolicyBlock.RATE_LIMITED,
                resolved_ip=target.resolved_ip,
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=0,
            )
            # 限流/熔断属于瞬态拒绝，不写入幂等缓存（允许冷却后重试）
            return receipt, False

        # 8. 组装出站请求：按小写键去重合并，无条件剔除任何 Host 后强制写入唯一 target.host_header
        merged_headers: dict[str, tuple[str, str]] = {}
        for k, v in req.headers.items():
            lk = k.strip().lower()
            if lk == "host":
                continue
            merged_headers[lk] = (k, v)
        for k, v in vault_res.headers.items():
            lk = k.strip().lower()
            if lk == "host":
                continue
            merged_headers[lk] = (k, v)
        outbound_headers: dict[str, str] = {orig_k: val for orig_k, val in merged_headers.values()}
        outbound_headers["Host"] = target.host_header

        transport = self._build_transport(target.resolved_ip)
        status_code: int | None = None
        raw_resp_headers: list[tuple[str, str]] = []
        resp_body_bytes = b""
        resp_truncated = False

        try:
            timeout_s = max(0.05, req.timeout_ms / 1000.0)
            with httpx.Client(
                transport=transport,
                follow_redirects=False,  # M2-03 硬编码禁跟重定向
                trust_env=False,         # 禁止环境变量代理旁路
                timeout=timeout_s,
            ) as client:
                self._upstream_call_count += 1
                with client.stream(
                    method=req.method,
                    url=target.canonical_url,
                    headers=outbound_headers,
                    content=decoded_body,
                ) as resp:
                    status_code = resp.status_code
                    raw_resp_headers = list(resp.headers.items())
                    resp_body_bytes, resp_truncated = _read_bounded_response(
                        resp, req.max_response_bytes
                    )
        except Exception as exc:
            tls_err = is_tls_error(exc)
            _log.warning(
                "gateway transport error intent=%s host=%s tls_error=%s err=%s",
                req.intent_id,
                target.host,
                tls_err,
                type(exc).__name__,
            )
            # 先通知熔断器（若为 HALF_OPEN 探针失败立即重开熔断），再释放并发槽位
            self._rate_limiter.record_transport_failure(
                target.host,
                reason=f"TRANSPORT_{type(exc).__name__}",
                task_id=req.task_id,
            )
            receipt = ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.TRANSPORT_ERROR,
                resolved_ip=target.resolved_ip,
                tls_verified=False if tls_err else None,
                response_headers_sanitized={
                    "x-jinni-transport-error": "TlsError" if tls_err else type(exc).__name__
                },
                elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                attempt=1,
            )
            # 仅 STATE_MUTATING 缓存不确定传输失败防重发；READ_ONLY 瞬态失败不毒化缓存
            return receipt, (req.action_risk is ActionRisk.STATE_MUTATING)
        else:
            assert status_code is not None
            resp_headers_dict = dict(raw_resp_headers)
            resp_text_for_waf = resp_body_bytes.decode("utf-8", errors="replace")
            # 9. 必须先 record_response 更新熔断状态，再在 finally 中 release，杜绝 HALF_OPEN 竞态
            self._rate_limiter.record_response(
                target.host,
                status_code,
                resp_headers_dict,
                resp_text_for_waf,
                task_id=req.task_id,
            )
        finally:
            self._rate_limiter.release(target.host)
            with contextlib.suppress(Exception):
                transport.close()

        assert status_code is not None
        captured_cookies = _extract_set_cookie_pairs(raw_resp_headers)
        session_secrets: tuple[str, ...] = ()
        with self._session_lock:
            skey = (req.task_id, target.origin)
            jar = self._session_cookies.setdefault(skey, {})
            if captured_cookies:
                jar.update(captured_cookies)
            if jar:
                session_secrets = tuple(v for v in jar.values() if len(v) >= 6)
            elif not jar:
                self._session_cookies.pop(skey, None)

        # 10. 脱敏与 CAS 耐久落盘（响应头/体 + 请求元数据双重脱敏，零凭据）
        receipt = self._sanitize_and_persist(
            req=req,
            decoded_body=decoded_body,
            resolved_ip=target.resolved_ip,
            tls_verified=(target.scheme == "https"),
            status_code=status_code,
            raw_resp_headers=raw_resp_headers,
            resp_body_bytes=resp_body_bytes,
            resp_truncated=resp_truncated,
            elapsed_ms=max(0, self._clock.now_ms() - start_ms),
            session_cookie_captured=bool(captured_cookies),
            session_secrets=session_secrets,
        )
        return receipt, True

    def _sanitize_and_persist(
        self,
        *,
        req: ExecuteRequest,
        decoded_body: bytes | None,
        resolved_ip: str,
        tls_verified: bool,
        status_code: int,
        raw_resp_headers: list[tuple[str, str]],
        resp_body_bytes: bytes,
        resp_truncated: bool,
        elapsed_ms: int,
        session_cookie_captured: bool = False,
        session_secrets: tuple[str, ...] = (),
    ) -> ExecuteReceipt:
        content_type = ""
        for k, v in raw_resp_headers:
            if k.lower() == "content-type":
                content_type = v
                break

        try:
            resp_text = resp_body_bytes.decode("utf-8")
            resp_content: dict[str, Any] = {
                "mimeType": content_type or "application/octet-stream",
                "text": resp_text,
                "size": len(resp_body_bytes),
                "truncated": resp_truncated,
            }
        except UnicodeDecodeError:
            resp_content = {
                "mimeType": content_type or "application/octet-stream",
                "text": resp_body_bytes,
                "size": len(resp_body_bytes),
                "truncated": resp_truncated,
            }

        req_entry: dict[str, Any] = {
            "method": req.method,
            "url": str(req.url),
            # 仅记录调用方传入的脱敏前原始头，绝不写入 vault 注入的凭据明文
            "headers": [{"name": k, "value": v} for k, v in req.headers.items()],
        }
        if decoded_body is not None:
            req_entry["postData"] = {
                "mimeType": req.headers.get("Content-Type", "application/json"),
                "text": decoded_body.decode("utf-8", errors="replace"),
            }

        synthetic_entry: dict[str, Any] = {
            "request": req_entry,
            "response": {
                "status": status_code,
                "headers": [{"name": k, "value": v} for k, v in raw_resp_headers],
                "content": resp_content,
            },
        }
        sanitized, _ = sanitize_entry(synthetic_entry)
        if sanitized is None:
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.TRANSPORT_ERROR,
                resolved_ip=resolved_ip,
                tls_verified=tls_verified,
                response_headers_sanitized={"x-jinni-transport-error": "ResponseSanitizedBlock"},
                elapsed_ms=elapsed_ms,
                attempt=1,
            )

        # 二次用 SessionVault 已知凭据做全链路金丝雀脱敏兜底
        resp_obj = sanitized["response"]
        san_headers_raw = {
            str(h["name"]): str(h["value"])
            for h in resp_obj.get("headers", [])
            if isinstance(h, dict)
        }
        san_headers = self._vault.scrub_headers(san_headers_raw)
        if session_secrets:
            for k in list(san_headers):
                v = san_headers[k]
                for sec in session_secrets:
                    if sec in v:
                        v = v.replace(sec, "«REDACTED:session»")
                san_headers[k] = v
        if session_cookie_captured:
            san_headers["x-jinni-session-captured"] = "true"
        resp_obj["headers"] = [{"name": k, "value": v} for k, v in san_headers.items()]
        if isinstance(resp_obj.get("content"), dict) and isinstance(
            resp_obj["content"].get("text"), str
        ):
            txt = self._vault.scrub_text(resp_obj["content"]["text"])
            for sec in session_secrets:
                if sec in txt:
                    txt = txt.replace(sec, "«REDACTED:session»")
            resp_obj["content"]["text"] = txt

        cas_json = json.dumps(sanitized, sort_keys=True, ensure_ascii=False)
        cas_json = self._vault.scrub_text(cas_json)
        for sec in session_secrets:
            if sec in cas_json:
                cas_json = cas_json.replace(sec, "«REDACTED:session»")
        sha = self._cas.put(cas_json.encode("utf-8"))
        ev_id = self._idgen.new_id("ev")

        redirect_loc: str | None = None
        if 300 <= status_code < 400:
            for k, v in san_headers.items():
                if k.lower() == "location":
                    redirect_loc = v
                    break

        outcome = Outcome.UPSTREAM_ERROR if status_code >= 500 else Outcome.OK
        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=outcome,
            status_code=status_code,
            resolved_ip=resolved_ip,
            tls_verified=tls_verified,
            response_headers_sanitized=san_headers,
            evidence_id=ev_id,
            evidence_sha256=sha,
            redirect_location=redirect_loc,
            elapsed_ms=elapsed_ms,
            attempt=1,
        )


class _RejectConnectMiddleware:
    """最外层 ASGI 拦截器：显式拒绝任意路径的 HTTP CONNECT 请求并返回 405。"""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and str(scope.get("method", "")).upper() == "CONNECT":
            resp = JSONResponse(
                {"error": "CONNECT_METHOD_NOT_ALLOWED"},
                status_code=405,
                headers={"Allow": "POST"},
            )
            await resp(scope, receive, send)
            return
        await self._app(scope, receive, send)


def create_gateway_app(
    engine: GatewayEngine,
    *,
    startup_self_test: GatewayStartupSelfTest | None = None,
) -> ASGIApp:
    """构造网关应用（POST /v1/execute 与 GET /health，严拒 CONNECT）。

    若传入 `startup_self_test`，在构造就绪前立即执行 M2-08 网络隔离自检，
    任一探针未被阻断则抛出 `StartupSelfTestFailed` 拒绝就绪。
    """
    if startup_self_test is not None:
        startup_self_test.ensure_ready()

    async def health_endpoint(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def execute_endpoint(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "INVALID_JSON"}, status_code=400)

        try:
            exec_req = ExecuteRequest.model_validate(body)
        except ValidationError as exc:
            return JSONResponse(
                {
                    "error": "VALIDATION_ERROR",
                    "detail": exc.errors(
                        include_context=False,
                        include_url=False,
                        include_input=False,
                    ),
                },
                status_code=422,
            )

        try:
            receipt = engine.execute(exec_req)
        except IntentRejectedError as exc:
            return JSONResponse({"error": "INTENT_REJECTED", "detail": str(exc)}, status_code=403)
        except IdempotencyConflictError as exc:
            return JSONResponse(
                {"error": "IDEMPOTENCY_CONFLICT", "detail": str(exc)}, status_code=409
            )
        except PolicyValidationError as exc:
            return JSONResponse(
                {"error": "POLICY_VALIDATION_ERROR", "detail": str(exc)}, status_code=422
            )

        return JSONResponse(receipt.model_dump(mode="json"), status_code=200)

    starlette_app = Starlette(
        debug=False,
        routes=[
            Route("/health", health_endpoint, methods=["GET"]),
            Route("/v1/execute", execute_endpoint, methods=["POST"]),
        ],
    )
    return _RejectConnectMiddleware(starlette_app)
