"""M2-09: HttpGatewayClient（EgressPort 的真实 HTTP 客户端实现）。

安全与可靠性不变量：
- 实现 `EgressPort` Protocol，通过 `httpx` 调用进程外安全网关的 `POST /v1/execute`。
- `trust_env=False`，禁用环境变量代理旁路。
- 超时与网络传输错误重试**仅允许** `ActionRisk.READ_ONLY`；`STATE_MUTATING` 与 `PURE` 绝不自动重试。
- 每次尝试（含首试与每次重试/失败）均通过 `budget_recorder` 计入预算；若预算耗尽则立即停止重试。
- 重试保持原 `idempotency_key`，由网关侧按 `(task_id, idempotency_key)` 幂等去重。
"""

from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from jinni.common.clock import Clock, SystemClock
from jinni.common.errors import JinniError
from jinni.common.logging import get_logger
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome
from jinni.contracts.ledger import BudgetCharge
from jinni.ledger import budget
from jinni.ledger.errors import BudgetExceeded
from jinni.ledger.writer import Writer

_log = get_logger("gateway.client")

BudgetRecorder = Callable[[ExecuteRequest, BudgetCharge], None]
BudgetPrechecker = Callable[[ExecuteRequest, BudgetCharge], None]

_SENSITIVE_DETAIL_RE = re.compile(
    r"(?i)(bearer\s+\S+|basic\s+\S+|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})"
)


def _sanitize_error_detail(detail: str, *, max_len: int = 240) -> str:
    """脱敏并截断网关错误详情，杜绝凭据明文经客户端异常堆栈泄露。"""
    cleaned = _SENSITIVE_DETAIL_RE.sub("«REDACTED»", detail)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


class GatewayClientError(JinniError):
    """网关返回非 200 协议错误（如 400/403/409/422/5xx）时抛出。"""

    def __init__(self, status_code: int, error_code: str, detail: str = "") -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail
        msg = f"gateway HTTP {status_code} ({error_code})"
        if detail:
            msg += f": {detail}"
        super().__init__(msg)


@dataclass(frozen=True)
class GatewayClientConfig:
    """HttpGatewayClient 配置。"""

    base_url: str = "http://127.0.0.1:8787"
    max_readonly_retries: int = 2
    retry_backoff_ms: int = 100
    gateway_overhead_timeout_ms: int = 5_000


class _LedgerHttpBudgetRecorder:
    """带前置预检与超额实扣记账能力的三级预算记录器。"""

    def __init__(
        self,
        writer: Writer,
        clock: Clock,
        *,
        hypothesis_id: str | None = None,
        worker_run_id: str | None = None,
    ) -> None:
        self._writer = writer
        self._clock = clock
        self._hypothesis_id = hypothesis_id
        self._worker_run_id = worker_run_id

    def precheck(self, req: ExecuteRequest, charge: BudgetCharge) -> None:
        """发包前预检：任一层已耗尽或余额不足时置位 exhausted=1 并抛 BudgetExceeded。"""

        def _cmd(conn: sqlite3.Connection) -> budget.ChargeOutcome:
            owners = budget.resolve_owners(
                conn,
                req.task_id,
                hypothesis_id=self._hypothesis_id,
                worker_run_id=self._worker_run_id,
            )
            if not owners:
                return budget.ChargeOutcome(ok=True)
            return budget.check_and_mark_exhausted(conn, req.task_id, owners, charge)

        outcome = self._writer.run(_cmd, name="gateway.client.budget_precheck")
        outcome.raise_if_exceeded()

    def __call__(self, req: ExecuteRequest, charge: BudgetCharge) -> None:
        ts = self._clock.now_ms()

        def _cmd(conn: sqlite3.Connection) -> budget.ChargeOutcome:
            owners = budget.resolve_owners(
                conn,
                req.task_id,
                hypothesis_id=self._hypothesis_id,
                worker_run_id=self._worker_run_id,
            )
            if not owners:
                return budget.ChargeOutcome(ok=True)
            return budget.charge(
                conn,
                req.task_id,
                owners,
                charge,
                intent_id=req.intent_id,
                ts=ts,
                allow_overshoot_record=True,
            )

        outcome = self._writer.run(_cmd, name="gateway.client.budget_charge")
        outcome.raise_if_exceeded()


def make_ledger_budget_recorder(
    writer: Writer,
    clock: Clock,
    *,
    hypothesis_id: str | None = None,
    worker_run_id: str | None = None,
) -> BudgetRecorder:
    """构造将每次网关发包/重试实时记入 SQLite 三级预算的回调（支持前置预检与超额实扣）。"""
    return _LedgerHttpBudgetRecorder(
        writer,
        clock,
        hypothesis_id=hypothesis_id,
        worker_run_id=worker_run_id,
    )


class HttpGatewayClient:
    """实现 EgressPort Protocol 的进程外安全网关 HTTP 客户端。"""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8787",
        *,
        max_readonly_retries: int = 2,
        retry_backoff_ms: int = 100,
        gateway_overhead_timeout_ms: int = 5_000,
        transport: httpx.BaseTransport | None = None,
        clock: Clock | None = None,
        sleep: Callable[[float], None] | None = None,
        budget_recorder: BudgetRecorder | None = None,
        budget_prechecker: BudgetPrechecker | None = None,
    ) -> None:
        if max_readonly_retries < 0:
            raise ValueError("max_readonly_retries must be >= 0")
        if retry_backoff_ms < 0:
            raise ValueError("retry_backoff_ms must be >= 0")
        self._base_url = base_url.rstrip("/")
        self._max_readonly_retries = max_readonly_retries
        self._retry_backoff_ms = retry_backoff_ms
        self._overhead_timeout_ms = gateway_overhead_timeout_ms
        self._clock: Clock = clock or SystemClock()
        self._sleep: Callable[[float], None] = sleep or time.sleep
        self._budget_recorder = budget_recorder
        self._budget_prechecker = budget_prechecker or (
            budget_recorder.precheck
            if isinstance(budget_recorder, _LedgerHttpBudgetRecorder)
            else None
        )
        self._client = httpx.Client(
            base_url=self._base_url,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )
        self._total_attempts = 0

    @property
    def has_budget_recorder(self) -> bool:
        """指示客户端是否已挂载独立 HTTP 预算扣减器（供 Supervisor 避免双倍扣费）。"""
        return self._budget_recorder is not None

    @property
    def total_attempts(self) -> int:
        return self._total_attempts

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HttpGatewayClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _precheck_budget(self, req: ExecuteRequest, charge: BudgetCharge) -> bool:
        """发包前预检预算余量；不足时返回 False，绝不发起网络请求。"""
        if self._budget_prechecker is None:
            return True
        try:
            self._budget_prechecker(req, charge)
            return True
        except BudgetExceeded:
            _log.warning(
                "gateway client budget precheck exhausted intent=%s reason=%s",
                req.intent_id,
                charge.reason,
            )
            return False

    def _charge_budget(self, req: ExecuteRequest, charge: BudgetCharge) -> bool:
        """执行预算实扣；若触发 BudgetExceeded 返回 False。"""
        if self._budget_recorder is None:
            return True
        try:
            self._budget_recorder(req, charge)
            return True
        except BudgetExceeded:
            _log.warning(
                "gateway client budget exceeded intent=%s reason=%s",
                req.intent_id,
                charge.reason,
            )
            return False

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        start_ms = self._clock.now_ms()
        # 仅 READ_ONLY 允许超时/网络重试；STATE_MUTATING / PURE 严格至多执行 1 次
        allow_retry = req.action_risk is ActionRisk.READ_ONLY
        max_attempts = (1 + self._max_readonly_retries) if allow_retry else 1
        payload = req.model_dump(mode="json")
        timeout_s = max(0.05, (req.timeout_ms + self._overhead_timeout_ms) / 1000.0)

        attempt = 0
        while attempt < max_attempts:
            attempt += 1

            # 首试与每次重试前均强制预检预算（预算耗尽则零发包直接返回）
            pre_reason = "OK" if attempt == 1 else "RETRY"
            if not self._precheck_budget(
                req, BudgetCharge(d_http_requests=1, reason=pre_reason)
            ):
                return ExecuteReceipt(
                    intent_id=req.intent_id,
                    outcome=Outcome.TRANSPORT_ERROR,
                    elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                    attempt=attempt - 1,
                )

            self._total_attempts += 1
            try:
                resp = self._client.post(
                    "/v1/execute",
                    json=payload,
                    timeout=timeout_s,
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                will_retry = allow_retry and attempt < max_attempts
                _log.warning(
                    "gateway client transport failure intent=%s attempt=%d/%d retry=%s err=%s",
                    req.intent_id,
                    attempt,
                    max_attempts,
                    will_retry,
                    type(exc).__name__,
                )
                charge_ok = self._charge_budget(
                    req,
                    BudgetCharge(
                        d_http_requests=1,
                        reason="RETRY" if (will_retry or attempt > 1) else "FAILED",
                    ),
                )
                if will_retry and charge_ok:
                    if self._retry_backoff_ms > 0:
                        self._sleep((self._retry_backoff_ms * attempt) / 1000.0)
                    continue
                return ExecuteReceipt(
                    intent_id=req.intent_id,
                    outcome=Outcome.TRANSPORT_ERROR,
                    elapsed_ms=max(0, self._clock.now_ms() - start_ms),
                    attempt=attempt,
                )

            if resp.status_code != 200:
                self._charge_budget(
                    req,
                    BudgetCharge(
                        d_http_requests=1,
                        reason="RETRY" if attempt > 1 else "FAILED",
                    ),
                )
                err_code = "GATEWAY_ERROR"
                detail = resp.text[:240]
                try:
                    body = resp.json()
                    if isinstance(body, dict):
                        err_code = str(body.get("error", err_code))
                        detail = str(body.get("detail", ""))
                except Exception:
                    pass
                raise GatewayClientError(
                    resp.status_code,
                    err_code,
                    _sanitize_error_detail(detail),
                )

            try:
                receipt = ExecuteReceipt.model_validate(resp.json())
            except Exception:
                # 即使响应 JSON 反序列化失败，已发出的请求仍必须如实扣减预算
                self._charge_budget(
                    req,
                    BudgetCharge(
                        d_http_requests=1,
                        reason="RETRY" if attempt > 1 else "FAILED",
                    ),
                )
                raise

            charge_reason = (
                "RETRY"
                if attempt > 1
                else ("OK" if receipt.outcome is Outcome.OK else "FAILED")
            )
            self._charge_budget(req, BudgetCharge(d_http_requests=1, reason=charge_reason))

            if attempt > 1 and receipt.attempt < attempt:
                return receipt.model_copy(update={"attempt": attempt})
            return receipt

        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=Outcome.TRANSPORT_ERROR,
            elapsed_ms=max(0, self._clock.now_ms() - start_ms),
            attempt=attempt,
        )
