"""M2-06: 按主机令牌桶限流、全局并发上限与 WAF/429 指数退避熔断状态机。

特性：
- 时间完全经注入 Clock 获取，测试可精确推进时钟验证令牌补充与退避窗口。
- 按目标主机维护独立令牌桶（默认 3.0 RPS，支持 2–5 RPS 或更低速率配置）。
- 全局并发上限保护（acquire/release 配对）。
- 连续 429 或云 WAF 拦截特征触发 CLOSED → OPEN → HALF_OPEN → CLOSED 状态机，
  指数退避冷却并通过告警回调写入任务账本 events 表。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from jinni.common.clock import Clock, SystemClock
from jinni.common.logging import get_logger
from jinni.contracts._base import ContractModel
from jinni.contracts.enums import PolicyBlock
from jinni.ledger.writer import Writer

_log = get_logger("gateway.ratelimit")

DEFAULT_WAF_BODY_MARKERS: tuple[str, ...] = (
    "attention required! | cloudflare",
    "cf-chl-bypass",
    "just a moment...",
    "checking your browser before accessing",
    "access denied - sucuri website firewall",
    "request unsuccessful. incapsula incident id",
    "datadome",
    "aws waf",
    "akamai reference #",
    "reference&#32;&#35;",
)

DEFAULT_WAF_HEADER_NAMES: tuple[str, ...] = (
    "cf-mitigated",
    "x-sucuri-id",
    "x-datadome",
    "x-amzn-waf-action",
)


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class RateLimitConfig(ContractModel):
    """限流与熔断配置（默认保守 3.0 RPS，落在文档建议的 2–5 RPS 区间）。"""

    default_rps: float = 3.0
    default_burst: int = 3
    host_rps: dict[str, float] = {}
    host_burst: dict[str, int] = {}
    max_global_concurrency: int = 16
    failure_threshold: int = 3
    base_backoff_ms: int = 5_000
    max_backoff_ms: int = 300_000
    max_tracked_hosts: int = 4096
    waf_body_markers: tuple[str, ...] = DEFAULT_WAF_BODY_MARKERS
    waf_header_names: tuple[str, ...] = DEFAULT_WAF_HEADER_NAMES


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    block_reason: PolicyBlock | None = None
    retry_after_ms: int = 0
    circuit_state: CircuitState = CircuitState.CLOSED


@dataclass(frozen=True)
class CircuitAlert:
    host: str
    task_id: str | None
    state: CircuitState
    trip_count: int
    consecutive_failures: int
    backoff_ms: int
    open_until_ms: int
    trigger_reason: str
    ts_ms: int


AlertCallback = Callable[[CircuitAlert], None]


def detect_waf_or_throttle(
    status_code: int,
    headers: Mapping[str, str],
    body_text: str,
    config: RateLimitConfig,
) -> tuple[bool, str | None]:
    """检测响应是否命中 HTTP 429 或云 WAF 拦截特征。"""
    if status_code == 429:
        return True, "HTTP_429"
    if status_code in (403, 503):
        low_headers = {k.strip().lower(): v.strip().lower() for k, v in headers.items()}
        for h_name in config.waf_header_names:
            if h_name.lower() in low_headers:
                return True, f"WAF_HEADER:{h_name.lower()}"
        low_body = body_text[:8192].lower()
        for marker in config.waf_body_markers:
            if marker.lower() in low_body:
                return True, f"WAF_BODY:{marker.lower()}"
    return False, None


def make_ledger_alert_handler(writer: Writer) -> AlertCallback:
    """构造将熔断告警写入账本 events 表的回调函数（零凭据）。"""

    def _handle(alert: CircuitAlert) -> None:
        if not alert.task_id:
            return
        payload = json.dumps(
            {
                "host": alert.host,
                "state": alert.state.value,
                "trip_count": alert.trip_count,
                "consecutive_failures": alert.consecutive_failures,
                "backoff_ms": alert.backoff_ms,
                "open_until_ms": alert.open_until_ms,
                "trigger_reason": alert.trigger_reason,
            },
            sort_keys=True,
            ensure_ascii=False,
        )

        def _cmd(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO events(task_id, ts, kind, ref_id, payload) VALUES (?,?,?,?,?)",
                (alert.task_id, alert.ts_ms, "GATEWAY_CIRCUIT_OPEN", alert.host, payload),
            )

        try:
            writer.run(_cmd)
        except Exception as exc:
            _log.warning(
                "failed to persist circuit alert for host=%s task=%s: %s",
                alert.host,
                alert.task_id,
                type(exc).__name__,
            )

    return _handle


@dataclass
class _HostState:
    tokens: float
    last_refill_ms: int
    circuit: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    trip_count: int = 0
    open_until_ms: int = 0
    half_open_probe_in_flight: bool = False


class HostRateLimiter:
    """按主机令牌桶 + 全局并发上限 + 指数退避熔断状态机。"""

    def __init__(
        self,
        config: RateLimitConfig | None = None,
        *,
        clock: Clock | None = None,
        on_alert: AlertCallback | None = None,
    ) -> None:
        self._cfg = config or RateLimitConfig()
        if self._cfg.default_rps <= 0:
            raise ValueError("default_rps must be > 0")
        if self._cfg.default_burst <= 0:
            raise ValueError("default_burst must be > 0")
        if self._cfg.max_global_concurrency <= 0:
            raise ValueError("max_global_concurrency must be > 0")
        if self._cfg.failure_threshold <= 0:
            raise ValueError("failure_threshold must be > 0")
        if self._cfg.max_tracked_hosts <= 0:
            raise ValueError("max_tracked_hosts must be > 0")
        self._clock: Clock = clock or SystemClock()
        self._on_alert = on_alert
        self._lock = threading.Lock()
        self._hosts: OrderedDict[str, _HostState] = OrderedDict()
        self._in_flight: int = 0
        self._host_rps: dict[str, float] = {
            k.strip().lower().rstrip("."): v for k, v in self._cfg.host_rps.items()
        }
        self._host_burst: dict[str, int] = {
            k.strip().lower().rstrip("."): v for k, v in self._cfg.host_burst.items()
        }

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    @property
    def tracked_host_count(self) -> int:
        with self._lock:
            return len(self._hosts)

    @staticmethod
    def _norm_host(host: str) -> str:
        return host.strip().lower().rstrip(".")

    def _rps_for(self, host: str) -> float:
        rps = self._host_rps.get(host, self._cfg.default_rps)
        if rps <= 0:
            raise ValueError(f"rps for {host!r} must be > 0")
        return rps

    def _burst_for(self, host: str) -> int:
        burst = self._host_burst.get(host, self._cfg.default_burst)
        if burst <= 0:
            raise ValueError(f"burst for {host!r} must be > 0")
        return burst

    def _get_or_init_unlocked(self, host: str, now_ms: int) -> _HostState:
        st = self._hosts.get(host)
        if st is not None:
            self._hosts.move_to_end(host)
            return st
        while len(self._hosts) >= self._cfg.max_tracked_hosts:
            evict_key = next(
                (k for k, v in self._hosts.items() if not v.half_open_probe_in_flight),
                None,
            )
            if evict_key is None:
                self._hosts.popitem(last=False)
            else:
                del self._hosts[evict_key]
        st = _HostState(tokens=float(self._burst_for(host)), last_refill_ms=now_ms)
        self._hosts[host] = st
        return st

    def _emit_alert(self, alert: CircuitAlert | None) -> None:
        if alert is None or self._on_alert is None:
            return
        try:
            self._on_alert(alert)
        except Exception as exc:
            _log.warning(
                "rate limiter alert callback failed for host=%s: %s",
                alert.host,
                type(exc).__name__,
            )

    def _refill_unlocked(self, host: str, st: _HostState, now_ms: int) -> None:
        if now_ms <= st.last_refill_ms:
            return
        elapsed_s = (now_ms - st.last_refill_ms) / 1000.0
        rps = self._rps_for(host)
        burst = float(self._burst_for(host))
        st.tokens = min(burst, st.tokens + elapsed_s * rps)
        st.last_refill_ms = now_ms

    def circuit_state(self, host: str) -> CircuitState:
        h = self._norm_host(host)
        with self._lock:
            st = self._hosts.get(h)
            if st is None:
                return CircuitState.CLOSED
            now_ms = self._clock.now_ms()
            if st.circuit is CircuitState.OPEN and now_ms >= st.open_until_ms:
                return CircuitState.HALF_OPEN
            return st.circuit

    def acquire(self, host: str) -> RateDecision:
        """申请一次发包许可（成功时增加全局并发计数，调用方必须配对调用 release）。"""
        h = self._norm_host(host)
        with self._lock:
            now_ms = self._clock.now_ms()
            st = self._get_or_init_unlocked(h, now_ms)

            # 1. 熔断状态检查
            if st.circuit is CircuitState.OPEN:
                if now_ms < st.open_until_ms:
                    return RateDecision(
                        allowed=False,
                        block_reason=PolicyBlock.CIRCUIT_OPEN,
                        retry_after_ms=st.open_until_ms - now_ms,
                        circuit_state=CircuitState.OPEN,
                    )
                # 冷却期结束，转入 HALF_OPEN 放行单个探针
                st.circuit = CircuitState.HALF_OPEN
                st.half_open_probe_in_flight = False

            if st.circuit is CircuitState.HALF_OPEN and st.half_open_probe_in_flight:
                return RateDecision(
                    allowed=False,
                    block_reason=PolicyBlock.CIRCUIT_OPEN,
                    retry_after_ms=max(1, self._cfg.base_backoff_ms),
                    circuit_state=CircuitState.HALF_OPEN,
                )

            # 2. 全局并发上限检查
            if self._in_flight >= self._cfg.max_global_concurrency:
                return RateDecision(
                    allowed=False,
                    block_reason=PolicyBlock.RATE_LIMITED,
                    retry_after_ms=100,
                    circuit_state=st.circuit,
                )

            # 3. 单主机令牌桶检查
            self._refill_unlocked(h, st, now_ms)
            if st.tokens < 1.0:
                rps = self._rps_for(h)
                wait_ms = max(1, int(((1.0 - st.tokens) / rps) * 1000.0 + 0.999))
                return RateDecision(
                    allowed=False,
                    block_reason=PolicyBlock.RATE_LIMITED,
                    retry_after_ms=wait_ms,
                    circuit_state=st.circuit,
                )

            st.tokens -= 1.0
            self._in_flight += 1
            if st.circuit is CircuitState.HALF_OPEN:
                st.half_open_probe_in_flight = True
            return RateDecision(allowed=True, circuit_state=st.circuit)

    def release(self, host: str) -> None:
        """释放并发槽位（与 acquire(allowed=True) 严格配对）。"""
        h = self._norm_host(host)
        with self._lock:
            if self._in_flight > 0:
                self._in_flight -= 1
            st = self._hosts.get(h)
            if st is not None and st.half_open_probe_in_flight:
                st.half_open_probe_in_flight = False

    def record_transport_failure(
        self,
        host: str,
        *,
        reason: str = "TRANSPORT_ERROR",
        task_id: str | None = None,
    ) -> CircuitAlert | None:
        """当 HALF_OPEN 探针遇到超时/断连时立即重开熔断，防止熔断器滞留半开被穿透。"""
        h = self._norm_host(host)
        alert: CircuitAlert | None = None
        with self._lock:
            now_ms = self._clock.now_ms()
            st = self._hosts.get(h)
            if st is None:
                return None
            st.half_open_probe_in_flight = False
            if st.circuit is CircuitState.HALF_OPEN:
                st.consecutive_failures += 1
                st.trip_count += 1
                backoff_ms = min(
                    self._cfg.base_backoff_ms * (2 ** (st.trip_count - 1)),
                    self._cfg.max_backoff_ms,
                )
                st.circuit = CircuitState.OPEN
                st.open_until_ms = now_ms + backoff_ms
                alert = CircuitAlert(
                    host=h,
                    task_id=task_id,
                    state=CircuitState.OPEN,
                    trip_count=st.trip_count,
                    consecutive_failures=st.consecutive_failures,
                    backoff_ms=backoff_ms,
                    open_until_ms=st.open_until_ms,
                    trigger_reason=reason,
                    ts_ms=now_ms,
                )
        self._emit_alert(alert)
        return alert

    def record_response(
        self,
        host: str,
        status_code: int,
        headers: Mapping[str, str],
        body_text: str,
        *,
        task_id: str | None = None,
    ) -> CircuitAlert | None:
        """根据上游响应更新熔断状态机；进入 OPEN 时产出 CircuitAlert 并回调告警。"""
        h = self._norm_host(host)
        is_hit, reason = detect_waf_or_throttle(status_code, headers, body_text, self._cfg)
        alert: CircuitAlert | None = None

        with self._lock:
            now_ms = self._clock.now_ms()
            st = self._get_or_init_unlocked(h, now_ms)
            st.half_open_probe_in_flight = False

            if not is_hit:
                st.consecutive_failures = 0
                if st.circuit is CircuitState.HALF_OPEN:
                    st.circuit = CircuitState.CLOSED
                    st.trip_count = 0
                    st.open_until_ms = 0
                return None

            st.consecutive_failures += 1
            should_open = (
                st.circuit is CircuitState.HALF_OPEN
                or st.consecutive_failures >= self._cfg.failure_threshold
            )
            if should_open:
                st.trip_count += 1
                backoff_ms = min(
                    self._cfg.base_backoff_ms * (2 ** (st.trip_count - 1)),
                    self._cfg.max_backoff_ms,
                )
                st.circuit = CircuitState.OPEN
                st.open_until_ms = now_ms + backoff_ms
                alert = CircuitAlert(
                    host=h,
                    task_id=task_id,
                    state=CircuitState.OPEN,
                    trip_count=st.trip_count,
                    consecutive_failures=st.consecutive_failures,
                    backoff_ms=backoff_ms,
                    open_until_ms=st.open_until_ms,
                    trigger_reason=reason or "THROTTLED",
                    ts_ms=now_ms,
                )

        self._emit_alert(alert)
        return alert
