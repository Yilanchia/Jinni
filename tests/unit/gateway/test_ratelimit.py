"""M2-06 单元测试：时钟注入限流令牌桶、全局并发上限、指数退避熔断状态机与账本告警。"""

from __future__ import annotations

import json

from tests.conftest import TmpLedger

from jinni.common.clock import FixedClock
from jinni.contracts.enums import PolicyBlock
from jinni.gateway.ratelimit import (
    CircuitAlert,
    CircuitState,
    HostRateLimiter,
    RateLimitConfig,
    make_ledger_alert_handler,
)


def test_token_bucket_rate_with_injected_clock() -> None:
    clock = FixedClock(1_700_000_000_000)
    limiter = HostRateLimiter(
        RateLimitConfig(default_rps=2.0, default_burst=2, max_global_concurrency=10),
        clock=clock,
    )

    # burst=2：前两次立即放行，第三次立即被限流
    d1 = limiter.acquire("api.x.com")
    assert d1.allowed is True
    limiter.release("api.x.com")

    d2 = limiter.acquire("api.x.com")
    assert d2.allowed is True
    limiter.release("api.x.com")

    d3 = limiter.acquire("api.x.com")
    assert d3.allowed is False
    assert d3.block_reason is PolicyBlock.RATE_LIMITED
    assert d3.retry_after_ms >= 400

    # 不同主机令牌桶相互独立
    other = limiter.acquire("other.x.com")
    assert other.allowed is True
    limiter.release("other.x.com")

    # 推进 250ms（0.5 令牌）仍不足 1 令牌
    clock.advance(250)
    assert limiter.acquire("api.x.com").allowed is False

    # 再推进 250ms（累计 500ms = 1.0 令牌）放行 1 次
    clock.advance(250)
    d4 = limiter.acquire("api.x.com")
    assert d4.allowed is True
    limiter.release("api.x.com")
    assert limiter.in_flight == 0


def test_global_concurrency_limit() -> None:
    clock = FixedClock(1_700_000_000_000)
    limiter = HostRateLimiter(
        RateLimitConfig(default_rps=10.0, default_burst=10, max_global_concurrency=2),
        clock=clock,
    )

    assert limiter.acquire("a.x.com").allowed is True
    assert limiter.acquire("b.x.com").allowed is True
    assert limiter.in_flight == 2

    blocked = limiter.acquire("c.x.com")
    assert blocked.allowed is False
    assert blocked.block_reason is PolicyBlock.RATE_LIMITED

    limiter.release("a.x.com")
    assert limiter.in_flight == 1
    assert limiter.acquire("c.x.com").allowed is True
    limiter.release("b.x.com")
    limiter.release("c.x.com")
    assert limiter.in_flight == 0


def test_circuit_breaker_state_machine_exponential_backoff_and_ledger_alert(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    clock = tmp_ledger.clock
    alerts: list[CircuitAlert] = []
    ledger_handler = make_ledger_alert_handler(tmp_ledger.writer)

    def on_alert(alert: CircuitAlert) -> None:
        alerts.append(alert)
        ledger_handler(alert)

    limiter = HostRateLimiter(
        RateLimitConfig(
            default_rps=10.0,
            default_burst=10,
            failure_threshold=3,
            base_backoff_ms=5_000,
            max_backoff_ms=60_000,
        ),
        clock=clock,
        on_alert=on_alert,
    )

    host = "waf.x.com"
    assert limiter.circuit_state(host) is CircuitState.CLOSED

    # 连续 2 次 429 + 1 次 Cloudflare WAF 403 → 第 3 次触发 OPEN（退避 5000ms）
    assert limiter.record_response(host, 429, {}, "Too Many Requests", task_id=task_id) is None
    assert limiter.record_response(host, 429, {}, "Too Many Requests", task_id=task_id) is None
    first_alert = limiter.record_response(
        host,
        403,
        {"cf-mitigated": "challenge"},
        "Attention Required! | Cloudflare",
        task_id=task_id,
    )
    assert first_alert is not None
    assert first_alert.state is CircuitState.OPEN
    assert first_alert.backoff_ms == 5_000
    assert limiter.circuit_state(host) is CircuitState.OPEN

    # 冷却期内拒绝请求
    dec = limiter.acquire(host)
    assert dec.allowed is False
    assert dec.block_reason is PolicyBlock.CIRCUIT_OPEN

    # 推进 5000ms → 进入 HALF_OPEN，仅放行 1 个探针
    clock.advance(5_000)
    assert limiter.circuit_state(host) is CircuitState.HALF_OPEN
    probe1 = limiter.acquire(host)
    assert probe1.allowed is True
    assert probe1.circuit_state is CircuitState.HALF_OPEN

    # 探针在飞时，第二个并发请求被拒
    probe2 = limiter.acquire(host)
    assert probe2.allowed is False
    assert probe2.block_reason is PolicyBlock.CIRCUIT_OPEN

    # 探针再次遇到 429 → 重新 OPEN，退避时间指数翻倍为 10000ms
    limiter.release(host)
    second_alert = limiter.record_response(host, 429, {}, "rate limited", task_id=task_id)
    assert second_alert is not None
    assert second_alert.trip_count == 2
    assert second_alert.backoff_ms == 10_000
    assert limiter.circuit_state(host) is CircuitState.OPEN

    # 冷却 10000ms 后探针收到 200 → 恢复 CLOSED
    clock.advance(10_000)
    probe3 = limiter.acquire(host)
    assert probe3.allowed is True
    limiter.release(host)
    assert limiter.record_response(host, 200, {}, '{"ok":true}', task_id=task_id) is None
    assert limiter.circuit_state(host) is CircuitState.CLOSED

    # 验证告警事件已写入账本 events 表
    rows = tmp_ledger.query(
        "SELECT kind, ref_id, payload FROM events WHERE task_id=? ORDER BY event_id",
        (task_id,),
    )
    assert len(rows) == 2
    assert rows[0][0] == "GATEWAY_CIRCUIT_OPEN"
    assert rows[0][1] == host
    p0 = json.loads(str(rows[0][2]))
    p1 = json.loads(str(rows[1][2]))
    assert p0["backoff_ms"] == 5_000
    assert p1["backoff_ms"] == 10_000
