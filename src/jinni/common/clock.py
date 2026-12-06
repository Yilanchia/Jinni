"""可注入时钟：所有时间戳（unix ms）经此获取，保证测试可复现。"""

from __future__ import annotations

import time
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    def now_ms(self) -> int: ...


class SystemClock:
    """真实系统时钟。"""

    def now_ms(self) -> int:
        return time.time_ns() // 1_000_000


class FixedClock:
    """固定/手动推进的时钟，供测试使用。"""

    def __init__(self, start_ms: int = 1_700_000_000_000) -> None:
        if start_ms < 0:
            raise ValueError("start_ms must be >= 0")
        self._now = start_ms

    def now_ms(self) -> int:
        return self._now

    def advance(self, delta_ms: int) -> int:
        if delta_ms < 0:
            raise ValueError("clock cannot go backwards")
        self._now += delta_ms
        return self._now
