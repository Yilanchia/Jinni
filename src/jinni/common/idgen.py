"""可注入 ID 生成器。"""

from __future__ import annotations

import random
from typing import Protocol, runtime_checkable

from jinni.common.clock import Clock
from jinni.contracts.ids import encode_ulid, make_id


@runtime_checkable
class IdGen(Protocol):
    def new_id(self, prefix: str) -> str: ...


class UlidIdGen:
    """ULID 风格生成器：同毫秒内单调递增。随机源可注入。"""

    def __init__(self, clock: Clock, rng: random.Random | None = None) -> None:
        self._clock = clock
        self._rng = rng if rng is not None else random.SystemRandom()
        self._last_ts = -1
        self._last_rand = 0

    def new_id(self, prefix: str) -> str:
        ts = self._clock.now_ms()
        if ts <= self._last_ts:
            ts = self._last_ts
            rand = self._last_rand + 1
            if rand >= 1 << 80:
                ts += 1
                rand = self._rng.getrandbits(80)
        else:
            rand = self._rng.getrandbits(80)
        self._last_ts, self._last_rand = ts, rand
        return make_id(prefix, encode_ulid(ts, rand))


class SeqIdGen:
    """确定性序列生成器（测试用）：每次调用计数 +1，产出合法 ULID 形态的 ID。"""

    def __init__(self, start: int = 1) -> None:
        self._n = start - 1

    def new_id(self, prefix: str) -> str:
        self._n += 1
        return make_id(prefix, encode_ulid(0, self._n))
