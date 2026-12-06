"""故障注入点（仅测试用）。

仅当环境变量 `JINNI_FAULT=<name>:<action>[@<n>]`（可逗号分隔多个）存在时生效：
- action=kill  → os._exit(137)（模拟强杀，不执行任何清理）
- action=raise → 抛出 FaultInjected
- @n 表示第 n 次命中才触发（默认 1）。
"""

from __future__ import annotations

import os
import threading

from jinni.ledger.errors import FaultInjected

ENV_VAR = "JINNI_FAULT"

FAULT_POINTS: tuple[str, ...] = (
    "after_intent_begin",
    "after_mark_sent",
    "after_cas_fsync_before_commit",
    "inside_commit_txn_before_commit",
    "after_commit",
    "during_import_batch",
)

_hits: dict[str, int] = {}
_lock = threading.Lock()


def reset_hits() -> None:
    with _lock:
        _hits.clear()


def _parse(spec: str) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        name, _, rest = part.partition(":")
        action, _, nth = rest.partition("@")
        if name not in FAULT_POINTS or action not in ("kill", "raise"):
            raise ValueError(f"invalid {ENV_VAR} entry: {part!r}")
        out[name] = (action, int(nth) if nth else 1)
    return out


def fault_point(name: str) -> None:
    if name not in FAULT_POINTS:
        raise ValueError(f"unknown fault point: {name!r}")
    spec = os.environ.get(ENV_VAR)
    if not spec:
        return
    entry = _parse(spec).get(name)
    if entry is None:
        return
    action, nth = entry
    with _lock:
        _hits[name] = _hits.get(name, 0) + 1
        hit = _hits[name]
    if hit != nth:
        return
    if action == "kill":
        os._exit(137)
    raise FaultInjected(name)
