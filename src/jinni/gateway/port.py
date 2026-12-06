"""EgressPort Protocol（§3.5 / §3.7）。"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest


@runtime_checkable
class EgressPort(Protocol):
    def execute(self, req: ExecuteRequest) -> ExecuteReceipt: ...
