"""DomainPack ABI Protocol（§1.2 / §3.7）。"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from jinni.contracts.ekg import EkgIngestBatch
from jinni.contracts.verification import Verdict, VerificationContract


@runtime_checkable
class DomainPack(Protocol):
    """领域能力包统一 ABI（M1 WebApiSrcPack、M2 SourceAuditPack 共用）。"""

    name: str

    def ingest_artifact(self, source: Any) -> EkgIngestBatch: ...

    def verify(self, contract: VerificationContract, **kwargs: Any) -> Verdict: ...
