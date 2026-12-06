"""EKG 导入规格纯数据契约（§3.6b）。

下沉至冻结契约层，使 packs/ 无需导入 graph.ekg（避免传递依赖 ledger/）。
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import Trust

NodeType = Literal["ScopeAsset", "Endpoint", "Parameter", "Principal", "Artifact"]
EdgeRel = Literal[
    "HAS_PARAM",
    "OBSERVED_AS",
    "DEFINED_IN",
    "OWNS",
    "BELONGS_TO",
    "SAME_RESOURCE",
]


class EkgNodeSpec(ContractModel):
    type: NodeType
    canonical_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    trust: Trust = Trust.UNTRUSTED_EXTERNAL


class EkgEdgeSpec(ContractModel):
    src_type: NodeType
    src_key: str
    dst_type: NodeType
    dst_key: str
    rel: EdgeRel
    attrs: dict[str, Any] = Field(default_factory=dict)


class EkgIngestBatch(ContractModel):
    nodes: tuple[EkgNodeSpec, ...] = ()
    edges: tuple[EkgEdgeSpec, ...] = ()
