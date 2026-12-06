"""SourceAuditPack 数据模型（M2-14，全部强制 trust=TRUSTED_LOCAL）。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import Trust


class SourceSymbol(ContractModel):
    """L0/L1 源码符号条目。"""

    name: str = Field(min_length=1)
    kind: Literal["function", "async_function", "class", "method", "route"]
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    signature: str = ""


class SourceFileEntry(ContractModel):
    """L0 索引中的单个源码文件条目。"""

    rel_path: str = Field(min_length=1)
    language: str = Field(min_length=1)
    size_bytes: int = Field(ge=0)
    total_lines: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    trust: Literal[Trust.TRUSTED_LOCAL] = Trust.TRUSTED_LOCAL
    symbols: tuple[SourceSymbol, ...] = ()


class SourceL0Index(ContractModel):
    """L0 本地源码目录文件与符号索引。"""

    root_name: str = Field(min_length=1)
    trust: Literal[Trust.TRUSTED_LOCAL] = Trust.TRUSTED_LOCAL
    total_files: int = Field(ge=0)
    total_symbols: int = Field(ge=0)
    files: tuple[SourceFileEntry, ...] = ()


class SourceL1Summary(ContractModel):
    """L1 单文件结构摘要（导入、符号、路由注解）。"""

    rel_path: str = Field(min_length=1)
    trust: Literal[Trust.TRUSTED_LOCAL] = Trust.TRUSTED_LOCAL
    language: str = Field(min_length=1)
    total_lines: int = Field(ge=0)
    imports: tuple[str, ...] = ()
    symbols: tuple[SourceSymbol, ...] = ()
    routes: tuple[str, ...] = ()


class SourceL2Slice(ContractModel):
    """L2 精确行号切片结果（1-based 闭区间）。"""

    rel_path: str = Field(min_length=1)
    trust: Literal[Trust.TRUSTED_LOCAL] = Trust.TRUSTED_LOCAL
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    total_lines: int = Field(ge=0)
    text: str
    has_more: bool = False
