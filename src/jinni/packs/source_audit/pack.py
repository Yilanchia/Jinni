"""SourceAuditPack 静态源码校准包（M2-14）。

遵循 DomainPack ABI，接入本地源码目录生成：
- L0 文件/符号索引
- L1 结构摘要
- L2 精确行号切片（1-based 闭区间）

安全铁律：
1. 强制 trust=TRUSTED_LOCAL；
2. 严格防路径穿越（../）与符号链接逃逸；
3. 严禁 import jinni.ledger；
4. 仅作静态校准，verify() 永不越权返回 CONFIRMED。
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any

from jinni.common.errors import SpanOutOfRange
from jinni.contracts.artifact import MAX_SPAN_BYTES, MAX_SPAN_LINES
from jinni.contracts.ekg import EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec
from jinni.contracts.enums import FindingStatus, ReasonCode, Trust
from jinni.contracts.verification import Verdict, VerificationContract
from jinni.packs.source_audit.models import (
    SourceFileEntry,
    SourceL0Index,
    SourceL1Summary,
    SourceL2Slice,
    SourceSymbol,
)
from jinni.packs.source_audit.safety import (
    SourceAuditError,
    is_safe_walk_entry,
    resolve_safe_path,
    stat_safe_regular_file,
    validate_source_root,
)

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
)

_EXT_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".sql": "sql",
}

_GENERIC_FN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|func|def)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_GENERIC_CLASS_RE = re.compile(
    r"^\s*(?:export\s+)?(?:class|struct|interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_ROUTE_RE = re.compile(
    r"""(?:@(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)|"""
    r"""(?:app|router)\.(?:get|post|put|patch|delete))\(\s*["']([^"']+)["']"""
)


def _detect_language(path: Path) -> str:
    return _EXT_LANG.get(path.suffix.lower(), "text")


def _extract_python_ast_info(
    text: str,
) -> tuple[tuple[SourceSymbol, ...], tuple[str, ...], tuple[str, ...]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return (), (), ()

    symbols: list[SourceSymbol] = []
    imports: list[str] = []
    routes: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
            args = [a.arg for a in node.args.args]
            symbols.append(
                SourceSymbol(
                    name=node.name,
                    kind=kind,
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    signature=f"({', '.join(args)})",
                )
            )
            for dec in node.decorator_list:
                dec_src = ast.unparse(dec)
                m = _ROUTE_RE.search(f"@{dec_src}")
                if m:
                    routes.append(f"{m.group(1)} -> {node.name}")
        elif isinstance(node, ast.ClassDef):
            symbols.append(
                SourceSymbol(
                    name=node.name,
                    kind="class",
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                )
            )
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = [a.arg for a in sub.args.args]
                    symbols.append(
                        SourceSymbol(
                            name=f"{node.name}.{sub.name}",
                            kind="method",
                            start_line=sub.lineno,
                            end_line=sub.end_lineno or sub.lineno,
                            signature=f"({', '.join(args)})",
                        )
                    )
    return tuple(symbols), tuple(sorted(set(imports))), tuple(routes)


def _extract_generic_info(
    text: str,
) -> tuple[tuple[SourceSymbol, ...], tuple[str, ...]]:
    symbols: list[SourceSymbol] = []
    routes: list[str] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if m := _GENERIC_CLASS_RE.match(line):
            symbols.append(
                SourceSymbol(name=m.group(1), kind="class", start_line=idx, end_line=idx)
            )
        elif m := _GENERIC_FN_RE.match(line):
            symbols.append(
                SourceSymbol(name=m.group(1), kind="function", start_line=idx, end_line=idx)
            )
        if rm := _ROUTE_RE.search(line):
            routes.append(rm.group(1))
    return tuple(symbols), tuple(routes)


class SourceAuditPack:
    """M2-14 静态源码校准包（实现 DomainPack ABI）。"""

    name: str = "source_audit"

    def __init__(
        self,
        source_root: Path | str | None = None,
        *,
        max_file_bytes: int = 1_048_576,
        ignore_dirs: frozenset[str] = DEFAULT_IGNORE_DIRS,
    ) -> None:
        self._source_root = Path(source_root) if source_root is not None else None
        self.max_file_bytes = max_file_bytes
        self.ignore_dirs = ignore_dirs

    def _require_root(self, source_root: Path | str | None) -> Path:
        raw = source_root if source_root is not None else self._source_root
        if raw is None:
            raise SourceAuditError("source_root is required")
        return validate_source_root(raw)

    def build_l0(self, source_root: Path | str | None = None) -> SourceL0Index:
        """扫描本地源码目录，生成 L0 文件与符号索引（强制 TRUSTED_LOCAL）。"""
        root_resolved = self._require_root(source_root)
        entries: list[SourceFileEntry] = []
        total_symbols = 0
        visited_dirs: set[Path] = {root_resolved}

        for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
            cur_dir = Path(dirpath)
            # 原地过滤忽略目录、符号链接/NTFS Junction 与已访问目录（双重防环）
            safe_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in self.ignore_dirs:
                    continue
                sub = cur_dir / d
                if not is_safe_walk_entry(root_resolved, sub, is_dir=True):
                    continue
                try:
                    sub_resolved = sub.resolve(strict=True)
                except OSError:
                    continue
                if sub_resolved in visited_dirs:
                    continue
                visited_dirs.add(sub_resolved)
                safe_dirs.append(d)
            dirnames[:] = safe_dirs

            for fname in sorted(filenames):
                fpath = cur_dir / fname
                if not is_safe_walk_entry(root_resolved, fpath, is_dir=False):
                    continue
                # 前置 stat 校验常规文件与 st_size 上限，防止大文件 OOM
                try:
                    st = os.stat(fpath, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > self.max_file_bytes:
                    continue
                try:
                    raw = fpath.read_bytes()
                except OSError:
                    continue
                if len(raw) > self.max_file_bytes:
                    continue
                # 跳过包含 NUL 字节的二进制文件
                if b"\x00" in raw:
                    continue

                rel_posix = fpath.resolve(strict=True).relative_to(root_resolved).as_posix()
                lang = _detect_language(fpath)
                text = raw.decode("utf-8", errors="replace")
                total_lines = len(text.splitlines())

                if lang == "python":
                    symbols, _, _ = _extract_python_ast_info(text)
                else:
                    symbols, _ = _extract_generic_info(text)

                total_symbols += len(symbols)
                entries.append(
                    SourceFileEntry(
                        rel_path=rel_posix,
                        language=lang,
                        size_bytes=len(raw),
                        total_lines=total_lines,
                        sha256=hashlib.sha256(raw).hexdigest(),
                        trust=Trust.TRUSTED_LOCAL,
                        symbols=symbols,
                    )
                )

        entries.sort(key=lambda e: e.rel_path)
        return SourceL0Index(
            root_name=root_resolved.name or "source_root",
            trust=Trust.TRUSTED_LOCAL,
            total_files=len(entries),
            total_symbols=total_symbols,
            files=tuple(entries),
        )

    def slice_l1(
        self,
        rel_path: str | Path,
        *,
        source_root: Path | str | None = None,
    ) -> SourceL1Summary:
        """生成指定源码文件的 L1 结构摘要（强制安全路径解析与 TRUSTED_LOCAL）。"""
        root_resolved = self._require_root(source_root)
        target = resolve_safe_path(root_resolved, rel_path)
        stat_safe_regular_file(target, max_file_bytes=self.max_file_bytes, rel_path=rel_path)
        raw = target.read_bytes()
        if len(raw) > self.max_file_bytes:
            raise SourceAuditError(
                f"file exceeds max_file_bytes ({self.max_file_bytes}): {rel_path}"
            )
        text = raw.decode("utf-8", errors="replace")
        lang = _detect_language(target)
        total_lines = len(text.splitlines())

        if lang == "python":
            symbols, imports, routes = _extract_python_ast_info(text)
        else:
            symbols, routes = _extract_generic_info(text)
            imports = ()

        rel_posix = target.relative_to(root_resolved).as_posix()
        return SourceL1Summary(
            rel_path=rel_posix,
            trust=Trust.TRUSTED_LOCAL,
            language=lang,
            total_lines=total_lines,
            imports=imports,
            symbols=symbols,
            routes=routes,
        )

    def read_l2(
        self,
        rel_path: str | Path,
        start_line: int,
        end_line: int,
        *,
        source_root: Path | str | None = None,
    ) -> SourceL2Slice:
        """读取指定源码文件的 L2 精确行号切片（1-based 闭区间）。"""
        if start_line < 1:
            raise SpanOutOfRange(f"start_line must be >= 1, got {start_line}")
        if end_line < start_line:
            raise SpanOutOfRange(f"end_line ({end_line}) must be >= start_line ({start_line})")
        if end_line - start_line > MAX_SPAN_LINES:
            raise SpanOutOfRange(
                f"line span {end_line - start_line} exceeds MAX_SPAN_LINES ({MAX_SPAN_LINES})"
            )

        root_resolved = self._require_root(source_root)
        target = resolve_safe_path(root_resolved, rel_path)
        stat_safe_regular_file(target, max_file_bytes=self.max_file_bytes, rel_path=rel_path)
        raw = target.read_bytes()
        if len(raw) > self.max_file_bytes:
            raise SourceAuditError(
                f"file exceeds max_file_bytes ({self.max_file_bytes}): {rel_path}"
            )
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)
        rel_posix = target.relative_to(root_resolved).as_posix()

        if total_lines == 0:
            if start_line == 1 and end_line == 1:
                return SourceL2Slice(
                    rel_path=rel_posix,
                    trust=Trust.TRUSTED_LOCAL,
                    start_line=1,
                    end_line=1,
                    total_lines=0,
                    text="",
                    has_more=False,
                )
            raise SpanOutOfRange(f"line span [{start_line}, {end_line}] out of range (total=0)")

        if start_line > total_lines or end_line > total_lines:
            raise SpanOutOfRange(
                f"line span [{start_line}, {end_line}] out of range (total={total_lines})"
            )

        selected = "".join(lines[start_line - 1 : end_line])
        selected_bytes = len(selected.encode("utf-8"))
        if selected_bytes > MAX_SPAN_BYTES:
            raise SpanOutOfRange(
                f"line span byte size {selected_bytes} exceeds MAX_SPAN_BYTES ({MAX_SPAN_BYTES})"
            )

        return SourceL2Slice(
            rel_path=rel_posix,
            trust=Trust.TRUSTED_LOCAL,
            start_line=start_line,
            end_line=end_line,
            total_lines=total_lines,
            text=selected,
            has_more=end_line < total_lines,
        )

    def ingest_artifact(self, source: Any) -> EkgIngestBatch:
        """DomainPack ABI：将本地源码目录索引为 TRUSTED_LOCAL 的 EKG 节点与边。"""
        l0 = self.build_l0(source)
        root_key = f"source_root:{l0.root_name}"
        nodes: list[EkgNodeSpec] = [
            EkgNodeSpec(
                type="ScopeAsset",
                canonical_key=root_key,
                attrs={
                    "root_name": l0.root_name,
                    "total_files": l0.total_files,
                    "total_symbols": l0.total_symbols,
                },
                trust=Trust.TRUSTED_LOCAL,
            )
        ]
        edges: list[EkgEdgeSpec] = []
        for entry in l0.files:
            art_key = f"source:{entry.rel_path}"
            nodes.append(
                EkgNodeSpec(
                    type="Artifact",
                    canonical_key=art_key,
                    attrs={
                        "rel_path": entry.rel_path,
                        "language": entry.language,
                        "size_bytes": entry.size_bytes,
                        "total_lines": entry.total_lines,
                        "sha256": entry.sha256,
                        "symbol_names": [s.name for s in entry.symbols],
                    },
                    trust=Trust.TRUSTED_LOCAL,
                )
            )
            edges.append(
                EkgEdgeSpec(
                    src_type="Artifact",
                    src_key=art_key,
                    dst_type="ScopeAsset",
                    dst_key=root_key,
                    rel="BELONGS_TO",
                )
            )
        return EkgIngestBatch(nodes=tuple(nodes), edges=tuple(edges))

    def verify(self, contract: VerificationContract, **kwargs: Any) -> Verdict:
        """DomainPack ABI：静态源码包仅提供校准参考，保守返回 INDETERMINATE。"""
        return Verdict(
            status=FindingStatus.INDETERMINATE,
            reason_codes=(ReasonCode.MISSING_REPLAY,),
            questions_for_human=(
                f"SourceAuditPack 仅提供静态源码校准（{contract.binding.endpoint_key}），"
                "不可替代动态四点差分回放。",
            ),
            metrics={"source_audit_static_only": 1.0},
        )
