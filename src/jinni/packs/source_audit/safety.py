"""SourceAuditPack 路径安全校验：严格防路径穿越（../）与符号链接逃逸（M2-14）。"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

from jinni.common.errors import JinniError

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_WIN_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
    }
)


def _is_reparse_or_link(path: Path) -> bool:
    """同时识别 POSIX/Windows 符号链接与 Windows NTFS 目录联接点（Junction）。"""
    if path.is_symlink():
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if bool(is_junc()):
                return True
        except OSError:
            return True
    return False


class SourceAuditError(JinniError, ValueError):
    """SourceAuditPack 静态源码校准异常基类。"""


class PathTraversalError(SourceAuditError):
    """检测到路径穿越（../、绝对路径或非法控制字符）。"""


class SymlinkEscapeError(SourceAuditError):
    """检测到符号链接逃逸出授权源码根目录。"""


def validate_source_root(root: Path | str) -> Path:
    """校验并规范化本地源码根目录。"""
    raw = Path(root)
    if not raw.exists():
        raise FileNotFoundError(f"source root does not exist: {root!r}")
    if not raw.is_dir():
        raise SourceAuditError(f"source root is not a directory: {root!r}")
    return raw.resolve(strict=True)


def _split_and_validate_rel_parts(rel_path: str | Path) -> tuple[str, ...]:
    raw_str = str(rel_path)
    if not raw_str or _CONTROL_CHAR_RE.search(raw_str):
        raise PathTraversalError(f"invalid relative source path: {rel_path!r}")

    # 拒绝任何 POSIX 或 Windows 绝对路径、盘符、UNC 路径
    posix_p = PurePosixPath(raw_str)
    win_p = PureWindowsPath(raw_str)
    if (
        posix_p.is_absolute()
        or win_p.is_absolute()
        or win_p.drive
        or raw_str.startswith(("/", "\\"))
    ):
        raise PathTraversalError(f"absolute path is forbidden: {rel_path!r}")

    normalized = raw_str.replace("\\", "/")
    parts = tuple(p for p in normalized.split("/") if p != "")
    if not parts:
        raise PathTraversalError(f"empty relative source path: {rel_path!r}")

    for part in parts:
        if part in (".", ".."):
            raise PathTraversalError(f"path traversal component {part!r} in {rel_path!r}")
        # 拒绝 Windows NTFS ADS（冒号）、尾随空格/点
        if ":" in part:
            raise PathTraversalError(f"colon/NTFS ADS forbidden in path segment: {part!r}")
        if part.endswith((" ", ".")):
            raise PathTraversalError(f"trailing space/dot forbidden in path segment: {part!r}")
        # 拒绝 Windows 保留设备名（不区分大小写，含带扩展名形式如 CON.py / NUL.txt）
        stem = part.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED_DEVICE_NAMES:
            raise PathTraversalError(f"Windows reserved device name forbidden: {part!r}")
    return parts


def is_within_root(root_resolved: Path, target: Path) -> bool:
    """判断解析后的目标路径是否严格位于授权根目录内。"""
    try:
        resolved = target.resolve(strict=False)
    except OSError:
        return False
    return resolved == root_resolved or resolved.is_relative_to(root_resolved)


def resolve_safe_path(root: Path | str, rel_path: str | Path) -> Path:
    """将相对路径安全解析到 root 下，拦截一切 ../ 穿越与符号链接逃逸。"""
    root_resolved = validate_source_root(root)
    parts = _split_and_validate_rel_parts(rel_path)

    current = root_resolved
    for part in parts:
        current = current / part
        if _is_reparse_or_link(current):
            link_target = current.resolve(strict=False)
            if not link_target.is_relative_to(root_resolved):
                raise SymlinkEscapeError(
                    f"symlink/junction escape detected at {current.name!r}: "
                    f"target {link_target} is outside root {root_resolved}"
                )
            # 即使指向 root 内，也需继续检查其真实解析路径，防止链式逃逸
            if not is_within_root(root_resolved, current):
                raise SymlinkEscapeError(
                    f"symlink/junction escape detected for {rel_path!r}"
                )

    resolved_final = current.resolve(strict=True)
    if not resolved_final.is_relative_to(root_resolved):
        raise SymlinkEscapeError(
            f"resolved path {resolved_final} escapes root {root_resolved}"
        )
    if resolved_final.is_dir():
        raise SourceAuditError(f"target path is a directory, expected file: {rel_path!r}")
    return resolved_final


def stat_safe_regular_file(
    target: Path,
    *,
    max_file_bytes: int,
    rel_path: str | Path = "",
) -> int:
    """读取前前置 stat(follow_symlinks=False) 校验常规文件类型与大小上限，防止大文件 OOM。"""
    st = os.stat(target, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise SourceAuditError(
            f"target is not a regular file: {rel_path or target.name}"
        )
    if st.st_size > max_file_bytes:
        raise SourceAuditError(
            f"file exceeds max_file_bytes ({max_file_bytes}): {rel_path or target.name}"
        )
    return int(st.st_size)


def is_safe_walk_entry(
    root_resolved: Path,
    entry: Path,
    *,
    is_dir: bool = False,
) -> bool:
    """目录遍历时的安全过滤：默认拒绝进入符号链接/NTFS Junction 目录，并拒绝逃逸路径。"""
    if _is_reparse_or_link(entry):
        if is_dir or entry.is_dir():
            # 目录符号链接与 NTFS Junction 一律拒绝递归进入（防内部环路死循环）
            return False
        if not is_within_root(root_resolved, entry):
            return False
        # 悬空符号链接也跳过
        try:
            st = os.stat(entry)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
    return is_within_root(root_resolved, entry)
