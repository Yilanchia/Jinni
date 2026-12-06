"""内容寻址存储（CAS）。

写序列固定：tmp 文件写入 → flush → fsync(fd) → os.replace → fsync(父目录)。
Windows 无法对目录 fsync 时降级并记录一次日志。
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path

from jinni.common.logging import get_logger
from jinni.ledger.errors import CasCorrupt, CasNotFound, CasTooLarge

DEFAULT_MAX_SIZE = 64 * 1024 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_log = get_logger("ledger.cas")
_dir_fsync_warned = False
_warn_lock = threading.Lock()


def _check_sha(sha: str) -> str:
    if not _SHA_RE.match(sha):
        raise ValueError(f"invalid sha256: {sha!r}")
    return sha


def fsync_dir(path: Path) -> bool:
    """对目录 fsync；平台不支持时降级（返回 False 并记录一次日志）。"""
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError as exc:
        _warn_dir_fsync(exc)
        return False
    try:
        os.fsync(fd)
        return True
    except OSError as exc:
        _warn_dir_fsync(exc)
        return False
    finally:
        os.close(fd)


def _warn_dir_fsync(exc: OSError) -> None:
    global _dir_fsync_warned
    with _warn_lock:
        if _dir_fsync_warned:
            return
        _dir_fsync_warned = True
    _log.warning("directory fsync unsupported, degrading to no-op: %s", exc)


class Cas:
    def __init__(self, root: Path | str, *, max_size: int = DEFAULT_MAX_SIZE) -> None:
        self.root = Path(root)
        self.max_size = max_size
        self._objects = self.root / "objects"
        self._tmp = self.root / "tmp"
        self._objects.mkdir(parents=True, exist_ok=True)
        self._tmp.mkdir(parents=True, exist_ok=True)

    # ---- 路径 ----
    def path_for(self, sha: str) -> Path:
        _check_sha(sha)
        return self._objects / sha[:2] / sha

    def exists(self, sha: str) -> bool:
        return self.path_for(sha).is_file()

    # ---- 写 ----
    def put(self, data: bytes) -> str:
        if len(data) > self.max_size:
            raise CasTooLarge(f"{len(data)} bytes exceeds limit {self.max_size}")
        sha = hashlib.sha256(data).hexdigest()
        final = self.path_for(sha)
        try:
            if final.stat().st_size == len(data):
                # 校验已有文件哈希；若磁盘损坏则走覆盖自愈流程
                if hashlib.sha256(final.read_bytes()).hexdigest() == sha:
                    return sha
                _log.warning("corrupt CAS object detected on put, self-healing: %s", sha)
        except OSError:
            pass
        final.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._tmp / f"{sha}.{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            self._replace(tmp, final, sha)
            fsync_dir(final.parent)
        except Exception:
            self._unlink_quiet(tmp)  # 进程被杀时才会残留 tmp
            raise
        return sha

    @staticmethod
    def _unlink_quiet(path: Path, *, retries: int = 5) -> bool:
        for attempt in range(retries):
            try:
                path.unlink()
                return True
            except FileNotFoundError:
                return False
            except PermissionError:
                if attempt + 1 < retries:
                    time.sleep(0.01 * (2**attempt))
                else:
                    _log.warning("unable to unlink locked file after %d retries: %s", retries, path)
                    return False
        return False

    @staticmethod
    def _replace(tmp: Path, final: Path, sha: str, *, retries: int = 5) -> None:
        last_exc: PermissionError | None = None
        for attempt in range(retries):
            try:
                os.replace(tmp, final)
                return
            except PermissionError as exc:
                last_exc = exc
                # Windows：并发写同内容或杀毒扫描短暂锁文件时退避重试
                try:
                    if final.is_file() and hashlib.sha256(final.read_bytes()).hexdigest() == sha:
                        Cas._unlink_quiet(tmp)
                        return
                except OSError:
                    pass
                if attempt + 1 < retries:
                    time.sleep(0.01 * (2**attempt))
        assert last_exc is not None
        raise last_exc

    # ---- 读 / 校验 ----
    def get(self, sha: str) -> bytes:
        path = self.path_for(sha)
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            raise CasNotFound(sha) from None
        if hashlib.sha256(data).hexdigest() != sha:
            raise CasCorrupt(sha)
        return data

    def verify(self, sha: str) -> bool:
        try:
            self.get(sha)
        except (CasNotFound, CasCorrupt):
            return False
        return True

    # ---- 枚举 / 回收 ----
    def list_blobs(self) -> Iterator[str]:
        for sub in sorted(self._objects.iterdir()):
            if sub.is_dir():
                for f in sorted(sub.iterdir()):
                    if f.is_file() and _SHA_RE.match(f.name):
                        yield f.name

    def list_orphans(
        self,
        referenced: Iterable[str],
        *,
        min_age_s: float = 0.0,
        now_s: float | None = None,
    ) -> list[str]:
        """未被引用且存在时间 ≥ min_age_s 的 blob（仅报告，不删除）。"""
        ref = set(referenced)
        now = time.time() if now_s is None else now_s
        out = []
        for sha in self.list_blobs():
            if sha in ref:
                continue
            if now - self.path_for(sha).stat().st_mtime >= min_age_s:
                out.append(sha)
        return out

    def remove(self, sha: str) -> bool:
        return self._unlink_quiet(self.path_for(sha))

    def list_tmp(self) -> list[Path]:
        return sorted(p for p in self._tmp.iterdir() if p.is_file())

    def cleanup_tmp(self, *, min_age_s: float = 0.0, now_s: float | None = None) -> int:
        now = time.time() if now_s is None else now_s
        n = 0
        for p in self.list_tmp():
            try:
                mtime = p.stat().st_mtime
            except OSError:
                continue
            if now - mtime >= min_age_s and self._unlink_quiet(p):
                n += 1
        return n
