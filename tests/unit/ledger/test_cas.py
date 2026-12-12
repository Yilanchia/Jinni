"""M1-03：CAS。"""

from __future__ import annotations

import hashlib
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from jinni.ledger import cas as cas_mod
from jinni.ledger.cas import Cas
from jinni.ledger.errors import CasCorrupt, CasNotFound, CasTooLarge


class _Crash(BaseException):
    """模拟进程中途死亡（不会被 `except Exception` 捕获清理）。"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_put_get_roundtrip_and_idempotent(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    s1 = c.put(b"hello")
    s2 = c.put(b"hello")
    assert s1 == s2 == sha(b"hello")
    assert c.get(s1) == b"hello"
    assert c.exists(s1) and c.verify(s1)
    assert list(c.list_blobs()) == [s1]
    assert c.list_tmp() == []


def test_empty_blob(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    s = c.put(b"")
    assert c.get(s) == b""


def test_tampered_file_fails_verify(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    s = c.put(b"original")
    c.path_for(s).write_bytes(b"tampered")
    assert c.verify(s) is False
    with pytest.raises(CasCorrupt):
        c.get(s)


def test_missing_blob(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    with pytest.raises(CasNotFound):
        c.get("0" * 64)
    assert c.verify("0" * 64) is False
    with pytest.raises(ValueError):
        c.get("nothex")


def test_crash_mid_write_leaves_only_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = Cas(tmp_path)

    def boom(*a: object, **k: object) -> None:
        raise _Crash

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(_Crash):
        c.put(b"data")
    monkeypatch.undo()
    assert not c.exists(sha(b"data"))  # 正式路径无文件
    assert list(c.list_blobs()) == []
    assert len(c.list_tmp()) == 1  # 仅残留 tmp
    assert c.cleanup_tmp() == 1
    assert c.list_tmp() == []
    assert c.put(b"data") == sha(b"data")  # 恢复后可正常写


def test_exception_cleans_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = Cas(tmp_path)

    def boom(*a: object, **k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError):
        c.put(b"data")
    monkeypatch.undo()
    assert c.list_tmp() == [] and list(c.list_blobs()) == []


def test_fsync_sequence_file_replace_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = Cas(tmp_path)
    events: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        events.append("fsync")
        real_fsync(fd)

    def replace(a: object, b: object) -> None:
        events.append("replace")
        real_replace(a, b)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    c.put(b"seq")
    assert events[:2] == ["fsync", "replace"]  # 文件 fsync 先于 rename；目录 fsync（如支持）在后


def test_dir_fsync_degrades_with_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(cas_mod, "_dir_fsync_warned", False)
    real_open = os.open

    def fake_open(path: str, flags: int, *a: object, **k: object) -> int:
        if Path(path).is_dir():
            raise PermissionError("cannot open dir")
        return real_open(path, flags, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", fake_open)
    c = Cas(tmp_path)
    with caplog.at_level(logging.DEBUG, logger="jinni"):
        c.put(b"a")
        c.put(b"b")
    msgs = [r for r in caplog.records if "directory fsync" in r.getMessage()]
    assert len(msgs) == 1  # 只记录一次
    assert msgs[0].levelno == logging.DEBUG
    assert c.verify(sha(b"a")) and c.verify(sha(b"b"))


def test_concurrent_put_same_content(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    data = os.urandom(4096)
    with ThreadPoolExecutor(32) as ex:
        results = list(ex.map(lambda _: c.put(data), range(64)))
    assert set(results) == {sha(data)}
    assert c.verify(sha(data))
    assert list(c.list_blobs()) == [sha(data)]
    assert c.list_tmp() == []


def test_size_limit(tmp_path: Path) -> None:
    c = Cas(tmp_path, max_size=10)
    c.put(b"x" * 10)
    with pytest.raises(CasTooLarge):
        c.put(b"x" * 11)


def test_orphans_and_grace(tmp_path: Path) -> None:
    c = Cas(tmp_path)
    a, b = c.put(b"a"), c.put(b"b")
    assert c.list_orphans({a}) == [b]
    assert c.list_orphans({a, b}) == []
    assert c.list_orphans(set(), min_age_s=3600) == []  # 宽限期内不算
    assert sorted(c.list_orphans(set(), min_age_s=3600, now_s=10**11)) == sorted([a, b])
    assert c.remove(b) and not c.remove(b)
