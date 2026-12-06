"""M2-14 单元测试：SourceAuditPack 静态源码校准包。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from jinni.common.errors import SpanOutOfRange
from jinni.common.idgen import SeqIdGen
from jinni.contracts.artifact import MAX_SPAN_LINES
from jinni.contracts.enums import ActionRisk, FindingStatus, ReasonCode, Trust, VulnClass
from jinni.contracts.verification import ParamLoc, ResourceBinding, VerificationContract
from jinni.packs.base import DomainPack
from jinni.packs.source_audit import (
    PathTraversalError,
    SourceAuditPack,
    SymlinkEscapeError,
)


def _create_sample_repo(root: Path) -> Path:
    (root / "app").mkdir(parents=True, exist_ok=True)
    (root / ".git").mkdir(exist_ok=True)
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (root / "__pycache__").mkdir(exist_ok=True)
    (root / "__pycache__" / "mod.pyc").write_bytes(b"\x00\x01\x02")

    (root / "app" / "orders.py").write_text(
        "\n".join(
            [
                "from fastapi import APIRouter",
                "import json",
                "",
                "router = APIRouter()",
                "",
                "@router.get('/api/v2/orders/{order_id}')",
                "def get_order(order_id: int, current_user: str):",
                "    # line 8",
                "    return {'order_id': order_id, 'owner': current_user}",
                "",
                "class OrderService:",
                "    def check_owner(self, user_id: str) -> bool:",
                "        return user_id == 'user_a'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "app" / "empty.py").write_text("", encoding="utf-8")
    (root / "app" / "helper.ts").write_text(
        "export function fetchOrder(id: string) {\n  return id;\n}\n",
        encoding="utf-8",
    )
    return root


def test_source_audit_pack_implements_domain_pack_abi_and_trusted_local(tmp_path: Path) -> None:
    repo = _create_sample_repo(tmp_path / "repo")
    pack = SourceAuditPack(repo)
    assert isinstance(pack, DomainPack)
    assert pack.name == "source_audit"

    batch = pack.ingest_artifact(repo)
    assert len(batch.nodes) >= 4
    assert all(node.trust is Trust.TRUSTED_LOCAL for node in batch.nodes)
    assert any(
        n.type == "ScopeAsset" and n.canonical_key == "source_root:repo" for n in batch.nodes
    )
    assert any(
        n.type == "Artifact" and n.canonical_key == "source:app/orders.py" for n in batch.nodes
    )

    idgen = SeqIdGen(1)
    contract = VerificationContract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        binding=ResourceBinding(
            endpoint_key="GET api.example.com /api/v2/orders/{id}",
            id_param=ParamLoc(where="path", name="id"),
            owner_principal="user_a",
            resource_id_owned="1001",
            resource_id_nonexistent="99999999",
        ),
        other_principal="user_b",
        protocol="REST",
        action_risk=ActionRisk.READ_ONLY,
    )
    verdict = pack.verify(contract)
    assert verdict.status is FindingStatus.INDETERMINATE
    assert ReasonCode.MISSING_REPLAY in verdict.reason_codes


def test_l0_index_and_l1_summary(tmp_path: Path) -> None:
    repo = _create_sample_repo(tmp_path / "repo")
    pack = SourceAuditPack(repo)

    l0 = pack.build_l0()
    assert l0.trust is Trust.TRUSTED_LOCAL
    rel_paths = [f.rel_path for f in l0.files]
    assert rel_paths == ["app/empty.py", "app/helper.ts", "app/orders.py"]
    assert all(f.trust is Trust.TRUSTED_LOCAL for f in l0.files)

    l1 = pack.slice_l1("app/orders.py")
    assert l1.trust is Trust.TRUSTED_LOCAL
    assert l1.language == "python"
    assert l1.total_lines == 13
    assert "fastapi" in l1.imports
    assert "json" in l1.imports
    sym_names = [s.name for s in l1.symbols]
    assert "get_order" in sym_names
    assert "OrderService" in sym_names
    assert "OrderService.check_owner" in sym_names
    assert any("/api/v2/orders/{order_id}" in r for r in l1.routes)


def test_l2_line_slicing_precision_and_bounds(tmp_path: Path) -> None:
    repo = _create_sample_repo(tmp_path / "repo")
    pack = SourceAuditPack(repo)

    # 1-based 闭区间精确切片：第 6 到第 9 行
    s1 = pack.read_l2("app/orders.py", 6, 9)
    assert s1.trust is Trust.TRUSTED_LOCAL
    assert s1.start_line == 6
    assert s1.end_line == 9
    assert s1.total_lines == 13
    assert s1.has_more is True
    assert s1.text.splitlines() == [
        "@router.get('/api/v2/orders/{order_id}')",
        "def get_order(order_id: int, current_user: str):",
        "    # line 8",
        "    return {'order_id': order_id, 'owner': current_user}",
    ]

    # 末尾切片 has_more=False
    s_end = pack.read_l2("app/orders.py", 11, 13)
    assert s_end.has_more is False
    assert s_end.text.splitlines()[0] == "class OrderService:"

    # 空文件 [1, 1] 允许返回空串
    s_empty = pack.read_l2("app/empty.py", 1, 1)
    assert s_empty.text == ""
    assert s_empty.total_lines == 0
    assert s_empty.has_more is False

    # 越界 / 非法区间拦截
    with pytest.raises(SpanOutOfRange):
        pack.read_l2("app/orders.py", 0, 2)
    with pytest.raises(SpanOutOfRange):
        pack.read_l2("app/orders.py", 5, 3)
    with pytest.raises(SpanOutOfRange):
        pack.read_l2("app/orders.py", 1, 100)
    with pytest.raises(SpanOutOfRange):
        pack.read_l2("app/orders.py", 1, 1 + MAX_SPAN_LINES + 1)
    with pytest.raises(SpanOutOfRange):
        pack.read_l2("app/empty.py", 1, 2)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "app/../../outside.txt",
        "..\\outside.txt",
        "app\\..\\..\\outside.txt",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "C:\\Windows\\win.ini",
        "app/orders.py\x00.txt",
        ".",
        "",
    ],
)
def test_path_traversal_blocked(tmp_path: Path, bad_path: str) -> None:
    repo = _create_sample_repo(tmp_path / "repo")
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET_OUTSIDE\n", encoding="utf-8")
    pack = SourceAuditPack(repo)

    with pytest.raises(PathTraversalError):
        pack.slice_l1(bad_path)
    with pytest.raises(PathTraversalError):
        pack.read_l2(bad_path, 1, 1)


def test_symlink_escape_blocked_real_or_simulated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _create_sample_repo(tmp_path / "repo")
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.py"
    outside_file.write_text("SECRET = 'top_secret'\n", encoding="utf-8")

    pack = SourceAuditPack(repo)

    # 1. 若当前 OS/权限允许创建符号链接，验证真实符号链接逃逸拦截（含 L0 跳过与 L1/L2 拒绝）
    link_file = repo / "app" / "escape_link.py"
    link_dir = repo / "escape_dir"
    can_symlink = True
    try:
        os.symlink(outside_file, link_file)
        os.symlink(outside_dir, link_dir, target_is_directory=True)
    except OSError:
        can_symlink = False

    if can_symlink:
        l0 = pack.build_l0()
        rel_paths = {f.rel_path for f in l0.files}
        assert "app/escape_link.py" not in rel_paths
        assert "escape_dir/secret.py" not in rel_paths

        with pytest.raises(SymlinkEscapeError):
            pack.slice_l1("app/escape_link.py")
        with pytest.raises(SymlinkEscapeError):
            pack.read_l2("app/escape_link.py", 1, 1)
        with pytest.raises(SymlinkEscapeError):
            pack.read_l2("escape_dir/secret.py", 1, 1)

    # 2. 确定性模拟符号链接逃逸（保证无管理员权限的 Windows CI 同样覆盖 SymlinkEscapeError 路径）
    target_path = repo / "app" / "orders.py"
    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def fake_is_symlink(self: Path) -> bool:
        if self == target_path:
            return True
        return orig_is_symlink(self)

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == target_path:
            return outside_file.resolve(strict=False)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(Path, "resolve", fake_resolve)

    with pytest.raises(SymlinkEscapeError):
        pack.slice_l1("app/orders.py")
    with pytest.raises(SymlinkEscapeError):
        pack.read_l2("app/orders.py", 1, 2)
