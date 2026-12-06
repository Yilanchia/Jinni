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


def test_extract_source_route_hints_python_and_js(tmp_path: Path) -> None:
    import ast

    from jinni.packs.source_audit import extract_source_route_hints, source_hints_to_ekg_batch
    from jinni.packs.webapi.har import ScopeConfig

    # Static guard: bridge.py must never import jinni.ledger
    bridge_path = (
        Path(__file__).resolve().parents[3]
        / "src"
        / "jinni"
        / "packs"
        / "source_audit"
        / "bridge.py"
    )
    tree = ast.parse(bridge_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(not a.name.startswith("jinni.ledger") for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("jinni.ledger")

    repo = tmp_path / "src_repo"
    (repo / "api").mkdir(parents=True)
    (repo / "api" / "routes.py").write_text(
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "router = APIRouter()",
                "",
                "def require_auth(): return 'user_a'",
                "",
                "@router.get('/api/orders/{order_id}')",
                "def get_order(order_id: int, user=Depends(require_auth)):",
                "    return {'id': order_id, 'data': {'phone': '13800', 'status': 'ok'}}",
                "",
                "@router.get('/api/internal/invoices')",
                "def export_invoices():",
                "    return {'code': 0, 'data': {'tax_id': 'TAX-1', 'secret_note': 'priv'}}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "api" / "legacy.js").write_text(
        "\n".join(
            [
                'app.get("/api/users/:userId", verifyToken, getUser);',
                'router.post("/api/debug/dump", dumpState);',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    hints = extract_source_route_hints(repo)
    by_ep = {(h.method, h.path_template): h for h in hints}

    guarded = by_ep[("GET", "/api/orders/{id}")]
    assert guarded.id_param_name == "order_id"
    assert guarded.missing_auth_hint is False
    assert any("require_auth" in g for g in guarded.auth_decorators)
    assert guarded.sensitive_field_pointers == ("/data/phone",)

    unguarded = by_ep[("GET", "/api/internal/invoices")]
    assert unguarded.missing_auth_hint is True
    assert unguarded.auth_decorators == ()
    assert "/data/tax_id" in unguarded.sensitive_field_pointers
    assert "/data/secret_note" in unguarded.sensitive_field_pointers

    js_guarded = by_ep[("GET", "/api/users/{id}")]
    assert js_guarded.id_param_name == "userId"
    assert js_guarded.missing_auth_hint is False
    assert "verifyToken" in js_guarded.auth_decorators

    js_open = by_ep[("POST", "/api/debug/dump")]
    assert js_open.missing_auth_hint is True

    scope = ScopeConfig(allowed_hosts=("api.example.com",))
    batch = source_hints_to_ekg_batch(hints, host="api.example.com", scope=scope)
    assert all(n.trust is Trust.TRUSTED_LOCAL for n in batch.nodes)
    assert any(e.rel == "DEFINED_IN" for e in batch.edges)
    with pytest.raises(ValueError, match="ScopeConfig"):
        source_hints_to_ekg_batch(hints, host="evil.invalid", scope=scope)


def test_greybox_source_to_supervisor_confirmed_e2e(tmp_ledger, tmp_path: Path, capsys) -> None:
    import json

    from jinni import cli
    from jinni.gateway.replay import ReplayEgress, ReplayStub
    from jinni.graph.delta import GraphDelta
    from jinni.kernel.supervisor import Supervisor
    from jinni.ledger.budget import BudgetLevel
    from jinni.ledger.reader import read_all, read_one
    from jinni.llm.router import FakeLLMProvider, LLMResponse, TieredLLMRouter
    from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
    from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig

    repo = tmp_path / "app_src"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "views.py").write_text(
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "router = APIRouter()",
                "def auth_guard(): return 'u'",
                "@router.get('/api/guarded/{item_id}')",
                "def guarded(item_id: int, u=Depends(auth_guard)):",
                "    return {'id': item_id}",
                "@router.get('/api/internal/invoices')",
                "def leak_invoices():",
                "    return {'data': {'tax_id': 'TAX-999'}}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=50, http=20)
    tmp_ledger.writer.run(
        lambda c: c.execute(
            "UPDATE tasks SET scope_json=? WHERE task_id=?",
            ('{"allowed_hosts":["api.example.com"],"excluded_hosts":[]}', task_id),
        )
    )

    rc = cli.main(
        [
            "import",
            "source",
            task_id,
            str(repo),
            "--host",
            "api.example.com",
            "--data-dir",
            str(tmp_ledger.root),
        ]
    )
    assert rc == 0
    first_out = json.loads(capsys.readouterr().out)
    assert first_out["routes_extracted"] == 2
    assert first_out["missing_auth_hints"] == 1
    assert first_out["delta_empty"] is False

    # Re-importing unchanged source must yield an empty GraphDelta
    rc2 = cli.main(
        [
            "import",
            "source",
            task_id,
            str(repo),
            "--host",
            "api.example.com",
            "--data-dir",
            str(tmp_ledger.root),
        ]
    )
    assert rc2 == 0
    second_out = json.loads(capsys.readouterr().out)
    assert second_out["delta_empty"] is True

    d_row = read_one(
        tmp_ledger.db_path,
        "SELECT delta_id, from_snapshot, to_snapshot, added_json, changed_json, removed_json "
        "FROM graph_deltas WHERE task_id=? AND is_empty=0 ORDER BY rowid ASC LIMIT 1",
        (task_id,),
    )
    assert d_row is not None

    ep_node_id = str(
        read_one(
            tmp_ledger.db_path,
            "SELECT node_id FROM ekg_nodes WHERE task_id=? AND canonical_key=?",
            (task_id, "GET api.example.com /api/internal/invoices"),
        )[0]
    )

    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "endpoint_node_id": ep_node_id,
                                "endpoint_key": "GET api.example.com /api/internal/invoices",
                                "vuln_class": "UNAUTH",
                                "priority": "HIGH",
                                "rationale": "source_missing_auth_hint=true and sensitive tax_id",
                            }
                        ]
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "UNAUTH",
                        "other_principal": None,
                        "sensitive_fields": ["/data/tax_id"],
                    }
                )
            ),
        ]
    )
    sup = Supervisor(
        db_path=tmp_ledger.db_path,
        writer=tmp_ledger.writer,
        cas=tmp_ledger.cas,
        clock=tmp_ledger.clock,
        idgen=tmp_ledger.idgen,
        router=TieredLLMRouter(fake),
    )
    delta = GraphDelta(
        delta_id=str(d_row["delta_id"]),
        task_id=task_id,
        from_snapshot=d_row["from_snapshot"],
        to_snapshot=str(d_row["to_snapshot"]),
        added=tuple(json.loads(str(d_row["added_json"]))),
        changed=tuple(json.loads(str(d_row["changed_json"]))),
        removed=tuple(json.loads(str(d_row["removed_json"]))),
        is_empty=False,
    )
    cands = {c.canonical_key: c for c in sup._load_delta_candidates(task_id, delta)}
    leak_cand = cands["GET api.example.com /api/internal/invoices"]
    assert leak_cand.source_missing_auth_hint is True
    assert leak_cand.source_defined_at and leak_cand.source_defined_at.startswith("app/views.py:")
    assert "/data/tax_id" in leak_cand.response_field_pointers
    assert leak_cand.to_worker_prompt_dict()["source_missing_auth_hint"] is True

    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", credential_ref="v:a"),
            PrincipalEntry(principal="user_b", credential_ref="v:b"),
        ),
    )
    baseline = build_host_baseline(
        "https://api.example.com",
        [BaselineSample(status_code=404, body='{"error":"not found"}')] * 2,
    )
    body = json.dumps({"data": {"tax_id": "TAX-999"}})
    egress = ReplayEgress(
        tmp_ledger.cas,
        SeqIdGen(600),
        stubs=[
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/api/internal/invoices",
                status_code=200,
                body=body,
            ),
            ReplayStub(
                principal="user_a",
                method="GET",
                url="https://api.example.com/__jinni_nonexistent_unauth_baseline",
                status_code=404,
                body='{"error":"not found"}',
            ),
            ReplayStub(
                principal="anon",
                method="GET",
                url="https://api.example.com/api/internal/invoices",
                status_code=200,
                body=body,
            ),
        ],
    )
    res = sup.run_delta(task_id, delta, egress=egress, principals=principals, baseline=baseline)
    assert list(res.verdicts.values()) == [FindingStatus.CONFIRMED]
    f_rows = read_all(tmp_ledger.db_path, "SELECT 1 FROM findings WHERE task_id=?", (task_id,))
    assert len(f_rows) == 1


def test_starlette_route_extraction_on_docker_range_and_greybox_bola() -> None:
    import json

    from jinni.common.clock import SystemClock
    from jinni.common.idgen import UlidIdGen
    from jinni.contracts.enums import VulnClass
    from jinni.llm.router import FakeLLMProvider, LLMResponse, TieredLLMRouter
    from jinni.packs.source_audit import extract_source_route_hints, source_hints_to_ekg_batch
    from jinni.packs.webapi.principals import PrincipalEntry, PrincipalsConfig
    from jinni.packs.webapi.workers.authz_diff import AuthzDiffWorker
    from jinni.packs.webapi.workers.base import EndpointCandidate

    range_dir = Path(__file__).resolve().parents[3] / "docker" / "range"
    hints = extract_source_route_hints(range_dir)
    by_ep = {(h.method, h.path_template): h for h in hints}

    get_order = by_ep[("GET", "/api/v2/orders/{id}")]
    patch_order = by_ep[("PATCH", "/api/v2/orders/{id}")]
    unauth_billing = by_ep[("GET", "/api/v2/admin/billing/{id}")]

    assert get_order.id_param_name == "order_id"
    assert get_order.sample_id_hint == "1001"
    assert get_order.missing_auth_hint is False
    assert "/receiver_phone" in get_order.sensitive_field_pointers

    assert patch_order.id_param_name == "order_id"
    assert patch_order.sample_id_hint == "1001"
    assert "/receiver_phone" in patch_order.sensitive_field_pointers

    assert unauth_billing.missing_auth_hint is True
    assert unauth_billing.sample_id_hint == "3001"
    assert "/tax_id" in unauth_billing.sensitive_field_pointers

    batch = source_hints_to_ekg_batch(hints, host="127.0.0.1:8000")
    param_nodes = [
        n for n in batch.nodes if n.type == "Parameter" and "orders/{id}" in n.canonical_key
    ]
    assert param_nodes and param_nodes[0].attrs["sample_values"] == ["1001"]

    # Greybox BOLA without HAR observed_principals falls back to whitelisted PrincipalsConfig
    cand = EndpointCandidate(
        node_id="ep_patch",
        canonical_key="PATCH 127.0.0.1:8000 /api/v2/orders/{id}",
        method="PATCH",
        host="127.0.0.1:8000",
        path_template="/api/v2/orders/{id}",
        observed_principals=(),
        id_param_where="path",
        id_param_name="order_id",
        sample_resource_id="1001",
    )
    principals = PrincipalsConfig(
        shared_tenancy="NO",
        principals=(
            PrincipalEntry(principal="user_a", role="member"),
            PrincipalEntry(principal="user_b", role="member"),
        ),
    )
    fake = FakeLLMProvider(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "vuln_class": "BOLA",
                        "other_principal": "user_b",
                        "sensitive_fields": ["/receiver_phone"],
                    }
                )
            )
        ]
    )
    idgen = UlidIdGen(SystemClock())
    contract = AuthzDiffWorker(TieredLLMRouter(fake)).build_contract(
        contract_id=idgen.new_id("ctr"),
        hypothesis_id=idgen.new_id("hyp"),
        vuln_class=VulnClass.BOLA,
        candidate=cand,
        principals=principals,
    )
    assert contract.binding.owner_principal == "user_a"
    assert contract.other_principal == "user_b"
    assert contract.binding.resource_id_owned == "1001"

