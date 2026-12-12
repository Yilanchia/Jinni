"""动态 Web/API 自主规划 ReAct 智能体引擎（v2.6.0 Slice 1）。

让智能体在授权 Web/API 目标上自主规划多轮调查步骤：
- `list_endpoints` / `inspect_endpoint` / `list_findings` / `list_principals`：
  读取脱敏 EKG 资产、参数线索、灰盒源码位置、已有发现与逻辑主体；
- `probe_readonly`：仅允许 `GET`/`HEAD`/`OPTIONS`，经由 `EgressPort` +
  `IntentStore` 两阶段提交 + `Budget` 预检实扣发送受控只读探针；
- `propose_hypothesis`：仅创建 PTG `PROPOSED` 假设（绝不绕过独立 Verifier）；
- `finish`：收敛全局策略并退出多轮循环。

安全铁律：
- 静态与自主阶段**永不**直接输出 `CONFIRMED`；
- 写方法（`POST`/`PUT`/`PATCH`/`DELETE`）在 `probe_readonly` 中强制拦截（`WRITE_BLOCKED`）；
- 所有模型输入、探针观察摘要、`AGENT_STEP` 流水与假设内容均经 `assert_no_credentials` 扫描。
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from jinni.common.clock import SystemClock
from jinni.common.config import RuntimeConfig
from jinni.common.idgen import UlidIdGen
from jinni.common.json_util import strip_json_fence
from jinni.contracts.artifact import Artifact
from jinni.contracts.egress import READ_ONLY_HTTP_METHODS, ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import (
    ActionRisk,
    ActionType,
    ArtifactKind,
    FindingStatus,
    Outcome,
    Trust,
    VulnClass,
)
from jinni.contracts.ledger import BudgetCharge, StepIntent, StepReceipt
from jinni.contracts.llm import LLMRouterError, LLMTransientError
from jinni.gateway.port import EgressPort
from jinni.gateway.server import compute_http_request_digest
from jinni.graph.ekg import EkgStore
from jinni.graph.ptg import create_hypothesis
from jinni.kernel.coverage import query_coverage, record_coverage_note
from jinni.kernel.orchestrator import (
    Orchestrator,
    _load_body_from_cas,
    _pick_id_param,
    load_host_baseline,
    register_artifact,
    save_host_baseline,
)
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.errors import BudgetNotFound, IllegalTransition
from jinni.ledger.intents import IntentStore
from jinni.ledger.reader import read_all, read_one
from jinni.ledger.writer import Writer
from jinni.llm.router import (
    LLMOutputTruncated,
    OpenAICompatibleProvider,
    ProviderRequest,
)
from jinni.packs.webapi.fingerprint import BaselineSample, build_host_baseline
from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.id_harvest import (
    extract_resource_ids_from_json,
    generate_neighbor_ids,
)
from jinni.packs.webapi.js_extract import parse_js_text
from jinni.packs.webapi.openapi import OpenApiError, parse_openapi_text
from jinni.packs.webapi.passive_checks import (
    AuditFinding,
    audit_cors_headers,
    audit_readonly_exposure,
    audit_redirect_location,
    sanitize_custom_headers,
)
from jinni.packs.webapi.principals import PrincipalsConfig
from jinni.packs.webapi.site_recon import (
    DEFAULT_MANIFEST_PATHS,
    DEFAULT_RECON_PATHS,
    extract_from_html,
    extract_js_chunk_refs,
    extract_manifest_js_paths,
    extract_paths_from_robots,
    extract_paths_from_sitemap,
    normalize_target_url,
    paths_to_ekg_batch,
)
from jinni.report.render import CredentialLeakError, assert_no_credentials

_ALLOWED_WEBAPI_ACTIONS: frozenset[str] = frozenset(
    {
        "list_endpoints",
        "inspect_endpoint",
        "list_findings",
        "list_principals",
        "probe_readonly",
        "probe_url",
        "run_security_checks",
        "list_harvested_ids",
        "propose_hypothesis",
        "verify_hypothesis",
        "record_coverage",
        "get_coverage",
        "finish",
    }
)
_SAFE_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "content-type",
        "cache-control",
        "x-request-id",
        "location",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "www-authenticate",
        "server",
        "x-powered-by",
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "vary",
    }
)
_STATIC_HINT_EXT_RE = re.compile(
    r"\.(?:css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|mp4|pdf)$",
    re.IGNORECASE,
)
_INLINE_PATH_RE = re.compile(r"^/[A-Za-z0-9_./{}-]{2,120}$")
_PATH_PLACEHOLDER_RE = re.compile(r"\{([^}]+)\}")
_SENSITIVE_PATH_KW_RE = re.compile(
    r"(?:admin|billing|invoice|order|account|profile|user|export|secret|internal|debug)",
    re.IGNORECASE,
)
_COVERED_RESULTS: frozenset[str] = frozenset({"none", "skip", "verified"})
_WRITE_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_WEBAPI_AGENT_SYSTEM_PROMPT = (
    "你是 Jinni 本地授权安全研究平台（防御性访问控制与越权审计引擎）的自主研究大脑 3.0，"
    "采用假设驱动的 ReAct 深度推理与并发批量取证模式。\n"
    "所有目标均已通过作用域校验与书面授权，只读探针与差分实证由网关与隔离金库受控执行。\n"
    "工具清单（每轮可输出 1 个 action，或用 actions 数组单轮并发推进最多 4 个互补只读步骤）：\n"
    '1. "list_endpoints": {"filter_text": "<可选过滤关键字>", "limit": 30}'
    "（按攻击面排序分降序，score 仅用于优先切入而非漏洞定性）\n"
    '2. "inspect_endpoint": {"endpoint_node_id": "<node_id>"}\n'
    '3. "list_findings": {"status": "<可选状态>", "limit": 20}\n'
    '4. "list_principals": {}\n'
    '5. "probe_readonly": {"endpoint_node_id": "<node_id>", "principal": "<主体名>", '
    '"path_params": {"<参数名>": "<值>"}, "query_params": {"<键>": "<值>"}}\n'
    '6. "probe_url": {"path": "<域内路径如 /api/v2/admin/users/1 或完整同域URL>", '
    '"principal": "<主体名，默认 anon>", "method": "GET"|"HEAD"|"OPTIONS", '
    '"query_params": {"<键>": "<值>"}, '
    '"headers": {"origin|accept|x-requested-with|x-api-version": "<安全只读头>"}, '
    '"host": "<可选同Scope主机>"}\n'
    "（自由只读探索工具：验证推理出的新路径、相邻接口、版本回退、隐藏路由与 CORS/鉴权头；"
    "响应自带 headers 与 discovered_hints 线索，命中非 404 自动入图并返回 node_id）\n"
    '7. "run_security_checks": {"checks": ["cors", "redirect", "exposure"], '
    '"target_path": "<可选基准路径，默认 />", "principal": "<主体名，默认 anon>"}\n'
    "（专项只读实证器：自动检测 Origin 凭据反射跨域、外部 3xx 重定向、"
    "GraphQL 内省 / OpenAPI / Actuator / .git/.env 配置暴露，并经 Soft-404 基线过滤误报）\n"
    '8. "list_harvested_ids": {"principal": "<可选主体过滤>"}\n'
    "（Harvest-then-Diff：查看探测列表/个人接口时自动收割到的真实归属 ID 及 ±1 邻近枚举样本）\n"
    '9. "propose_hypothesis": {"endpoint_node_id": "<node_id>", '
    '"vuln_class": "BOLA"|"BFLA"|"UNAUTH", "title": "<简洁中文标题>", '
    '"rationale": "<结合探针或灰盒线索的依据>", "risk": "READ_ONLY"|"STATE_MUTATING", '
    '"sample_id": "<可选；留空则自动绑定收割样本>", "sensitive_fields": ["/tax_id"], '
    '"write_payload_hint": {}}\n'
    '10. "verify_hypothesis": {"hypothesis_id": "<hyp_id>"} '
    "（调度独立 Verifier 执行四点差分回放实证并返回真实 Verdict；"
    "STATE_MUTATING 写端点将被保守拒绝发包并转 INDETERMINATE）\n"
    '11. "record_coverage": {"asset_key": "<端点 canonical_key>", "tried": "<尝试摘要>", '
    '"result": "observed"|"lead"|"verified"|"none"|"skip"|"blocked"|"error", '
    '"evidence_ref": "<可选>", "note": "<可选>"}\n'
    '12. "get_coverage": {"asset_filter": "<可选过滤>", "limit": 30}\n'
    '13. "finish": {"summary": "<全局中文策略总结>", "next_steps": ["<下一步建议>"]}\n\n'
    "自主深度思考与止损纪律：\n"
    "- Harvest-then-Diff 实战策略：当存在多主体角色时，先用 owner_principal（如 user_a）"
    "探测列表或个人中心接口自动收割真实 sample_id，再用跨主体与 verify_hypothesis 实证 BOLA。\n"
    "- 放开多路径推理：结合重点方向、CORS/WWW-Authenticate/CSP 安全头、响应报错与 "
    "discovered_hints 关联线索做跨接口推理；支持单轮用 actions 并行对比多主体或并行探测多线索。\n"
    "- 绝不可直接宣称 CONFIRMED；漏洞实证必须留给 verify_hypothesis 或人工写操作审批。\n"
    '- 同一端点连续 2 次探测/验证无新进展，立刻调用 record_coverage(..., result="skip") 换向。\n'
    "- probe_readonly 与 probe_url 仅允许 GET/HEAD/OPTIONS 且严禁越出授权 Scope；"
    '写端点请直接调用 propose_hypothesis(..., risk="STATE_MUTATING") 等待审批。\n'
    "- 每一轮严格输出单个合法 JSON 对象：\n"
    '  单动作：{"thought": "<分析与策略>", "action": "<tool_name>", "args": {...}}\n'
    '  多动作：{"thought": "<并行规划>", "actions": [{"action": "...", "args": {...}}, ...]}\n'
    '  或结束：{"thought": "<总结>", "action": "finish", "summary": "...", "next_steps": [...]}'
)


def score_endpoint_surface(
    ep: dict[str, Any], *, coverage_by_asset: dict[str, Any]
) -> tuple[int, list[str]]:
    """确定性攻击面价值排序分（仅用于优先级排序，不代表漏洞裁决）。"""
    score = 0
    signals: list[str] = []
    sh = ep.get("source_hints")
    if isinstance(sh, dict) and sh.get("missing_auth_hint"):
        score += 40
        signals.append("missing_auth_hint")
    path_t = str(ep.get("path_template") or "")
    if "{id" in path_t:
        score += 25
        signals.append("has_object_id")
    if ep.get("response_field_pointers"):
        score += 20
        signals.append("sensitive_fields")
    if _SENSITIVE_PATH_KW_RE.search(path_t):
        score += 15
        signals.append("sensitive_path")
    method = str(ep.get("method") or "GET").upper()
    if method in _WRITE_HTTP_METHODS:
        score += 10
        signals.append("state_mutating_surface")
    ckey = str(ep.get("canonical_key") or "")
    cov = coverage_by_asset.get(ckey)
    if isinstance(cov, dict) and str(cov.get("result") or "") in _COVERED_RESULTS:
        score -= 30
        signals.append("already_covered")
    return score, signals


def _next_step_seq(db_path: Path, task_id: str) -> int:
    row = read_one(
        db_path,
        "SELECT COALESCE(MAX(step_seq), 0) FROM step_intents WHERE task_id=?",
        (task_id,),
    )
    return (int(row[0]) if row is not None else 0) + 1


def _coerce_vuln_class(raw: Any) -> VulnClass:
    text = str(raw or "").strip().upper()
    for member in VulnClass:
        if member.value == text:
            return member
    return VulnClass.BOLA


def _default_extra_body(model_name: str, base_url: str = "") -> dict[str, Any]:
    """为 DeepSeek 等推理模型关闭内部冗余思考耗尽预算，保留完整 JSON 输出空间。"""
    combo = f"{model_name} {base_url}".lower()
    if "deepseek" in combo:
        return {"reasoning_effort": "none"}
    return {}


def _build_probe_url(
    scheme: str,
    host: str,
    path_template: str,
    path_params: dict[str, Any] | None,
    query_params: dict[str, Any] | None,
) -> str:
    clean_path = path_template.split("#", 1)[0]
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path

    provided = {str(k): str(v) for k, v in (path_params or {}).items() if v is not None}
    fallback_vals = list(provided.values())

    def _replace(match: re.Match[str]) -> str:
        pname = match.group(1)
        val = provided.get(pname)
        if val is None and fallback_vals:
            val = fallback_vals[0]
        return quote(val if val is not None else "1", safe="")

    resolved_path = _PATH_PLACEHOLDER_RE.sub(_replace, clean_path)
    base_url = f"{scheme}://{host}{resolved_path}"
    if query_params:
        items = [
            (str(k)[:40], str(v)[:120])
            for k, v in list(query_params.items())[:6]
            if k and v is not None
        ]
        if items:
            sep = "&" if "?" in base_url else "?"
            return base_url + sep + urlencode(items)
    return base_url


class WebApiToolbox:
    """严格沙箱化的动态 Web/API 研究工具箱（仅允许受控只读探针与 PROPOSED 提案）。"""

    def __init__(
        self,
        db_path: Path,
        cas: Cas,
        *,
        task_id: str,
        egress: EgressPort | None,
        principals: PrincipalsConfig,
        scheme: str = "https",
        max_probes: int = 12,
        max_verifications: int = 5,
        canaries: tuple[str, ...] = (),
    ) -> None:
        self._db = db_path
        self._cas = cas
        self._task_id = task_id
        self._egress = egress
        self._principals = principals
        self._scheme = scheme if scheme in ("https", "http") else "https"
        self._max_probes = max(0, int(max_probes))
        self._max_verifications = max(0, int(max_verifications))
        self._canaries = canaries
        self._probes_sent = 0
        self._verifications_run = 0
        self._confirmed_count = 0
        self._hypothesis_ids: list[str] = []
        self._verified_finding_ids: list[str] = []
        self._clock = SystemClock()
        self._idgen = UlidIdGen(self._clock)
        self._allowed_principals = frozenset(
            {"anon", *(p.principal for p in principals.principals)}
        )
        self._scope = self._load_task_scope()
        self._harvested_ids: dict[str, list[dict[str, Any]]] = {}

    def _load_task_scope(self) -> ScopeConfig:
        row = read_one(self._db, "SELECT scope_json FROM tasks WHERE task_id=?", (self._task_id,))
        if row is not None and row["scope_json"]:
            with contextlib.suppress(ValueError, TypeError):
                return ScopeConfig.model_validate_json(str(row["scope_json"]))
        return ScopeConfig()

    def _default_target_host(self) -> str:
        rows = read_all(
            self._db,
            "SELECT attrs_json FROM ekg_nodes WHERE task_id=? AND type='Endpoint' LIMIT 10",
            (self._task_id,),
        )
        for row in rows:
            attrs = json.loads(str(row["attrs_json"] or "{}"))
            h = str(attrs.get("host") or "").strip().lower()
            if h:
                return h
        if self._scope.allowed_hosts:
            host = str(self._scope.allowed_hosts[0]).strip().lower()
            fmt_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
            if len(self._scope.allowed_ports) == 1:
                return f"{fmt_host}:{self._scope.allowed_ports[0]}"
            return fmt_host
        raise ValueError("task has no configured target host or allowed_hosts in scope")

    @property
    def probes_sent(self) -> int:
        return self._probes_sent

    @property
    def hypothesis_ids(self) -> list[str]:
        return list(self._hypothesis_ids)

    @property
    def verifications_run(self) -> int:
        return self._verifications_run

    @property
    def confirmed_count(self) -> int:
        return self._confirmed_count

    @property
    def verified_finding_ids(self) -> list[str]:
        return list(self._verified_finding_ids)

    def _scan(self, value: Any) -> None:
        if isinstance(value, str):
            assert_no_credentials(value, canaries=self._canaries)
        elif isinstance(value, dict):
            for k, v in value.items():
                self._scan(k)
                self._scan(v)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._scan(item)

    def list_endpoints(self, *, filter_text: str = "", limit: int = 30) -> dict[str, Any]:
        cap = max(1, min(60, int(limit)))
        needle = str(filter_text or "").strip().lower()
        coverage_by_asset = query_coverage(self._db, self._task_id)["by_asset"]
        rows = read_all(
            self._db,
            "SELECT node_id, canonical_key, attrs_json, trust FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint' ORDER BY canonical_key ASC",
            (self._task_id,),
        )
        items: list[dict[str, Any]] = []
        for row in rows:
            attrs = json.loads(str(row["attrs_json"] or "{}"))
            ckey = str(row["canonical_key"])
            if needle and needle not in ckey.lower():
                continue
            src_hints = attrs.get("source_hints") if isinstance(attrs, dict) else None
            cov = coverage_by_asset.get(ckey)
            ep_entry: dict[str, Any] = {
                "endpoint_node_id": str(row["node_id"]),
                "canonical_key": ckey,
                "method": str(attrs.get("method") or "GET").upper(),
                "host": str(attrs.get("host") or ""),
                "path_template": str(attrs.get("path_template") or ""),
                "trust": str(row["trust"]),
                "response_field_pointers": list(
                    (attrs.get("response_field_pointers") or [])[:8]
                ),
                "source_hints": src_hints if isinstance(src_hints, dict) else {},
                "coverage_status": str(cov.get("result") or "untested") if cov else "untested",
            }
            s_score, s_signals = score_endpoint_surface(
                ep_entry, coverage_by_asset=coverage_by_asset
            )
            ep_entry["surface_score"] = s_score
            ep_entry["surface_signals"] = s_signals
            items.append(ep_entry)

        items.sort(key=lambda e: (-int(e["surface_score"]), str(e["canonical_key"])))
        res = {"total_listed": min(len(items), cap), "endpoints": items[:cap]}
        self._scan(res)
        return res

    def inspect_endpoint(self, *, endpoint_node_id: str) -> dict[str, Any]:
        nid = str(endpoint_node_id or "").strip()
        row = read_one(
            self._db,
            "SELECT node_id, canonical_key, attrs_json, trust FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint' AND node_id=?",
            (self._task_id, nid),
        )
        if row is None:
            raise KeyError(f"endpoint not found: {nid!r}")

        attrs = json.loads(str(row["attrs_json"] or "{}"))
        param_rows = read_all(
            self._db,
            "SELECT p.node_id, p.canonical_key, p.attrs_json FROM ekg_edges e"
            " JOIN ekg_nodes p ON e.dst = p.node_id"
            " WHERE e.task_id=? AND e.src=? AND e.rel='HAS_PARAM' AND p.type='Parameter'",
            (self._task_id, nid),
        )
        params: list[dict[str, Any]] = []
        for prow in param_rows:
            pattrs = json.loads(str(prow["attrs_json"] or "{}"))
            params.append(
                {
                    "name": str(pattrs.get("name") or ""),
                    "where": str(pattrs.get("where") or ""),
                    "param_kind": str(pattrs.get("param_kind") or ""),
                    "sample_values": list((pattrs.get("sample_values") or [])[:3]),
                }
            )

        hyps = [
            {
                "hypothesis_id": str(h["node_id"]),
                "status": str(h["status"]),
                "vuln_class": str(h["vuln_class"]),
                "title": str(h["title"]),
            }
            for h in read_all(
                self._db,
                "SELECT node_id, status, vuln_class, title FROM ptg_nodes"
                " WHERE task_id=? AND type='Hypothesis' AND target_endpoint_node=?",
                (self._task_id, nid),
            )
        ]

        res = {
            "endpoint_node_id": nid,
            "canonical_key": str(row["canonical_key"]),
            "method": str(attrs.get("method") or "GET").upper(),
            "host": str(attrs.get("host") or ""),
            "path_template": str(attrs.get("path_template") or ""),
            "response_field_pointers": list((attrs.get("response_field_pointers") or [])[:12]),
            "source_hints": attrs.get("source_hints") or {},
            "parameters": params,
            "existing_hypotheses": hyps,
        }
        self._scan(res)
        return res

    def list_findings(self, *, status: str = "", limit: int = 20) -> dict[str, Any]:
        cap = max(1, min(40, int(limit)))
        st_filter = str(status or "").strip().upper()
        rows = read_all(
            self._db,
            "SELECT finding_id, status, record_json FROM findings"
            " WHERE task_id=? ORDER BY created_at DESC LIMIT ?",
            (self._task_id, cap * 2),
        )
        items: list[dict[str, Any]] = []
        for row in rows:
            rec = json.loads(str(row["record_json"]))
            st = str(row["status"])
            if st_filter and st != st_filter:
                continue
            items.append(
                {
                    "finding_id": str(row["finding_id"]),
                    "status": st,
                    "vuln_class": str(rec.get("vuln_class") or ""),
                    "target": str(rec.get("target") or ""),
                    "title": str(rec.get("title") or "")[:140],
                    "reason_codes": list(rec.get("reason_codes") or []),
                }
            )
            if len(items) >= cap:
                break
        res = {"findings": items}
        self._scan(res)
        return res

    def list_principals(self) -> dict[str, Any]:
        return {
            "shared_tenancy": self._principals.shared_tenancy,
            "principals": [
                {"principal": p.principal, "role": p.role} for p in self._principals.principals
            ],
            "available_probe_principals": sorted(self._allowed_principals),
        }

    def _extract_inline_hints(self, body_text: str) -> list[str]:
        if not body_text:
            return []
        hints: list[str] = []
        seen: set[str] = set()
        head_low = body_text[:600].lower()
        if any(tag in head_low for tag in ("<html", "<script", "<a ", "<form")):
            try:
                host = self._default_target_host()
                scripts, links = extract_from_html(
                    body_text, origin=f"{self._scheme}://{host}", scope=self._scope, max_scripts=4
                )
                for p in [*links, *scripts]:
                    if p not in seen:
                        seen.add(p)
                        hints.append(p)
                        if len(hints) >= 10:
                            return hints
            except ValueError:
                pass
        with contextlib.suppress(ValueError):
            parsed = json.loads(body_text)
            stack: list[Any] = [parsed]
            while stack and len(hints) < 10:
                cur = stack.pop()
                if isinstance(cur, str):
                    cand = cur.strip()
                    if (
                        _INLINE_PATH_RE.fullmatch(cand)
                        and ".." not in cand.split("/")
                        and "//" not in cand
                        and not _STATIC_HINT_EXT_RE.search(cand)
                        and cand not in seen
                    ):
                        seen.add(cand)
                        hints.append(cand)
                elif isinstance(cur, dict):
                    stack.extend(list(cur.values())[:24])
                elif isinstance(cur, list):
                    stack.extend(cur[:24])
        return hints

    def _build_and_record_probe_obs(
        self,
        *,
        exec_rcp: ExecuteReceipt,
        art_id: str | None,
        principal: str,
        method: str,
        asset_key: str,
        tried: str,
        extra: dict[str, Any],
    ) -> dict[str, Any]:
        body_text = ""
        if exec_rcp.evidence_sha256 is not None:
            body_text = _load_body_from_cas(self._cas, exec_rcp)

        json_keys: list[str] = []
        if body_text:
            with contextlib.suppress(ValueError):
                parsed_body = json.loads(body_text)
                if isinstance(parsed_body, dict):
                    json_keys = [str(k)[:50] for k in list(parsed_body.keys())[:24]]

        safe_headers = {
            k.lower(): str(v)[:180]
            for k, v in exec_rcp.response_headers_sanitized.items()
            if k.lower() in _SAFE_RESPONSE_HEADERS
        }
        discovered_hints = self._extract_inline_hints(body_text)
        newly_harvested: list[dict[str, Any]] = []
        if (
            exec_rcp.outcome is Outcome.OK
            and exec_rcp.status_code is not None
            and 200 <= exec_rcp.status_code < 300
            and body_text
        ):
            src_p = str(extra.get("probed_path") or asset_key)
            raw_items = extract_resource_ids_from_json(
                body_text, principal=principal, source_path=src_p, max_ids=15
            )
            if raw_items:
                bucket = self._harvested_ids.setdefault(principal, [])
                existing = {
                    (str(x["field_name"]).lower(), str(x["resource_id"])) for x in bucket
                }
                for item in raw_items:
                    dumped = item.model_dump(mode="json")
                    self._scan(dumped)
                    dedup_key = (item.field_name.lower(), item.resource_id)
                    if dedup_key not in existing:
                        existing.add(dedup_key)
                        bucket.append(dumped)
                        newly_harvested.append(dumped)
                        if len(bucket) > 40:
                            del bucket[: len(bucket) - 40]

        transport_err = str(
            exec_rcp.response_headers_sanitized.get("x-jinni-transport-error") or ""
        ).strip()[:80]
        obs: dict[str, Any] = {
            **extra,
            "principal": principal,
            "method": method,
            "outcome": exec_rcp.outcome.value,
            "status_code": exec_rcp.status_code,
            "block_reason": exec_rcp.block_reason.value if exec_rcp.block_reason else None,
            "evidence_id": exec_rcp.evidence_id,
            "artifact_id": art_id,
            "headers": safe_headers,
            "json_keys": json_keys,
            "discovered_hints": discovered_hints,
            "harvested_ids": newly_harvested[:6],
            "body_preview": body_text[:3200],
        }
        if transport_err or exec_rcp.outcome is Outcome.TRANSPORT_ERROR:
            obs["error_class"] = transport_err or "TransportError"
        self._scan(obs)
        with contextlib.suppress(ValueError):
            record_coverage_note(
                self._db,
                task_id=self._task_id,
                asset_key=asset_key,
                tried=tried,
                result="observed" if exec_rcp.outcome is Outcome.OK else "blocked",
                evidence_ref=str(exec_rcp.evidence_id or ""),
                note=f"status={exec_rcp.status_code}",
                source="auto",
                canaries=self._canaries,
            )
        return obs

    def probe_readonly(
        self,
        *,
        endpoint_node_id: str,
        principal: str = "anon",
        path_params: dict[str, Any] | None = None,
        query_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._egress is None:
            return {
                "error": (
                    "EGRESS_UNAVAILABLE: 当前未配置出站网关（gateway_url），"
                    "请基于 EKG 与源码线索调用 propose_hypothesis 提出待验证假设。"
                )
            }
        if self._probes_sent >= self._max_probes:
            return {
                "error": (
                    f"PROBE_LIMIT_REACHED: 已达到本次托管只读探针上限 ({self._max_probes})，"
                    "请基于现有观测收敛并调用 finish。"
                )
            }

        nid = str(endpoint_node_id or "").strip()
        row = read_one(
            self._db,
            "SELECT canonical_key, attrs_json FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint' AND node_id=?",
            (self._task_id, nid),
        )
        if row is None:
            raise KeyError(f"endpoint not found: {nid!r}")

        attrs = json.loads(str(row["attrs_json"] or "{}"))
        method = str(attrs.get("method") or "GET").strip().upper()
        if method not in READ_ONLY_HTTP_METHODS:
            return {
                "error": (
                    f"WRITE_BLOCKED: probe_readonly 仅允许 GET/HEAD/OPTIONS（当前为 {method}）；"
                    '写操作端点请调用 propose_hypothesis(..., risk="STATE_MUTATING") 等待人工审批。'
                )
            }

        clean_prin = str(principal or "anon").strip().lower()
        if clean_prin not in self._allowed_principals:
            raise ValueError(
                f"principal {clean_prin!r} not in allowed list {sorted(self._allowed_principals)}"
            )

        host = str(attrs.get("host") or "").strip().lower()
        path_template = str(attrs.get("path_template") or "/").strip()
        if not host:
            raise ValueError("endpoint missing host attribute")

        url = _build_probe_url(self._scheme, host, path_template, path_params, query_params)
        self._scan(url)

        exec_rcp, art_id, err = self._execute_readonly_http(
            method=method,
            url=url,
            principal=clean_prin,
            slot="autonomous_readonly_probe",
        )
        if err is not None or exec_rcp is None:
            return {"error": err or "BUDGET_EXHAUSTED: 任务 HTTP 预算已耗尽"}
        self._probes_sent += 1

        return self._build_and_record_probe_obs(
            exec_rcp=exec_rcp,
            art_id=art_id,
            principal=clean_prin,
            method=method,
            asset_key=str(row["canonical_key"]),
            tried=f"probe_readonly:{clean_prin}",
            extra={"endpoint_node_id": nid},
        )

    def probe_url(
        self,
        *,
        path: str,
        principal: str = "anon",
        method: str = "GET",
        query_params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        host: str = "",
    ) -> dict[str, Any]:
        """域内自由只读探索工具：验证推理路径并在命中时自动沉淀进 EKG 图谱。"""
        if self._egress is None:
            return {
                "error": (
                    "EGRESS_UNAVAILABLE: 当前未配置出站网关（gateway_url），"
                    "无法发出域内自由探测请求。"
                )
            }
        if self._probes_sent >= self._max_probes:
            return {
                "error": (
                    f"PROBE_LIMIT_REACHED: 已达到本次托管只读探针上限 ({self._max_probes})，"
                    "请基于现有观测收敛并调用 finish。"
                )
            }

        clean_method = str(method or "GET").strip().upper()
        if clean_method not in READ_ONLY_HTTP_METHODS:
            return {
                "error": (
                    f"WRITE_BLOCKED: probe_url 仅允许 GET/HEAD/OPTIONS（当前为 {clean_method}）；"
                    '写操作端点请先入图后调用 propose_hypothesis(..., risk="STATE_MUTATING")。'
                )
            }

        try:
            safe_headers = sanitize_custom_headers(headers)
        except ValueError as exc:
            return {"error": f"FORBIDDEN_HEADER: {exc}"}
        self._scan(safe_headers)

        clean_prin = str(principal or "anon").strip().lower()
        if clean_prin not in self._allowed_principals:
            raise ValueError(
                f"principal {clean_prin!r} not in allowed list {sorted(self._allowed_principals)}"
            )

        raw_path = str(path or "").strip()
        if not raw_path or any(ch.isspace() for ch in raw_path):
            return {"error": "INVALID_TARGET: path 不能为空或包含空白字符。"}

        eff_scheme = self._scheme
        if "://" in raw_path:
            try:
                url_scheme, eff_host, exp_port = normalize_target_url(raw_path)
            except ValueError as exc:
                return {"error": f"OUT_OF_SCOPE: 非法或被拒绝的目标地址（{exc}）。"}
            eff_scheme = url_scheme
            parsed_u = urlsplit(raw_path)
            base_path = parsed_u.path or "/"
            existing_query = parsed_u.query
        else:
            if raw_path.startswith("//") or not raw_path.startswith("/") or len(raw_path) > 256:
                return {
                    "error": "INVALID_TARGET: 相对 path 必须以单斜杠 / 开头且不超过 256 字符。"
                }
            if host and host.strip():
                try:
                    _, eff_host, exp_port = normalize_target_url(host)
                except ValueError as exc:
                    return {"error": f"OUT_OF_SCOPE: 非法主机地址（{exc}）。"}
            else:
                eff_host = self._default_target_host()
                _, eff_host, exp_port = normalize_target_url(f"{eff_scheme}://{eff_host}")
            base_path, _, existing_query = raw_path.partition("?")

        if ".." in base_path.split("/"):
            return {"error": "INVALID_TARGET: path 不允许包含 .. 路径穿越段。"}

        hostname = (
            eff_host.rsplit(":", 1)[0]
            if ":" in eff_host and not eff_host.endswith("]")
            else eff_host
        ).strip("[]")
        eff_port = exp_port or (443 if eff_scheme == "https" else 80)
        if not self._scope.is_host_allowed(hostname, eff_port):
            return {"error": f"OUT_OF_SCOPE: 目标 {eff_host} 不在当前授权 Scope 内，已拦截。"}

        url = f"{eff_scheme}://{eff_host}{base_path}"
        if existing_query:
            url = f"{url}?{existing_query}"
        if isinstance(query_params, dict) and query_params:
            items = [(str(k)[:60], str(v)[:180]) for k, v in list(query_params.items())[:12]]
            if items:
                sep = "&" if "?" in url else "?"
                url = url + sep + urlencode(items)
        self._scan(url)

        exec_rcp, art_id, err = self._execute_readonly_http(
            method=clean_method,
            url=url,
            principal=clean_prin,
            slot="autonomous_freeform_probe",
            headers=safe_headers,
        )
        if err is not None or exec_rcp is None:
            return {"error": err or "BUDGET_EXHAUSTED: 任务 HTTP 预算已耗尽"}
        self._probes_sent += 1

        discovered_nid: str | None = None
        discovered_key: str | None = None
        if (
            exec_rcp.outcome is Outcome.OK
            and exec_rcp.status_code is not None
            and exec_rcp.status_code < 404
        ):
            with contextlib.suppress(ValueError):
                batch = paths_to_ekg_batch([base_path], host=eff_host, scope=self._scope)
                if batch.nodes:
                    discovered_key = batch.nodes[0].canonical_key
                    with Writer(self._db) as writer:
                        EkgStore(writer, self._clock, self._idgen).ingest(
                            self._task_id,
                            "AGENT_DISCOVERY",
                            batch,
                            source_artifact_id=art_id,
                        )
                    ep_row = read_one(
                        self._db,
                        "SELECT node_id FROM ekg_nodes"
                        " WHERE task_id=? AND type='Endpoint' AND canonical_key=?",
                        (self._task_id, discovered_key),
                    )
                    if ep_row is not None:
                        discovered_nid = str(ep_row["node_id"])

        return self._build_and_record_probe_obs(
            exec_rcp=exec_rcp,
            art_id=art_id,
            principal=clean_prin,
            method=clean_method,
            asset_key=discovered_key or f"{clean_method} {eff_host} {base_path}",
            tried=f"probe_url:{clean_prin}",
            extra={
                "probed_path": base_path,
                "probed_host": eff_host,
                "discovered_endpoint_node_id": discovered_nid,
                "discovered_canonical_key": discovered_key,
            },
        )

    def run_security_checks(
        self,
        *,
        checks: Sequence[str] | None = None,
        target_path: str = "/",
        principal: str = "anon",
        host: str = "",
    ) -> dict[str, Any]:
        """执行 CORS 凭据反射、开放重定向与只读配置/GraphQL 内省专项实证套件。"""
        if self._egress is None:
            return {
                "error": (
                    "EGRESS_UNAVAILABLE: 当前未配置出站网关（gateway_url），无法执行专项实证。"
                )
            }
        clean_prin = str(principal or "anon").strip().lower()
        if clean_prin not in self._allowed_principals:
            raise ValueError(
                f"principal {clean_prin!r} not in allowed list {sorted(self._allowed_principals)}"
            )

        selected = (
            [str(c).strip().lower() for c in checks if str(c).strip()]
            if checks
            else ["cors", "redirect", "exposure"]
        )
        valid_checks = [c for c in dict.fromkeys(selected) if c in ("cors", "redirect", "exposure")]
        if not valid_checks:
            return {"error": "INVALID_CHECKS: checks 仅支持 cors / redirect / exposure"}

        if host and host.strip():
            try:
                _, eff_host, exp_port = normalize_target_url(host)
            except ValueError as exc:
                return {"error": f"OUT_OF_SCOPE: 非法主机地址（{exc}）。"}
        else:
            eff_host = self._default_target_host()
            _, eff_host, exp_port = normalize_target_url(f"{self._scheme}://{eff_host}")

        hostname = (
            eff_host.rsplit(":", 1)[0]
            if ":" in eff_host and not eff_host.endswith("]")
            else eff_host
        ).strip("[]")
        eff_port = exp_port or (443 if self._scheme == "https" else 80)
        if not self._scope.is_host_allowed(hostname, eff_port):
            return {"error": f"OUT_OF_SCOPE: 目标 {eff_host} 不在当前授权 Scope 内，已拦截。"}

        raw_path = str(target_path or "/").strip().split("?", 1)[0] or "/"
        if not raw_path.startswith("/") or ".." in raw_path.split("/"):
            raw_path = "/"
        origin = f"{self._scheme}://{eff_host}"
        base_url = f"{origin}{raw_path}"

        findings: list[AuditFinding] = []
        probes_used = 0
        checks_run: list[str] = []

        if "cors" in valid_checks and self._probes_sent < self._max_probes:
            checks_run.append("cors")
            test_origin = "https://jinni-cors-check.invalid"
            rcp, _, err = self._execute_readonly_http(
                method="GET",
                url=base_url,
                principal=clean_prin,
                slot="sec_check_cors",
                headers={"origin": test_origin},
            )
            if err is None and rcp is not None:
                self._probes_sent += 1
                probes_used += 1
                if rcp.outcome is Outcome.OK:
                    f = audit_cors_headers(
                        test_origin, rcp.response_headers_sanitized, target_url=base_url
                    )
                    if f is not None:
                        findings.append(f)

        if "redirect" in valid_checks and self._probes_sent < self._max_probes:
            checks_run.append("redirect")
            probe_dom = "jinni-redirect-check.invalid"
            sep = "&" if "?" in base_url else "?"
            redir_url = f"{base_url}{sep}" + urlencode({"next": f"https://{probe_dom}/"})
            rcp, _, err = self._execute_readonly_http(
                method="GET",
                url=redir_url,
                principal=clean_prin,
                slot="sec_check_redirect",
            )
            if err is None and rcp is not None:
                self._probes_sent += 1
                probes_used += 1
                if rcp.outcome is Outcome.OK and rcp.status_code is not None:
                    f = audit_redirect_location(
                        probe_dom,
                        rcp.status_code,
                        rcp.response_headers_sanitized,
                        target_url=redir_url,
                    )
                    if f is not None:
                        findings.append(f)

        if "exposure" in valid_checks and self._probes_sent < self._max_probes:
            checks_run.append("exposure")
            self._ensure_host_baseline(eff_host)
            hb = load_host_baseline(self._db, self._task_id, origin)

            # 1) Read-only GraphQL introspection probe (ActionRisk.READ_ONLY)
            gql_url = f"{origin}/graphql"
            gql_b64 = base64.b64encode(
                json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")
            ).decode("ascii")
            rcp_gql, _, err_gql = self._execute_readonly_http(
                method="POST",
                url=gql_url,
                principal=clean_prin,
                slot="sec_check_graphql",
                headers={"content-type": "application/json"},
                body_b64=gql_b64,
            )
            if err_gql is None and rcp_gql is not None:
                self._probes_sent += 1
                probes_used += 1
                if rcp_gql.outcome is Outcome.OK and rcp_gql.status_code == 200:
                    body_gql = _load_body_from_cas(self._cas, rcp_gql)
                    f = audit_readonly_exposure(
                        "/graphql", 200, body_gql, target_url=gql_url, baseline=hb
                    )
                    if f is not None:
                        findings.append(f)

            # 2) High-value read-only configuration/repository fingerprint probes
            for idx, exp_path in enumerate(
                ("/openapi.json", "/actuator/env", "/.git/HEAD", "/.env")
            ):
                if self._probes_sent >= self._max_probes:
                    break
                exp_url = f"{origin}{exp_path}"
                rcp_exp, _, err_exp = self._execute_readonly_http(
                    method="GET",
                    url=exp_url,
                    principal=clean_prin,
                    slot=f"sec_check_exp_{idx}",
                )
                if err_exp is not None or rcp_exp is None:
                    continue
                self._probes_sent += 1
                probes_used += 1
                if rcp_exp.outcome is Outcome.OK and rcp_exp.status_code == 200:
                    body_exp = _load_body_from_cas(self._cas, rcp_exp)
                    f = audit_readonly_exposure(
                        exp_path, 200, body_exp, target_url=exp_url, baseline=hb
                    )
                    if f is not None:
                        findings.append(f)

        out = {
            "host": eff_host,
            "checks_run": checks_run,
            "probes_used": probes_used,
            "findings_count": len(findings),
            "findings": [item.model_dump(mode="json") for item in findings],
        }
        self._scan(out)
        with contextlib.suppress(ValueError):
            record_coverage_note(
                self._db,
                task_id=self._task_id,
                asset_key=f"SUITE {eff_host} {raw_path}",
                tried=f"security_checks:{','.join(checks_run)}",
                result="lead" if findings else "none",
                note=f"findings={len(findings)} probes={probes_used}",
                source="auto",
                canaries=self._canaries,
            )
        return out

    def list_harvested_ids(self, *, principal: str = "") -> dict[str, Any]:
        """列出探测过程中自动收割的真实归属样本 ID 及邻近 ±1 枚举候选。"""
        needle = str(principal or "").strip().lower()
        items: list[dict[str, Any]] = []
        for prin, entries in self._harvested_ids.items():
            if needle and prin != needle:
                continue
            for entry in entries:
                items.append(
                    {
                        **entry,
                        "neighbor_ids": generate_neighbor_ids(str(entry["resource_id"])),
                    }
                )
        self._scan(items)
        return {"total": len(items), "items": items}

    def _pick_harvested_sample(
        self, owner_principal: str, path_template: str
    ) -> dict[str, Any] | None:
        entries = self._harvested_ids.get(owner_principal) or []
        if not entries:
            return None
        tokens: set[str] = set()
        for raw_seg in path_template.lower().split("/"):
            seg = raw_seg.strip()
            if not seg or seg.startswith("{"):
                continue
            tokens.add(seg)
            if seg.endswith("s") and len(seg) > 2:
                tokens.add(seg[:-1])

        best: dict[str, Any] | None = None
        best_score = -1
        for entry in reversed(entries):
            fname = str(entry.get("field_name") or "").lower()
            score = 0
            if any(tok in fname for tok in tokens):
                score += 10
            if entry.get("sensitive_pointers"):
                score += 2
            if score > best_score:
                best_score = score
                best = entry
        return best

    def propose_hypothesis(
        self,
        *,
        endpoint_node_id: str,
        vuln_class: str,
        title: str,
        rationale: str,
        risk: str = "READ_ONLY",
        sample_id: str = "",
        sensitive_fields: Sequence[str] | None = None,
        write_payload_hint: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nid = str(endpoint_node_id or "").strip()
        row = read_one(
            self._db,
            "SELECT canonical_key, attrs_json FROM ekg_nodes"
            " WHERE task_id=? AND type='Endpoint' AND node_id=?",
            (self._task_id, nid),
        )
        if row is None:
            raise KeyError(f"endpoint not found: {nid!r}")

        attrs = json.loads(str(row["attrs_json"] or "{}"))
        vclass = _coerce_vuln_class(vuln_class)
        clean_risk = str(risk or "READ_ONLY").strip().upper()
        if clean_risk not in ("READ_ONLY", "STATE_MUTATING"):
            clean_risk = "READ_ONLY"
        clean_title = str(title or "").strip()[:180]
        if not clean_title:
            clean_title = f"[{vclass.value}] {row['canonical_key']} 自主规划候选假设"
        clean_rationale = str(rationale or "").strip()[:800] or "自主规划智能体依据图谱与探针提案"
        payload_hint = dict(write_payload_hint) if isinstance(write_payload_hint, dict) else {}

        self._scan(clean_title)
        self._scan(clean_rationale)
        self._scan(sample_id)
        self._scan(payload_hint)

        non_anon = [p.principal for p in self._principals.principals if p.principal != "anon"]
        owner_p = non_anon[0] if non_anon else "anon"
        other_p = non_anon[1] if len(non_anon) > 1 else None
        path_t = str(attrs.get("path_template") or "")

        param_rows = read_all(
            self._db,
            "SELECT p.attrs_json FROM ekg_edges e"
            " JOIN ekg_nodes p ON e.dst = p.node_id"
            " WHERE e.task_id=? AND e.src=? AND e.rel='HAS_PARAM' AND p.type='Parameter'",
            (self._task_id, nid),
        )
        picked = _pick_id_param(param_rows)
        harvested_hit = None
        if picked is not None:
            id_loc, picked_sample = picked
            id_param_dict = {"where": id_loc.where, "name": id_loc.name}
            explicit_or_picked = str(sample_id or picked_sample or "")
        else:
            id_param_dict = {"where": "path" if "{id" in path_t else "query", "name": "id"}
            explicit_or_picked = str(sample_id or "")

        if not explicit_or_picked:
            harvested_hit = self._pick_harvested_sample(owner_p, path_t)
        resolved_sample = (
            explicit_or_picked
            or (str(harvested_hit["resource_id"]) if harvested_hit is not None else "")
            or "1"
        )

        merged_sf: list[str] = [
            str(ptr) for ptr in (attrs.get("response_field_pointers") or []) if ptr
        ]
        if sensitive_fields:
            self._scan(list(sensitive_fields))
            for raw_ptr in sensitive_fields[:8]:
                clean_ptr = str(raw_ptr or "").strip()[:120]
                if not clean_ptr:
                    continue
                if not clean_ptr.startswith("/"):
                    clean_ptr = "/" + clean_ptr.lstrip(".")
                if clean_ptr not in merged_sf:
                    merged_sf.append(clean_ptr)
        elif not merged_sf and harvested_hit is not None:
            for ptr in harvested_hit.get("sensitive_pointers") or ():
                if isinstance(ptr, str) and ptr and ptr not in merged_sf:
                    merged_sf.append(ptr)

        hid = self._idgen.new_id("hyp")
        now = self._clock.now_ms()
        detail: dict[str, Any] = {
            "source": "webapi_autonomous_agent",
            "endpoint_key": str(row["canonical_key"]),
            "method": str(attrs.get("method") or "GET").upper(),
            "host": str(attrs.get("host") or ""),
            "path_template": path_t,
            "protocol": str(attrs.get("protocol") or "REST"),
            "id_param": id_param_dict,
            "sensitive_fields": merged_sf,
            "owner_principal": owner_p if vclass is not VulnClass.UNAUTH else "anon",
            "other_principal": other_p,
            "resource_id_owned": resolved_sample,
            "action_risk": clean_risk,
            "rationale": clean_rationale,
            "write_payload_hint": payload_hint,
            "requires_human_write_approval": clean_risk == "STATE_MUTATING",
        }
        with Writer(self._db) as writer:
            inserted_hid = writer.run(
                lambda conn: create_hypothesis(
                    conn,
                    hypothesis_id=hid,
                    task_id=self._task_id,
                    vuln_class=vclass,
                    target_endpoint_node=nid,
                    title=clean_title,
                    detail=detail,
                    created_at=now,
                ),
                name="webapi_agent_propose_hypothesis",
            )
        if inserted_hid is not None:
            self._hypothesis_ids.append(inserted_hid)
        return {
            "hypothesis_id": inserted_hid,
            "status": "PROPOSED",
            "vuln_class": vclass.value,
            "risk": clean_risk,
            "deduplicated": inserted_hid is None,
        }

    def _execute_readonly_http(
        self,
        *,
        method: str,
        url: str,
        principal: str,
        slot: str,
        headers: dict[str, str] | None = None,
        body_b64: str | None = None,
    ) -> tuple[Any, str | None, str | None]:
        assert self._egress is not None
        safe_headers = sanitize_custom_headers(headers)
        with Writer(self._db) as writer:
            intents = IntentStore(writer, self._clock, self._cas)
            seq = _next_step_seq(self._db, self._task_id)
            intent_id = self._idgen.new_id("int")
            req_model = ExecuteRequest(
                task_id=self._task_id,
                intent_id=intent_id,
                idempotency_key="pending",
                method=method,  # type: ignore[arg-type]
                url=url,  # type: ignore[arg-type]
                headers=safe_headers,
                body_b64=body_b64,
                principal=principal,
                action_risk=ActionRisk.READ_ONLY,
            )
            digest = compute_http_request_digest(
                method=req_model.method,
                url=str(req_model.url),
                principal=req_model.principal,
                body_b64=req_model.body_b64,
            )
            op_key = f"webapi_probe:{self._task_id}:seq{seq}:{digest[:12]}"
            exec_req = req_model.model_copy(update={"idempotency_key": op_key})
            intent = StepIntent(
                intent_id=intent_id,
                task_id=self._task_id,
                step_seq=seq,
                action_type=ActionType.HTTP_EXECUTE,
                action_risk=ActionRisk.READ_ONLY,
                idempotency_key=f"webapi_probe:{self._task_id}:seq{seq}",
                request_digest=digest,
            )
            has_budget = (
                read_one(
                    self._db,
                    "SELECT 1 FROM budgets WHERE task_id=? AND level='TASK' AND owner_id=? LIMIT 1",
                    (self._task_id, self._task_id),
                )
                is not None
            )
            begin_res = intents.begin(
                intent,
                precheck_charge=BudgetCharge(d_steps=1, d_http_requests=1, reason="OK"),
            )
            if begin_res.budget_outcome is not None and not begin_res.budget_outcome.ok:
                return None, None, "BUDGET_EXHAUSTED: 任务 HTTP 预算已耗尽，请调用 finish 收敛。"

            intents.mark_sent(intent_id)
            exec_rcp = self._egress.execute(exec_req)
            art_id: str | None = None
            if exec_rcp.evidence_sha256 is not None:
                sha = exec_rcp.evidence_sha256
                size_bytes = len(self._cas.get(sha))
                art_model = Artifact(
                    artifact_id=self._idgen.new_id("art"),
                    kind=ArtifactKind.HTTP_RAW,
                    trust=Trust.UNTRUSTED_EXTERNAL,
                    sha256=sha,
                    size_bytes=size_bytes,
                    media_type="application/json",
                    parent_id=None,
                    sanitized=True,
                )
                art_id = register_artifact(
                    writer, self._clock, task_id=self._task_id, artifact=art_model
                )

            step_rcp = StepReceipt(
                receipt_id=self._idgen.new_id("rcp"),
                intent_id=intent_id,
                outcome=exec_rcp.outcome,
                evidence_artifact_id=art_id,
                summary={
                    "status_code": exec_rcp.status_code,
                    "evidence_id": exec_rcp.evidence_id,
                    "slot": slot,
                    "principal": principal,
                    "gateway_op_key": op_key,
                    "attempt": exec_rcp.attempt,
                },
            )
            egress_charges_http = bool(getattr(self._egress, "has_budget_recorder", False))
            d_http = 0 if egress_charges_http else max(1, exec_rcp.attempt)
            charge_reason = "OK" if exec_rcp.outcome is Outcome.OK else "FAILED"
            charge = (
                BudgetCharge(d_steps=1, d_http_requests=d_http, reason=charge_reason)  # type: ignore[arg-type]
                if has_budget
                else None
            )
            intents.commit(
                step_rcp,
                (),
                charge=charge,
                evidence_sha256=exec_rcp.evidence_sha256,
            )
            return exec_rcp, art_id, None

    def _ensure_host_baseline(self, host: str) -> None:
        if not host or self._egress is None:
            return
        origin = f"{self._scheme}://{host}"
        if load_host_baseline(self._db, self._task_id, origin) is not None:
            return
        samples: list[BaselineSample] = []
        evidence_ids: list[str] = []
        for probe_path in (
            "/__jinni_baseline_probe_a?q=nonexistent_1",
            "/__jinni_baseline_probe_b?q=nonexistent_2",
        ):
            rcp, art_id, err = self._execute_readonly_http(
                method="GET",
                url=f"{origin}{probe_path}",
                principal="anon",
                slot="host_baseline",
            )
            if err is not None or rcp is None:
                break
            if art_id is not None:
                evidence_ids.append(art_id)
            if rcp.outcome is Outcome.OK and rcp.status_code is not None:
                samples.append(
                    BaselineSample(
                        status_code=rcp.status_code,
                        headers=rcp.response_headers_sanitized,
                        body=_load_body_from_cas(self._cas, rcp),
                    )
                )
        if len(samples) >= 2:
            hb = build_host_baseline(origin, samples)
            with Writer(self._db) as writer:
                save_host_baseline(writer, self._clock, self._task_id, origin, hb, evidence_ids)

    def verify_hypothesis(self, *, hypothesis_id: str) -> dict[str, Any]:
        if self._egress is None:
            return {
                "error": (
                    "EGRESS_UNAVAILABLE: 当前未配置出站网关（gateway_url），"
                    "无法执行动态四点差分实证。"
                )
            }
        if self._verifications_run >= self._max_verifications:
            return {
                "error": (
                    "VERIFICATION_LIMIT_REACHED: 已达到单次托管实证上限"
                    f" ({self._max_verifications})。"
                )
            }

        hid = str(hypothesis_id or "").strip()
        hyp_row = read_one(
            self._db,
            "SELECT detail_json, target_endpoint_node FROM ptg_nodes"
            " WHERE task_id=? AND node_id=? AND type='Hypothesis'",
            (self._task_id, hid),
        )
        if hyp_row is None:
            raise KeyError(f"hypothesis not found: {hid!r}")

        detail = json.loads(str(hyp_row["detail_json"] or "{}"))
        raw_sf = detail.get("sensitive_fields")
        sensitive_list: list[str] = (
            [str(s) for s in raw_sf if s] if isinstance(raw_sf, list) else []
        )
        if not sensitive_list and hyp_row["target_endpoint_node"]:
            ep_row = read_one(
                self._db,
                "SELECT attrs_json FROM ekg_nodes WHERE task_id=? AND node_id=?",
                (self._task_id, str(hyp_row["target_endpoint_node"])),
            )
            if ep_row is not None:
                ep_attrs = json.loads(str(ep_row["attrs_json"] or "{}"))
                sensitive_list = [
                    str(s) for s in (ep_attrs.get("response_field_pointers") or []) if s
                ]

        if str(detail.get("action_risk") or "READ_ONLY") != ActionRisk.STATE_MUTATING.value:
            self._ensure_host_baseline(str(detail.get("host") or ""))

        with Writer(self._db) as writer:
            orch = Orchestrator(
                db_path=self._db,
                writer=writer,
                cas=self._cas,
                clock=self._clock,
                idgen=self._idgen,
            )
            verdict = orch.run_verification(
                self._task_id,
                hid,
                egress=self._egress,
                principals=self._principals,
                sensitive_fields=tuple(sensitive_list),
                scheme=self._scheme,
            )

        self._verifications_run += 1
        if verdict.status is FindingStatus.CONFIRMED:
            self._confirmed_count += 1

        fnd_row = read_one(
            self._db,
            "SELECT finding_id FROM findings WHERE task_id=? AND hypothesis_id=? LIMIT 1",
            (self._task_id, hid),
        )
        fid = str(fnd_row["finding_id"]) if fnd_row is not None else None
        if fid is not None and fid not in self._verified_finding_ids:
            self._verified_finding_ids.append(fid)

        obs = {
            "hypothesis_id": hid,
            "finding_id": fid,
            "status": verdict.status.value,
            "reason_codes": [rc.value for rc in verdict.reason_codes],
            "questions_for_human": list(verdict.questions_for_human),
        }
        self._scan(obs)
        asset_key = str(detail.get("endpoint_key") or hid)
        cov_result = (
            "verified"
            if verdict.status is FindingStatus.CONFIRMED
            else ("none" if verdict.status is FindingStatus.RETRACTED else "blocked")
        )
        with contextlib.suppress(ValueError):
            record_coverage_note(
                self._db,
                task_id=self._task_id,
                asset_key=asset_key,
                tried=f"verify_hypothesis:{hid}",
                result=cov_result,
                evidence_ref=str(fid or hid),
                note=f"status={verdict.status.value}",
                source="auto",
                canaries=self._canaries,
            )
        return obs

    def record_coverage(
        self,
        *,
        asset_key: str,
        tried: str,
        result: str = "observed",
        evidence_ref: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        return record_coverage_note(
            self._db,
            task_id=self._task_id,
            asset_key=asset_key,
            tried=tried,
            result=result,
            evidence_ref=evidence_ref,
            note=note,
            source="agent",
            canaries=self._canaries,
        )

    def get_coverage(self, *, asset_filter: str = "", limit: int = 30) -> dict[str, Any]:
        res = query_coverage(self._db, self._task_id, asset_filter=asset_filter, limit=limit)
        self._scan(res)
        return res

    def dispatch(self, action: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if action == "list_endpoints":
                return self.list_endpoints(
                    filter_text=str(args.get("filter_text") or ""),
                    limit=int(args.get("limit", 30)),
                )
            if action == "inspect_endpoint":
                return self.inspect_endpoint(
                    endpoint_node_id=str(args.get("endpoint_node_id") or "")
                )
            if action == "list_findings":
                return self.list_findings(
                    status=str(args.get("status") or ""),
                    limit=int(args.get("limit", 20)),
                )
            if action == "list_principals":
                return self.list_principals()
            if action == "probe_readonly":
                raw_pp = args.get("path_params")
                raw_qp = args.get("query_params")
                return self.probe_readonly(
                    endpoint_node_id=str(args.get("endpoint_node_id") or ""),
                    principal=str(args.get("principal") or "anon"),
                    path_params=raw_pp if isinstance(raw_pp, dict) else None,
                    query_params=raw_qp if isinstance(raw_qp, dict) else None,
                )
            if action == "probe_url":
                raw_qp = args.get("query_params")
                raw_hdrs = args.get("headers")
                return self.probe_url(
                    path=str(args.get("path") or ""),
                    principal=str(args.get("principal") or "anon"),
                    method=str(args.get("method") or "GET"),
                    query_params=raw_qp if isinstance(raw_qp, dict) else None,
                    headers=(
                        {str(k): str(v) for k, v in raw_hdrs.items()}
                        if isinstance(raw_hdrs, dict)
                        else None
                    ),
                    host=str(args.get("host") or ""),
                )
            if action == "run_security_checks":
                raw_checks = args.get("checks")
                return self.run_security_checks(
                    checks=(
                        [str(c) for c in raw_checks if isinstance(c, str)]
                        if isinstance(raw_checks, list)
                        else None
                    ),
                    target_path=str(args.get("target_path") or "/"),
                    principal=str(args.get("principal") or "anon"),
                    host=str(args.get("host") or ""),
                )
            if action == "list_harvested_ids":
                return self.list_harvested_ids(principal=str(args.get("principal") or ""))
            if action == "propose_hypothesis":
                raw_hint = args.get("write_payload_hint")
                raw_sf = args.get("sensitive_fields")
                return self.propose_hypothesis(
                    endpoint_node_id=str(args.get("endpoint_node_id") or ""),
                    vuln_class=str(args.get("vuln_class") or "BOLA"),
                    title=str(args.get("title") or ""),
                    rationale=str(args.get("rationale") or ""),
                    risk=str(args.get("risk") or "READ_ONLY"),
                    sample_id=str(args.get("sample_id") or ""),
                    sensitive_fields=(
                        [str(s) for s in raw_sf if isinstance(s, str)]
                        if isinstance(raw_sf, list)
                        else None
                    ),
                    write_payload_hint=raw_hint if isinstance(raw_hint, dict) else None,
                )
            if action == "verify_hypothesis":
                return self.verify_hypothesis(
                    hypothesis_id=str(args.get("hypothesis_id") or "")
                )
            if action == "record_coverage":
                return self.record_coverage(
                    asset_key=str(args.get("asset_key") or ""),
                    tried=str(args.get("tried") or ""),
                    result=str(args.get("result") or "observed"),
                    evidence_ref=str(args.get("evidence_ref") or ""),
                    note=str(args.get("note") or ""),
                )
            if action == "get_coverage":
                return self.get_coverage(
                    asset_filter=str(args.get("asset_filter") or ""),
                    limit=int(args.get("limit", 30)),
                )
            raise ValueError(f"unsupported action: {action!r}")
        except CredentialLeakError:
            raise
        except (IllegalTransition, KeyError, ValueError, TypeError, OSError) as exc:
            return {"error": f"{type(exc).__name__}: {str(exc)[:180]}"}


def _charge_webapi_agent_budget(
    db_path: Path,
    task_id: str,
    *,
    prompt_tokens: int,
    completion_tokens: int,
    reason: str,
) -> None:
    try:
        with Writer(db_path) as writer:
            now = SystemClock().now_ms()

            def _txn(conn: Any) -> None:
                budget.charge(
                    conn,
                    task_id,
                    [(BudgetLevel.TASK, task_id)],
                    BudgetCharge(
                        d_steps=1,
                        d_prompt_tokens=max(0, int(prompt_tokens)),
                        d_completion_tokens=max(0, int(completion_tokens)),
                        d_http_requests=0,
                        reason=reason,  # type: ignore[arg-type]
                    ),
                    intent_id=None,
                    ts=now,
                    allow_overshoot_record=True,
                )

            writer.run(_txn, name="webapi_agent_llm_charge")
    except BudgetNotFound:
        return


def _record_webapi_agent_step(
    db_path: Path,
    task_id: str,
    *,
    payload: dict[str, Any],
    canaries: tuple[str, ...],
) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    assert_no_credentials(encoded, canaries=canaries)
    now = SystemClock().now_ms()
    with contextlib.suppress(Exception), Writer(db_path) as writer:
        writer.run(
            lambda conn: conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (task_id, now, "AGENT_STEP", task_id, encoded),
            ),
            name="webapi_agent_step",
        )


def _window_messages(messages: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    if len(messages) <= 24:
        return tuple(messages)
    return tuple([messages[0], messages[1], *messages[-22:]])


def _run_offline_strategy(toolbox: WebApiToolbox) -> None:
    listed = toolbox.list_endpoints(limit=30)["endpoints"]

    def _score(ep: dict[str, Any]) -> tuple[int, int, str]:
        sh = ep.get("source_hints") or {}
        missing_auth = 0 if isinstance(sh, dict) and sh.get("missing_auth_hint") else 1
        has_id = 0 if "{id" in str(ep.get("path_template") or "") else 1
        return (missing_auth, has_id, str(ep.get("canonical_key") or ""))

    ranked = sorted(listed, key=_score)
    proposed = 0
    for ep in ranked:
        if proposed >= 5:
            break
        sh = ep.get("source_hints") or {}
        missing_auth = bool(isinstance(sh, dict) and sh.get("missing_auth_hint"))
        path_t = str(ep.get("path_template") or "")
        method = str(ep.get("method") or "GET").upper()
        has_id = "{id" in path_t
        if not missing_auth and not has_id:
            continue
        vclass = "UNAUTH" if missing_auth and not has_id else "BOLA"
        risk = "READ_ONLY" if method in READ_ONLY_HTTP_METHODS else "STATE_MUTATING"
        res = toolbox.propose_hypothesis(
            endpoint_node_id=ep["endpoint_node_id"],
            vuln_class=vclass,
            title=f"[{vclass}] {ep['canonical_key']} 离线优先级提案",
            rationale="依据 EKG 路由参数与灰盒缺鉴权线索自动列为优先验证假设。",
            risk=risk,
        )
        if not res.get("deduplicated"):
            proposed += 1


def run_site_auto_recon(
    db_path: Path | str,
    *,
    cas_dir: Path | str,
    task_id: str,
    target_host: str,
    scope: ScopeConfig,
    principals: PrincipalsConfig,
    egress: EgressPort,
    scheme: str = "https",
    canaries: Sequence[str] = (),
    max_requests: int = 20,
    on_progress: Callable[[str, int, str], None] | None = None,
    check_cancelled: Callable[[], None] | None = None,
) -> dict[str, int]:
    """域内受控只读轻量发现：首页 / robots / sitemap / OpenAPI / Manifest / Chunk 自动入图。"""
    db = Path(db_path)
    cas = Cas(cas_dir)
    clock = SystemClock()
    idgen = UlidIdGen(clock)
    origin = f"{scheme}://{target_host}"
    cap = max(1, min(24, int(max_requests)))
    all_canaries = tuple(dict.fromkeys(s for s in canaries if s))

    toolbox = WebApiToolbox(
        db,
        cas,
        task_id=task_id,
        egress=egress,
        principals=principals,
        scheme=scheme,
        max_probes=cap,
        max_verifications=0,
        canaries=all_canaries,
    )

    requests_sent = 0
    discovered_paths: list[str] = []
    script_paths: list[str] = []
    seen_scripts: set[str] = set()
    chunk_queue: list[str] = []
    seen_chunks: set[str] = set()
    batches = []
    last_art_id: str | None = None

    def _enqueue_chunk(path: str) -> None:
        if path not in seen_scripts and path not in seen_chunks:
            seen_chunks.add(path)
            chunk_queue.append(path)

    for idx, path in enumerate(DEFAULT_RECON_PATHS):
        if requests_sent >= cap:
            break
        if check_cancelled is not None:
            check_cancelled()
        if on_progress is not None:
            pct = 45 + int((idx / max(1, len(DEFAULT_RECON_PATHS))) * 15)
            on_progress("auto_recon", pct, f"域内自动只读发现：{path}")

        rcp, art_id, err = toolbox._execute_readonly_http(
            method="GET",
            url=f"{origin}{path}",
            principal="anon",
            slot=f"auto_recon_{idx}",
        )
        if err is not None or rcp is None:
            continue
        requests_sent += 1
        if art_id:
            last_art_id = art_id
        if rcp.outcome is not Outcome.OK or rcp.status_code is None or rcp.status_code >= 400:
            continue

        body = _load_body_from_cas(cas, rcp)
        if not body:
            continue

        head = body[:1000].lstrip()
        if path in ("/openapi.json", "/swagger.json", "/v3/api-docs") or (
            head.startswith("{") and ('"openapi"' in head or '"swagger"' in head)
        ):
            with contextlib.suppress(OpenApiError, ValueError):
                oa = parse_openapi_text(
                    body, trust=Trust.UNTRUSTED_EXTERNAL, default_host=target_host
                )
                if oa.batch.nodes:
                    batches.append(oa.batch)
            continue

        if path == "/robots.txt":
            discovered_paths.extend(extract_paths_from_robots(body))
            continue

        if path == "/sitemap.xml" or "<urlset" in head.lower():
            discovered_paths.extend(extract_paths_from_sitemap(body, scope=scope))
            continue

        if "<" in head:
            scripts, links = extract_from_html(body, origin=origin, scope=scope, max_scripts=8)
            for sp in scripts:
                if sp not in seen_scripts:
                    seen_scripts.add(sp)
                    script_paths.append(sp)
            discovered_paths.extend(links)

    for m_idx, m_path in enumerate(DEFAULT_MANIFEST_PATHS):
        if requests_sent >= cap:
            break
        if check_cancelled is not None:
            check_cancelled()
        rcp, art_id, err = toolbox._execute_readonly_http(
            method="GET",
            url=f"{origin}{m_path}",
            principal="anon",
            slot=f"auto_recon_manifest_{m_idx}",
        )
        if err is not None or rcp is None:
            continue
        requests_sent += 1
        if art_id:
            last_art_id = art_id
        if rcp.outcome is not Outcome.OK or rcp.status_code is None or rcp.status_code >= 400:
            continue
        m_body = _load_body_from_cas(cas, rcp)
        if m_body and m_body.lstrip().startswith(("{", "[")):
            for mp in extract_manifest_js_paths(m_body, origin=origin, scope=scope, max_scripts=8):
                _enqueue_chunk(mp)

    scripts_scanned = 0
    for sp in script_paths[:4]:
        if requests_sent >= cap:
            break
        if check_cancelled is not None:
            check_cancelled()
        rcp, art_id, err = toolbox._execute_readonly_http(
            method="GET",
            url=f"{origin}{sp}",
            principal="anon",
            slot=f"auto_recon_js_{scripts_scanned}",
        )
        if err is not None or rcp is None:
            continue
        requests_sent += 1
        scripts_scanned += 1
        if art_id:
            last_art_id = art_id
        if rcp.outcome is not Outcome.OK or rcp.status_code is None or rcp.status_code >= 400:
            continue
        js_body = _load_body_from_cas(cas, rcp)
        if js_body:
            with contextlib.suppress(ValueError):
                js_batch = parse_js_text(js_body, origin=origin, scope=scope)
                if js_batch.nodes:
                    batches.append(js_batch)
            for cref in extract_js_chunk_refs(
                js_body, origin=origin, scope=scope, base_script_path=sp, max_chunks=8
            ):
                _enqueue_chunk(cref)

    # 首页超出前 4 个的脚本（含 modulepreload）也补入二级队列
    for extra_sp in script_paths[4:]:
        if extra_sp not in seen_chunks:
            seen_chunks.add(extra_sp)
            chunk_queue.append(extra_sp)

    chunks_scanned = 0
    for cp in chunk_queue[:8]:
        if requests_sent >= cap:
            break
        if check_cancelled is not None:
            check_cancelled()
        rcp, art_id, err = toolbox._execute_readonly_http(
            method="GET",
            url=f"{origin}{cp}",
            principal="anon",
            slot=f"auto_recon_chunk_{chunks_scanned}",
        )
        if err is not None or rcp is None:
            continue
        requests_sent += 1
        chunks_scanned += 1
        if art_id:
            last_art_id = art_id
        if rcp.outcome is not Outcome.OK or rcp.status_code is None or rcp.status_code >= 400:
            continue
        chunk_body = _load_body_from_cas(cas, rcp)
        if chunk_body:
            with contextlib.suppress(ValueError):
                chunk_batch = parse_js_text(chunk_body, origin=origin, scope=scope)
                if chunk_batch.nodes:
                    batches.append(chunk_batch)

    if discovered_paths:
        with contextlib.suppress(ValueError):
            path_batch = paths_to_ekg_batch(discovered_paths, host=target_host, scope=scope)
            if path_batch.nodes:
                batches.append(path_batch)

    endpoints_discovered = 0
    if batches:
        seen_keys: set[str] = set()
        with Writer(db) as writer:
            store = EkgStore(writer, clock, idgen)
            for b in batches:
                store.ingest(task_id, "AUTO_RECON", b, source_artifact_id=last_art_id)
                for node in b.nodes:
                    if node.type == "Endpoint" and node.canonical_key not in seen_keys:
                        seen_keys.add(node.canonical_key)
                        endpoints_discovered += 1

    return {
        "requests_sent": requests_sent,
        "endpoints_discovered": endpoints_discovered,
        "scripts_scanned": scripts_scanned,
        "chunks_scanned": chunks_scanned,
    }


def run_autonomous_webapi_agent(
    db_path: Path | str,
    *,
    cas_dir: Path | str,
    task_id: str,
    egress: EgressPort | None = None,
    runtime_config: RuntimeConfig | None = None,
    provider_override: Any = None,
    scheme: str = "https",
    focus_hint: str = "",
    canaries: Sequence[str] = (),
    max_turns: int = 20,
    max_probes: int = 30,
    max_verifications: int = 10,
    on_progress: Callable[[str, int, str], None] | None = None,
    check_cancelled: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """运行多轮自主 Web/API 规划与受控只读探测智能体。"""
    db = Path(db_path)
    cas = Cas(cas_dir)

    def _cancelled() -> None:
        if check_cancelled is not None:
            check_cancelled()

    def _progress(stage: str, pct: int, msg: str) -> None:
        if on_progress is not None:
            on_progress(stage, pct, msg)

    _cancelled()
    task_row = read_one(db, "SELECT name, config_json FROM tasks WHERE task_id=?", (task_id,))
    if task_row is None:
        raise ValueError(f"task not found: {task_id!r}")

    principals = PrincipalsConfig(principals=())
    try:
        cfg_obj = json.loads(str(task_row["config_json"] or "{}"))
        if isinstance(cfg_obj, dict) and isinstance(cfg_obj.get("principals"), dict):
            principals = PrincipalsConfig.model_validate(cfg_obj["principals"])
    except (ValueError, TypeError):
        principals = PrincipalsConfig(principals=())

    extra_secrets = [s for s in canaries if s]
    if runtime_config is not None:
        for key_val in (runtime_config.llm.extractor.api_key, runtime_config.llm.worker.api_key):
            if key_val:
                extra_secrets.append(key_val)
    all_canaries = tuple(dict.fromkeys(extra_secrets))

    toolbox = WebApiToolbox(
        db,
        cas,
        task_id=task_id,
        egress=egress,
        principals=principals,
        scheme=scheme,
        max_probes=max_probes,
        max_verifications=max_verifications,
        canaries=all_canaries,
    )

    use_live = provider_override is not None or (
        runtime_config is not None
        and runtime_config.llm.mode == "openai_compatible"
        and bool(runtime_config.llm.worker.api_key)
    )

    if not use_live:
        _progress("webapi_offline", 55, "离线策略排序端点并生成待验证假设")
        _run_offline_strategy(toolbox)
        return {
            "task_id": task_id,
            "audit_mode": "offline",
            "agent_turns": 0,
            "tool_calls": 0,
            "probes_sent": toolbox.probes_sent,
            "hypotheses_proposed": len(toolbox.hypothesis_ids),
            "hypothesis_ids": toolbox.hypothesis_ids,
            "verifications_run": 0,
            "confirmed_count": 0,
            "finding_ids": [],
            "agent_summary": "离线确定性策略已依据路由参数与灰盒线索生成优先假设。",
            "next_steps": ["配置在线模型 Key 或运行托管试跑验证所提假设。"],
            "llm_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }

    model_name = (
        runtime_config.llm.worker.model
        if runtime_config is not None and runtime_config.llm.worker.model
        else "jinni-webapi-strategist"
    )
    clean_focus = str(focus_hint or "").strip()[:400]
    if clean_focus:
        assert_no_credentials(clean_focus, canaries=all_canaries)
    principals_info = toolbox.list_principals()
    overview = {
        "task_id": task_id,
        "task_name": str(task_row["name"]),
        "egress_available": egress is not None,
        "anonymous_only": len(principals_info["principals"]) == 0,
        "focus_hint": clean_focus,
        "principals": principals_info,
        "endpoints_preview": toolbox.list_endpoints(limit=15),
        "existing_findings": toolbox.list_findings(limit=10),
        "coverage_summary": toolbox.get_coverage(limit=15),
    }
    overview_text = json.dumps(overview, ensure_ascii=False)
    assert_no_credentials(_WEBAPI_AGENT_SYSTEM_PROMPT, canaries=all_canaries)
    assert_no_credentials(overview_text, canaries=all_canaries)

    focus_line = f"（重点关注：{clean_focus}）" if clean_focus else ""
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _WEBAPI_AGENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"请围绕以下已授权 Web/API 任务{focus_line}自主规划取证步骤与只读对比探测：\n"
                f"{overview_text}"
            ),
        },
    ]

    llm_calls = 0
    prompt_tokens = 0
    completion_tokens = 0
    agent_turns = 0
    tool_calls = 0
    parse_failures = 0
    completed = False
    fallback_reason = ""
    action_turn = 0
    agent_summary = ""
    next_steps: list[str] = []

    turn_budget = max(1, int(max_turns))
    for turn in range(1, turn_budget + 1):
        _cancelled()
        pct = 25 + int((turn / turn_budget) * 65)
        _progress("webapi_react", pct, f"自主 Web/API 规划与取证第 {turn}/{turn_budget} 轮")

        windowed = _window_messages(messages)
        for msg in windowed:
            assert_no_credentials(str(msg.get("content") or ""), canaries=all_canaries)

        worker_base_url = runtime_config.llm.worker.base_url if runtime_config is not None else ""
        default_extra = _default_extra_body(model_name, worker_base_url)

        def _invoke_provider(cur_req: ProviderRequest) -> Any:
            if provider_override is not None:
                return provider_override.call(cur_req)
            assert runtime_config is not None
            wcfg = runtime_config.llm.worker
            with OpenAICompatibleProvider(
                base_url=wcfg.base_url,
                api_key=wcfg.api_key,
                timeout_s=45.0,
            ) as prov:
                return prov.call(cur_req)

        req = ProviderRequest(
            model=model_name,
            tier="WORKER",
            messages=windowed,
            tools=(),
            temperature=0.2,
            max_tokens=2400,
            extra_body=default_extra,
        )

        called_this_turn = False
        p_tok = 0
        c_tok = 0
        try:
            try:
                resp = _invoke_provider(req)
            except LLMOutputTruncated:
                if req.extra_body.get("reasoning_effort") == "none":
                    raise
                retry_req = ProviderRequest(
                    model=model_name,
                    tier="WORKER",
                    messages=windowed,
                    tools=(),
                    temperature=0.2,
                    max_tokens=2400,
                    extra_body={**req.extra_body, "reasoning_effort": "none"},
                )
                resp = _invoke_provider(retry_req)
            except LLMRouterError as exc:
                if isinstance(exc, LLMOutputTruncated) or not req.extra_body:
                    raise
                fallback_req = ProviderRequest(
                    model=model_name,
                    tier="WORKER",
                    messages=windowed,
                    tools=(),
                    temperature=0.2,
                    max_tokens=2400,
                )
                try:
                    resp = _invoke_provider(fallback_req)
                except LLMOutputTruncated:
                    retry_req = ProviderRequest(
                        model=model_name,
                        tier="WORKER",
                        messages=windowed,
                        tools=(),
                        temperature=0.2,
                        max_tokens=2400,
                        extra_body={"reasoning_effort": "none"},
                    )
                    resp = _invoke_provider(retry_req)
            called_this_turn = True
            llm_calls += 1
            agent_turns += 1
            p_tok = int(getattr(resp, "prompt_tokens", 0) or 0)
            c_tok = int(getattr(resp, "completion_tokens", 0) or 0)
            prompt_tokens += p_tok
            completion_tokens += c_tok

            raw_text = (getattr(resp, "content", "") or "").strip()
            if not raw_text:
                raise ValueError("empty LLM response")
            assert_no_credentials(raw_text, canaries=all_canaries)
            parsed = json.loads(strip_json_fence(raw_text))
            if not isinstance(parsed, dict):
                raise ValueError("response is not a JSON object")
        except CredentialLeakError as exc:
            if called_this_turn:
                _charge_webapi_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            fallback_reason = f"{type(exc).__name__}@turn{turn}"
            break
        except (LLMRouterError, LLMTransientError, OSError) as exc:
            if called_this_turn:
                _charge_webapi_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            fallback_reason = f"{type(exc).__name__}@turn{turn}"
            break
        except (ValueError, TypeError) as exc:
            if called_this_turn:
                _charge_webapi_agent_budget(
                    db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
                )
            parse_failures += 1
            if parse_failures >= 2 or turn == turn_budget:
                fallback_reason = f"{type(exc).__name__}@turn{turn}"
                break
            messages.append({"role": "assistant", "content": "{}"})
            messages.append(
                {
                    "role": "user",
                    "content": "输出不是合法 JSON 对象，请严格按 schema 输出单个 JSON 对象。",
                }
            )
            continue

        action_items: list[dict[str, Any]] = []
        raw_batch = parsed.get("actions")
        if isinstance(raw_batch, list) and raw_batch:
            for item in raw_batch[:4]:
                if isinstance(item, dict):
                    act_name = str(item.get("action") or "").strip()
                    if act_name in _ALLOWED_WEBAPI_ACTIONS:
                        action_items.append(item)
        else:
            single_action = str(parsed.get("action") or "").strip()
            if single_action in _ALLOWED_WEBAPI_ACTIONS:
                action_items.append(parsed)

        if not action_items:
            _charge_webapi_agent_budget(
                db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="FAILED"
            )
            parse_failures += 1
            if parse_failures >= 2 or turn == turn_budget:
                fallback_reason = f"InvalidAction@turn{turn}"
                break
            messages.append({"role": "assistant", "content": raw_text[:600]})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "未知 action/actions；仅可使用 list_endpoints / inspect_endpoint / "
                        "list_findings / list_principals / probe_readonly / probe_url / "
                        "run_security_checks / list_harvested_ids / propose_hypothesis / "
                        "verify_hypothesis / record_coverage / get_coverage / finish。"
                    ),
                }
            )
            continue

        action_turn += 1
        parse_failures = 0
        _charge_webapi_agent_budget(
            db, task_id, prompt_tokens=p_tok, completion_tokens=c_tok, reason="OK"
        )
        thought = str(parsed.get("thought") or "").strip()[:800]

        batch_results: list[dict[str, Any]] = []
        leak_aborted = False
        for idx, item in enumerate(action_items):
            act_name = str(item.get("action") or "").strip()
            if act_name == "finish":
                agent_summary = str(
                    item.get("summary") or parsed.get("summary") or thought
                ).strip()[:500]
                raw_next = item.get("next_steps") or parsed.get("next_steps")
                if isinstance(raw_next, list):
                    next_steps = [str(s).strip()[:160] for s in raw_next[:6] if str(s).strip()]
                step_rec = {
                    "turn": action_turn,
                    "thought": thought[:240],
                    "action": "finish",
                    "args": {"hypotheses_proposed": len(toolbox.hypothesis_ids)},
                    "observation_preview": agent_summary[:200],
                }
                try:
                    _record_webapi_agent_step(db, task_id, payload=step_rec, canaries=all_canaries)
                except CredentialLeakError:
                    leak_aborted = True
                    break
                completed = True
                break

            args = item.get("args") if isinstance(item.get("args"), dict) else {}
            try:
                obs = toolbox.dispatch(act_name, args)
                obs_json = json.dumps(obs, ensure_ascii=False)
                assert_no_credentials(obs_json, canaries=all_canaries)
            except CredentialLeakError:
                leak_aborted = True
                break

            tool_calls += 1
            step_rec = {
                "turn": action_turn,
                "batch_index": idx,
                "thought": thought[:240],
                "action": act_name,
                "args": {str(k)[:40]: str(v)[:120] for k, v in list(args.items())[:5]},
                "observation_preview": obs_json[:200],
            }
            try:
                _record_webapi_agent_step(db, task_id, payload=step_rec, canaries=all_canaries)
            except CredentialLeakError:
                leak_aborted = True
                break
            batch_results.append({"action": act_name, "result": obs})

        if leak_aborted:
            fallback_reason = f"CredentialLeakError@turn{turn}"
            break
        if completed:
            break

        messages.append({"role": "assistant", "content": raw_text[:1500]})
        if len(batch_results) == 1:
            act_lbl = batch_results[0]["action"]
            single_obs = json.dumps(batch_results[0]["result"], ensure_ascii=False)
            messages.append(
                {
                    "role": "user",
                    "content": f"工具 `{act_lbl}` 返回结果：\n{single_obs[:6500]}",
                }
            )
        else:
            multi_obs = json.dumps(batch_results, ensure_ascii=False)
            n_items = len(batch_results)
            messages.append(
                {
                    "role": "user",
                    "content": f"批量工具返回结果（共 {n_items} 项）：\n{multi_obs[:8000]}",
                }
            )

    if not completed:
        fallback_reason = fallback_reason or f"TurnBudgetExhausted@turn{turn_budget}"
        if not toolbox.hypothesis_ids:
            _run_offline_strategy(toolbox)
        if not agent_summary:
            agent_summary = "模型调用中断或触及安全降级条件，已切换离线优先级策略生成候选假设。"

    audit_mode = "offline_fallback" if fallback_reason else "autonomous_live"
    return {
        "task_id": task_id,
        "audit_mode": audit_mode,
        "fallback_reason": fallback_reason,
        "agent_turns": agent_turns,
        "tool_calls": tool_calls,
        "probes_sent": toolbox.probes_sent,
        "hypotheses_proposed": len(toolbox.hypothesis_ids),
        "hypothesis_ids": toolbox.hypothesis_ids,
        "verifications_run": toolbox.verifications_run,
        "confirmed_count": toolbox.confirmed_count,
        "finding_ids": toolbox.verified_finding_ids,
        "agent_summary": agent_summary,
        "next_steps": next_steps,
        "llm_calls": llm_calls,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
    }
