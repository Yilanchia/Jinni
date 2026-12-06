"""FindingRecord 渲染器（JSON / Markdown，对齐 02 文档 §4，输出前校验 + 凭据扫描，M1-20）。"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from jinni.common.errors import JinniError
from jinni.contracts.enums import VulnClass
from jinni.contracts.finding import FindingRecord

_CREDENTIAL_LEAK_RE = re.compile(
    r"(?:"
    r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"
    r"|\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*"
    r"|\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}"
    r"|\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"
    r")",
    re.IGNORECASE,
)


class CredentialLeakError(JinniError):
    """输出渲染中检测到疑似未脱敏凭据。"""


def assert_no_credentials(text: str, *, canaries: Iterable[str] = ()) -> None:
    if _CREDENTIAL_LEAK_RE.search(text):
        raise CredentialLeakError("detected unredacted credential pattern in rendered output")
    for c in canaries:
        if c and c in text:
            raise CredentialLeakError("detected canary credential in rendered output")


def validate_records(records: Iterable[FindingRecord]) -> tuple[FindingRecord, ...]:
    return tuple(FindingRecord.model_validate(r.model_dump()) for r in records)


def render_json(
    records: Iterable[FindingRecord],
    *,
    canaries: Iterable[str] = (),
) -> str:
    validated = validate_records(records)
    payload = [r.model_dump(mode="json") for r in validated]
    out = json.dumps(payload, indent=2, ensure_ascii=False)
    assert_no_credentials(out, canaries=canaries)
    return out


def render_markdown(
    records: Iterable[FindingRecord],
    *,
    canaries: Iterable[str] = (),
) -> str:
    validated = validate_records(records)
    if not validated:
        return "# Jinni Findings\n\n_暂无结论记录。_\n"

    lines: list[str] = ["# Jinni Findings", ""]
    for rec in validated:
        lines.extend(
            [
                f"## [{rec.status.value}] {rec.title}",
                "",
                f"- **finding_id**: `{rec.finding_id}`",
                f"- **vuln_class**: `{rec.vuln_class.value}`",
                f"- **target**: `{rec.target}`",
                f"- **reason_codes**: `{', '.join(r.value for r in rec.reason_codes)}`",
                f"- **reasoning_summary**: {rec.reasoning_summary}",
                "",
                "### Evidence Chain",
                "",
            ]
        )
        if not rec.evidence_chain:
            lines.append("- _无证据条目_")
        else:
            for ev in rec.evidence_chain:
                lines.append(
                    f"- **{ev.role.value}** (`{ev.principal}`, `{ev.gateway_evidence_id}`): "
                    f"`{ev.artifact_locator}` — {ev.summary}"
                )
        if rec.unverified_boundaries:
            lines.extend(["", "### Unverified Boundaries", ""])
            for ub in rec.unverified_boundaries:
                lines.append(f"- {ub}")
        if rec.questions_for_human:
            lines.extend(["", "### Questions for Human", ""])
            for q in rec.questions_for_human:
                lines.append(f"- {q}")
        cm = rec.cost_metrics
        lines.extend(
            [
                "",
                "### Cost Metrics",
                "",
                f"- llm_calls={cm.llm_calls}, prompt_tokens={cm.prompt_tokens}, "
                f"completion_tokens={cm.completion_tokens}, "
                f"http_requests_sent={cm.http_requests_sent}",
                "",
            ]
        )

    out = "\n".join(lines)
    assert_no_credentials(out, canaries=canaries)
    return out


_REMEDIATION_BY_CLASS: dict[VulnClass, tuple[str, ...]] = {
    VulnClass.BOLA: (
        "在服务端根据当前已鉴权会话主体（`session.user_id` / `tenant_id`）"
        "校验目标对象归属权限（Ownership Check），"
        "严禁仅凭请求路径或参数中的资源 ID 直接读写数据。",
        "越权或资源不存在时统一返回相同错误码与响应模板，"
        "避免通过状态码或响应体长度泄露对象存在性。",
    ),
    VulnClass.BFLA: (
        "对管理端/敏感功能路由在网关与业务逻辑层同时施加基于角色或权限点的"
        "强制访问控制（RBAC/ABAC），默认拒绝（Fail-Closed）未显式授权的调用。",
    ),
    VulnClass.UNAUTH: (
        "为该端点接入统一的认证中间件，确保未携带有效会话凭据的匿名请求一律拒绝"
        "（401 Unauthorized）；若为调试或内部接口，应在生产构建或网关入口彻底下线屏蔽。",
    ),
}


def _sanitized_curl(target: str) -> str:
    parts = target.strip().split(None, 2)
    if len(parts) == 3 and parts[0].isalpha():
        method, host, path = parts
        url = f"https://{host}{path}" if path.startswith("/") else f"https://{host}/{path}"
        return (
            f'curl -i -X {method.upper()} "{url}" '
            '-H "Authorization: <REDACTED_TOKEN>"'
        )
    return f'# Target: {target}\ncurl -i -H "Authorization: <REDACTED_TOKEN>" "https://<REDACTED_HOST>/"'


def render_src_report(
    record: FindingRecord,
    *,
    task_name: str = "",
    canaries: Iterable[str] = (),
) -> str:
    """渲染可直接用于 SRC 提交的脱敏 Markdown 漏洞报告（导出前强制凭据扫描）。"""
    rec = FindingRecord.model_validate(record.model_dump())
    reasons = ", ".join(r.value for r in rec.reason_codes) or "NONE"
    lines: list[str] = [
        f"# [{rec.status.value}] {rec.title}",
        "",
        "## 1. 漏洞概览",
        "",
        f"- **任务名称**: {task_name or 'N/A'}",
        f"- **结论编号**: `{rec.finding_id}`",
        f"- **风险类别**: `{rec.vuln_class.value}`",
        f"- **当前状态**: `{rec.status.value}`",
        f"- **影响端点**: `{rec.target}`",
        f"- **裁决依据码**: `{reasons}`",
        "",
        "## 2. 判定摘要",
        "",
        rec.reasoning_summary,
        "",
        "## 3. 脱敏复现步骤（请手动填入授权测试账号凭据）",
        "",
        "```bash",
        _sanitized_curl(rec.target),
        "```",
        "",
        "## 4. 四点差分证据链",
        "",
    ]
    if not rec.evidence_chain:
        lines.append("- _暂无网关证据链记录_")
    else:
        for ev in rec.evidence_chain:
            lines.append(
                f"- **{ev.role.value}** (`principal={ev.principal}`, "
                f"`evidence_id={ev.gateway_evidence_id}`): "
                f"`{ev.artifact_locator}` — {ev.summary}"
            )
    if rec.unverified_boundaries:
        lines.extend(["", "## 5. 未验证边界", ""])
        for ub in rec.unverified_boundaries:
            lines.append(f"- {ub}")
    if rec.questions_for_human:
        lines.extend(["", "## 6. 需人工补充核查项", ""])
        for q in rec.questions_for_human:
            lines.append(f"- {q}")

    lines.extend(["", "## 7. 修复建议", ""])
    tips = _REMEDIATION_BY_CLASS.get(rec.vuln_class, _REMEDIATION_BY_CLASS[VulnClass.BOLA])
    for tip in tips:
        lines.append(f"- {tip}")

    cm = rec.cost_metrics
    lines.extend(
        [
            "",
            "## 8. 成本与审计指标",
            "",
            f"- llm_calls={cm.llm_calls}, prompt_tokens={cm.prompt_tokens}, "
            f"completion_tokens={cm.completion_tokens}, http_requests_sent={cm.http_requests_sent}",
            "",
        ]
    )
    out = "\n".join(lines)
    assert_no_credentials(out, canaries=canaries)
    return out
