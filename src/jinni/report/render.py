"""FindingRecord 渲染器（JSON / Markdown，对齐 02 文档 §4，输出前校验 + 凭据扫描，M1-20）。"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from jinni.common.errors import JinniError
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
