"""L2 原始证据按需下钻读取（行/字节切片、越界检查、污点标注与分页，M1-14）。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from jinni.common.errors import SpanOutOfRange
from jinni.contracts._base import ContractModel
from jinni.contracts.artifact import MAX_SPAN_BYTES, MAX_SPAN_LINES, SpanRef
from jinni.contracts.enums import Trust
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_all, read_one
from jinni.materials.taint import TaintedText


class L2ReadResult(ContractModel):
    span: SpanRef
    trust: Trust
    text: str | None = None
    tainted: TaintedText | None = None
    total_units: int
    has_more: bool = False


def _resolve_artifact_sha_and_trust(
    db_path: Path | str,
    artifact_id: str,
    *,
    task_id: str | None = None,
) -> tuple[str, Trust]:
    if task_id is not None:
        row = read_one(
            db_path,
            "SELECT sha256, trust FROM artifacts WHERE artifact_id=? AND task_id=?",
            (artifact_id, task_id),
        )
    else:
        row = read_one(
            db_path,
            "SELECT sha256, trust FROM artifacts WHERE artifact_id=?",
            (artifact_id,),
        )
    if row is not None:
        return str(row[0]), Trust(str(row[1]))

    # 兼容 ev_* 网关证据 ID：严格按 task_id 隔离并精确校验 summary_json.evidence_id
    if artifact_id.startswith("ev_"):
        if task_id is not None:
            rows = read_all(
                db_path,
                "SELECT a.sha256, a.trust, a.artifact_id, r.summary_json FROM step_receipts r"
                " JOIN artifacts a ON r.evidence_artifact_id = a.artifact_id"
                " WHERE r.task_id=? AND a.task_id=?",
                (task_id, task_id),
            )
        else:
            rows = read_all(
                db_path,
                "SELECT a.sha256, a.trust, a.artifact_id, r.summary_json FROM step_receipts r"
                " JOIN artifacts a ON r.evidence_artifact_id = a.artifact_id",
            )
        for ev_row in rows:
            if str(ev_row[2]) == artifact_id:
                return str(ev_row[0]), Trust(str(ev_row[1]))
            try:
                summary = json.loads(str(ev_row[3] or "{}"))
            except json.JSONDecodeError:
                continue
            if isinstance(summary, dict) and summary.get("evidence_id") == artifact_id:
                return str(ev_row[0]), Trust(str(ev_row[1]))

    raise KeyError(f"artifact not found: {artifact_id!r}")


def _extract_part_bytes(raw: bytes, part: str) -> bytes:
    if part == "whole":
        return raw
    # 若为结构化 HTTP 包 JSON（含 request / response 字段），提取对应分段
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw
    if isinstance(parsed, dict) and part in parsed:
        sub = parsed[part]
        if isinstance(sub, str):
            return sub.encode("utf-8")
        return json.dumps(sub, ensure_ascii=False, indent=2).encode("utf-8")
    return raw


def slice_bytes(raw: bytes, span: SpanRef) -> tuple[str, int, bool]:
    """按 SpanRef（line: 1-based 闭区间；byte: 0-based 半开区间）精确切片。"""
    part_bytes = _extract_part_bytes(raw, span.part)
    if span.unit == "byte":
        total = len(part_bytes)
        if span.start > total or span.end > total:
            raise SpanOutOfRange(
                f"byte span [{span.start}, {span.end}) out of range (total={total})"
            )
        chunk = part_bytes[span.start : span.end]
        return chunk.decode("utf-8", errors="replace"), total, span.end < total

    text = part_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        if span.start == 1 and span.end == 1:
            return "", 0, False
        raise SpanOutOfRange(f"line span [{span.start}, {span.end}] out of range (total=0)")
    if span.start > total_lines or span.end > total_lines:
        raise SpanOutOfRange(
            f"line span [{span.start}, {span.end}] out of range (total={total_lines})"
        )
    selected = "".join(lines[span.start - 1 : span.end])
    selected_bytes = len(selected.encode("utf-8"))
    if selected_bytes > MAX_SPAN_BYTES:
        raise SpanOutOfRange(
            f"line span byte size {selected_bytes} exceeds MAX_SPAN_BYTES ({MAX_SPAN_BYTES})"
        )
    return selected, total_lines, span.end < total_lines


def read(
    db_path: Path | str,
    cas: Cas,
    span: SpanRef,
    *,
    task_id: str | None = None,
) -> L2ReadResult:
    """根据 SpanRef 从 CAS 安全读取切片，并强制标注 UNTRUSTED_EXTERNAL 为 TaintedText。"""
    sha, trust = _resolve_artifact_sha_and_trust(db_path, span.artifact_id, task_id=task_id)
    raw = cas.get(sha)
    sliced, total_units, has_more = slice_bytes(raw, span)

    if trust == Trust.UNTRUSTED_EXTERNAL:
        return L2ReadResult(
            span=span,
            trust=trust,
            text=None,
            tainted=TaintedText(text=sliced, trust=trust, span=span),
            total_units=total_units,
            has_more=has_more,
        )
    return L2ReadResult(
        span=span,
        trust=trust,
        text=sliced,
        tainted=None,
        total_units=total_units,
        has_more=has_more,
    )


def read_locator(
    db_path: Path | str,
    cas: Cas,
    locator: str,
    *,
    task_id: str | None = None,
) -> L2ReadResult:
    """解析 locator 字符串并读取对应 L2 切片（与 SpanRef.parse_locator 闭环）。"""
    span = SpanRef.parse_locator(locator)
    return read(db_path, cas, span, task_id=task_id)


def iter_pages(
    db_path: Path | str,
    cas: Cas,
    artifact_id: str,
    *,
    part: str = "whole",
    unit: str = "line",
    page_size: int | None = None,
    task_id: str | None = None,
) -> Iterator[L2ReadResult]:
    """按窗口上限分页读取完整 Artifact。"""
    sha, trust = _resolve_artifact_sha_and_trust(db_path, artifact_id, task_id=task_id)
    raw = cas.get(sha)
    part_bytes = _extract_part_bytes(raw, part)

    if unit == "byte":
        step = min(page_size or MAX_SPAN_BYTES, MAX_SPAN_BYTES)
        total = len(part_bytes)
        if total == 0:
            span = SpanRef(artifact_id=artifact_id, part=part, unit="byte", start=0, end=0)  # type: ignore[arg-type]
            yield read(db_path, cas, span)
            return
        pos = 0
        while pos < total:
            end = min(pos + step, total)
            span = SpanRef(artifact_id=artifact_id, part=part, unit="byte", start=pos, end=end)  # type: ignore[arg-type]
            sliced = part_bytes[pos:end].decode("utf-8", errors="replace")
            has_more = end < total
            yield (
                L2ReadResult(
                    span=span,
                    trust=trust,
                    tainted=TaintedText(text=sliced, trust=trust, span=span),
                    total_units=total,
                    has_more=has_more,
                )
                if trust == Trust.UNTRUSTED_EXTERNAL
                else L2ReadResult(
                    span=span,
                    trust=trust,
                    text=sliced,
                    total_units=total,
                    has_more=has_more,
                )
            )
            pos = end
        return

    step = min(page_size or MAX_SPAN_LINES, MAX_SPAN_LINES)
    lines = part_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        span = SpanRef(artifact_id=artifact_id, part=part, unit="line", start=1, end=1)  # type: ignore[arg-type]
        yield read(db_path, cas, span)
        return
    start = 1
    while start <= total_lines:
        end = min(start + step - 1, total_lines)
        span = SpanRef(artifact_id=artifact_id, part=part, unit="line", start=start, end=end)  # type: ignore[arg-type]
        sliced = "".join(lines[start - 1 : end])
        has_more = end < total_lines
        yield (
            L2ReadResult(
                span=span,
                trust=trust,
                tainted=TaintedText(text=sliced, trust=trust, span=span),
                total_units=total_lines,
                has_more=has_more,
            )
            if trust == Trust.UNTRUSTED_EXTERNAL
            else L2ReadResult(
                span=span,
                trust=trust,
                text=sliced,
                total_units=total_lines,
                has_more=has_more,
            )
        )
        start = end + 1
