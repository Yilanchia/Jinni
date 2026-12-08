"""共享覆盖率工作记忆（零 schema 变更，基于 events(kind='COVERAGE_NOTE')）。

为源码 ReAct 与 Web/API ReAct 智能体提供跨轮次、跨阶段的结构化记忆：
记录对哪个端点/资产尝试了什么策略、得出什么状态（observed/lead/verified/none/skip/blocked/error）
以及证据引用或卡点，防止重复盲测并支撑智能排序降权。
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from jinni.common.clock import SystemClock
from jinni.ledger.reader import read_all
from jinni.ledger.writer import Writer
from jinni.report.render import assert_no_credentials

COVERAGE_RESULTS: frozenset[str] = frozenset(
    {"observed", "lead", "verified", "none", "skip", "blocked", "error"}
)
_ALLOWED_SOURCES: frozenset[str] = frozenset({"agent", "auto", "manual"})


def record_coverage_note(
    db_path: Path | str,
    *,
    task_id: str,
    asset_key: str,
    tried: str,
    result: str = "observed",
    evidence_ref: str = "",
    note: str = "",
    source: str = "agent",
    canaries: Sequence[str] = (),
) -> dict[str, Any]:
    """向任务账本追加一条 COVERAGE_NOTE 覆盖率工作记忆（写入前全量凭据扫描）。"""
    clean_asset = str(asset_key or "").strip()[:200]
    clean_tried = str(tried or "").strip()[:240]
    clean_result = str(result or "observed").strip().lower()
    if not clean_asset or not clean_tried:
        raise ValueError("asset_key and tried must be non-empty")
    if clean_result not in COVERAGE_RESULTS:
        raise ValueError(
            f"invalid coverage result {clean_result!r}; allowed={sorted(COVERAGE_RESULTS)}"
        )
    clean_ev = str(evidence_ref or "").strip()[:160]
    clean_note = str(note or "").strip()[:400]
    clean_source = str(source or "agent").strip().lower()
    if clean_source not in _ALLOWED_SOURCES:
        clean_source = "agent"

    now = SystemClock().now_ms()
    entry: dict[str, Any] = {
        "at": now,
        "asset_key": clean_asset,
        "tried": clean_tried,
        "result": clean_result,
        "evidence_ref": clean_ev,
        "note": clean_note,
        "source": clean_source,
    }
    encoded = json.dumps(entry, ensure_ascii=False, sort_keys=True)
    assert_no_credentials(encoded, canaries=tuple(c for c in canaries if c))

    with Writer(db_path) as writer:
        writer.run(
            lambda conn: conn.execute(
                "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                (task_id, now, "COVERAGE_NOTE", clean_asset[:120], encoded),
            ),
            name="coverage_note_record",
        )
    return entry


def query_coverage(
    db_path: Path | str,
    task_id: str,
    *,
    asset_filter: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """按资产聚合读取任务的 COVERAGE_NOTE 工作记忆。"""
    cap = max(1, min(100, int(limit)))
    needle = str(asset_filter or "").strip().lower()
    rows = read_all(
        db_path,
        "SELECT event_id, ts, payload FROM events"
        " WHERE task_id=? AND kind='COVERAGE_NOTE' ORDER BY event_id ASC",
        (task_id,),
    )
    notes: list[dict[str, Any]] = []
    by_asset: dict[str, dict[str, Any]] = {}

    for r in rows:
        try:
            parsed = json.loads(str(r["payload"]))
        except ValueError:
            continue
        if not isinstance(parsed, dict):
            continue
        akey = str(parsed.get("asset_key") or "").strip()
        if not akey:
            continue
        if needle and needle not in akey.lower():
            continue
        item = {
            "event_id": int(r["event_id"]),
            "ts": int(r["ts"]),
            "asset_key": akey,
            "tried": str(parsed.get("tried") or ""),
            "result": str(parsed.get("result") or "observed"),
            "evidence_ref": str(parsed.get("evidence_ref") or ""),
            "note": str(parsed.get("note") or ""),
            "source": str(parsed.get("source") or "agent"),
        }
        notes.append(item)
        prev = by_asset.get(akey)
        attempts = (int(prev["attempts"]) if prev else 0) + 1
        by_asset[akey] = {
            "result": item["result"],
            "tried": item["tried"],
            "note": item["note"],
            "evidence_ref": item["evidence_ref"],
            "attempts": attempts,
            "updated_at": item["ts"],
        }

    return {
        "task_id": task_id,
        "total_notes": len(notes),
        "by_asset": by_asset,
        "recent": notes[-cap:],
    }
