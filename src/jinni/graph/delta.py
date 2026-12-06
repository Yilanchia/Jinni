"""EKG 快照增量差分（M1-12）。"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from jinni.contracts._base import ContractModel


class GraphDelta(ContractModel):
    delta_id: str
    task_id: str
    from_snapshot: str | None = None
    to_snapshot: str
    added: tuple[dict[str, Any], ...] = ()
    changed: tuple[dict[str, Any], ...] = ()
    removed: tuple[dict[str, Any], ...] = ()
    is_empty: bool = True


def compute_delta(
    conn: sqlite3.Connection,
    *,
    delta_id: str,
    task_id: str,
    from_snapshot: str | None,
    to_snapshot: str,
    changed_nodes: list[dict[str, Any]] | None = None,
) -> GraphDelta:
    """基于当前事务内的 EKG 状态计算快照差分。"""
    added_rows = conn.execute(
        "SELECT node_id, type, canonical_key, trust FROM ekg_nodes"
        " WHERE task_id=? AND first_seen_snapshot=? ORDER BY node_id",
        (task_id, to_snapshot),
    ).fetchall()
    added: list[dict[str, Any]] = [
        {
            "kind": "node",
            "node_id": r[0],
            "type": r[1],
            "canonical_key": r[2],
            "trust": r[3],
        }
        for r in added_rows
    ]

    # 新增边（仅当边在本快照首次创建或更新了 attrs 时 snapshot_id == to_snapshot）
    edge_rows = conn.execute(
        "SELECT src, dst, rel FROM ekg_edges"
        " WHERE task_id=? AND snapshot_id=? ORDER BY src, dst, rel",
        (task_id, to_snapshot),
    ).fetchall()
    added_node_ids = {item["node_id"] for item in added}
    changed_list: list[dict[str, Any]] = list(changed_nodes or [])
    seen_changed_ids = {item["node_id"] for item in changed_list if "node_id" in item}

    for src, dst, rel in edge_rows:
        if src in added_node_ids or dst in added_node_ids:
            added.append({"kind": "edge", "src": src, "dst": dst, "rel": rel})
        elif src not in seen_changed_ids:
            # 既有节点挂接了新边（例如参数签名变化：Endpoint 新增 HAS_PARAM）
            row = conn.execute(
                "SELECT type, canonical_key FROM ekg_nodes WHERE node_id=?",
                (src,),
            ).fetchone()
            if row is not None:
                changed_list.append(
                    {
                        "kind": "node",
                        "node_id": src,
                        "type": row[0],
                        "canonical_key": row[1],
                        "reason": f"edge:{rel}",
                    }
                )
                seen_changed_ids.add(src)

    is_empty = not added and not changed_list
    delta = GraphDelta(
        delta_id=delta_id,
        task_id=task_id,
        from_snapshot=from_snapshot,
        to_snapshot=to_snapshot,
        added=tuple(added),
        changed=tuple(changed_list),
        removed=(),
        is_empty=is_empty,
    )
    return delta


def save_delta(conn: sqlite3.Connection, delta: GraphDelta) -> None:
    conn.execute(
        "INSERT INTO graph_deltas"
        "(delta_id, task_id, from_snapshot, to_snapshot,"
        " added_json, changed_json, removed_json, is_empty)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (
            delta.delta_id,
            delta.task_id,
            delta.from_snapshot,
            delta.to_snapshot,
            json.dumps(list(delta.added), sort_keys=True, ensure_ascii=False),
            json.dumps(list(delta.changed), sort_keys=True, ensure_ascii=False),
            json.dumps(list(delta.removed), sort_keys=True, ensure_ascii=False),
            1 if delta.is_empty else 0,
        ),
    )
