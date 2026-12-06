"""精简 EKG（客观证据图）构建与单事务批导入（M1-12）。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from jinni.common.clock import Clock
from jinni.common.idgen import IdGen
from jinni.contracts.ekg import EdgeRel, EkgEdgeSpec, EkgIngestBatch, EkgNodeSpec, NodeType
from jinni.contracts.enums import Trust
from jinni.graph.delta import GraphDelta, compute_delta, save_delta
from jinni.ledger.faults import fault_point
from jinni.ledger.writer import Writer

__all__ = [
    "EdgeRel",
    "EkgEdgeSpec",
    "EkgIngestBatch",
    "EkgNodeSpec",
    "EkgStore",
    "NodeType",
    "create_snapshot",
    "ingest_batch",
    "make_node_id",
]


def make_node_id(node_type: NodeType, canonical_key: str, *, task_id: str) -> str:
    """确定性节点 ID：<type>:<sha1(task_id\\0canonical_key)[:16]>（支持单库多任务隔离）。"""
    raw = f"{task_id}\x00{canonical_key}".encode()
    digest = hashlib.sha1(raw).hexdigest()[:16]
    return f"{node_type}:{digest}"


def _merge_trust(a: str, b: str) -> str:
    if a == Trust.UNTRUSTED_EXTERNAL or b == Trust.UNTRUSTED_EXTERNAL:
        return Trust.UNTRUSTED_EXTERNAL.value
    return Trust.TRUSTED_LOCAL.value


def _merge_attrs(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    merged = dict(old)
    for k, v in new.items():
        if k in merged and isinstance(merged[k], list) and isinstance(v, list):
            combined = list(merged[k])
            for item in v:
                if item not in combined:
                    combined.append(item)
            try:
                merged[k] = sorted(combined)
            except TypeError:
                merged[k] = combined
        else:
            merged[k] = v
    return merged


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def create_snapshot(
    conn: sqlite3.Connection,
    *,
    snapshot_id: str,
    task_id: str,
    source_kind: str,
    created_at: int,
    source_artifact_id: str | None = None,
) -> str:
    row = conn.execute(
        "SELECT COALESCE(MAX(seq), 0) FROM snapshots WHERE task_id=?",
        (task_id,),
    ).fetchone()
    next_seq = int(row[0]) + 1 if row else 1
    conn.execute(
        "INSERT INTO snapshots"
        "(snapshot_id, task_id, seq, source_kind, source_artifact_id, created_at)"
        " VALUES (?,?,?,?,?,?)",
        (snapshot_id, task_id, next_seq, source_kind, source_artifact_id, created_at),
    )
    return snapshot_id


def ingest_batch(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    snapshot_id: str,
    batch: EkgIngestBatch,
) -> list[dict[str, Any]]:
    """在当前事务内幂等 upsert 节点与边，返回发生属性变更的既有节点摘要。"""
    changed_nodes: list[dict[str, Any]] = []

    for node in batch.nodes:
        nid = make_node_id(node.type, node.canonical_key, task_id=task_id)
        existing = conn.execute(
            "SELECT attrs_json, trust FROM ekg_nodes"
            " WHERE task_id=? AND type=? AND canonical_key=?",
            (task_id, node.type, node.canonical_key),
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO ekg_nodes"
                "(node_id, task_id, type, canonical_key, attrs_json, trust,"
                " first_seen_snapshot, last_seen_snapshot)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (
                    nid,
                    task_id,
                    node.type,
                    node.canonical_key,
                    _canonical_json(node.attrs),
                    node.trust.value,
                    snapshot_id,
                    snapshot_id,
                ),
            )
        else:
            old_attrs = json.loads(existing[0])
            merged = _merge_attrs(old_attrs, node.attrs)
            new_trust = _merge_trust(existing[1], node.trust.value)
            old_json = _canonical_json(old_attrs)
            new_json = _canonical_json(merged)
            conn.execute(
                "UPDATE ekg_nodes SET attrs_json=?, trust=?, last_seen_snapshot=?"
                " WHERE task_id=? AND type=? AND canonical_key=?",
                (new_json, new_trust, snapshot_id, task_id, node.type, node.canonical_key),
            )
            if old_json != new_json or existing[1] != new_trust:
                changed_nodes.append(
                    {
                        "kind": "node",
                        "node_id": nid,
                        "type": node.type,
                        "canonical_key": node.canonical_key,
                        "reason": "attrs_changed",
                    }
                )

    fault_point("during_import_batch")

    for edge in batch.edges:
        src_id = make_node_id(edge.src_type, edge.src_key, task_id=task_id)
        dst_id = make_node_id(edge.dst_type, edge.dst_key, task_id=task_id)
        new_edge_json = _canonical_json(edge.attrs)
        existing_edge = conn.execute(
            "SELECT attrs_json FROM ekg_edges WHERE task_id=? AND src=? AND dst=? AND rel=?",
            (task_id, src_id, dst_id, edge.rel),
        ).fetchone()
        if existing_edge is None:
            conn.execute(
                "INSERT INTO ekg_edges(task_id, src, dst, rel, attrs_json, snapshot_id)"
                " VALUES (?,?,?,?,?,?)",
                (task_id, src_id, dst_id, edge.rel, new_edge_json, snapshot_id),
            )
        elif _canonical_json(json.loads(existing_edge[0])) != new_edge_json:
            conn.execute(
                "UPDATE ekg_edges SET attrs_json=?, snapshot_id=?"
                " WHERE task_id=? AND src=? AND dst=? AND rel=?",
                (new_edge_json, snapshot_id, task_id, src_id, dst_id, edge.rel),
            )

    return changed_nodes


class EkgStore:
    """EKG 写入门面：所有写操作经由单写者 Writer，单事务完成快照+批导入+差分。"""

    def __init__(self, writer: Writer, clock: Clock, idgen: IdGen) -> None:
        self._writer = writer
        self._clock = clock
        self._idgen = idgen

    def ingest(
        self,
        task_id: str,
        source_kind: str,
        batch: EkgIngestBatch,
        *,
        source_artifact_id: str | None = None,
    ) -> tuple[str, GraphDelta]:
        snapshot_id = self._idgen.new_id("snp")
        delta_id = f"dlt_{snapshot_id[4:]}"
        now = self._clock.now_ms()

        def _txn(conn: sqlite3.Connection) -> GraphDelta:
            prev_row = conn.execute(
                "SELECT snapshot_id FROM snapshots WHERE task_id=? ORDER BY seq DESC LIMIT 1",
                (task_id,),
            ).fetchone()
            prev_snapshot = str(prev_row[0]) if prev_row is not None else None

            create_snapshot(
                conn,
                snapshot_id=snapshot_id,
                task_id=task_id,
                source_kind=source_kind,
                created_at=now,
                source_artifact_id=source_artifact_id,
            )
            changed_nodes = ingest_batch(
                conn,
                task_id=task_id,
                snapshot_id=snapshot_id,
                batch=batch,
            )
            delta = compute_delta(
                conn,
                delta_id=delta_id,
                task_id=task_id,
                from_snapshot=prev_snapshot,
                to_snapshot=snapshot_id,
                changed_nodes=changed_nodes,
            )
            save_delta(conn, delta)
            return delta

        delta = self._writer.run(_txn, name="ekg_ingest")
        return snapshot_id, delta
