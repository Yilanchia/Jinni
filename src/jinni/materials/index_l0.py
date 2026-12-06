"""L0 全局目录索引生成（0-Token 确定性解析，M1-14）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from jinni.contracts._base import ContractModel
from jinni.contracts.enums import Trust
from jinni.ledger.reader import read_all, read_one
from jinni.materials.taint import propagate_trust


class L0RouteEntry(ContractModel):
    canonical_key: str
    method: str
    host: str
    path_template: str
    protocol: str
    status_codes: tuple[int, ...] = ()
    change_tag: Literal["NEW", "MODIFIED", "UNCHANGED"] = "UNCHANGED"
    trust: Trust = Trust.UNTRUSTED_EXTERNAL


class L0Index(ContractModel):
    task_id: str
    snapshot_id: str | None = None
    routes: tuple[L0RouteEntry, ...] = ()
    status_distribution: dict[int, int] = {}
    trust: Trust = Trust.TRUSTED_LOCAL


def build(
    db_path: Path | str,
    task_id: str,
    *,
    snapshot_id: str | None = None,
) -> L0Index:
    """从 EKG 与最近快照差分构建确定性 L0 路由索引。"""
    target_snap = snapshot_id
    if target_snap is None:
        snap_row = read_one(
            db_path,
            "SELECT snapshot_id FROM snapshots WHERE task_id=? ORDER BY seq DESC LIMIT 1",
            (task_id,),
        )
        target_snap = str(snap_row[0]) if snap_row is not None else None

    added_ids: set[str] = set()
    modified_ids: set[str] = set()
    if target_snap is not None:
        delta_row = read_one(
            db_path,
            "SELECT added_json, changed_json FROM graph_deltas"
            " WHERE task_id=? AND to_snapshot=?",
            (task_id, target_snap),
        )
        if delta_row is not None:
            for item in json.loads(str(delta_row[0])):
                if isinstance(item, dict) and item.get("kind") == "node":
                    added_ids.add(str(item["node_id"]))
            for item in json.loads(str(delta_row[1])):
                if isinstance(item, dict) and item.get("kind") == "node":
                    modified_ids.add(str(item["node_id"]))

    rows = read_all(
        db_path,
        "SELECT node_id, canonical_key, attrs_json, trust, first_seen_snapshot"
        " FROM ekg_nodes WHERE task_id=? AND type='Endpoint' ORDER BY canonical_key ASC",
        (task_id,),
    )

    routes: list[L0RouteEntry] = []
    status_dist: dict[int, int] = {}
    trusts: list[Trust] = []

    for row in rows:
        nid = str(row[0])
        ckey = str(row[1])
        attrs = json.loads(str(row[2]))
        node_trust = Trust(str(row[3]))
        trusts.append(node_trust)

        codes = tuple(
            sorted(int(c) for c in attrs.get("status_codes", []) if isinstance(c, int))
        )
        for c in codes:
            status_dist[c] = status_dist.get(c, 0) + 1

        tag: Literal["NEW", "MODIFIED", "UNCHANGED"] = "UNCHANGED"
        if target_snap is not None:
            if nid in added_ids or str(row[4]) == target_snap:
                tag = "NEW"
            elif nid in modified_ids:
                tag = "MODIFIED"

        routes.append(
            L0RouteEntry(
                canonical_key=ckey,
                method=str(attrs.get("method", "")),
                host=str(attrs.get("host", "")),
                path_template=str(attrs.get("path_template", "")),
                protocol=str(attrs.get("protocol", "REST")),
                status_codes=codes,
                change_tag=tag,
                trust=node_trust,
            )
        )

    agg_trust = propagate_trust(*trusts) if trusts else Trust.TRUSTED_LOCAL
    return L0Index(
        task_id=task_id,
        snapshot_id=target_snap,
        routes=tuple(routes),
        status_distribution=dict(sorted(status_dist.items())),
        trust=agg_trust,
    )
