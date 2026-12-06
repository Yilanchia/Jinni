"""M1 离线 ReplayEgress 回放后端（M1-18）。

特性：
- 零网络 I/O：仅从内存/YAML 回放脚本与 HAR ObservedExchange 库匹配响应
- 严格计数调用次数（call_count），供强杀/不重试断言
- 遵守 ExecuteRequest/ExecuteReceipt E1–E4 契约不变量
- 响应头/体先经 sanitize_entry 脱敏后再写入 CAS，返回含 ev_* evidence_id 与 sha256 的回执
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from jinni.common.idgen import IdGen
from jinni.contracts._base import ContractModel
from jinni.contracts.egress import ExecuteReceipt, ExecuteRequest
from jinni.contracts.enums import ActionRisk, Outcome, PolicyBlock
from jinni.ledger.cas import Cas
from jinni.packs.webapi.har import ObservedExchange
from jinni.packs.webapi.sanitize import sanitize_entry

_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class ReplayStub(ContractModel):
    """单条预置回放响应（来自 replay_script.yaml 或 HAR 样本）。"""

    principal: str
    method: str
    url: str
    status_code: int = 200
    headers: dict[str, str] = {}
    body: str = ""
    elapsed_ms: int = 5
    body_contains: str | None = None


def _key(principal: str, method: str, url: str) -> tuple[str, str, str]:
    return (principal.strip(), method.strip().upper(), url.strip())


def load_replay_script(path: Path | str) -> list[ReplayStub]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("responses"), list):
        raise ValueError("replay_script.yaml must contain a 'responses' list")
    stubs: list[ReplayStub] = []
    for item in raw["responses"]:
        if not isinstance(item, dict):
            continue
        stubs.append(
            ReplayStub(
                principal=str(item["principal"]),
                method=str(item["method"]).upper(),
                url=str(item["url"]),
                status_code=int(item.get("status_code", 200)),
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                body=str(item.get("body", "")),
                elapsed_ms=int(item.get("elapsed_ms", 5)),
                body_contains=(
                    str(item["body_contains"]) if item.get("body_contains") is not None else None
                ),
            )
        )
    return stubs


class ReplayEgress:
    """实现 EgressPort Protocol 的 M1 离线回放后端。"""

    def __init__(
        self,
        cas: Cas,
        idgen: IdGen,
        *,
        stubs: list[ReplayStub] | tuple[ReplayStub, ...] = (),
        exchanges: list[ObservedExchange] | tuple[ObservedExchange, ...] = (),
    ) -> None:
        self._cas = cas
        self._idgen = idgen
        self._call_count = 0
        self._table: dict[tuple[str, str, str], ReplayStub] = {}
        self._body_stubs: dict[tuple[str, str, str], list[ReplayStub]] = {}
        self._evidence_index: dict[str, tuple[str, str]] = {}  # ev_id -> (sha256, sanitized_body)

        for ex in exchanges:
            k = _key(ex.principal, ex.method, ex.url)
            self._table[k] = ReplayStub(
                principal=ex.principal,
                method=ex.method,
                url=ex.url,
                status_code=ex.status_code or 200,
                headers=dict(ex.response_headers),
                body=ex.response_body,
                elapsed_ms=max(0, int(ex.elapsed_ms)),
            )
        # 显式脚本覆盖 HAR 同键样本；带 body_contains 的桩单独建表优先匹配
        for st in stubs:
            k = _key(st.principal, st.method, st.url)
            if st.body_contains is not None:
                self._body_stubs.setdefault(k, []).append(st)
            else:
                self._table[k] = st

    @property
    def call_count(self) -> int:
        return self._call_count

    def get_evidence_body(self, evidence_id: str) -> str | None:
        item = self._evidence_index.get(evidence_id)
        return item[1] if item is not None else None

    def execute(self, req: ExecuteRequest) -> ExecuteReceipt:
        self._call_count += 1

        # E3 写操作门禁 & E5 method/action_risk 双向复核
        if req.action_risk is ActionRisk.STATE_MUTATING and (
            req.method in _READ_ONLY_METHODS or req.approval is None
        ):
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.WRITE_NOT_APPROVED,
                elapsed_ms=0,
                attempt=0,
            )
        if (
            req.method in ("PUT", "PATCH", "DELETE")
            and req.action_risk is not ActionRisk.STATE_MUTATING
        ):
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.BLOCKED_BY_POLICY,
                block_reason=PolicyBlock.WRITE_NOT_APPROVED,
                elapsed_ms=0,
                attempt=0,
            )

        req_key = _key(req.principal, req.method, str(req.url))
        stub: ReplayStub | None = None
        if req_key in self._body_stubs and req.body_b64 is not None:
            import base64

            req_body_text = base64.b64decode(req.body_b64).decode("utf-8", errors="replace")
            for cand in self._body_stubs[req_key]:
                if cand.body_contains is not None and cand.body_contains in req_body_text:
                    stub = cand
                    break
        if stub is None:
            stub = self._table.get(req_key)
        if stub is None:
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.TRANSPORT_ERROR,
                elapsed_ms=0,
                attempt=1,
            )

        # 报文先脱敏再入 CAS
        synthetic_entry: dict[str, Any] = {
            "request": {
                "method": req.method,
                "url": str(req.url),
                "headers": [{"name": k, "value": v} for k, v in req.headers.items()],
            },
            "response": {
                "status": stub.status_code,
                "headers": [{"name": k, "value": v} for k, v in stub.headers.items()],
                "content": {
                    "mimeType": stub.headers.get("Content-Type", "application/json"),
                    "text": stub.body,
                },
            },
        }
        sanitized, _ = sanitize_entry(synthetic_entry)
        if sanitized is None:
            return ExecuteReceipt(
                intent_id=req.intent_id,
                outcome=Outcome.TRANSPORT_ERROR,
                elapsed_ms=0,
                attempt=1,
            )

        resp_obj = sanitized["response"]
        san_headers = {
            str(h["name"]): str(h["value"])
            for h in resp_obj.get("headers", [])
            if isinstance(h, dict)
        }
        san_body = str(resp_obj.get("content", {}).get("text", ""))
        redirect_loc = san_headers.get("Location") or san_headers.get("location")

        cas_payload = json.dumps(sanitized, sort_keys=True, ensure_ascii=False).encode("utf-8")
        sha = self._cas.put(cas_payload)
        ev_id = self._idgen.new_id("ev")
        self._evidence_index[ev_id] = (sha, san_body)

        outcome = Outcome.UPSTREAM_ERROR if stub.status_code >= 500 else Outcome.OK
        return ExecuteReceipt(
            intent_id=req.intent_id,
            outcome=outcome,
            status_code=stub.status_code,
            response_headers_sanitized=san_headers,
            evidence_id=ev_id,
            evidence_sha256=sha,
            redirect_location=redirect_loc,
            elapsed_ms=stub.elapsed_ms,
            attempt=1,
        )
