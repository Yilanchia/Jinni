"""Runtime composition and ownership; one runtime binds to one ledger task."""

from __future__ import annotations

import json
import sqlite3
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

from jinni.common.clock import SystemClock
from jinni.common.config import ConfigError, RuntimeConfig, validate_url
from jinni.common.idgen import UlidIdGen
from jinni.contracts.ledger import BudgetCharge
from jinni.contracts.llm import LLMResponse, LLMRouterError, LLMTransientError, ModelTier
from jinni.gateway.client import HttpGatewayClient, make_ledger_budget_recorder
from jinni.gateway.port import EgressPort
from jinni.gateway.replay import ReplayEgress
from jinni.kernel.supervisor import Supervisor
from jinni.ledger import budget
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.cas import Cas
from jinni.ledger.reader import read_one
from jinni.ledger.writer import Writer
from jinni.llm.router import (
    FakeLLMProvider,
    LLMProvider,
    OpenAICompatibleProvider,
    ProviderRequest,
    RouterConfig,
    TieredLLMRouter,
    make_llm_budget_recorder,
)
from jinni.materials.extractor import RestrictedUnprivilegedExtractor
from jinni.report.render import CredentialLeakError, assert_no_credentials


def _fake_response(req: ProviderRequest) -> LLMResponse:
    """Deterministic proposals/plans only; final verdicts always come from Verifier."""
    if req.tier == "EXTRACTOR":
        payload: dict[str, Any] = {"flags": {}, "metrics": {}, "enums": {}, "spans": []}
    else:
        prompt = json.loads(str(req.messages[-1]["content"]))
        if "endpoints" in prompt:
            payload = {
                "proposals": [
                    {
                        "endpoint_node_id": ep["node_id"],
                        "endpoint_key": ep["path_template"],
                        "vuln_class": "UNAUTH" if "billing" in ep["path_template"] else "BOLA",
                        "priority": "HIGH",
                        "rationale": "Deterministic local range candidate",
                    }
                    for ep in prompt["endpoints"]
                ]
            }
        else:
            path = prompt["endpoint"]["path_template"]
            fields = (
                ["/data/order/privateNote"]
                if "graphql" in path
                else ["/tax_id"]
                if "billing" in path
                else ["/item"]
                if "workspaces" in path
                else ["/secret_note"]
                if "soft404" in path
                else ["/secret_code"]
                if "csrf" in path
                else ["/receiver_phone"]
            )
            payload = {
                "vuln_class": prompt["vuln_class"],
                "other_principal": None if prompt["vuln_class"] == "UNAUTH" else "user_b",
                "sensitive_fields": fields,
                "graphql_field_path": ["order", "privateNote"],
            }
    return LLMResponse(
        content=json.dumps(payload), prompt_tokens=32, completion_tokens=32, model=req.model
    )


class _SafeProvider(OpenAICompatibleProvider):
    """Contain provider error echoes before Supervisor can persist degradation details."""

    def __init__(self, *, canaries: tuple[str, ...] = (), **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._canaries = canaries

    def call(self, req: ProviderRequest) -> LLMResponse:
        try:
            result = super().call(req)
            keys = (*self._canaries, self._api_key if self._api_key != "ollama" else "")

            def scan(value: Any) -> None:
                if isinstance(value, str):
                    assert_no_credentials(value, canaries=keys)
                elif isinstance(value, dict):
                    for key, item in value.items():
                        scan(key)
                        scan(item)
                elif isinstance(value, (list, tuple)):
                    for item in value:
                        scan(item)

            scan(result.model_dump())
            return result
        except LLMTransientError as exc:
            raise LLMTransientError(
                "LLM service unavailable", status_code=exc.status_code
            ) from None
        except (LLMRouterError, CredentialLeakError, ValueError, TypeError):
            raise LLMRouterError("LLM provider response rejected") from None


class _LLMBinding:
    def __init__(self, writer: Writer, clock: SystemClock) -> None:
        self.writer, self.clock = writer, clock
        self.task_id: str | None = None

    def record(self, tier: ModelTier, charge: BudgetCharge) -> None:
        if self.task_id is None:
            raise ConfigError("Call runtime.start_task before using the LLM router")
        make_llm_budget_recorder(self.writer, self.clock, self.task_id)(tier, charge)

    def precheck(self, tier: ModelTier, charge: BudgetCharge) -> None:
        if self.task_id is None:
            raise ConfigError("Call runtime.start_task before using the LLM router")

        def check(conn: sqlite3.Connection) -> budget.ChargeOutcome:
            owners = budget.resolve_owners(conn, self.task_id)
            return budget.check_and_mark_exhausted(conn, self.task_id, owners, charge)

        self.writer.run(check, name="runtime_llm_precheck").raise_if_exceeded()


@dataclass
class Runtime:
    config: RuntimeConfig
    writer: Writer
    cas: Cas
    clock: SystemClock
    idgen: UlidIdGen
    egress: EgressPort
    router: TieredLLMRouter
    supervisor: Supervisor
    _binding: _LLMBinding = field(repr=False)
    _stack: ExitStack = field(repr=False)

    @property
    def task_id(self) -> str | None:
        return self._binding.task_id

    @property
    def db_path(self) -> Path:
        return self.config.data_dir / "jinni.db"

    def start_task(self, name: str = "运行时任务") -> str:
        if self.task_id is not None:
            raise ConfigError("Each runtime owns one task; build another runtime for another task")
        assert_no_credentials(name)
        tid = self.idgen.new_id("tsk")
        bid = self.idgen.new_id("bud")
        now = self.clock.now_ms()

        def create(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tasks(task_id,name,state,scope_json,created_at,updated_at)"
                " VALUES (?,?,'RUNNING','{}',?,?)",
                (tid, name, now, now),
            )
            budget.create(
                conn,
                budget_id=bid,
                task_id=tid,
                level=BudgetLevel.TASK,
                owner_id=tid,
                limits=self.config.budget,
            )

        self.writer.run(create, name="runtime_start_task")
        self._binding.task_id = tid
        return tid

    def bind_task(self, task_id: str) -> None:
        if self.task_id is not None and self.task_id != task_id:
            raise ConfigError("Each runtime owns one task; build another runtime for another task")
        if read_one(self.db_path, "SELECT 1 FROM tasks WHERE task_id=?", (task_id,)) is None:
            raise ConfigError(f"Task not found: {task_id}")
        self._binding.task_id = task_id

    def close(self) -> None:
        self._stack.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def build_runtime(config: RuntimeConfig) -> Runtime:
    """Own all resource lifetimes; startup failure closes any already-open clients/writer."""
    stack = ExitStack()
    try:
        clock = SystemClock()
        ids = UlidIdGen(clock)
        writer = stack.enter_context(Writer(config.data_dir / "jinni.db"))
        cas = Cas(config.data_dir / "blobs")
        binding = _LLMBinding(writer, clock)
        providers: dict[ModelTier, LLMProvider]
        if config.llm.mode == "fake":
            fake = FakeLLMProvider(_fake_response)
            providers = {"EXTRACTOR": fake, "WORKER": fake, "SUPERVISOR": fake}
        elif config.llm.mode == "openai_compatible":
            live = []
            canaries = (config.llm.extractor.api_key, config.llm.worker.api_key)
            for model in (config.llm.extractor, config.llm.worker):
                validate_url(model.base_url)
                key = model.api_key
                if not key:
                    # Local Ollama doesn't authenticate; use a fixed non-secret placeholder.
                    try:
                        validate_url(model.base_url, loopback=True)
                    except ConfigError:
                        raise ConfigError(
                            "Missing API key environment variable for remote LLM"
                        ) from None
                    key = "ollama"
                live.append(
                    stack.enter_context(
                        _SafeProvider(base_url=model.base_url, api_key=key, canaries=canaries)
                    )
                )
            providers = {"EXTRACTOR": live[0], "WORKER": live[1], "SUPERVISOR": live[1]}
        else:
            raise ConfigError("Unsupported LLM mode")
        router = TieredLLMRouter(
            providers,
            config=RouterConfig(
                extractor_model=config.llm.extractor.model,
                worker_model=config.llm.worker.model,
                supervisor_model=config.llm.worker.model,
            ),
            budget_recorder=binding.record,
            budget_prechecker=binding.precheck,
        )
        egress: EgressPort
        if config.gateway_url:
            validate_url(config.gateway_url)
            egress = stack.enter_context(
                HttpGatewayClient(
                    config.gateway_url,
                    clock=clock,
                    budget_recorder=make_ledger_budget_recorder(writer, clock),
                )
            )
        else:
            egress = ReplayEgress(cas, ids)
        supervisor = Supervisor(
            db_path=config.data_dir / "jinni.db",
            writer=writer,
            cas=cas,
            clock=clock,
            idgen=ids,
            router=router,
            extractor=RestrictedUnprivilegedExtractor(router, cas=cas),
        )
        return Runtime(config, writer, cas, clock, ids, egress, router, supervisor, binding, stack)
    except BaseException:
        stack.close()
        raise


def doctor(config: RuntimeConfig) -> dict[str, Any]:
    """Report safe readiness metadata only; never print URLs, env values or server bodies."""
    import httpx

    db = config.data_dir / "jinni.db"
    wal = "uninitialized"
    if db.is_file():
        row = read_one(db, "PRAGMA journal_mode")
        wal = str(row[0]).lower() if row else "unknown"
    checks: dict[str, Any] = {"config": "ok", "sqlite_wal": wal, "gateway": "not_configured"}
    checks["keys"] = {
        slot: {"env": model.api_key_env, "ready": bool(model.api_key)}
        for slot, model in (("extractor", config.llm.extractor), ("worker", config.llm.worker))
    }
    if config.gateway_url:
        try:
            with httpx.Client(trust_env=False, follow_redirects=False, timeout=2) as client:
                response = client.get(config.gateway_url.rstrip("/") + "/health")
            checks["gateway"] = "ok" if response.status_code == 200 else "unhealthy"
        except httpx.HTTPError:
            checks["gateway"] = "offline"
    checks["ok"] = wal in ("wal", "uninitialized") and checks["gateway"] in (
        "ok",
        "offline",
        "not_configured",
    )
    if config.llm.mode == "openai_compatible":
        for model in (config.llm.extractor, config.llm.worker):
            if not model.api_key:
                try:
                    validate_url(model.base_url, loopback=True)
                except ConfigError:
                    checks["ok"] = False
    return checks
