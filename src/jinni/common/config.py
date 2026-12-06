"""Typed TOML configuration; secrets are read lazily and never serialized."""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from jinni.contracts.ledger import BudgetLimits


class ConfigError(ValueError):
    """Configuration errors deliberately omit input values, including parser snippets."""


def validate_url(value: str, *, loopback: bool = False) -> str:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or "\\" in value
            or any(ord(c) <= 32 or ord(c) == 127 for c in value)
        ):
            raise ValueError
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError
        # Numeric addresses only: no DNS or localhost resolution/rebinding ambiguity.
        if loopback and not ipaddress.ip_address(parsed.hostname).is_loopback:
            raise ValueError
    except ValueError:
        raise ConfigError(
            "Invalid URL; expected HTTP(S) without credentials/query/fragment"
            + (" and a numeric loopback address" if loopback else "")
        ) from None
    return value.rstrip("/")


@dataclass(frozen=True)
class ModelConfig:
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "qwen2.5:7b"
    api_key_env: str = "JINNI_LLM_API_KEY"

    @property
    def api_key(self) -> str:
        """No secret is a dataclass field, so repr/asdict cannot disclose one."""
        return os.environ.get(self.api_key_env, "").strip()


@dataclass(frozen=True)
class LLMConfig:
    mode: Literal["fake", "openai_compatible"] = "fake"
    extractor: ModelConfig = field(
        default_factory=lambda: ModelConfig(api_key_env="JINNI_EXTRACTOR_API_KEY")
    )
    worker: ModelConfig = field(default_factory=ModelConfig)


@dataclass(frozen=True)
class RuntimeConfig:
    data_dir: Path = Path("data")
    gateway_url: str | None = None
    range_url: str = "https://127.0.0.1:9443"
    range_backend: Literal["asgi", "loopback"] = "asgi"
    llm: LLMConfig = field(default_factory=LLMConfig)
    budget: BudgetLimits = field(
        default_factory=lambda: BudgetLimits(
            max_steps=300,
            max_prompt_tokens=100000,
            max_completion_tokens=20000,
            max_http_requests=300,
        )
    )


def _table(value: Any, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - allowed:
        raise ConfigError(
            "Invalid configuration table or unsupported field (inline keys forbidden)"
        )
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("Expected a non-empty configuration string")
    return value.strip()


def load_config(path: Path | str = "jinni.toml") -> RuntimeConfig:
    """Resolve relative data_dir against the TOML file, never the caller's cwd."""
    source = Path(path)
    try:
        with source.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, ValueError):
        raise ConfigError("Cannot read configuration or invalid TOML syntax") from None
    raw = _table(raw, {"data_dir", "gateway_url", "range_url", "range_backend", "llm", "budget"})
    backend = raw.get("range_backend", "asgi")
    if backend not in ("asgi", "loopback"):
        raise ConfigError("range_backend must be asgi or loopback")
    llm = _table(raw.get("llm", {}), {"mode", "extractor", "worker"})
    mode = llm.get("mode", "fake")
    if mode not in ("fake", "openai_compatible"):
        raise ConfigError("llm.mode must be fake or openai_compatible")

    def model_config(name: str, env: str) -> ModelConfig:
        table = _table(llm.get(name, {}), {"base_url", "model", "api_key_env"})
        env_name = _text(table.get("api_key_env", env))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_name) is None:
            raise ConfigError("api_key_env must be an environment variable name")
        return ModelConfig(
            base_url=validate_url(_text(table.get("base_url", "http://127.0.0.1:11434/v1"))),
            model=_text(table.get("model", "qwen2.5:7b")),
            api_key_env=env_name,
        )

    limits = _table(raw.get("budget", {}), set(BudgetLimits.model_fields))
    if any(type(v) is not int or v < 0 for v in limits.values()):
        raise ConfigError("Budget limits must be non-negative integers")
    defaults = RuntimeConfig().budget.model_dump()
    defaults.update(limits)
    data_dir = Path(_text(raw.get("data_dir", "data")))
    if not data_dir.is_absolute():
        data_dir = source.resolve().parent / data_dir
    gateway = raw.get("gateway_url")
    return RuntimeConfig(
        data_dir=data_dir.resolve(),
        gateway_url=validate_url(_text(gateway)) if gateway is not None else None,
        range_url=validate_url(
            _text(raw.get("range_url", "https://127.0.0.1:9443")), loopback=True
        ),
        range_backend=backend,
        llm=LLMConfig(
            mode=mode,
            extractor=model_config("extractor", "JINNI_EXTRACTOR_API_KEY"),
            worker=model_config("worker", "JINNI_LLM_API_KEY"),
        ),
        budget=BudgetLimits.model_validate(defaults),
    )
