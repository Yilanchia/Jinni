"""Runtime TOML validation and environment-only secrets."""

from dataclasses import asdict

import pytest

from jinni.common.config import ConfigError, load_config, validate_url


def write_config(tmp_path, text):
    path = tmp_path / "jinni.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_and_relative_paths(tmp_path, monkeypatch):
    path = write_config(tmp_path, 'data_dir="storage"\n[budget]\nmax_steps=42\n')
    monkeypatch.chdir(tmp_path.parent)
    cfg = load_config(path)
    assert cfg.data_dir == tmp_path / "storage"
    assert cfg.budget.max_steps == 42
    assert cfg.budget.max_http_requests == 300
    assert cfg.llm.mode == "fake"
    assert cfg.gateway_url is None and cfg.range_backend == "asgi"


def test_env_keys_are_lazy_and_not_serialized(tmp_path, monkeypatch, capsys, caplog):
    secret = "TEST_ENV_SECRET_NEVER_PRINT"
    monkeypatch.setenv("JINNI_LLM_API_KEY", secret)
    monkeypatch.setenv("JINNI_EXTRACTOR_API_KEY", secret + "_EXTRACTOR")
    cfg = load_config(write_config(tmp_path, ""))
    assert cfg.llm.worker.api_key == secret
    assert cfg.llm.extractor.api_key == secret + "_EXTRACTOR"
    assert secret not in repr(cfg) and secret not in str(asdict(cfg))
    monkeypatch.setenv("JINNI_LLM_API_KEY", "rotated-key")
    assert cfg.llm.worker.api_key == "rotated-key"
    assert secret not in capsys.readouterr().out + caplog.text


def test_explicit_slots_and_custom_env(tmp_path, monkeypatch):
    monkeypatch.setenv("CUSTOM_MODEL_KEY", "custom-test-secret")
    path = write_config(
        tmp_path,
        """
gateway_url="http://127.0.0.1:8787"
range_backend="loopback"
range_url="http://127.0.0.1:8000"
[llm]
mode="openai_compatible"
[llm.extractor]
base_url="http://127.0.0.1:11434/v1"
model="local-model"
api_key_env="CUSTOM_MODEL_KEY"
[llm.worker]
base_url="https://provider.example/v1"
model="worker-model"
api_key_env="CUSTOM_MODEL_KEY"
""",
    )
    cfg = load_config(path)
    assert cfg.gateway_url == "http://127.0.0.1:8787"
    assert cfg.llm.worker.model == "worker-model"
    assert cfg.llm.extractor.api_key == cfg.llm.worker.api_key == "custom-test-secret"


@pytest.mark.parametrize(
    "text",
    [
        'api_key="NEVER_ECHO_SECRET"',
        '[llm.worker]\napi_key="NEVER_ECHO_SECRET"',
        '[llm]\nmode="NEVER_ECHO_SECRET"',
        "data_dir=42",
        "[budget]\nmax_steps=-1",
        "[budget]\nmax_steps=true",
        '[budget]\nmax_steps="NEVER_ECHO_SECRET"',
        "[budget]\nunknown=10",
        '[llm.worker]\nbase_url="https://user:NEVER_ECHO_SECRET@provider.example/v1"',
        '[llm.extractor]\napi_key_env="bad variable"',
        'llm="NEVER_ECHO_SECRET"',
        'range_backend="unknown"',
        'broken = "NEVER_ECHO_SECRET',
    ],
)
def test_invalid_config_errors_do_not_echo_input(tmp_path, text):
    with pytest.raises(ConfigError) as error:
        load_config(write_config(tmp_path, text))
    assert "NEVER_ECHO_SECRET" not in str(error.value)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "http://localhost:8000",
        "http://10.0.0.1",
        "http://0.0.0.0",
        "http://169.254.169.254",
        "http://127.0.0.1@evil.example",
        "http://127.0.0.1?token=secret",
        "file:///etc/passwd",
        "http://127.0.0.1:99999",
        "http://127.0.0.1\\evil",
        "http://127.0.0.1\n",
    ],
)
def test_range_target_only_numeric_loopback(url):
    with pytest.raises(ConfigError):
        validate_url(url, loopback=True)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "https://[::1]:9443"])
def test_accepts_numeric_loopback(url):
    assert validate_url(url, loopback=True) == url


def test_missing_config_error(tmp_path):
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(tmp_path / "missing.toml")


def test_examples_use_supported_existing_loaders():
    from pathlib import Path

    from jinni.cli import _load_budget_toml, _load_scope_toml
    from jinni.packs.webapi.authorization import load_authorization_toml
    from jinni.packs.webapi.principals import load_principals_toml

    examples = Path("examples")
    cfg = load_config(examples / "jinni.example.toml")
    assert cfg.llm.mode == "fake"
    assert _load_budget_toml(examples / "budget.example.toml").max_steps == 300
    assert _load_scope_toml(examples / "scope.example.toml").allowed_hosts
    assert len(load_principals_toml(examples / "principals.example.toml").principals) == 2
    assert not load_authorization_toml(examples / "authorization.example.toml").authorized
