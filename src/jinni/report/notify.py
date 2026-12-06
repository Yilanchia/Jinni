"""Fail-closed, metadata-only actionable finding webhooks."""

from __future__ import annotations

import json
import math
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from jinni.common.errors import JinniError
from jinni.contracts.finding import FindingRecord
from jinni.report.render import assert_no_credentials

ACTIONABLE = frozenset({"CONFIRMED", "NEEDS_HUMAN_INPUT", "UNKNOWN"})


class NotificationError(JinniError):
    """Delivery failed; intentionally excludes URLs, responses, and credentials."""


@dataclass(frozen=True)
class WebhookConfig:
    provider: str = "generic"
    url: str = field(default="", repr=False)
    token_env: str = "JINNI_TELEGRAM_TOKEN"
    chat_id: str = field(default="", repr=False)
    timeout: float = 5.0

    def __post_init__(self) -> None:
        if self.provider not in ("generic", "feishu", "dingtalk", "telegram"):
            raise ValueError("Unsupported webhook provider")
        if not math.isfinite(self.timeout) or not 0 < self.timeout <= 5:
            raise ValueError("Webhook timeout must be in (0, 5] seconds")
        if self.provider == "telegram":
            if not re.fullmatch(r"(?:-?[0-9]+|@[A-Za-z0-9_]{5,})", self.chat_id) or self.url:
                raise ValueError("Telegram requires chat_id and the fixed Bot API endpoint")
        else:
            try:
                url = urlsplit(self.url)
                if (
                    url.scheme != "https"
                    or not url.hostname
                    or url.username
                    or url.password
                    or url.fragment
                    or "\\" in self.url
                    or any(ord(c) <= 32 for c in self.url)
                    or (url.port is not None and not 1 <= url.port <= 65535)
                ):
                    raise ValueError
            except ValueError:
                raise ValueError(
                    "Webhook requires an HTTPS URL without userinfo or fragment"
                ) from None

    @classmethod
    def load(cls, path: Path | str | None = None) -> WebhookConfig | None:
        """Load a separate [webhook] TOML table; JINNI_WEBHOOK_* overrides it."""
        raw = {}
        if path is not None:
            try:
                with Path(path).open("rb") as stream:
                    raw = tomllib.load(stream).get("webhook", {})
            except (OSError, ValueError):
                raise ValueError("Cannot read webhook configuration") from None
        if not isinstance(raw, dict) or set(raw) - set(cls.__dataclass_fields__):
            raise ValueError("Invalid webhook configuration fields")
        for name in cls.__dataclass_fields__:
            value = os.environ.get("JINNI_WEBHOOK_" + name.upper())
            if value is not None:
                raw[name] = value
        if not raw:
            return None
        try:
            raw["timeout"] = float(raw.get("timeout", 5))
            return cls(**raw)
        except (TypeError, ValueError):
            raise ValueError("Invalid webhook configuration") from None


def notify_finding(
    config: WebhookConfig, finding: FindingRecord, *, transport: httpx.BaseTransport | None = None
) -> bool:
    """Return False for non-actionable findings. No retries or redirects.

    Scan the full record as defense in depth, but send only typed metadata.
    Secrets in webhook URLs or Telegram tokens are transport configuration only.
    """
    finding = FindingRecord.model_validate(finding.model_dump())
    if finding.status.value not in ACTIONABLE:
        return False
    assert_no_credentials(finding.model_dump_json())
    metadata = {
        "finding_id": str(finding.finding_id),
        "status": finding.status.value,
        "vuln_class": finding.vuln_class.value,
    }
    message = json.dumps(metadata, ensure_ascii=False, sort_keys=True)
    url = config.url
    if config.provider == "feishu":
        payload = {"msg_type": "text", "content": {"text": message}}
    elif config.provider == "dingtalk":
        payload = {"msgtype": "text", "text": {"content": message}}
    elif config.provider == "telegram":
        token = os.environ.get(config.token_env, "")

        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Telegram token environment variable is missing or invalid")
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {"chat_id": config.chat_id, "text": message}
    else:
        payload = metadata
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    assert_no_credentials(encoded)
    try:
        with httpx.Client(
            timeout=config.timeout, follow_redirects=False, trust_env=False, transport=transport
        ) as client:
            response = client.post(
                url, content=encoded.encode("utf-8"), headers={"Content-Type": "application/json"}
            )
            if not 200 <= response.status_code < 300:
                raise NotificationError("Webhook delivery failed")
            if config.provider != "generic":
                result = response.json()
                if not isinstance(result, dict):
                    raise NotificationError("Webhook response invalid")
                ok = (
                    result.get("ok") is True
                    if config.provider == "telegram"
                    else result.get("code", result.get("errcode", -1)) == 0
                )
                if not ok:
                    raise NotificationError("Webhook provider rejected notification")
    except (httpx.HTTPError, ValueError):
        raise NotificationError("Webhook delivery failed") from None
    return True
