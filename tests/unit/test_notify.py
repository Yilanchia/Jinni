import json

import httpx
import pytest

from jinni.contracts.finding import FindingRecord
from jinni.ledger.reader import read_all
from jinni.report.notify import NotificationError, WebhookConfig, notify_finding
from jinni.report.render import CredentialLeakError, assert_no_credentials
from jinni.web.demo import seed_demo


@pytest.fixture
def findings(tmp_path):
    seed_demo(tmp_path)
    return [
        FindingRecord.model_validate_json(r[0])
        for r in read_all(tmp_path / "jinni.db", "SELECT record_json FROM findings")
    ]


@pytest.mark.parametrize("provider", ["generic", "feishu", "dingtalk", "telegram"])
def test_providers_filter_and_payload(findings, provider, monkeypatch):
    monkeypatch.setenv("JINNI_TELEGRAM_TOKEN", "123:secretTOKEN")
    config = (
        WebhookConfig(provider=provider, chat_id="123")
        if provider == "telegram"
        else (WebhookConfig(provider=provider, url="https://notify.example/hook?token=secretTOKEN"))
    )
    sent = []

    def handle(request):
        assert request.method == "POST"
        assert "authorization" not in request.headers and "cookie" not in request.headers
        text = request.content.decode()
        assert_no_credentials(text)
        assert "secretTOKEN" not in text
        payload = json.loads(text)
        if provider == "telegram":
            assert payload["chat_id"] == "123" and "/bot123:secretTOKEN/sendMessage" in str(
                request.url
            )
        elif provider == "feishu":
            assert payload["msg_type"] == "text"
        elif provider == "dingtalk":
            assert payload["msgtype"] == "text"
        sent.append(payload)
        assert all(v <= 5 for v in request.extensions["timeout"].values())
        return httpx.Response(200, json={"ok": True, "code": 0, "errcode": 0})

    for finding in findings:
        assert notify_finding(config, finding, transport=httpx.MockTransport(handle)) == (
            finding.status.value in ("CONFIRMED", "NEEDS_HUMAN_INPUT", "UNKNOWN")
        )
    assert len(sent) == 2


def test_leak_fails_before_post(findings):
    record = next(f for f in findings if f.status.value == "CONFIRMED")
    record = record.model_copy(update={"title": "Bearer secretSECRET123"})

    def forbidden(request):
        pytest.fail("Credential reached transport")

    with pytest.raises(CredentialLeakError):
        notify_finding(
            WebhookConfig(url="https://notify.example"),
            record,
            transport=httpx.MockTransport(forbidden),
        )


@pytest.mark.parametrize("code", [302, 400, 500])
def test_no_redirect_or_response_leak(findings, code):
    record = next(f for f in findings if f.status.value == "CONFIRMED")
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(
            code, headers={"Location": "https://evil.example"}, text="Bearer SECRETSECRET"
        )

    with pytest.raises(NotificationError) as exc:
        notify_finding(
            WebhookConfig(url="https://notify.example"),
            record,
            transport=httpx.MockTransport(handle),
        )
    assert len(calls) == 1
    assert "SECRET" not in str(exc.value)


def test_config(tmp_path, monkeypatch):
    path = tmp_path / "hooks.toml"
    path.write_text('[webhook]\nprovider="generic"\nurl="https://notify.example"\ntimeout=3')
    assert WebhookConfig.load(path).timeout == 3
    monkeypatch.setenv("JINNI_WEBHOOK_TIMEOUT", "4")
    assert WebhookConfig.load(path).timeout == 4
    for timeout in (0, 6, float("nan")):
        with pytest.raises(ValueError):
            WebhookConfig(url="https://notify.example", timeout=timeout)
    with pytest.raises(ValueError):
        WebhookConfig(url="https://user:secret@notify.example")


def test_unknown_and_timeout(findings):
    from jinni.contracts.enums import FindingStatus

    original = next(f for f in findings if f.status.value == "NEEDS_HUMAN_INPUT")
    record = original.model_copy(update={"status": FindingStatus.UNKNOWN})

    def timeout(request):
        raise httpx.ReadTimeout("secret endpoint", request=request)

    with pytest.raises(NotificationError, match="^Webhook delivery failed$"):
        notify_finding(
            WebhookConfig(url="https://notify.example"),
            record,
            transport=httpx.MockTransport(timeout),
        )


def test_provider_rejection(findings):
    record = next(f for f in findings if f.status.value == "CONFIRMED")
    with pytest.raises(NotificationError, match="provider rejected"):
        notify_finding(
            WebhookConfig(provider="feishu", url="https://notify.example"),
            record,
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"code": 19001, "msg": "secret server response"})
            ),
        )
