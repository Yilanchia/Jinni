"""M2-12 单元测试：LLMRouter 三级成本路由、退避重试、降级 NEEDS_HUMAN_INPUT 与预算守卫。"""

from __future__ import annotations

import json
import random

import httpx
import pytest
from tests.conftest import TmpLedger

from jinni.common.errors import NotConfigured
from jinni.ledger.budget import BudgetLevel
from jinni.ledger.reader import read_all
from jinni.llm.router import (
    FakeLLMProvider,
    LLMBudgetExhausted,
    LLMDegradedToHuman,
    LLMOutputTruncated,
    LLMResponse,
    LLMRouter,
    LLMRouterError,
    LLMTransientError,
    NullRouter,
    OpenAICompatibleProvider,
    ProviderRequest,
    RouterConfig,
    TieredLLMRouter,
    make_llm_budget_recorder,
)


def test_null_router_still_raises_not_configured() -> None:
    router = NullRouter()
    assert isinstance(router, LLMRouter)
    with pytest.raises(NotConfigured):
        router.complete("WORKER", [{"role": "user", "content": "hi"}])


def test_tiered_routing_and_extractor_forces_empty_tools() -> None:
    fake = FakeLLMProvider(
        [
            LLMResponse(content='{"ok": true}', prompt_tokens=10, completion_tokens=5),
            LLMResponse(content='{"ok": true}', prompt_tokens=20, completion_tokens=8),
            LLMResponse(content='{"ok": true}', prompt_tokens=30, completion_tokens=12),
        ]
    )
    cfg = RouterConfig(
        extractor_model="qwen-light",
        worker_model="claude-main",
        supervisor_model="claude-sup",
    )
    router = TieredLLMRouter(fake, config=cfg)
    assert isinstance(router, LLMRouter)

    # 即使调用方误传 tools 给 EXTRACTOR，路由器仍硬锁定 tools=()
    router.complete(
        "EXTRACTOR",
        [{"role": "user", "content": "extract"}],
        tools=[{"type": "function", "function": {"name": "evil"}}],
    )
    router.complete("WORKER", [{"role": "user", "content": "triage"}])
    router.complete("SUPERVISOR", [{"role": "user", "content": "plan"}])

    assert [c.model for c in fake.calls] == ["qwen-light", "claude-main", "claude-sup"]
    assert fake.calls[0].tools == ()
    assert router.total_calls == 3
    assert router.total_prompt_tokens == 60
    assert router.total_completion_tokens == 25


def test_truncated_retries_once_then_degrades_to_human_and_charges_budget(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=10, prompt=1000, completion=500)
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)

    fake = FakeLLMProvider(
        [
            LLMResponse(
                content='{"partial":',
                prompt_tokens=100,
                completion_tokens=50,
                finish_reason="length",
            ),
            LLMResponse(
                content='{"still_partial":',
                prompt_tokens=120,
                completion_tokens=60,
                finish_reason="length",
            ),
        ]
    )
    router = TieredLLMRouter(fake, budget_recorder=recorder)

    with pytest.raises(LLMDegradedToHuman) as exc_info:
        router.complete_structured(
            "WORKER",
            [{"role": "user", "content": "analyze"}],
            validator=json.loads,
            evidence_refs=("ev_0001", "ev_0002"),
        )

    assert exc_info.value.reason == "TRUNCATED"
    assert exc_info.value.attempts == 2  # 首试 + 最多重试 1 次
    assert exc_info.value.evidence_refs == ("ev_0001", "ev_0002")
    assert len(fake.calls) == 2

    # 两次截断调用均已记账
    b_row = read_all(
        tmp_ledger.db_path,
        "SELECT used_steps, used_prompt_tokens, used_completion_tokens FROM budgets",
    )[0]
    assert (int(b_row[0]), int(b_row[1]), int(b_row[2])) == (2, 220, 110)
    reasons = [
        str(r["reason"])
        for r in read_all(tmp_ledger.db_path, "SELECT reason FROM budget_ledger ORDER BY entry_id")
    ]
    assert reasons == ["TRUNCATED", "TRUNCATED"]


def test_schema_failure_recovers_on_single_retry_and_refusal_degrades(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=10)
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)

    schema = {
        "type": "object",
        "required": ["ok"],
        "additionalProperties": False,
        "properties": {"ok": {"type": "boolean"}},
    }
    fake = FakeLLMProvider(
        [
            LLMResponse(content="not-json", prompt_tokens=10, completion_tokens=4),
            LLMResponse(content='{"ok": true}', prompt_tokens=15, completion_tokens=6),
            LLMResponse(
                content="", refusal="I cannot assist", prompt_tokens=10, completion_tokens=2
            ),
            LLMResponse(
                content="", refusal="Still refusing", prompt_tokens=12, completion_tokens=2
            ),
        ]
    )
    router = TieredLLMRouter(fake, budget_recorder=recorder)

    # 第 1 次 Schema 失败 → 重试 1 次成功
    resp = router.complete("WORKER", [{"role": "user", "content": "q"}], response_schema=schema)
    assert json.loads(resp.content) == {"ok": True}
    assert len(fake.calls) == 2

    # 连续拒答 → 重试 1 次后降级 NEEDS_HUMAN_INPUT
    with pytest.raises(LLMDegradedToHuman) as exc_info:
        router.complete("WORKER", [{"role": "user", "content": "q2"}])
    assert exc_info.value.reason == "REFUSAL"
    assert len(fake.calls) == 4


def test_transient_429_5xx_jittered_exponential_backoff_and_recovery(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=10)
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)

    fake = FakeLLMProvider(
        [
            LLMTransientError("rate limited", status_code=429),
            LLMTransientError("server error", status_code=503),
            LLMResponse(content='{"ok": true}', prompt_tokens=25, completion_tokens=10),
        ]
    )
    slept: list[float] = []
    router = TieredLLMRouter(
        fake,
        config=RouterConfig(
            max_transient_retries=3,
            base_backoff_ms=100,
            max_backoff_ms=1_000,
            jitter_ratio=0.2,
        ),
        budget_recorder=recorder,
        rng=random.Random(42),
        sleep=slept.append,
    )

    resp = router.complete("WORKER", [{"role": "user", "content": "ping"}])
    assert resp.content == '{"ok": true}'
    assert len(fake.calls) == 3
    # 两次退避且指数递增（带 20% 抖动：第 1 次 ∈ [0.08, 0.12]，第 2 次 ∈ [0.16, 0.24]）
    assert len(slept) == 2
    assert 0.08 <= slept[0] <= 0.12
    assert 0.16 <= slept[1] <= 0.24
    assert slept[1] > slept[0]

    # 3 次调用均计入预算（2 次 RETRY + 1 次 OK）
    reasons = [
        str(r["reason"])
        for r in read_all(tmp_ledger.db_path, "SELECT reason FROM budget_ledger ORDER BY entry_id")
    ]
    assert reasons == ["RETRY", "RETRY", "OK"]


def test_budget_exhaustion_raises_llm_budget_exhausted_without_loop(
    tmp_ledger: TmpLedger,
) -> None:
    task_id = tmp_ledger.add_task()
    # 仅允许 1 步（或极小 token 预算），第 2 次重试必定触发预算上限
    tmp_ledger.add_budget(task_id, BudgetLevel.TASK, task_id, steps=1, prompt=100, completion=100)
    recorder = make_llm_budget_recorder(tmp_ledger.writer, tmp_ledger.clock, task_id)

    fake = FakeLLMProvider(
        [
            LLMResponse(content="bad-json", prompt_tokens=40, completion_tokens=20),
            LLMResponse(content='{"ok": true}', prompt_tokens=40, completion_tokens=20),
        ]
    )
    router = TieredLLMRouter(fake, budget_recorder=recorder)

    with pytest.raises(LLMBudgetExhausted):
        router.complete_structured(
            "WORKER",
            [{"role": "user", "content": "test"}],
            validator=json.loads,
        )

    b_row = read_all(tmp_ledger.db_path, "SELECT exhausted FROM budgets")[0]
    assert int(b_row["exhausted"]) == 1


def test_openai_compatible_provider_http_handling() -> None:
    seen_payloads: list[dict[str, object]] = []
    seq = [429, 200, 400]

    def handler(request: httpx.Request) -> httpx.Response:
        seen_payloads.append(json.loads(request.content.decode("utf-8")))
        code = seq.pop(0)
        if code == 429:
            return httpx.Response(429, text="too many requests")
        if code == 400:
            return httpx.Response(400, text="bad request")
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": '{"v": 1}'},
                    }
                ],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7},
            },
        )

    with OpenAICompatibleProvider(
        base_url="https://llm.local/v1",
        api_key="test-key",
        transport=httpx.MockTransport(handler),
    ) as prov:
        req = ProviderRequest(
            model="gpt-4o-mini",
            tier="EXTRACTOR",
            messages=({"role": "user", "content": "hi"},),
            tools=(),
        )
        with pytest.raises(LLMTransientError) as e429:
            prov.call(req)
        assert e429.value.status_code == 429

        ok = prov.call(req)
        assert ok.content == '{"v": 1}'
        assert ok.prompt_tokens == 11
        assert ok.completion_tokens == 7
        assert "tools" not in seen_payloads[1]

        with pytest.raises(LLMRouterError):
            prov.call(req)


@pytest.mark.parametrize("content", [None, "", "   "])
def test_empty_length_completion_is_truncated(content: str | None) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        choice = {"finish_reason": "length", "message": {"content": content}}
        return httpx.Response(200, json={"choices": [choice]})

    with OpenAICompatibleProvider(
        base_url="https://llm.local/v1", api_key="test-key", transport=httpx.MockTransport(handler)
    ) as prov, pytest.raises(LLMOutputTruncated):
        prov.call(ProviderRequest(model="test", tier="WORKER", messages=()))


def test_openai_compatible_provider_merges_extra_body() -> None:
    captured: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": '{"ok": true}'},
                    }
                ]
            },
        )

    with OpenAICompatibleProvider(
        base_url="https://llm.local/v1",
        api_key="test-key",
        transport=httpx.MockTransport(handler),
    ) as prov:
        resp = prov.call(
            ProviderRequest(
                model="deepseek-flash",
                tier="WORKER",
                messages=({"role": "user", "content": "hi"},),
                extra_body={"reasoning_effort": "none"},
            )
        )
        assert resp.content == '{"ok": true}'
    assert captured[0]["reasoning_effort"] == "none"
