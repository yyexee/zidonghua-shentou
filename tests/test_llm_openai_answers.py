"""Answers an OpenAI-compatible endpoint can give that are not a plain completion."""

from __future__ import annotations

import httpx
import pytest

from engine.llm.client import LLMMessage
from engine.llm.cost import CostTracker, CostTrackingLLMClient, reset_current_tracker, set_current_tracker
from engine.llm.providers.openai import LLMHTTPError, OpenAIProvider

ANSWER = [{"message": {"content": "hi"}, "finish_reason": "stop"}]


async def _ask(answer: dict):
    provider = OpenAIProvider(api_key="x", model="deepseek-chat")
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=answer))
    provider._client = httpx.AsyncClient(base_url="https://gateway.test/v1", transport=transport)
    return await CostTrackingLLMClient(provider, model=provider.model).complete([LLMMessage(role="user", content="hi")])


@pytest.mark.parametrize(
    "answer",
    [{"error": {"message": "upstream overloaded"}}, {"choices": [], "error": {"message": "upstream overloaded"}}],
    ids=["no choices", "empty choices"],
)
async def test_an_error_sent_as_200_shows_the_endpoints_reason(answer):
    with pytest.raises(LLMHTTPError, match="upstream overloaded"):
        await _ask(answer)


@pytest.mark.parametrize(
    ("usage", "tokens"),
    [
        ({"prompt_tokens": None, "completion_tokens": None, "total_tokens": None}, 0),
        ({"prompt_tokens": 7, "completion_tokens": 5}, 12),
    ],
    ids=["nulls", "no total"],
)
async def test_odd_token_counts_do_not_lose_the_answer(usage, tokens):
    tracker = CostTracker(limit_usd=1.0)
    token = set_current_tracker(tracker)
    try:
        answer = await _ask({"choices": ANSWER, "usage": usage})
    finally:
        reset_current_tracker(token)
    assert (answer.content, answer.usage.total_tokens, tracker.call_count) == ("hi", tokens, 1)
