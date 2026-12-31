"""A busy endpoint is waited out, so one bad minute does not cost the scan its model."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import httpx
import pytest

from engine.llm import retry


@pytest.fixture
def waits(monkeypatch):
    waited: list[float] = []

    async def sleep(seconds):
        waited.append(seconds)

    monkeypatch.setattr(retry.asyncio, "sleep", sleep)
    return waited


async def _post(*answers):
    """Send one request to an endpoint that gives these answers in turn."""
    queue = list(answers)

    def handler(request):
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async with httpx.AsyncClient(base_url="http://llm.test", transport=httpx.MockTransport(handler)) as client:
        response = await retry.post_with_retry(client, "/v1/messages", {})
    return response.status_code, len(answers) - len(queue)


async def test_overload_is_retried_until_it_clears(waits):
    assert await _post(httpx.Response(529), httpx.Response(503), httpx.ConnectError("refused"), httpx.Response(200)) == (200, 4)
    assert waits == [1.0, 2.0, 4.0]


async def test_retry_after_is_respected(waits):
    assert await _post(httpx.Response(429, headers={"retry-after": "7"}), httpx.Response(200)) == (200, 2)
    assert waits == [7.0]


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(400),
        httpx.Response(401),
        httpx.Response(429, headers={"retry-after": "3600"}),
        httpx.Response(429, json={"error": {"code": "insufficient_quota"}}),
    ],
    ids=["bad request", "bad key", "long wait", "out of credit"],
)
async def test_an_answer_that_waiting_cannot_change_is_returned_at_once(waits, answer):
    assert await _post(answer) == (answer.status_code, 1)
    assert waits == []


async def test_it_gives_up_after_the_last_attempt(waits):
    assert await _post(*[httpx.Response(529) for _ in range(retry.ATTEMPTS)]) == (529, retry.ATTEMPTS)
    with pytest.raises(httpx.ConnectError):
        await _post(*[httpx.ConnectError("refused") for _ in range(retry.ATTEMPTS)])


class _LiteLLMError(Exception):
    def __init__(self, status, text="slow down", headers=None):
        super().__init__(text)
        self.status_code, self.litellm_response_headers = status, headers


async def _ask_litellm(monkeypatch, *answers, model="openrouter/x/y"):
    """Ask through LiteLLM, whose library raises these errors in turn and then answers."""
    from engine.llm.client import LLMMessage
    from engine.llm.providers.litellm_provider import LiteLLMProvider

    queue, calls = list(answers), []

    async def acompletion(**kwargs):
        calls.append(kwargs.get("max_retries"))
        if queue:
            raise queue.pop(0)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="hi"))])

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(acompletion=acompletion))
    try:
        answer = (await LiteLLMProvider(model=model).complete([LLMMessage(role="user", content="hi")])).content
    except _LiteLLMError as e:
        answer = e.status_code
    # The OpenAI client inside litellm would multiply the tries. Other routes may send the option to the vendor.
    assert set(calls) == {None if model.startswith("openrouter") else 0}
    return answer, len(calls)


@pytest.mark.parametrize("model", ["openrouter/x/y", "azure/gpt-4o", "gpt-6-luna"])
async def test_a_busy_model_behind_litellm_is_waited_out_too(waits, monkeypatch, model):
    """openrouter, groq, deepseek and vllm got no retry at all there: three 429s ended the model's part of the scan."""
    busy = [_LiteLLMError(429, headers={"retry-after": "7"}), _LiteLLMError(503), _LiteLLMError(529, headers={})]
    assert await _ask_litellm(monkeypatch, *busy, model=model) == ("hi", 4)
    assert waits == [7.0, 2.0, 4.0]


@pytest.mark.parametrize(
    "error",
    [
        _LiteLLMError(401),
        _LiteLLMError(429, "insufficient_quota"),
        _LiteLLMError(429, headers={"retry-after": "3600"}),
        _LiteLLMError(500),
        _LiteLLMError(None),
    ],
    ids=["bad key", "out of credit", "long wait", "litellm's own error", "no status"],
)
async def test_litellm_errors_that_waiting_cannot_change_are_raised_at_once(waits, monkeypatch, error):
    assert await _ask_litellm(monkeypatch, error) == (error.status_code, 1)
    assert waits == []
