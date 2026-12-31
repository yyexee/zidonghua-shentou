"""Request bodies the Anthropic, OpenAI and LiteLLM providers send, per model (issue #63).

Current Claude models answer `temperature: 0.0` with a 400, and GPT-5 and
o-series models answer `max_tokens` with a 400. The agent turned each 400 into
a bad response and, after three, fell back to deterministic probes, so a run
configured with a current model never used it. Older models must keep the
exact body they had, because the OpenAI provider also serves DeepSeek, Groq,
vLLM and llama.cpp.
"""
from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import httpx
import pytest

from engine.llm.client import LLMMessage

THINKING_ROOM = 16000


async def _sent_body(provider, base_url: str, max_tokens: int = 1024) -> dict:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(json.loads(request.content))
        if "anthropic" in base_url:
            return httpx.Response(200, json={"content": [{"type": "text", "text": "{}"}], "model": provider.model})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]})

    provider._client = httpx.AsyncClient(base_url=base_url, transport=httpx.MockTransport(handler))
    await provider.complete(messages=[LLMMessage(role="user", content="hi")], max_tokens=max_tokens)
    return captured


def _anthropic(model: str):
    from engine.llm.providers.anthropic import AnthropicProvider

    return AnthropicProvider(api_key="x", model=model)


def _openai(model: str):
    from engine.llm.providers.openai import OpenAIProvider

    return OpenAIProvider(api_key="x", model=model)


CURRENT_CLAUDE = [
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-opus-5",
    "claude-opus-5-5",
    "claude-sonnet-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-fable-5-1",
    "claude-mythos-5-1",
    "claude-opus-6",
]

LEGACY_CLAUDE = [
    "claude-sonnet-4-6",
    "claude-opus-4-6",
    "claude-haiku-4-5",
    "claude-sonnet-4-5-20250929",
    "claude-opus-4-20250514",
    "claude-3-5-haiku-20241022",
    "claude-3-opus-20240229",
]


@pytest.mark.parametrize("model", CURRENT_CLAUDE)
async def test_current_claude_models_get_no_temperature(model):
    body = await _sent_body(_anthropic(model), "https://api.anthropic.com")
    assert "temperature" not in body


@pytest.mark.parametrize("model", CURRENT_CLAUDE)
async def test_current_claude_models_get_room_to_think_before_answering(model):
    body = await _sent_body(_anthropic(model), "https://api.anthropic.com")
    assert body["max_tokens"] >= THINKING_ROOM


async def test_a_larger_claude_cap_is_kept():
    body = await _sent_body(_anthropic("claude-sonnet-5-5"), "https://api.anthropic.com", max_tokens=32000)
    assert body["max_tokens"] == 32000


@pytest.mark.parametrize("model", LEGACY_CLAUDE)
async def test_legacy_claude_models_keep_their_exact_body(model):
    """A date suffix is not a minor version: claude-opus-4-20250514 is Opus 4, not Opus 4.20250514."""
    body = await _sent_body(_anthropic(model), "https://api.anthropic.com")
    assert body["temperature"] == 0.0
    assert body["max_tokens"] == 1024


REASONING_OPENAI = ["gpt-5", "gpt-5.4-mini", "gpt-5-chat-latest", "gpt-6-luna", "o1", "o3-mini", "o4-mini", "openai/gpt-5"]
CHAT_OPENAI_COMPATIBLE = ["gpt-4o", "gpt-4.1-mini", "deepseek-chat", "llama-3.1-70b-versatile", "gpt-oss-120b", "qwen2.5-coder:7b"]


@pytest.mark.parametrize("model", REASONING_OPENAI)
async def test_reasoning_openai_models_get_max_completion_tokens_and_no_temperature(model):
    body = await _sent_body(_openai(model), "https://api.openai.com/v1")
    assert "max_tokens" not in body
    assert "temperature" not in body
    assert body["max_completion_tokens"] >= THINKING_ROOM


@pytest.mark.parametrize("model", CHAT_OPENAI_COMPATIBLE)
async def test_chat_and_compatible_models_keep_their_exact_body(model):
    body = await _sent_body(_openai(model), "https://api.openai.com/v1")
    assert body["temperature"] == 0.0
    assert body["max_tokens"] == 1024
    assert "max_completion_tokens" not in body


@pytest.mark.parametrize("model", ["anthropic/claude-opus-4.7", "anthropic/claude-sonnet-5.5", "claude-haiku-4-5"])
async def test_claude_behind_an_openai_endpoint_gets_what_anthropic_accepts(model):
    """OpenRouter as OPENAI_BASE_URL serves Claude, which refuses the temperature."""
    body = await _sent_body(_openai(model), "https://openrouter.test/api/v1")
    direct = await _sent_body(_anthropic(model), "https://api.anthropic.com")
    assert [body.get(k) for k in LIMIT_FIELDS] == [direct.get(k) for k in LIMIT_FIELDS]


LIMIT_FIELDS = ("temperature", "max_tokens", "max_completion_tokens")
REFUSES_MAX_TOKENS = "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."
REFUSES_TEMPERATURE = "`temperature` is deprecated for this model."


def _refusal(sent: dict, wants: str) -> str | None:
    """What a model that takes only `wants` answers to these fields."""
    if "temperature" in sent and wants == "max_tokens":
        return REFUSES_TEMPERATURE
    return REFUSES_MAX_TOKENS if "max_tokens" in sent and wants != "max_tokens" else None


@pytest.mark.parametrize("wants", ["max_completion_tokens", "max_tokens"])
async def test_a_deployment_name_that_hides_the_model_still_gets_an_answer(wants):
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sent.append({k: body[k] for k in LIMIT_FIELDS if k in body})
        if refused := _refusal(sent[-1], wants):
            return httpx.Response(400, json={"error": {"message": refused}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}]})

    provider = _openai("prod")
    provider._client = httpx.AsyncClient(base_url="https://gateway.test/v1", transport=httpx.MockTransport(handler))
    for _ in range(2):
        assert (await provider.complete([LLMMessage(role="user", content="hi")], max_tokens=1024)).content == "hi"
    # The second call already knows.
    assert sent == [{"temperature": 0.0, "max_tokens": 1024}, {wants: THINKING_ROOM}, {wants: THINKING_ROOM}]


async def test_a_400_about_something_else_is_not_sent_again():
    from engine.llm.providers.openai import LLMHTTPError

    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(1)
        return httpx.Response(400, json={"error": {"message": "context length exceeded"}})

    provider = _openai("prod")
    provider._client = httpx.AsyncClient(base_url="https://gateway.test/v1", transport=httpx.MockTransport(handler))
    with pytest.raises(LLMHTTPError, match="context length"):
        await provider.complete([LLMMessage(role="user", content="hi")])
    assert len(sent) == 1


async def _litellm_limits(model: str, monkeypatch) -> dict:
    """The limit fields the LiteLLM provider passes to litellm.acompletion."""
    from engine.llm.providers.litellm_provider import LiteLLMProvider

    sent: dict = {}

    async def acompletion(**kwargs):
        sent.update(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="{}"))])

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(acompletion=acompletion))
    await LiteLLMProvider(model=model).complete(messages=[LLMMessage(role="user", content="hi")], max_tokens=1024)
    return {k: sent[k] for k in LIMIT_FIELDS if k in sent}


@pytest.mark.parametrize("model", CURRENT_CLAUDE + LEGACY_CLAUDE)
@pytest.mark.parametrize("route", ["anthropic/{}", "openrouter/anthropic/{}", "bedrock/anthropic.{}-v1:0"])
async def test_litellm_sends_claude_what_the_direct_provider_sends(model, route, monkeypatch):
    body = await _sent_body(_anthropic(model), "https://api.anthropic.com")
    direct = {k: body[k] for k in LIMIT_FIELDS if k in body}
    assert await _litellm_limits(route.format(model), monkeypatch) == direct


@pytest.mark.parametrize("model", REASONING_OPENAI + CHAT_OPENAI_COMPATIBLE)
@pytest.mark.parametrize("route", ["{}", "openrouter/vendor/{}"])
async def test_litellm_sends_other_models_what_the_openai_provider_sends(model, route, monkeypatch):
    body = await _sent_body(_openai(model), "https://api.openai.com/v1")
    direct = {k: body[k] for k in LIMIT_FIELDS if k in body}
    assert await _litellm_limits(route.format(model), monkeypatch) == direct


async def test_litellm_learns_the_fields_of_a_deployment_and_may_drop_others(monkeypatch):
    from engine.llm.providers.litellm_provider import LiteLLMProvider

    class BadRequestError(Exception):
        status_code = 400

    sent: list[dict] = []

    async def acompletion(**kwargs):
        # Without this litellm refuses gemini-3.6 and others before sending anything.
        assert kwargs["drop_params"] is True
        sent.append({k: kwargs[k] for k in LIMIT_FIELDS if k in kwargs})
        if refused := _refusal(sent[-1], "max_completion_tokens"):
            raise BadRequestError(refused)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="hi"))])

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(acompletion=acompletion))
    provider = LiteLLMProvider(model="azure/prod")
    for _ in range(2):
        assert (await provider.complete([LLMMessage(role="user", content="hi")], max_tokens=1024)).content == "hi"
    new = {"max_completion_tokens": THINKING_ROOM}
    assert sent == [{"temperature": 0.0, "max_tokens": 1024}, new, new]


def test_default_claude_model_is_still_served(monkeypatch):
    """claude-sonnet-4-20250514 was retired on 2026-06-15; every call to it fails."""
    from engine.llm.factory import create_llm_client
    from engine.llm.providers.anthropic import AnthropicProvider

    monkeypatch.delenv("PENTEST_AI_MODEL", raising=False)
    assert create_llm_client(provider="anthropic", api_key="x").model == "claude-sonnet-5-5"
    assert AnthropicProvider(api_key="x").model == "claude-sonnet-5-5"


def test_the_agent_defaults_to_the_same_model():
    from engine.agents.anthropic_agent import DEFAULT_MODEL

    assert DEFAULT_MODEL == "claude-sonnet-5-5"


def test_the_default_model_gets_the_current_request_shape():
    from engine.llm.model_limits import claude_takes_temperature

    assert not claude_takes_temperature("claude-sonnet-5-5")
