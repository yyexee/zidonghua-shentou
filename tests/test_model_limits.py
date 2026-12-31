"""The shared rule for which temperature and output-cap fields a model accepts."""

from __future__ import annotations

import pytest

from engine.llm.model_limits import THINKING_ROOM, claude_takes_temperature, is_openai_reasoning, routed_limits

AS_PASSED = {"temperature": 0.0, "max_tokens": 1024}


@pytest.mark.parametrize(
    ("model", "takes_temperature"),
    [
        ("claude-3.5-sonnet", True),
        ("claude-sonnet-4", True),
        ("claude-sonnet-4.6", True),
        ("claude-sonnet-4-6", True),
        ("claude-opus-4-20250514", True),
        ("claude-opus-4.7", False),
        ("claude-opus-4-7", False),
        ("claude-opus-4.8", False),
        ("claude-sonnet-5.5", False),
        ("claude-something-new", False),
    ],
)
def test_dots_and_dashes_name_the_same_claude_version(model, takes_temperature):
    assert claude_takes_temperature(model) is takes_temperature


@pytest.mark.parametrize(
    ("model", "reasoning"),
    [
        ("gpt-5.4-mini", True),
        ("azure/o3-mini", True),
        ("ft:gpt-5-mini:acme::abc123", True),
        ("openai/ft:o4-mini-2025-04-16:acme::abc123", True),
        ("us.openai.gpt-5.6-sol", True),
        ("bedrock/openai.gpt-5", True),
        ("gpt-luna-latest", True),
        ("azure/chat-latest", True),
        ("gpt-4o", False),
        ("ft:gpt-4o-mini-2024-07-18:acme::abc123", False),
        ("chatgpt-4o-latest", False),
        # Azure's spelling of GPT-3.5, not a GPT-35. Its answers stop at 4096 tokens.
        ("azure/gpt-35-turbo", False),
        ("gpt-oss-120b", False),
        ("bedrock/openai.gpt-oss-120b-1:0", False),
        ("marco-o1:7b", False),
        ("mistral/codestral-latest", False),
        ("groq/llama-3.1-70b-versatile", False),
    ],
)
def test_openai_reasoning_models_are_recognised_behind_a_route(model, reasoning):
    assert is_openai_reasoning(model) is reasoning


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("openrouter/anthropic/claude-opus-4.7", {"max_tokens": THINKING_ROOM}),
        ("bedrock/us.anthropic.claude-opus-4-7-v1:0", {"max_tokens": THINKING_ROOM}),
        ("vertex_ai/claude-sonnet-5-5", {"max_tokens": THINKING_ROOM}),
        ("openrouter/openai/gpt-5.4-mini", {"max_completion_tokens": THINKING_ROOM}),
        ("bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0", AS_PASSED),
        ("openrouter/anthropic/claude-sonnet-4", AS_PASSED),
        ("azure/gpt-4o", AS_PASSED),
        ("vertex_ai/gemini-2.0-flash", AS_PASSED),
        ("deepseek/deepseek-chat", AS_PASSED),
        # The old Claude models write at most 8191 tokens.
        ("bedrock/anthropic.claude-v2:1", AS_PASSED),
        ("bedrock/anthropic.claude-instant-v1", AS_PASSED),
        ("databricks/databricks-claude-opus-4-7", {"max_tokens": THINKING_ROOM}),
        ("qwen3.5-27b-claude-opus-distilled", AS_PASSED),
    ],
)
def test_a_routed_name_picks_the_right_family(model, expected):
    assert routed_limits(model, 0.0, 1024) == expected


@pytest.mark.parametrize("model", ["anthropic/claude-sonnet-5-5", "openai/gpt-5.4-mini"])
def test_a_larger_cap_is_kept(model):
    assert list(routed_limits(model, 0.0, 32000).values()) == [32000]
