"""How the environment turns into a provider, a key and a model."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from engine.llm.factory import create_llm_client, is_undersized_agent_model, llm_configured
from engine.llm.providers.ollama import ollama_base_url


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in list(os.environ):
        if name.endswith("_API_KEY") or name.startswith(("PENTEST_AI_LLM", "PENTEST_AI_MODEL", "OLLAMA_", "OPENAI_")):
            monkeypatch.delenv(name)


def _client(monkeypatch, **env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return create_llm_client().inner


BOTH = {"ANTHROPIC_API_KEY": "anthropic-key", "OPENAI_API_KEY": "openai-key"}


@pytest.mark.parametrize(
    ("env", "key"),
    [
        (BOTH, "anthropic-key"),
        ({**BOTH, "PENTEST_AI_LLM_PROVIDER": "openai"}, "openai-key"),
        ({**BOTH, "PENTEST_AI_API_KEY": "shared-key"}, "shared-key"),
        # Another vendor's key must not leave for this one.
        ({"ANTHROPIC_API_KEY": "anthropic-key", "PENTEST_AI_LLM_PROVIDER": "openai"}, ""),
        ({**BOTH, "PENTEST_AI_LLM_PROVIDER": "litellm", "PENTEST_AI_MODEL": "openrouter/x/y"}, ""),
        ({**BOTH, "PENTEST_AI_LLM_PROVIDER": "groq", "PENTEST_AI_MODEL": "llama"}, ""),
    ],
)
def test_each_provider_gets_its_own_key(monkeypatch, env, key):
    assert _client(monkeypatch, **env).api_key == key


@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PENTEST_AI_API_KEY"])
@pytest.mark.parametrize("ending", ["\r", "\n", " "])
def test_a_line_ending_from_an_env_file_is_not_part_of_the_key(monkeypatch, name, ending):
    assert _client(monkeypatch, **{name: f"sk-secret{ending}"}).api_key == "sk-secret"


@pytest.mark.parametrize("key", ["sk-secret\nOTHER=1", "sk-secret\u2026"])
def test_a_key_no_header_can_carry_is_refused_without_showing_it(monkeypatch, key):
    """httpx quotes the whole header in its own error, which reached the log and the CI output."""
    with pytest.raises(ValueError, match="API key for openai") as refused:
        _client(monkeypatch, OPENAI_API_KEY=key)
    assert "secret" not in str(refused.value)


@pytest.mark.parametrize(
    ("provider", "model", "routed"),
    [
        ("groq", "llama-3.3-70b-versatile", "groq/llama-3.3-70b-versatile"),
        ("deepseek", "deepseek/deepseek-chat", "deepseek/deepseek-chat"),
        ("together", "meta-llama/Llama-3.3-70B", "together_ai/meta-llama/Llama-3.3-70B"),
        ("openrouter", "anthropic/claude-opus-4.7", "openrouter/anthropic/claude-opus-4.7"),
    ],
)
def test_a_litellm_provider_name_is_put_on_the_model(monkeypatch, provider, model, routed):
    assert _client(monkeypatch, PENTEST_AI_LLM_PROVIDER=provider, PENTEST_AI_MODEL=model).model == routed


def test_a_litellm_provider_without_a_model_says_what_to_set(monkeypatch):
    with pytest.raises(ValueError, match="PENTEST_AI_MODEL"):
        _client(monkeypatch, PENTEST_AI_LLM_PROVIDER="groq")


@pytest.mark.parametrize(
    ("env", "configured"),
    [
        ({}, False),
        ({"ANTHROPIC_API_KEY": "k"}, True),
        ({"PENTEST_AI_LLM_PROVIDER": "openai", "ANTHROPIC_API_KEY": "k"}, False),
        ({"PENTEST_AI_LLM_PROVIDER": "openai", "PENTEST_AI_API_KEY": "k"}, True),
        # The setup docs/llm-providers.md gives for LiteLLM.
        ({"PENTEST_AI_LLM_PROVIDER": "litellm", "OPENROUTER_API_KEY": "k"}, True),
        ({"PENTEST_AI_LLM_PROVIDER": "ollama"}, True),
        ({"PENTEST_AI_LLM_PROVIDER": "skip"}, True),
        ({"OLLAMA_HOST": "192.168.1.50"}, True),
    ],
)
def test_llm_configured(monkeypatch, env, configured):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert llm_configured() is configured


@pytest.mark.parametrize(
    ("host", "url"),
    [
        ("", "http://localhost:11434"),
        ("0.0.0.0", "http://127.0.0.1:11434"),
        ("0.0.0.0:11434", "http://127.0.0.1:11434"),
        ("192.168.1.50:1234", "http://192.168.1.50:1234"),
        ("[::]:11434", "http://[::1]:11434"),
        ("http://gpu-box:11434/", "http://gpu-box:11434"),
        ("https://ollama.example.com", "https://ollama.example.com"),
    ],
)
def test_ollama_host_values_become_urls(host, url):
    assert ollama_base_url(host) == url


def test_an_unreachable_ollama_host_is_reported_as_ollama(monkeypatch):
    with patch("engine.llm.factory._ollama_responds", return_value=False), patch("engine.llm.factory._ollama_first_model", return_value=None):
        client = _client(monkeypatch, OLLAMA_HOST="192.168.1.50")
    assert type(client).__name__ == "OllamaProvider"


@pytest.mark.parametrize(
    ("model", "undersized"),
    [
        ("o4-mini", False),
        ("openai/o4-mini", False),
        ("qwen2.5:0.5b", True),
        ("qwen:1.8b", True),
        ("phi3:3.8b", True),
        ("deepseek-coder:6.7b", True),
        ("llama3.1:8b", False),
        ("gemma3:27b", False),
    ],
)
def test_undersized_models(model, undersized):
    assert is_undersized_agent_model(model) is undersized


def test_a_cut_off_ollama_answer_says_so():
    """The agent gives a model more room when its answer was cut off, which always read as "stop" here."""
    from engine.llm.providers.ollama import _parse_response

    assert _parse_response({"message": {"content": ""}, "done_reason": "length"}).finish_reason == "length"
    assert _parse_response({"message": {"content": "hi"}}).finish_reason == "stop"
