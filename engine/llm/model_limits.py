"""Which temperature and output-cap fields each model accepts.

Current Claude models answer a non-default temperature with a 400. GPT-5 and
later and the o-series do the same, and also refuse max_tokens. Both spend
part of the output cap on thinking before they answer.

Every provider asks this module instead of deciding for itself. The rules used
to live in the Anthropic and OpenAI providers, so the LiteLLM provider, which
reaches the same models, never got them.
"""

from __future__ import annotations

import re
from typing import Any

# Smallest output cap that leaves a thinking model room to answer.
THINKING_ROOM = 16000

# A local model distilled from Claude can have the word further on in its name.
_CLAUDE_NAME_RE = re.compile(r"(?:^|[/.]|databricks-)claude")
# Anthropic writes claude-opus-4-7. OpenRouter writes claude-opus-4.7. Bedrock
# keeps the old names claude-v2:1 and claude-instant-v1.
# The lookaheads keep a date suffix from reading as a version.
_CLAUDE_VERSION_RE = re.compile(r"claude-(?:(?:opus|sonnet|haiku|instant)-)?v?(\d{1,2})(?:[-.](\d{1,2})(?!\d))?(?!\d)")
# A fine-tune is ft:gpt-5-mini:org::id. Bedrock writes us.openai.gpt-5.6-sol.
# gpt-35-turbo is Azure's GPT-3.5. gpt-luna-latest has no version at all.
_OPENAI_FAMILY_RE = re.compile(r"(?:^|[:.])(?:o\d|gpt-(?!35)(\d+)|(?:gpt-[a-z]+|chat)-latest$)")


def claude_takes_temperature(model: str) -> bool:
    """True for Claude 3 and for Claude 4 up to 4.6.

    An unrecognised name counts as a later model, so a new release cannot
    bring the 400 back.
    """
    match = _CLAUDE_VERSION_RE.search(model.lower())
    if not match:
        return False
    major, minor = int(match.group(1)), int(match.group(2) or 0)
    return major <= 3 or (major == 4 and minor <= 6)


def is_openai_reasoning(model: str) -> bool:
    """True for GPT-5 and later and for the o-series, with or without a route prefix."""
    match = _OPENAI_FAMILY_RE.search(model.rsplit("/", 1)[-1].lower())
    return bool(match) and (match.group(1) is None or int(match.group(1)) >= 5)


def claude_limits(model: str, temperature: float, max_tokens: int) -> dict[str, Any]:
    """Fields for a model that is known to be Claude."""
    if claude_takes_temperature(model):
        return {"temperature": temperature, "max_tokens": max_tokens}
    return {"max_tokens": max(max_tokens, THINKING_ROOM)}


def openai_limits(model: str, temperature: float, max_tokens: int) -> dict[str, Any]:
    """Fields for an OpenAI-compatible endpoint.

    DeepSeek, Groq, vLLM and llama.cpp use this route too, so every name that
    is not an OpenAI reasoning model keeps both fields as passed.
    """
    if is_openai_reasoning(model):
        return {"max_completion_tokens": max(max_tokens, THINKING_ROOM)}
    return {"temperature": temperature, "max_tokens": max_tokens}


def routed_limits(model: str, temperature: float, max_tokens: int) -> dict[str, Any]:
    """Fields where only the name says whose model it is: LiteLLM, or OpenRouter as an OpenAI-compatible endpoint."""
    if _CLAUDE_NAME_RE.search(model.lower()):
        return claude_limits(model, temperature, max_tokens)
    return openai_limits(model, temperature, max_tokens)


class LimitFields:
    """The fields for one model, corrected by what its endpoint refuses.

    A deployment name such as azure/prod does not say which model answers.
    """

    def __init__(self, model: str):
        self.model = model
        self._cap_field = ""

    def fields(self, temperature: float, max_tokens: int) -> dict[str, Any]:
        if self._cap_field:
            return {self._cap_field: max(max_tokens, THINKING_ROOM)}
        return routed_limits(self.model, temperature, max_tokens)

    def refused(self, sent: dict[str, Any], error: str) -> bool:
        """Learn from a 400 answer. True when other fields are worth a second try."""
        if "max_completion_tokens" in error and "max_completion_tokens" not in sent:
            self._cap_field = "max_completion_tokens"
        elif "temperature" in error and "temperature" in sent:
            self._cap_field = "max_tokens"
        else:
            return False
        return True
