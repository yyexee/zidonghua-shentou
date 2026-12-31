"""What the agent loop does when the target halts the scan, and with replies that are not one clean action."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest

from engine import adaptive_pacing
from engine.agent_loop import _HANDLERS, LoopConfig, Observation, run_agent_loop
from engine.agents.anthropic_agent import AnthropicAgent, ResponseQuality
from engine.http_client import reset_shared_pacing_state, shared_pacing_state
from engine.llm.client import LLMResponse
from engine.working_memory import FindingRef, make_working_memory


@pytest.fixture(autouse=True)
def _clean_state():
    reset_shared_pacing_state()
    with patch.dict(_HANDLERS, clear=True):
        yield
    reset_shared_pacing_state()


class _Client:
    """Gives the same reply to every call, or raises it, and counts the calls."""

    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    async def complete(self, **kw):
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return LLMResponse(content=self.reply)


def _finding() -> FindingRef:
    return FindingRef(id="f1", severity="low", category="x", bug_class="probe", target="http://t.test")


@pytest.mark.parametrize("found", [True, False])
@pytest.mark.parametrize("cap", [1, 6])
async def test_a_halted_scan_asks_the_model_nothing_more(found, cap):
    ran = []

    async def probe(memory, args):
        ran.append(1)
        if found:
            memory.add_finding(_finding())
        adaptive_pacing.halt(shared_pacing_state(), "asked to wait a day", memory.engagement_id)
        return Observation(action_name="probe.a", success=True)

    _HANDLERS.update({"probe.a": probe, "probe.b": probe})
    client = _Client('{"action": "probe.a"}')
    memory = await run_agent_loop(
        AnthropicAgent(client, ["probe.a"]), make_working_memory("eng-halt", "http://t.test"), LoopConfig(max_iterations=cap)
    )
    assert (client.calls, len(ran), memory.exit_reason) == (1, 1, "halted")


async def test_the_probe_sweep_stops_when_the_target_halts_it():
    ran = []

    async def probe(memory, args):
        ran.append(1)
        adaptive_pacing.halt(shared_pacing_state(), "asked to wait a day", memory.engagement_id)
        return Observation(action_name="probe", success=True)

    _HANDLERS.update({"probe.a": probe, "probe.b": probe})
    memory = await run_agent_loop(AnthropicAgent(_Client("no idea"), []), make_working_memory("eng-halt", "http://t.test"))
    assert (len(ran), memory.exit_reason) == (1, "halted")


async def test_another_scans_halt_does_not_stop_this_one():
    adaptive_pacing.halt(shared_pacing_state(), "asked to wait a day", "another")
    memory = make_working_memory("eng-ok", "http://t.test")
    memory.add_finding(_finding())
    await run_agent_loop(AnthropicAgent(_Client('{"action": "finish"}'), []), memory)
    assert memory.exit_reason == "finished"


@pytest.mark.parametrize(
    ("reply", "name", "quality"),
    [
        ('{"action": "probe.a"}\n{"action": "finish"}', "probe.a", ResponseQuality.VALID),
        ('{"action": "probe.a"}\n\nThis fills the {coverage} gap.', "probe.a", ResponseQuality.VALID),
        # A reply that names no action is a bad reply, not the end of the scan.
        ('{"name": "probe.a", "args": {}}', "finish", ResponseQuality.UNPARSEABLE),
        ("{}", "finish", ResponseQuality.UNPARSEABLE),
        ('{"action": null}', "finish", ResponseQuality.UNPARSEABLE),
    ],
)
async def test_what_a_reply_counts_as(reply, name, quality):
    agent = AnthropicAgent(_Client(reply), ["probe.a"])
    action = await agent.decide_next_action({})
    assert (action.name, agent.last_quality) == (name, quality)


@pytest.mark.parametrize("reason", ["length", "max_tokens"])
async def test_a_model_that_runs_out_of_room_gets_more(reason):
    """A thinking model spent the whole cap on thinking, and three empty answers took it out of the scan."""
    caps = []

    class _Thinker:
        async def complete(self, *, max_tokens, **kw):
            caps.append(max_tokens)
            if max_tokens < 5000:
                return LLMResponse(content="", finish_reason=reason)
            return LLMResponse(content='{"action": "probe.a"}', finish_reason="stop")

    async def probe(memory, args):
        memory.add_finding(_finding())
        return Observation(action_name="probe.a", success=True)

    _HANDLERS["probe.a"] = probe
    config = LoopConfig(max_iterations=5, fallback_to_deterministic=False)
    memory = await run_agent_loop(AnthropicAgent(_Thinker(), ["probe.a"]), make_working_memory("eng-ok", "http://t.test"), config)
    assert (len(memory.findings) > 0, memory.exit_reason) == (True, "max_iterations")
    assert max(caps) <= 16000


async def test_a_model_is_told_that_a_probe_does_not_exist():
    """At temperature 0 an unchanged state gives the same invented name again, and the third one ended its part."""

    class _Guesser:
        async def complete(self, *, messages, **kw):
            told = "no handler registered for probe.sqli" in messages[-1].content
            return LLMResponse(content='{"action": "probe.a"}' if told else '{"action": "probe.sqli"}')

    async def probe(memory, args):
        memory.add_finding(_finding())
        return Observation(action_name="probe.a", success=True)

    _HANDLERS["probe.a"] = probe
    config = LoopConfig(max_iterations=4, fallback_to_deterministic=False)
    memory = await run_agent_loop(AnthropicAgent(_Guesser(), ["probe.a"]), make_working_memory("eng-ok", "http://t.test"), config)
    assert (len(memory.findings) > 0, memory.exit_reason) == (True, "max_iterations")


async def test_an_error_without_a_message_is_still_named():
    """str(httpx.ReadTimeout("")) is empty, and the summary then blamed the model."""
    agent = AnthropicAgent(_Client(httpx.ReadTimeout("")), [])
    await agent.decide_next_action({})
    assert agent.last_error == "ReadTimeout"
