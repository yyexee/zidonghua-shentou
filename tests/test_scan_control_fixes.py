"""Pacing, targets, scoring, playbook conditions and what the model is told."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from engine.agent_loop import Action, LoopConfig, NormalizedResult, Observation, run_agent_loop
from engine.agents.handlers.tool_bridge import make_handler_for_tool
from engine.cvss import calculate_cvss
from engine.playbook_conditions import ConditionContext, ConditionError, eval_condition
from engine.rate_limiter import RateLimiter, ScanProfile
from engine.scope import ScopeEnforcer, reset_current_scope, set_current_scope
from engine.target_expander import expand_target, load_targets_file, resolve_targets
from engine.working_memory import make_working_memory


@pytest.mark.parametrize(
    ("raw", "targets"),
    [
        ("http://t.test/item?ids=1,2", ["http://t.test/item?ids=1,2"]),
        ("http://t.test/a,b", ["http://t.test/a,b"]),
        ("http://a.test/x,http://b.test/y", ["http://a.test/x", "http://b.test/y"]),
        ("http://a.test/x,b.test", ["http://a.test/x", "b.test"]),
        ("http://a.test/x, b", ["http://a.test/x", "b"]),
        ("http://a.test,b", ["http://a.test", "b"]),
    ],
)
def test_commas_split_targets_but_not_urls(raw, targets):
    assert expand_target(raw) == targets


def test_targets_file_keeps_routes_and_ignores_a_byte_order_mark(tmp_path):
    path = tmp_path / "targets.txt"
    path.write_text("\ufeffa.test\nhttp://t.test/#/login  # the SPA\n", encoding="utf-8")
    assert load_targets_file(path) == ["a.test", "http://t.test/#/login"]


@pytest.mark.parametrize("cidr", ["10.0.0.0/8", "2001:db8::/64"])
def test_an_oversized_range_is_refused_before_it_is_listed(cidr):
    started = time.monotonic()
    with pytest.raises(ValueError, match="exceeds cap"):
        resolve_targets(cidr, None)
    assert time.monotonic() - started < 1


@pytest.mark.parametrize(
    ("finding", "score"),
    [
        ({"severity": "critical", "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, 9.5),
        ({"severity": "high", "cvss_vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}, 7.5),
        ({"severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, 0.0),
        ({"severity": "HIGH"}, 7.5),
        ({"severity": None}, 0.0),
    ],
)
def test_a_vector_the_calculator_cannot_read_falls_back_to_severity(finding, score):
    assert calculate_cvss(finding) == score


@pytest.mark.parametrize("expr", ["phase_ran('a') is False", "count_findings() in 5", "'high' not in 'low'"])
def test_an_unsupported_comparison_is_an_error_not_true(expr):
    with pytest.raises(ConditionError):
        eval_condition(expr, ConditionContext(phase_results={"a": True}))


def _limiter(rps):
    return RateLimiter(ScanProfile(requests_per_second=rps, max_concurrent_tools=4, delay_between_phases=0, tool_timeout_seconds=1))


async def test_waiting_tools_start_one_at_a_time():
    limiter, starts = _limiter(20.0), []

    async def run():
        async with limiter:
            starts.append(time.monotonic())

    await asyncio.gather(*[run() for _ in range(4)])
    assert min(b - a for a, b in zip(starts, starts[1:], strict=False)) > 0.02


async def test_a_cancelled_wait_gives_its_place_back():
    limiter = _limiter(0.5)
    async with limiter:
        pass
    for _ in range(4):
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(limiter.acquire(), 0.01)
    assert limiter._semaphore._value == 4


async def test_set_intensity_changes_a_running_scan_and_only_that_one(monkeypatch):
    from engine.exec_context import active_scan_rps
    from engine.orchestrator import AgentOrchestrator

    monkeypatch.delenv("PTAI_TEST_UNPACED", raising=False)
    rows = {"live": {"id": "live", "target": "http://t.test", "intensity": "normal"}}
    db = MagicMock(
        update_engagement_intensity=AsyncMock(), update_engagement_phase=AsyncMock(), update_engagement_status=AsyncMock(),
        get_engagement=AsyncMock(side_effect=rows.get), get_findings=AsyncMock(return_value=[]),
    )
    orch, seen = AgentOrchestrator(db=db), []

    async def phase(engagement):
        seen.append(active_scan_rps())
        applied = await asyncio.create_task(_from_outside())
        seen.append((applied, active_scan_rps()))

    async def _from_outside():
        return [await orch.set_intensity("finished", "stealth"), await orch.set_intensity("live", "stealth")]

    with patch.object(orch, "_build_phase_list", return_value=[("recon", phase)]):
        await orch.start_engagement(rows["live"])
    assert seen == [10.0, ([False, True], 2.0)]
    assert active_scan_rps() == 0.0


async def test_the_model_sees_what_its_action_returned():
    states = []

    async def decide(state):
        states.append(state)
        return Action(name="finish" if len(states) > 1 else "probe.x", args={})

    async def handler(memory, args):
        result = NormalizedResult(tool="probe.x", target="/login", verdict="confirmed", evidence="uid=0(root)", http_status=200)
        return Observation(action_name="probe.x", success=True, raw={"secret": "raw output"}, normalized=result)

    agent = MagicMock(spec=["decide_next_action"], decide_next_action=decide)
    with patch("engine.agent_loop._HANDLERS", {"probe.x": handler}):
        await run_agent_loop(agent, make_working_memory("e", "http://t.test"), LoopConfig(min_iterations_before_finish=0))
    seen = states[1]["last_observation"]
    assert (seen["verdict"], seen["evidence"], seen["http_status"]) == ("confirmed", "uid=0(root)", 200)
    assert "raw output" not in str(seen)


def _tool(**result):
    return MagicMock(is_installed=lambda: True, execute=AsyncMock(return_value={"findings": [], "exit_code": 0, **result}))


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        ({"skipped": True, "skip_reason": "nikto has no rate control"}, "nikto has no rate control"),
        ({"exit_code": 2, "stderr": "unknown flag: --foo"}, "unknown flag: --foo"),
        ({"exit_code": -1}, "exit code -1"),
    ],
)
async def test_a_tool_that_did_not_run_says_why(result, reason):
    tool = _tool(**result)
    tool.name = "nikto"
    obs = await make_handler_for_tool(tool)(make_working_memory("e", "http://t.test"), {})
    assert (obs.success, obs.error, obs.normalized.verdict, obs.normalized.evidence) == (False, reason, "failed", reason)


@pytest.mark.parametrize(
    ("tool_args", "runs"),
    [
        ({"host": "192.168.7.7"}, False),
        ({"targets": ["t.test", "evil.test"]}, False),
        ({"callback": "http://evil.test/x"}, False),
        ({"extra": "192.168.0.0/16"}, False),
        ({"host": "t.test", "ports": "80,443", "wordlist": "common.txt", "timing": "4"}, True),
    ],
)
async def test_tool_arguments_cannot_name_another_host(tool_args, runs):
    tool = _tool()
    tool.name = "naabu"
    token = set_current_scope(ScopeEnforcer(allowed_targets=["t.test"]))
    try:
        obs = await make_handler_for_tool(tool)(make_working_memory("e", "http://t.test"), {"tool_args": tool_args})
    finally:
        reset_current_scope(token)
    assert tool.execute.await_count == int(runs), obs.error
