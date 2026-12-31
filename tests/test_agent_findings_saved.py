"""What the agent loop finds has to reach the findings DB (issue #58).

Handlers wrote to working memory only and the CLI read the DB, so what the
model found was lost.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from engine.agent_loop import Observation
from engine.agents.handlers import finalizers, meta
from engine.agents.handlers.registry_bridge import make_handler_for_spec
from engine.agents.handlers.tool_bridge import make_handler_for_tool
from engine.exec_context import current_findings_db, exec_context
from engine.findings_db import FindingsDB
from engine.orchestrator import AgentOrchestrator
from engine.probes import ProbeSpec
from engine.working_memory import make_working_memory

TARGET = "http://target.test"


@pytest.fixture
async def scan(tmp_path):
    """A real findings DB with one engagement, active the way the CLI activates it."""
    db = FindingsDB(str(tmp_path / "f.db"))
    engagement = await db.create_engagement(target=TARGET, scope="web")
    memory = make_working_memory(engagement["id"], TARGET)
    with exec_context(engagement["id"], db):
        yield db, memory
    await db.close()


def _finding(path="/login", title="SQL injection in login"):
    return {"title": title, "severity": "critical", "category": "injection", "target": TARGET + path, "evidence": "status=200"}


def _handler(*findings):
    async def probe(ctx):
        return [dict(f) for f in findings]

    spec = ProbeSpec("web.fake", "sqli", "high", "A03", (), 5.0, (), False, probe)
    return make_handler_for_spec(spec)


async def test_a_probe_finding_is_saved_with_the_id_the_model_sees(scan):
    db, memory = scan
    obs = await _handler(_finding())(memory, {})
    [row] = await db.get_findings(engagement_id=memory.engagement_id)
    assert row["title"] == "SQL injection in login"
    assert memory.findings[0].id == row["id"]
    assert obs.findings_added == 1


async def test_a_finding_of_an_external_tool_is_saved(scan):
    db, memory = scan
    tool = MagicMock(is_installed=lambda: True, execute=AsyncMock(return_value={"exit_code": 0, "findings": [_finding()]}))
    tool.name = "faketool"
    await make_handler_for_tool(tool)(memory, {})
    assert [f["title"] for f in await db.get_findings(engagement_id=memory.engagement_id)] == ["SQL injection in login"]


async def test_running_a_probe_twice_saves_each_finding_once(scan):
    db, memory = scan
    handler = _handler(_finding(), _finding("/search"))
    await handler(memory, {})
    again = await handler(memory, {})
    assert len(await db.get_findings(engagement_id=memory.engagement_id)) == 2
    assert len(memory.findings) == 2
    assert again.findings_added == 0


async def test_a_failed_save_does_not_lose_the_finding_from_memory(scan):
    _, memory = scan
    broken = MagicMock(get_findings=AsyncMock(return_value=[]), add_finding=AsyncMock(side_effect=OSError("disk full")))
    with exec_context(memory.engagement_id, broken):
        await _handler(_finding())(memory, {})
    assert [f.target for f in memory.findings] == [TARGET + "/login"]


async def test_validate_finding_confirms_a_repeat_and_not_a_different_one(scan):
    _, memory = scan
    await _handler(_finding())(memory, {})
    finding_id = memory.findings[0].id
    for path, confirmed in (("/login", True), ("/elsewhere", False)):
        rerun = AsyncMock(return_value=Observation("probe.web.fake", success=True, raw={"findings": [_finding(path)]}))
        with (
            patch("engine.probes.registry.filter", return_value=[MagicMock()]),
            patch("engine.agent_loop._HANDLERS", MagicMock(get=lambda name, r=rerun: r)),
        ):
            obs = await meta.handle_validate_finding(memory, {"finding_id": finding_id})
        assert obs.success is confirmed, path


async def test_finalizers_use_the_running_engagements_db(scan, monkeypatch):
    _, memory = scan
    monkeypatch.setattr(finalizers, "_db", None)
    obs = await finalizers.handle_chain(memory, {})
    assert obs.success, obs.error


async def test_the_pipeline_does_not_save_again_what_the_loop_saved(scan):
    from agents.web.web_agent import WebAgent

    db, memory = scan
    await _handler(_finding())(memory, {})
    agent = WebAgent(registry=None, db=db)
    with (
        patch("agents.web.spa_probes.run_all_probes", AsyncMock(return_value=[_finding(), _finding("/new")])),
        patch.object(agent, "_run_registry_probes", AsyncMock(return_value=[])),
        patch("engine.verifier.stamp_oracle_verdicts", AsyncMock(return_value=0)),
    ):
        await agent._run_spa_probes(TARGET, memory.engagement_id, [])
    targets = sorted(f["target"] for f in await db.get_findings(engagement_id=memory.engagement_id))
    assert targets == [TARGET + "/login", TARGET + "/new"]


async def test_discovering_chains_twice_saves_the_fallback_chain_once(scan):
    from agents.exploit_chain.chain_agent import ExploitChainAgent

    db, memory = scan
    await _handler(_finding("/a", "Odd one"), _finding("/b", "Odd two"))(memory, {})
    agent = ExploitChainAgent(db)
    first = await agent.discover_chains(memory.engagement_id)
    await agent.discover_chains(memory.engagement_id)
    assert first
    assert len(await db.get_attack_chains(memory.engagement_id)) == len(first)


@pytest.mark.parametrize(
    ("exit_reason", "saved", "method"),
    [
        ("coverage", 1, "finish_engagement"),
        ("coverage", 0, "start_engagement"),
        # One missing header, then "finished": the scan missed a critical bug and passed the gate.
        ("finished", 1, "start_engagement"),
        ("max_iterations", 1, "start_engagement"),
        ("finished", 0, "start_engagement"),
        ("llm_non_cooperative", 1, "start_engagement"),
        ("cost_limit", 1, "start_engagement"),
    ],
)
def test_cli_shares_the_db_with_the_loop_and_picks_what_runs_next(monkeypatch, tmp_path, exit_reason, saved, method):
    from cli.main import app

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-fake")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("PTAI_FACTORY_VALIDATE", "0")

    async def loop(agent, memory, cfg):
        for n in range(saved):
            await _handler(_finding(f"/{n}"))(memory, {})
        assert isinstance(current_findings_db.get(), FindingsDB)
        memory.exit_reason = exit_reason
        return memory

    orch = MagicMock(start_engagement=AsyncMock(), finish_engagement=AsyncMock(), phase_errors={})
    with (
        patch("engine.orchestrator.AgentOrchestrator", return_value=orch),
        patch("engine.agent_loop.run_agent_loop", new=loop),
        patch("engine.agents.handlers.register_default_handlers", return_value=[]),
    ):
        result = CliRunner().invoke(app, ["start", TARGET, "--scope", "web", "--ci", "--no-sync"])
    assert result.exit_code == 0, result.output
    assert f'"total_findings": {saved}' in result.output
    called = {name for name in ("start_engagement", "finish_engagement") if getattr(orch, name).await_count}
    assert called == {method}


@pytest.mark.parametrize("saved", [0, 1])
def test_after_the_target_halts_agent_mode_nothing_more_is_sent(monkeypatch, tmp_path, saved):
    """The pipeline lifted the halt and sent about 5000 more requests."""
    from cli.main import app
    from engine import adaptive_pacing
    from engine.http_client import reset_shared_pacing_state, shared_pacing_state

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-fake")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("PTAI_FACTORY_VALIDATE", "0")

    async def loop(agent, memory, cfg):
        for n in range(saved):
            await _handler(_finding(f"/{n}"))(memory, {})
        adaptive_pacing.halt(shared_pacing_state(), "asked to wait a day", memory.engagement_id)
        memory.exit_reason = "halted"
        return memory

    orch = MagicMock(start_engagement=AsyncMock(), finish_engagement=AsyncMock(), phase_errors={})
    try:
        with (
            patch("engine.orchestrator.AgentOrchestrator", return_value=orch),
            patch("engine.agent_loop.run_agent_loop", new=loop),
            patch("engine.agents.handlers.register_default_handlers", return_value=[]),
        ):
            result = CliRunner().invoke(app, ["start", TARGET, "--scope", "web", "--ci", "--no-sync", "--fail-on", "verified"])
    finally:
        reset_shared_pacing_state()
    assert not orch.start_engagement.await_count and not orch.finish_engagement.await_count
    assert result.exit_code == 5, result.output
    assert '"status": "halted"' in result.output and "asked to wait a day" in result.output


async def test_finish_engagement_runs_only_the_closing_phases(scan):
    from engine.orchestrator import AgentOrchestrator

    db, memory = scan
    orch = AgentOrchestrator(db)
    ran = []

    def phase(name):
        async def run(engagement):
            ran.append(name)

        return name, run

    names = ("recon", "web", "chaining", "validation", "detection", "report")
    with patch.object(orch, "_build_phase_list", return_value=[phase(n) for n in names]):
        await orch.finish_engagement(await db.get_engagement(memory.engagement_id))
    assert ran == ["chaining", "validation", "detection", "report"]
    assert (await db.get_engagement(memory.engagement_id))["status"] == "completed"


async def test_a_verdict_that_was_earned_in_agent_mode_is_kept(scan, monkeypatch):
    """The closing phases replayed it, and a scanner's finding that was already proven went back to unverified."""
    db, memory = scan
    monkeypatch.setattr("engine.orchestrator._wait_for_target", AsyncMock(return_value=True))
    replay = MagicMock()
    monkeypatch.setattr("engine.oracles.build_oracle_from_finding", replay)
    saved = await db.add_finding({**_finding(), "engagement_id": memory.engagement_id, "tool_source": "nuclei"})
    await db.update_finding_verdict(saved, "verified", "{}")

    await AgentOrchestrator(db)._verify_findings(memory.engagement_id)

    [row] = await db.get_findings(engagement_id=memory.engagement_id)
    assert row["verdict"] == "verified" and not replay.called


async def test_what_the_loop_found_is_proved_before_the_heavy_scanners_run(tmp_path):
    """Those can knock the target over, and then the last phase proves nothing: --fail-on verified passed a verified bug."""
    from agents.web.web_agent import WebAgent
    from engine import oracles
    from engine.receipt import Evidence, OracleKind
    from engine.verifier import OracleResult

    redirect = {**_finding("/go", "Open redirect"), "tool_source": "spa_probe", "verification_recipe": {"oracle": "open_redirect"}}
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        eng = await db.create_engagement(target=TARGET, scope="web")
        saved = await db.add_finding({**redirect, "engagement_id": eng["id"]})
        agent = WebAgent(registry=None, db=db)
        passes = MagicMock(kind=OracleKind.differential, verify=AsyncMock(return_value=OracleResult(passed=True, evidence=Evidence(), successes=1, attempts=1)))
        with (
            patch("agents.web.spa_probes.run_all_probes", AsyncMock(return_value=[dict(redirect)])),
            patch.object(agent, "_run_registry_probes", AsyncMock(return_value=[])),
            patch.object(oracles, "build_oracle_from_finding", lambda f, *_: passes if f.get("verification_recipe") else None),
        ):
            await agent._run_spa_probes(TARGET, eng["id"], [])
        assert [(f["id"], f["verdict"]) for f in await db.get_findings(eng["id"])] == [(saved, "verified")]
    finally:
        await db.close()


def test_the_model_is_not_offered_what_the_pipeline_does_after_it(monkeypatch, tmp_path):
    """Chains built halfway stayed next to the chains built from all findings."""
    from cli.main import app

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-fake")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("PTAI_FACTORY_VALIDATE", "0")
    offered = []

    async def loop(agent, memory, cfg):
        offered.extend(agent._handlers)
        memory.exit_reason = "finished"

    orch = MagicMock(start_engagement=AsyncMock(), finish_engagement=AsyncMock(), phase_errors={})
    with patch("engine.orchestrator.AgentOrchestrator", return_value=orch), patch("engine.agent_loop.run_agent_loop", new=loop):
        result = CliRunner().invoke(app, ["start", TARGET, "--scope", "web", "--yes", "--no-sync"])
    assert result.exit_code == 0, result.output
    assert "probe.web.reflected_xss" in offered
    assert not [name for name in offered if name.startswith("finalize.")]
    assert "found nothing" not in result.output
