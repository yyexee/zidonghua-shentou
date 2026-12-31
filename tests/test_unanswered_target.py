"""A web target that never answered is a failed web phase, not a clean one."""

import asyncio
import socket

import pytest
from aiohttp import web

from agents.web.web_agent import WebAgent
from engine import adaptive_pacing
from engine.findings_db import FindingsDB
from engine.http_client import reset_shared_pacing_state, shared_pacing_state
from engine.orchestrator import AgentOrchestrator, engagement_context
from engine.probes import registry
from engine.probes.registry import ProbeSpec


@pytest.fixture(autouse=True)
def _probes_only(monkeypatch):
    """The rest of the assessment retries a closed port for minutes."""

    async def run(self, target, areas, engagement_id):
        return {"findings_count": len(await self._run_registry_probes(target, engagement_id=engagement_id, js_urls=[]))}

    monkeypatch.setenv("PTAI_NO_OAST", "1")
    monkeypatch.setattr(WebAgent, "_run_deterministic", run)
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


async def _web_phase(target, scope, halt=False):
    db = FindingsDB(":memory:")
    try:
        engagement = await db.create_engagement(target, scope, "", "aggressive")
        with engagement_context(engagement):
            if halt:
                adaptive_pacing.halt(shared_pacing_state(), "asked to wait an hour")
            await AgentOrchestrator(db)._run_web_assessment(engagement)
    finally:
        await db.close()


def _closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.mark.parametrize(("scheme", "scope"), [("http://", "web"), ("http://", "full"), ("", "web")])
async def test_a_web_target_that_does_not_answer_fails_the_web_phase(scheme, scope):
    with pytest.raises(RuntimeError, match="did not answer"):
        await _web_phase(f"{scheme}127.0.0.1:{_closed_port()}", scope)


@pytest.mark.parametrize(("scheme", "scope", "halt"), [("", "full", False), ("http://", "web", True), ("", "web", True)])
async def test_a_host_without_a_web_server_and_a_halted_scan_are_no_failure(scheme, scope, halt):
    await _web_phase(f"{scheme}127.0.0.1:{_closed_port()}", scope, halt)


async def test_a_slow_home_page_is_an_answer(monkeypatch):
    async def slow(_request):
        await asyncio.sleep(2.5)
        return web.Response(text="home")

    ran = []

    async def probe(ctx):
        ran.append(ctx.base)
        return []

    monkeypatch.setattr(registry, "all", lambda **_k: [ProbeSpec("web.fake", "ssrf", "high", "", (), 5.0, (), False, probe)])
    app = web.Application()
    app.router.add_get("/", slow)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        await _web_phase(base, "web")
        assert ran == [base]
    finally:
        await runner.cleanup()
