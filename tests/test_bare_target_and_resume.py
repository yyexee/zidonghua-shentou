"""A target given without a scheme is tested like any other, and a resumed scan
runs what is left the way the first run would have."""

from __future__ import annotations

import asyncio
import inspect
from unittest.mock import MagicMock

import pytest
from aiohttp import web
from typer.testing import CliRunner

import engine.probes.web  # noqa: F401 - registers every probe
from agents.web import spa_probes, web_agent
from agents.web.web_agent import WebAgent
from cli.main import app
from engine import adaptive_pacing, passive_recon
from engine.agents.handlers import meta, web_probes
from engine.agents.handlers.registry_bridge import make_handler_for_spec
from engine.exec_context import current_findings_db
from engine.findings_db import FindingsDB
from engine.http_client import reset_shared_pacing_state, shared_pacing_state
from engine.llm.cost import CostLimitError, get_current_tracker
from engine.orchestrator import AgentOrchestrator, run_passive_phase
from engine.probes import primitives, registry
from engine.probes.registry import ProbeSpec
from engine.working_memory import make_working_memory

# Read once here: other test files empty the registry.
REGISTERED = [s for s in registry.all() if s.name.startswith("web.")]


@pytest.fixture(autouse=True)
def _clean(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTEST_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("PTAI_NO_OAST", "1")
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


@pytest.fixture
async def db(tmp_path):
    store = FindingsDB(str(tmp_path / "f.db"))
    token = current_findings_db.set(store)
    yield store
    current_findings_db.reset(token)
    await store.close()


@pytest.fixture
async def site():
    """A local web server as (host:port, requests received)."""
    seen: list[web.Request] = []

    async def answer(request):
        seen.append(request)
        return web.json_response({"ok": 1})

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    listener = web.TCPSite(runner, "127.0.0.1", 0)
    await listener.start()
    yield f"127.0.0.1:{listener._server.sockets[0].getsockname()[1]}", seen
    await runner.cleanup()


def _spec(name, fn):
    return ProbeSpec(name, "cors_misconfig", "critical", "", (), 5.0, (), False, fn)


# --- a target without a scheme ----------------------------------------------


@pytest.mark.parametrize(
    ("target", "answers", "url", "answered"),
    [
        ("app.test", {"https://app.test": 200, "http://app.test": 301}, "https://app.test", True),
        ("app.test/shop", {"http://app.test/shop": 200}, "http://app.test/shop", True),
        ("app.test:9000", {"http://app.test:9000": 400, "https://app.test:9000": 200}, "https://app.test:9000", True),
        ("app.test:9000", {"http://app.test:9000": 400}, "http://app.test:9000", True),
        ("app.test", {}, "https://app.test", False),
        ("10.0.0.5/32", {"http://10.0.0.5": 200}, "http://10.0.0.5", True),
        ("http://app.test", {"https://app.test": 200}, "http://app.test", False),
    ],
)
async def test_the_scheme_is_the_one_that_answers(monkeypatch, target, answers, url, answered):
    asked = []

    async def fake_get(_session, u, **_k):
        asked.append(u)
        return answers.get(u, 0), {}, ""

    monkeypatch.setattr(primitives, "http_get", fake_get)
    assert await primitives.with_scheme(None, target) == (url, answered)
    assert len(asked) <= 2


@pytest.mark.parametrize("scheme", ["", "http://"])
async def test_the_web_agent_probes_a_bare_target_like_a_url(site, db, monkeypatch, scheme):
    host, seen = site
    given = []

    async def probe(ctx):
        given.append(("registry", ctx.base, ctx.candidate_endpoints))
        return []

    async def legacy(base, **_k):
        given.append(("legacy", base))
        return []

    async def no_browser(*_a):
        return []

    monkeypatch.setattr(registry, "all", lambda **_k: [_spec("web.fake", probe)])
    monkeypatch.setattr(spa_probes, "run_all_probes", legacy)
    monkeypatch.setattr(WebAgent, "_discover_param_urls", no_browser)
    agent = WebAgent(None, db)
    await agent.run_assessment(f"{scheme}{host}/app/item?id=1")
    assert given == [("legacy", f"http://{host}/app"), ("registry", f"http://{host}/app", ("/item",))]
    assert agent.target_answered and len(seen) <= 3


@pytest.mark.parametrize("scheme", ["", "http://"])
async def test_no_probe_runs_against_a_target_that_does_not_answer(db, monkeypatch, unused_tcp_port, scheme):
    """With a scheme the probes ran until the breaker halted the scan, as if the target were overloaded."""
    ran = []

    async def legacy(base, **_k):
        ran.append(base)
        return []

    async def no_browser(*_a):
        return []

    monkeypatch.setattr(spa_probes, "run_all_probes", legacy)
    monkeypatch.setattr(WebAgent, "_discover_param_urls", no_browser)
    agent = WebAgent(None, db)
    await agent.run_assessment(f"{scheme}127.0.0.1:{unused_tcp_port}")
    assert not ran
    assert agent.target_answered is False


async def _via_bridge(memory):
    async def probe(ctx):
        await primitives.http_get(ctx.session, ctx.base + "/probed")
        return []

    return await make_handler_for_spec(_spec("web.fake", probe))(memory, {})


@pytest.mark.parametrize(
    "act",
    [_via_bridge, lambda m: meta.handle_crawl(m, {}), lambda m: web_probes.handle_ftp_leak_probe(m, {}), lambda m: web_probes.handle_sqli_login_probe(m, {})],
    ids=["probe", "crawl", "ftp", "login"],
)
async def test_the_agent_loop_reaches_a_bare_target(site, act):
    host, seen = site
    memory = make_working_memory("e1", host)
    assert (await act(memory)).success
    assert [r for r in seen if r.path != "/"], "nothing but the scheme check reached the target"
    assert memory.target == f"http://{host}"


@pytest.mark.parametrize(
    "act",
    [
        _via_bridge,
        lambda m: web_probes.handle_ftp_leak_probe(m, {}),
        lambda m: web_probes.handle_sqli_login_probe(m, {}),
        lambda m: web_probes.handle_jwt_alg_none_probe(m, {}),
    ],
    ids=["probe", "ftp", "login", "jwt"],
)
async def test_a_bare_target_that_answers_nothing_is_not_reported_as_tested(act, unused_tcp_port):
    memory = make_working_memory("e1", f"127.0.0.1:{unused_tcp_port}")
    result = await act(memory)
    assert not result.success and "answers neither" in result.error
    assert not memory.coverage._tried


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("app.acme.test", ["/shop/a?q=1", "/shopping", "/b"]),
        ("app.acme.test:8443", ["/tls"]),
        ("https://app.acme.test", ["/shop/a?q=1", "/shopping"]),
        ("http://app.acme.test", ["/b"]),
        ("https://app.acme.test/shop", ["/a?q=1"]),
    ],
)
async def test_archived_paths_match_the_target_however_it_is_typed(db, monkeypatch, tmp_path, target, expected):
    await _program(monkeypatch, tmp_path)
    assert await run_passive_phase(db, {"id": "e1", "target": target, "program": "lab"}) == expected


async def _program(monkeypatch, tmp_path):
    async def gather(*_a):
        urls = ["https://app.acme.test/shop/a?q=1", "https://app.acme.test/shopping", "http://app.acme.test:80/b", "https://app.acme.test:8443/tls"]
        return passive_recon.PassiveResult(hosts=[], urls=urls, sources={})

    async def none_live(*_a):
        return []

    monkeypatch.setattr(passive_recon, "gather", gather)
    monkeypatch.setattr(passive_recon, "live_hosts", none_live)
    (tmp_path / "lab.toml").write_text('handle = "lab"\nresearcher = "r"\nscope = ["*.acme.test"]\n')
    monkeypatch.setenv("PTAI_PROGRAMS_DIR", str(tmp_path))


# --- how a run ends, started or resumed -------------------------------------


def _with_phases(monkeypatch, db, **runners):
    orch = AgentOrchestrator(db)
    monkeypatch.setattr(orch, "_build_phase_list", lambda _scope, _eng: list(runners.items()))
    return orch


@pytest.fixture(params=["start_engagement", "resume_engagement"])
def entry(request):
    return request.param


async def test_the_price_limit_ends_the_run(monkeypatch, db, entry):
    eng = await db.create_engagement("http://t.test")
    ran = []

    async def costly(_eng):
        assert get_current_tracker() is not None
        raise CostLimitError(2.0, 1.0)

    async def after(_eng):
        ran.append("after")

    with pytest.raises(CostLimitError):
        await getattr(_with_phases(monkeypatch, db, web=costly, report=after), entry)(eng)
    assert (await db.get_engagement(eng["id"]))["status"] == "aborted_cost_limit"
    assert ran == []


async def test_a_cancelled_run_is_interrupted_not_running(monkeypatch, db, entry):
    eng = await db.create_engagement("http://t.test")

    async def cancelled(_eng):
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await getattr(_with_phases(monkeypatch, db, web=cancelled), entry)(eng)
    assert (await db.get_engagement(eng["id"]))["status"] == "interrupted"


async def test_a_phase_the_halt_cut_short_runs_again_on_resume(monkeypatch, db, entry):
    eng = await db.create_engagement("http://t.test")
    ran = []

    async def recon(_eng):
        ran.append("recon")

    async def web_phase(_eng):
        ran.append("web")
        if len(ran) == 2:
            adaptive_pacing.halt(shared_pacing_state(), "t.test asked to wait an hour")

    orch = _with_phases(monkeypatch, db, recon=recon, web=web_phase)
    await getattr(orch, entry)(eng)
    assert (await db.get_checkpoint(eng["id"])) == {"current_phase": "web", "completed_phases": ["recon"], "status": "halted"}
    await orch.resume_engagement(eng)
    assert ran == ["recon", "web", "web"]
    assert (await db.get_checkpoint(eng["id"]))["status"] == "completed"


async def test_a_resumed_scan_still_has_the_archived_paths(monkeypatch, db, tmp_path):
    await _program(monkeypatch, tmp_path)
    eng = await db.create_engagement("https://app.acme.test", "web", program="lab")
    known = []

    async def cut_off(_eng):
        raise asyncio.CancelledError

    async def web_phase(_eng):
        known.extend(orch._recon_context.get("passive_paths", []))

    orch = AgentOrchestrator(db)
    monkeypatch.setattr(orch, "_build_phase_list", lambda *_a: [("passive", orch._run_passive), ("web", cut_off)])
    with pytest.raises(asyncio.CancelledError):
        await orch.start_engagement(eng)
    orch = _with_phases(monkeypatch, db, passive=orch._run_passive, web=web_phase)
    await orch.resume_engagement(eng)
    assert known == ["/shop/a?q=1", "/shopping"]


# --- what a probe that runs out of time had already found -------------------


async def _slow(_ctx):
    findings = [{"title": "Proved before the time ran out", "target": "http://t.test/x", "severity": "high"}]
    await asyncio.sleep(30)
    return findings


async def _wrapped(ctx):
    return await _slow(ctx)


@pytest.mark.parametrize("probe", [_slow, _wrapped])
async def test_a_probe_cut_off_by_its_time_limit_keeps_its_findings(site, db, monkeypatch, probe):
    host, _ = site
    monkeypatch.setattr(web_agent, "probe_timeout_s", lambda *_a, **_k: 0.2)
    monkeypatch.setattr("engine.agents.handlers.registry_bridge.hang_guard_s", lambda *_a: 0.2)
    monkeypatch.setattr(registry, "all", lambda **_k: [_spec("web.api_path_discovery", probe), _spec("web.fake", probe)])
    found = await WebAgent(None, db)._run_registry_probes(f"http://{host}", "", [])
    assert [f["title"] for f in found] == ["Proved before the time ran out"] * 2

    memory = make_working_memory("e1", f"http://{host}")
    result = await make_handler_for_spec(_spec("web.fake", probe))(memory, {})
    assert not result.success and "timed out" in result.error
    assert (result.findings_added, len(memory.findings)) == (1, 1)


def test_every_probe_collects_its_findings_where_a_time_limit_can_read_them():
    """In a local named `findings`, its own or that of a function it calls: `run_probe` reads both."""

    def collects(fn):
        return "findings" in fn.__code__.co_varnames + fn.__code__.co_cellvars

    def called(fn):
        return [f for f in map(fn.__globals__.get, fn.__code__.co_names) if inspect.isfunction(f)]

    hidden = {s.name for s in REGISTERED if not collects(s.fn) and not any(map(collects, called(s.fn)))}
    assert hidden <= {"web.prototype_pollution"}  # returns with its first hit


# --- the login of the scan --------------------------------------------------


async def test_the_legacy_probes_that_may_be_logged_in_are(site, db, monkeypatch):
    host, _ = site
    sent = {}

    def record(name):
        async def probe(session, *_a):
            sent[name] = session.headers.get("Cookie")
            return []

        return probe

    names = [n for n in vars(spa_probes) if n.startswith("probe_")]
    for name in names:
        monkeypatch.setattr(spa_probes, name, record(name))
    monkeypatch.setattr(registry, "all", lambda **_k: [])
    agent = WebAgent(None, db)
    agent._captured_auth = {"token": "sid=1", "kind": "cookie"}
    await agent._run_spa_probes(f"http://{host}", "", [])
    # The others claim "without an account", or log in as somebody else.
    assert {n for n, cookie in sent.items() if cookie} == {"probe_open_redirect", "probe_nosql_inject"}


async def test_the_login_does_not_go_to_a_look_alike_script_host(monkeypatch):
    asked = []

    async def fake_get(_session, url, **_k):
        asked.append(url)
        page = '<script src="http://app.test.evil.test/a.js"></script><script src="http://app.test/b.js"></script>'
        return 200, {}, page if url.endswith(".test/") else ""

    monkeypatch.setattr(spa_probes, "http_get", fake_get)
    await spa_probes._redirect_destinations_from_client(None, "http://app.test")
    assert asked == ["http://app.test/", "http://app.test/b.js"]


def test_a_retry_that_was_stopped_still_ends_with_the_closing_phases(monkeypatch, tmp_path):
    """The rejected scanner line that the repeated phase saved again stayed on show, and failed the gate."""
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "f.db"))
    monkeypatch.setenv("PENTEST_AI_AUP_ACCEPTED", "1")
    line = {"title": "Nuclei: [x] [critical]", "target": "http://target.test", "tool_source": "nuclei", "severity": "critical"}

    async def nothing(self, engagement):
        return None

    async def scan(self, engagement):
        await self.db.add_finding({**line, "engagement_id": engagement["id"]})

    async def judge(self, engagement):
        for f in await self.db.get_findings(engagement["id"]):
            await self.db.update_finding_verdict(f["id"], "unverified")

    for phase in ("_run_recon", "_run_exploit_chaining", "_run_detection_generation", "_generate_report"):
        monkeypatch.setattr(AgentOrchestrator, phase, nothing)
    monkeypatch.setattr(AgentOrchestrator, "_run_web_assessment", scan)
    monkeypatch.setattr(AgentOrchestrator, "_run_poc_validation", judge)

    async def stopped_retry():
        db = FindingsDB()
        eng = await db.create_engagement(target="http://target.test", scope="web")
        await scan(MagicMock(db=db), eng)
        for phase in ("recon", "chaining", "validation", "detection", "report"):
            await db.update_engagement_phase(eng["id"], phase, completed=True)
        await db.update_engagement_status(eng["id"], "interrupted")
        await db.close()
        return eng["id"]

    async def shown(eid):
        db = FindingsDB()
        try:
            return await db.get_findings(eid)
        finally:
            await db.close()

    eid = asyncio.run(stopped_retry())
    result = CliRunner().invoke(app, ["resume", eid])
    assert result.exit_code == 0, result.output
    assert asyncio.run(shown(eid)) == []
