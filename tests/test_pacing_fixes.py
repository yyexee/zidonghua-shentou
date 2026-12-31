"""What a scan sends, how fast, and when it stops, measured on a local server."""

from __future__ import annotations

import asyncio
import ssl
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest
from aiohttp import web

import engine.probes.web  # noqa: F401 - registers every probe
from agents.web.web_agent import WebAgent
from engine import adaptive_pacing, exec_context, passive_recon
from engine.agent_loop import _HANDLERS
from engine.agents.handlers import meta
from engine.agents.handlers.registry_bridge import make_handler_for_spec
from engine.exec_context import current_engagement_id, current_findings_db
from engine.findings_db import FindingsDB
from engine.http_client import client_session, reset_shared_pacing_state, shared_pacing_state, with_cache
from engine.orchestrator import AgentOrchestrator, engagement_context
from engine.probes import ProbeContext, primitives, registry
from engine.probes.primitives import http_get, http_get_bytes, http_post_form, http_post_json, http_put_json
from engine.probes.registry import ProbeSpec
from engine.probes.web.cors_reflection import probe_cors_reflection
from engine.probes.web.response_headers import probe_response_headers
from engine.scope import ScopeEnforcer, get_current_scope, reset_current_scope, set_current_scope
from engine.working_memory import CapturedAuth, FindingRef, make_working_memory
from tools.registry import SecurityTool, ToolRegistry

# Read once here: other test files empty the registry.
REGISTERED = [s for s in registry.all() if s.name.startswith("web.")]


@pytest.fixture(autouse=True)
def _clean(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTEST_EVIDENCE_DIR", str(tmp_path / "evidence"))
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


@pytest.fixture
async def serve():
    """Start local servers. Returns (base url, requests received) for a handler."""
    runners = []

    async def start(handler):
        seen: list[web.Request] = []

        async def record(request):
            await request.read()
            seen.append(request)
            return handler(request)

        app = web.Application()
        app.router.add_route("*", "/{path:.*}", record)
        runner = web.AppRunner(app)
        await runner.setup()
        runners.append(runner)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        return f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", seen

    yield start
    for runner in runners:
        await runner.cleanup()


@pytest.fixture
async def db(tmp_path):
    store = FindingsDB(str(tmp_path / "f.db"))
    token = current_findings_db.set(store)
    yield store
    current_findings_db.reset(token)
    await store.close()


def _ok(_request):
    return web.json_response({"ok": 1})


def _spec(name, fn, bug_class="cors_misconfig", tags=()):
    return ProbeSpec(name, bug_class, "critical", "", (), 5.0, tags, False, fn)


# --- when a scan stops ------------------------------------------------------


def test_one_engagements_halt_is_not_anothers():
    state: dict = {}
    token = current_engagement_id.set("a")
    try:
        adaptive_pacing.halt(state, "a's target asked for an hour")
        current_engagement_id.set("b")
        assert adaptive_pacing.halted(state) is None
        adaptive_pacing.reset(state)  # b starting must not restart a
        current_engagement_id.set("a")
        assert "an hour" in adaptive_pacing.halted(state)
    finally:
        current_engagement_id.reset(token)


def test_a_wave_refused_together_is_one_refusal():
    state: dict = {}
    for _ in range(8):  # all sent before the first answer arrived
        adaptive_pacing.observe(state, "t.test", 429, {"Retry-After": "1"}, 0.5)
    assert adaptive_pacing.halted(state) is None
    assert adaptive_pacing.rate_factor(state, "t.test") == adaptive_pacing.DECREASE
    for _ in range(8):  # each sent after the one before was refused
        adaptive_pacing.observe(state, "t.test", 429, {"Retry-After": "1"}, 0.0)
    assert "kept refusing" in adaptive_pacing.halted(state)


def test_answered_requests_that_use_up_a_quota_are_no_refusals():
    state: dict = {}
    for _ in range(8):
        assert adaptive_pacing.observe(state, "t.test", 200, {"RateLimit-Remaining": "0", "RateLimit-Reset": "1"}, 0.0) == 1
    assert adaptive_pacing.halted(state) is None


async def test_a_request_queued_for_the_rate_sees_a_stop_ahead_of_it(serve):
    base, seen = await serve(lambda _r: web.Response(status=429, headers={"Retry-After": "86400"}))
    async with client_session(extras={"max_rps": 0.5, "respect_rate_limits": True}) as session:
        await asyncio.gather(*(http_get(session, base) for _ in range(2)))
    assert len(seen) == 1


@pytest.mark.parametrize(
    ("headers", "wait"),
    [
        ({"RateLimit": '"burst";r=0;t=5, "daily";r=900;t=3600'}, 5), ({"RateLimit": '"burst";r=9;t=5, "daily";r=0;t=360'}, 360),
        ({"RateLimit": "limit=100, remaining=0, reset=5"}, 5), ({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "epoch-ms"}, 45),
        ({"Retry-After": "inf"}, 0),
    ],
)
def test_rate_limit_headers_are_read_as_written(headers, wait):
    sent = {k: str(int((time.time() + 45) * 1000)) if v == "epoch-ms" else v for k, v in headers.items()}
    assert adaptive_pacing.parse_rate_signal(sent).wait_s() == pytest.approx(wait, abs=2)


# --- the probe budget -------------------------------------------------------


async def _burst(ctx):
    """Costs far more than the cost table says, then reports what it saw."""
    for i in range(40):
        await http_get(ctx.session, f"{ctx.base}/r{i}")
    return []


@pytest.mark.needs_real_pacing
async def test_the_budget_caps_requests_and_spares_verification(serve, db, monkeypatch, caplog):
    base, seen = await serve(_ok)
    eng = await db.create_engagement(target=base, intensity="aggressive", probe_budget=60)
    monkeypatch.setattr(registry, "all", lambda **_k: [_spec(f"web.fake{i}", _burst) for i in range(4)])

    async def legacy(target, **_k):
        async with client_session() as session:
            await http_get(session, target + "/legacy")
        return [{"title": "t", "target": target, "severity": "low"}]

    replayed = []

    async def stamp(*_a, **_k):
        async with client_session() as session:
            replayed.append((await http_get(session, base + "/replay"))[0])

    monkeypatch.setattr("agents.web.spa_probes.run_all_probes", legacy)
    monkeypatch.setattr("engine.verifier.stamp_oracle_verdicts", stamp)
    with engagement_context(eng):
        await WebAgent(MagicMock(), db)._run_spa_probes(base, eng["id"], [])
    assert len([r for r in seen if r.path != "/replay"]) == 60
    assert replayed == [200]
    assert "web.fake" in caplog.text and "budget of 60" in caplog.text


@pytest.mark.needs_real_pacing
async def test_the_agent_loop_spends_the_same_budget(serve, db):
    base, seen = await serve(_ok)
    eng = await db.create_engagement(target=base, intensity="aggressive", probe_budget=50)
    handler = make_handler_for_spec(_spec("web.fake", _burst))
    memory = make_working_memory(eng["id"], base)
    with engagement_context(eng):
        results = [await handler(memory, {}) for _ in range(3)]
    assert len(seen) == 50
    assert "50 of the engagement's 50 probe requests are spent" in results[-1].error


async def test_a_halted_scan_stops_the_agent_loop_too(serve, db):
    base, seen = await serve(_ok)
    eng = await db.create_engagement(target=base, intensity="normal", respect_rate_limits=True)
    with engagement_context(eng):
        adaptive_pacing.halt(shared_pacing_state(), "asked to stop")
        await make_handler_for_spec(_spec("web.fake", _burst))(make_working_memory(eng["id"], base), {})
    assert seen == []


# --- where probes send ------------------------------------------------------


async def _discovers(ctx):
    return [{"title": "Path discovered", "target": ctx.base.rstrip("/") + "/api/v1/users", "severity": "info"}]


@pytest.mark.parametrize(
    ("typed", "prefix"),
    [("", ""), ("/", ""), ("/shop?id=1", ""), ("/index.php", ""), ("/shop#top", "/shop"), ("/app", "/app"), ("/app/", "/app"), ("/app/item?id=1", "/app")],
)
async def test_a_target_finds_the_same_bug_however_it_is_typed(serve, db, monkeypatch, typed, prefix):
    def app(request):
        if request.path != prefix + "/api/v1/users":
            return web.Response(status=200 if request.path in ("/", typed.split("?")[0].split("#")[0]) else 404)
        cors = {"Access-Control-Allow-Origin": request.headers.get("Origin", ""), "Access-Control-Allow-Credentials": "true"}
        return web.json_response([{"id": 1}], headers=cors)

    base, _ = await serve(app)
    specs = [_spec("web.api_path_discovery", _discovers), _spec("web.cors_reflection", probe_cors_reflection)]
    monkeypatch.setattr(registry, "all", lambda **_k: specs)
    found = await WebAgent(MagicMock(), db)._run_registry_probes(base + typed, "", [])
    assert [f["target"] for f in found if f["severity"] == "critical"] == [f"{base}{prefix}/api/v1/users"]


async def test_the_page_the_operator_named_is_probed(serve, db, monkeypatch):
    base, _ = await serve(_ok)
    given = []

    async def probe(ctx):
        given.append((ctx.base, ctx.candidate_endpoints))
        return []

    monkeypatch.setattr(registry, "all", lambda **_k: [_spec("web.fake", probe)])
    await WebAgent(MagicMock(), db)._run_registry_probes(base + "/app/item?id=1", "", [])
    await make_handler_for_spec(_spec("web.fake", probe))(make_working_memory("e", base + "/app/item?id=1"), {})
    assert given == [(base + "/app", ("/item",))] * 2


@pytest.mark.parametrize("cookies", [("session=abc; Path=/", "lang=en; Path=/"), ("lang=en; Path=/", "session=abc; Path=/")])
async def test_every_cookie_of_a_response_is_read(serve, cookies):
    def app(_request):
        response = web.Response(text="home")
        for cookie in cookies:
            response.headers.add("Set-Cookie", cookie)
        return response

    base, _ = await serve(app)
    async with client_session() as session:
        found = await probe_response_headers(ProbeContext(session=session, base=base))
    assert any("session" in f["title"].lower() and "cookie" in f["title"].lower() for f in found)


def _spy(monkeypatch):
    """Replace every probe with one that only reports that it ran."""
    ran: set[str] = set()

    def spec(real):
        async def note(_ctx):
            ran.add(real.name)
            return []

        return _spec(real.name, note, real.bug_class)

    async def legacy(*_a, **_k):
        ran.add("legacy")
        return []

    specs = [spec(s) for s in REGISTERED]
    monkeypatch.setattr(registry, "all", lambda **_k: specs)
    monkeypatch.setattr("agents.web.spa_probes.run_all_probes", legacy)
    monkeypatch.setattr(WebAgent, "_discover_param_urls", AsyncMock(return_value=[]))  # would open a browser
    return ran


@pytest.mark.parametrize(
    ("areas", "classes"),
    [
        (["sqli"], {"sqli", "nosql_injection"}), (["XSS "], {"xss_reflected", "xss_stored"}), (["ssrf", "idor"], {"ssrf", "idor"}),
        (["auth"], {"auth_bypass", "jwt_alg_none"}), (["api"], {"exposed_dev", "business_logic", "idor"}),
    ],
)
async def test_a_focus_area_runs_its_own_probes_only(serve, db, monkeypatch, areas, classes):
    base, _ = await serve(_ok)
    ran = _spy(monkeypatch)
    await WebAgent(None, db).run_assessment(base, focus_areas=areas)
    assert ran == {s.name for s in REGISTERED if s.bug_class in classes} | {"web.api_path_discovery"}
    assert {s.bug_class for s in REGISTERED if s.name in ran} >= classes  # each name in the map is a real class


@pytest.mark.parametrize("areas", [None, [], ["all"], ["sqli", "all"]])
async def test_no_focus_area_runs_everything(serve, db, monkeypatch, areas):
    base, _ = await serve(_ok)
    ran = _spy(monkeypatch)
    await WebAgent(None, db).run_assessment(base, focus_areas=areas)
    assert ran == {s.name for s in REGISTERED} | {"legacy"}


async def test_an_unknown_focus_area_is_refused_not_run_empty(serve, db, monkeypatch):
    base, seen = await serve(_ok)
    ran = _spy(monkeypatch)
    with pytest.raises(ValueError, match="'sql'.*Valid areas: sqli, xss, ssrf, idor, auth, api, all"):
        await WebAgent(None, db).run_assessment(base, focus_areas=["xss", "sql"])
    assert (seen, ran) == ([], set())


# --- redirects and the read cache -------------------------------------------


def _strict(base):
    return {"strict_scope": True, "engagement_target": base}


async def test_a_307_repeats_the_request_it_answers(serve):
    base, seen = await serve(lambda r: web.Response(status=307, headers={"Location": "/new"}) if r.path == "/old" else web.Response(text="done"))
    async with client_session(extras=_strict(base)) as session:
        status, _, body = await http_post_json(session, base + "/old", {"a": 1})
    assert (status, body) == (200, "done")
    assert [(r.method, r.path, await r.json()) for r in seen] == [("POST", "/old", {"a": 1}), ("POST", "/new", {"a": 1})]


@pytest.mark.parametrize("strict", [True, False])
async def test_credentials_stay_on_the_origin_they_were_given_for(serve, strict):
    other, received = await serve(_ok)
    base, _ = await serve(lambda _r: web.Response(status=302, headers={"Location": other + "/x"}))
    async with client_session(extras=_strict(base) if strict else {}, headers={"X-Api-Key": "k"}) as session:
        await http_get(session, base + "/", headers={"Authorization": "Bearer t"}, allow_redirects=True)
    assert len(received) == 1
    assert not {"Authorization", "X-Api-Key"} & set(received[0].headers)


_SENDERS = {
    "get": lambda s, u: http_get(s, u, allow_redirects=True),
    "post_json": lambda s, u: http_post_json(s, u, {"email": "' OR 1=1--"}),
    "put_json": lambda s, u: http_put_json(s, u, {"role": "admin"}),
    "post_form": lambda s, u: http_post_form(s, u, {"email": "' OR 1=1--"}),
}


@pytest.mark.parametrize("send", _SENDERS.values(), ids=_SENDERS.keys())
async def test_the_target_cannot_send_a_scan_out_of_scope(serve, db, send, caplog):
    """Without strict scope too: a 307 repeats the payload and the login to whoever it names."""
    moved = {"/away": "http://127.0.0.2:9/x", "/old": "/new", "/broken": "http://[bad/"}
    base, seen = await serve(lambda r: web.Response(status=307, headers={"Location": moved[r.path]}) if r.path in moved else web.Response(text="done"))
    eng = await db.create_engagement(target=base, intensity="aggressive")
    with engagement_context(eng):
        async with client_session() as session:
            assert (await send(session, base + "/away"))[0] == 307
            assert (await send(session, "http://127.0.0.2:9/linked"))[0] == 0
            assert (await send(session, base + "/broken"))[0] == 307
            assert (await send(session, base + "/old"))[2] == "done"  # its own redirects are still followed
            await send(session, base + "/away")
    assert [r.path for r in seen] == ["/away", "/broken", "/old", "/new", "/away"]
    assert caplog.text.count("127.0.0.2 is not in scope") == 1


@pytest.mark.parametrize("post", [http_post_json, http_put_json])
async def test_a_json_write_can_look_at_the_redirect_itself(serve, post):
    base, seen = await serve(lambda _r: web.Response(status=302, headers={"Location": "/login"}))
    async with client_session() as session:
        status, headers, _ = await post(session, base + "/a", {}, allow_redirects=False)
    assert (status, headers["Location"], len(seen)) == (302, "/login", 1)


async def test_jitter_does_not_undo_the_rate(serve, monkeypatch):
    sent = []
    base, _ = await serve(lambda _r: sent.append(time.monotonic()) or _ok(_r))
    waits = iter([0.3, 0.0])

    async def jitter(_extras):
        await asyncio.sleep(next(waits))

    monkeypatch.setattr(primitives, "_apply_jitter", jitter)
    async with client_session(extras={"max_rps": 4}) as session:
        await asyncio.gather(*(http_get(session, base) for _ in range(2)))
    assert sent[1] - sent[0] > 0.2  # 0.25 apart at 4 a second


async def test_a_sleep_that_ends_early_does_not_raise_the_rate(monkeypatch):
    clock = [100.0]

    async def short_sleep(seconds):
        clock[0] += seconds * 0.9

    monkeypatch.setattr(primitives, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(primitives.asyncio, "sleep", short_sleep)
    extras = {"max_rps": 10}
    for _ in range(101):
        await primitives._apply_max_rps(extras, "http://t.test/")
    assert clock[0] - 100.0 == pytest.approx(10.0, abs=0.1)  # 100 requests at 10 a second


# --- external tools ---------------------------------------------------------


@pytest.fixture
def started(monkeypatch):
    """The command lines of the tools that ran. None really starts."""
    argvs: list[tuple] = []

    async def spawn(*argv, **_k):
        argvs.append(argv)
        out = b"api-1.acme.test\nwww.acme.test\n" if "subfinder" in argv[0] else b""
        return SimpleNamespace(pid=4242, returncode=0, communicate=AsyncMock(return_value=(out, b"")))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(SecurityTool, "is_installed", lambda _self: True)
    return argvs


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize(
    ("row", "runs"),
    [
        ({"intensity": "aggressive"}, True), ({"intensity": "normal"}, False), ({"intensity": "stealth"}, False),
        ({"intensity": "aggressive", "program_rps": 5.0}, False), ({"intensity": "aggressive", "program": "acme"}, False),
    ],
)
async def test_the_engagements_intensity_reaches_the_tools(started, tmp_path, monkeypatch, row, runs):
    """An MCP server runs many engagements, and told its tools `normal` for all of them."""
    (tmp_path / "acme.toml").write_text('handle = "acme"\nresearcher = "h1-alice"\nrps = 4.0\nscope = ["127.0.0.1"]\n')
    monkeypatch.setenv("PTAI_PROGRAMS_DIR", str(tmp_path))
    nikto = ToolRegistry().get_tool("nikto")  # has no rate flag, so a declared rate rules it out
    with engagement_context({"id": "e", "target": "http://127.0.0.1:9", **row}):
        await nikto.execute("http://127.0.0.1:9")
    assert bool(started) is runs


@pytest.mark.needs_real_pacing
async def test_an_intensity_set_during_the_scan_reaches_the_tools(started, db, monkeypatch):
    eng = await db.create_engagement(target="http://127.0.0.1:9", intensity="normal")
    orchestrator = AgentOrchestrator(db, None)
    monkeypatch.setattr(orchestrator, "_active", {eng["id"]}, raising=False)
    try:
        with engagement_context(eng):
            await orchestrator.set_intensity(eng["id"], "aggressive")
            await ToolRegistry().get_tool("nikto").execute("http://127.0.0.1:9")
    finally:
        getattr(exec_context, "set_live_rps", MagicMock())(eng["id"], None)
    assert started


async def test_a_binary_read_does_not_leave_scope(serve):
    other, received = await serve(_ok)
    outside = other.replace("127.0.0.1", "localhost")
    moved = {"/in": "/img", "/out": outside}
    base, _ = await serve(lambda r: web.Response(status=302, headers={"Location": moved[r.path]}) if r.path in moved else web.Response(body=b"png"))
    async with client_session(extras=_strict(base)) as session:
        assert await http_get_bytes(session, base + "/in", allow_redirects=True) == b"png"
        assert await http_get_bytes(session, base + "/out", allow_redirects=True) is None
    assert received == []


async def test_a_cached_read_is_only_reused_for_the_same_question(serve):
    base, _ = await serve(lambda r: web.Response(status=302, headers={"Location": "/landing"}) if r.path == "/go" else web.Response(text="x" * 500))
    async with client_session(extras=with_cache({})) as session:
        assert [(await http_get(session, base + "/go", allow_redirects=follow))[0] for follow in (False, True, False)] == [302, 200, 302]
        assert [len((await http_get(session, base + "/big", max_bytes=n))[2]) for n in (100, 400)] == [100, 400]


async def test_a_redirect_that_failed_once_is_asked_again(serve):
    """The failed hop was cached as "no answer", and every later probe read that."""
    drops = 2  # aiohttp repeats a GET once by itself

    def answer(request):
        nonlocal drops
        if request.path == "/go":
            return web.Response(status=302, headers={"Location": "/landing"})
        if drops:
            drops -= 1
            request.transport.close()
        return web.Response(text="landed")

    base, _ = await serve(answer)
    async with client_session(extras=with_cache({})) as session:
        assert [(await http_get(session, base + "/go", allow_redirects=True))[0] for _ in range(2)] == [0, 200]


@pytest.mark.parametrize(("per_host", "waits"), [(0, 0.8), (2.0, 4.0), (50.0, 0.8)])
async def test_a_burst_pays_the_lower_per_host_rate(monkeypatch, per_host, waits):
    slept: list[float] = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    async with client_session(extras={"max_rps": 10.0, "per_host_rps": per_host}) as session:
        with monkeypatch.context() as patched:
            patched.setattr(asyncio, "sleep", fake_sleep)
            await primitives.charge_burst(session, 8)
    assert slept == [pytest.approx(waits, abs=0.05)]


async def test_an_untrusted_certificate_is_named_once(monkeypatch, caplog):
    """It only read as "did not answer", so nobody could tell what to change."""
    key = aiohttp.client_reqrep.ConnectionKey("t.test", 8443, True, True, None, None, None)
    errors = {
        "https://t.test:8443/": aiohttp.ClientConnectorCertificateError(key, ssl.SSLCertVerificationError(1, "self-signed certificate")),
        "https://down.test/": aiohttp.ClientConnectorError(key, OSError("refused")),
    }

    def fail(url, **_k):
        raise errors[url]

    async with client_session() as session:
        monkeypatch.setattr(session, "get", fail)
        assert [(await http_get(session, url))[0] for url in [*errors, *errors]] == [0] * 4
    warned = [r.getMessage() for r in caplog.records if "certificate" in r.getMessage()]
    assert len(warned) == 1 and "t.test:8443" in warned[0] and "SSL_CERT_FILE" in warned[0]


# --- passive recon ----------------------------------------------------------


async def test_one_broken_archive_entry_does_not_lose_the_others(monkeypatch):
    async def urls(*_a):
        return ["http://a.acme.test:99999/x", "http://[bad/", "http://a.acme.test/ok"]

    async def names(*_a):
        return {"a.acme.test", "admin@a.acme.test"}  # certificates also name mail addresses

    monkeypatch.setattr(passive_recon, "_cdx", urls)
    monkeypatch.setattr(passive_recon, "_crtsh", names)
    monkeypatch.setattr(passive_recon, "_subfinder", names)
    result = await passive_recon.gather(["acme.test"], ScopeEnforcer(["*.acme.test"]))
    assert (result.hosts, result.urls) == (["a.acme.test"], ["http://a.acme.test/ok"])


async def test_a_busy_archive_does_not_halt_the_scan(serve, monkeypatch):
    base, seen = await serve(lambda _r: web.Response(status=429, headers={"Retry-After": "86400"}))

    async def none(*_a):
        return set()

    monkeypatch.setattr(passive_recon, "_CRTSH", base + "/{domain}")
    monkeypatch.setattr(passive_recon, "_CDX", base + "/{domain}/{limit}")
    monkeypatch.setattr(passive_recon, "_subfinder", none)
    with engagement_context({"id": "e", "target": "http://acme.test/", "respect_rate_limits": True}):
        result = await passive_recon.gather(["acme.test"], ScopeEnforcer(["*.acme.test"]))
        assert adaptive_pacing.halted(shared_pacing_state()) is None
    assert len(seen) == 2 and "failed" in result.sources["crt.sh acme.test"]


@pytest.mark.parametrize(("answer", "denied"), [(None, []), ("", []), ("no", ["wpscan"])], ids=["nobody", "enter", "no"])
async def test_only_a_no_rules_a_tool_out_for_good(monkeypatch, tmp_path, answer, denied):
    """An install question nobody answered in time was stored as a no, for every later scan."""
    from engine import async_prompt
    from engine.agents.handlers import tool_bridge
    from engine.install_preferences import load

    asleep = threading.Event()

    def typed(_prompt):
        if answer is None:
            asleep.wait()
        return answer

    monkeypatch.setenv("PTAI_INSTALL_PREFS", str(tmp_path / "prefs.json"))
    monkeypatch.setattr(async_prompt, "is_non_interactive", lambda: False)
    monkeypatch.setattr("builtins.input", typed)
    monkeypatch.setattr("engine.tool_installer.audit_named", lambda names: {"installed": [], "missing": list(names), "unknown": []})
    monkeypatch.setattr("engine.tool_installer.install_tool_by_name", lambda *_a, **_k: pytest.fail("installed without a yes"))
    timeout_s = 0.05 if answer is None else 30
    try:
        obs = await tool_bridge.handle_tool_ensure_installed(make_working_memory("e", "http://127.0.0.1:9"), {"tools": ["wpscan"], "timeout_s": timeout_s})
    finally:
        asleep.set()
    assert obs.raw["decision"] == "user_declined"
    assert load().denied_tools == denied


@pytest.mark.parametrize("answer", ["names", "refused", "missing"])
async def test_subfinder_answers_or_says_why_not(started, monkeypatch, answer):
    """The root of api-*.acme.test is out of scope itself, and may still be asked about."""

    async def none(*_a):
        return []

    async def refuse(*_a, **_k):
        return {"stdout": "", "exit_code": 0, "skipped": True, "skip_reason": "not today"}

    monkeypatch.setattr(passive_recon, "_crtsh", none)
    monkeypatch.setattr(passive_recon, "_cdx", none)
    if answer == "refused":
        monkeypatch.setattr(SecurityTool, "execute", refuse)
    if answer == "missing":
        monkeypatch.setattr(SecurityTool, "is_installed", lambda _self: False)
    scope = ScopeEnforcer(["api-*.acme.test"])
    token = set_current_scope(scope)
    try:
        result = await passive_recon.gather(["acme.test"], scope)
        assert get_current_scope() is scope
    finally:
        reset_current_scope(token)
    said = {"names": "ok", "refused": "failed: RuntimeError: not today", "missing": "failed: RuntimeError: not installed"}[answer]
    assert result.sources["subfinder acme.test"] == said
    assert result.hosts == (["api-1.acme.test"] if answer == "names" else [])


# --- what the agent loop does with what it holds -----------------------------


async def test_the_crawler_logs_in_with_the_captured_token(serve):
    def app(request):
        if request.path != "/":
            return web.Response(status=404)
        inside = request.headers.get("Authorization") == "Bearer tok"
        return web.Response(text='<a href="/admin/users">x</a>' if inside else "login", content_type="text/html")

    base, _ = await serve(app)
    memory = make_working_memory("e", base)
    memory.add_auth(CapturedAuth(kind="bearer", value="tok", source_endpoint="/login", captured_at=""))
    await meta.handle_crawl(memory, {})
    assert "/admin/users" in {e.path for e in memory.endpoints_seen}


@pytest.mark.parametrize("still_there", [True, False])
async def test_validation_asks_the_probe_that_can_answer(serve, monkeypatch, still_there):
    base, _ = await serve(_ok)

    async def blind(_ctx):
        return []

    async def sharp(ctx):
        return [{"title": "sqli", "target": ctx.base + p, "severity": "high"} for p in ctx.candidate_endpoints if still_there and p == "/item"]

    specs = [_spec("web.blind", blind, "sqli"), _spec("web.sharp", sharp, "sqli")]
    monkeypatch.setattr(registry, "filter", lambda **_k: specs)
    for spec in specs:
        monkeypatch.setitem(_HANDLERS, f"probe.{spec.name}", make_handler_for_spec(spec))
    memory = make_working_memory("e", base)
    memory.add_finding(FindingRef(id="f1", severity="high", category="web", bug_class="sqli", target=base + "/item"))
    assert (await meta.handle_validate_finding(memory, {"finding_id": "f1"})).success is still_there
