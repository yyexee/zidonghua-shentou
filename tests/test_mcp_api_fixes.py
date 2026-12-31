"""MCP server and REST API behaviour, on a real findings DB and real localhost servers."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import aiohttp
import pytest
from aiohttp import web

import mcp_server.server as srv
from cli.auth_profiles import AuthProfile
from engine import adaptive_pacing
from engine.auth_session import WebAuthenticator
from engine.exec_context import active_scan_rps, current_scan_safety, get_exec_context
from engine.findings_db import FindingsDB
from engine.http_client import reset_shared_pacing_state, shared_pacing_state
from engine.orchestrator import AgentOrchestrator
from engine.probes import primitives, registry
from engine.probes.auth.runner import auth_headers
from engine.probes.primitives import http_get
from engine.scope import get_current_scope
from mcp_server import auth_cache, probes
from mcp_server.auth import credentials_to_captured_auth

BEARER = {"token": "SECRET", "kind": "bearer", "auth_header": "Authorization", "auth_value": "Bearer SECRET"}


@pytest.fixture(autouse=True)
def patient_clients(monkeypatch):
    """No test here is about a timeout, and Python can stall for ten seconds on a busy machine."""
    monkeypatch.setattr(primitives, "_DEFAULT_TIMEOUT", aiohttp.ClientTimeout(total=60))
    monkeypatch.setitem(WebAuthenticator.__init__.__kwdefaults__, "timeout_seconds", 60.0)


@pytest.fixture
async def db(tmp_path, monkeypatch):
    database = FindingsDB(str(tmp_path / "f.db"))
    monkeypatch.setattr(srv, "findings_db", database)
    monkeypatch.setattr(srv, "orchestrator", None)
    monkeypatch.setenv("PENTEST_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.chdir(tmp_path)
    yield database
    await drain()
    await database.close()


async def drain() -> None:
    if tasks := list(srv._BACKGROUND_TASKS):
        _, stuck = await asyncio.wait(tasks, timeout=60)
        for task in stuck:
            task.cancel()
        await asyncio.sleep(0)


@pytest.fixture
async def serve():
    """Start a server. Returns its base URL and the requests it received."""
    runners = []

    async def _serve(handler=None):
        seen: list[web.Request] = []

        async def record(request):
            await request.read()
            seen.append(request)
            return await handler(request) if handler else web.Response(text="ok")

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", record)
        runner = web.AppRunner(app)
        await runner.setup()
        runners.append(runner)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        return f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", seen

    yield _serve
    for runner in runners:
        await runner.cleanup()


def use_profile(monkeypatch, **data) -> None:
    monkeypatch.setenv("FIX_PW", "pw")
    profile = AuthProfile.from_dict("p", {"password_source": "env", "password_ref": "FIX_PW", "username": "u", **data})
    monkeypatch.setattr("cli.auth_profiles.get_profile", lambda name: profile)


# --- credentials stay with their engagement and host --------------------------


async def test_an_engagement_never_gets_another_ones_session(db, serve, monkeypatch):
    """Two engagements run at the same time; only the first was given a login."""
    first, first_seen = await serve()
    second, second_seen = await serve()
    both_started = asyncio.Event()

    async def request_with_own_auth(self, engagement, on_progress=None):
        if engagement["target"] == second:
            both_started.set()
        await both_started.wait()
        captured = credentials_to_captured_auth(self._auth)
        async with probes.client_session() as session:
            await session.get(engagement["target"], headers=auth_headers(captured) if captured else {})

    monkeypatch.setattr(AgentOrchestrator, "start_engagement", request_with_own_auth)
    monkeypatch.setattr(srv, "_resolve_auth_profile_to_dict", lambda name: {"type": "bearer", "token": "SECRET"})

    await srv.start_engagement(first, scope="web", auth_profile="p")
    await srv.start_engagement(second, scope="web")
    await drain()

    assert [r.headers.get("Authorization") for r in first_seen] == ["Bearer SECRET"]
    assert [r.headers.get("Authorization") for r in second_seen] == [None]


@pytest.fixture
def echo_probe(monkeypatch):
    """A probe that sends its credentials to every URL it is given, as the real ones do."""
    async def run(ctx):
        headers = auth_headers(ctx.captured_auth) if ctx.captured_auth else {}
        for path in ("/", *ctx.candidate_endpoints):
            await http_get(ctx.session, path if path.startswith("http") else ctx.base + path, headers=headers)
        return []

    monkeypatch.setitem(registry._PROBES, "test.echo", registry.ProbeSpec(
        name="test.echo", bug_class="info", severity_max="info", owasp="", requires=(),
        runtime_budget_s=60.0, tags=(), requires_auth=False, fn=run))


@pytest.mark.parametrize("target,candidate", [("{other}", "/x"), ("{home}", "{other}/x"), ("{home}", "@{other_host}/x")])
async def test_run_probe_keeps_the_session_on_the_engagements_host(db, serve, echo_probe, target, candidate):
    home, _ = await serve()
    other, other_seen = await serve()
    urls = {"home": home, "other": other, "other_host": other.removeprefix("http://")}
    eng = await db.create_engagement(target=home, scope="web")
    auth_cache.set_engagement_auth(eng["id"], BEARER)

    result = await probes.run_probe(
        "test.echo", target.format(**urls), eng["id"], candidate_endpoints=[candidate.format(**urls)])

    assert not [r for r in other_seen if "SECRET" in str(r.headers)]
    assert other_seen or "error" in result
    assert "credentials not sent" in result.get("auth_note", "")


@pytest.mark.parametrize("engagement_target", ["{home}/app", "{home_host}"])
async def test_run_probe_still_uses_the_session_on_its_own_host(db, serve, echo_probe, engagement_target):
    home, seen = await serve()
    eng = await db.create_engagement(
        target=engagement_target.format(home=home, home_host=home.removeprefix("http://")), scope="web")
    auth_cache.set_engagement_auth(eng["id"], BEARER)

    await probes.run_probe("test.echo", home, eng["id"], candidate_endpoints=["/x", f"{home}/y"])
    assert {r.path: r.headers.get("Authorization") for r in seen} == dict.fromkeys(["/", "/x", "/y"], "Bearer SECRET")


async def test_run_probe_drops_the_session_when_a_redirect_leaves_the_host(db, serve, echo_probe):
    other, other_seen = await serve()

    async def app(request):
        return web.Response(status=302, headers={"Location": f"{other}/landing"})

    home, seen = await serve(app)
    eng = await db.create_engagement(target=home, scope="web")
    auth_cache.set_engagement_auth(eng["id"], BEARER)
    await probes.run_probe("test.echo", home, eng["id"])
    assert [r.headers.get("Authorization") for r in seen] == ["Bearer SECRET"]
    assert not [r for r in other_seen if "SECRET" in str(r.headers)]


@pytest.mark.parametrize("target,paths", [
    ("{host}", ["/", "/x"]), ("{home}/", ["/", "/x"]), ("{home}/shop/item.php?id=1", ["/shop/", "/shop/item.php", "/shop/x"]),
])
async def test_run_probe_takes_a_bare_host_or_a_page(db, serve, echo_probe, target, paths):
    """Probes append their paths to the base, so a page made URLs that nobody serves (/item.php?id=1/x)."""
    home, seen = await serve()
    result = await probes.run_probe("test.echo", target.format(home=home, host=home.removeprefix("http://")), candidate_endpoints=["/x"])
    assert "error" not in result
    assert list(dict.fromkeys(r.path for r in seen)) == paths


async def test_run_probe_says_when_a_bare_host_does_not_answer(db, echo_probe):
    result = await probes.run_probe("test.echo", "127.0.0.1:1")
    assert "did not answer" in result["error"]


@pytest.mark.needs_real_pacing
async def test_run_probe_spends_the_engagements_request_budget(db, serve, echo_probe):
    home, seen = await serve()
    eng = await db.create_engagement(target=home, scope="web", intensity="aggressive", probe_budget=8)
    first = await probes.run_probe("test.echo", home, eng["id"], candidate_endpoints=[f"/{n}" for n in range(20)])
    assert len(seen) == 8 and "probe budget of 8" in first["halted"]
    second = await probes.run_probe("test.echo", home, eng["id"])
    assert len(seen) == 8 and "8 probe requests are spent" in second["error"]


async def test_run_probe_that_was_halted_says_so(db, serve, echo_probe):
    async def app(request):
        return web.Response(status=429, headers={"Retry-After": "86400"})

    home, seen = await serve(app)
    result = await probes.run_probe("test.echo", home, candidate_endpoints=["/a", "/b"])
    assert len(seen) == 1 and "asked to wait" in result["halted"]


async def test_run_probe_needs_a_known_engagement(db, serve, echo_probe):
    home, seen = await serve()
    result = await probes.run_probe("test.echo", home, "nope")
    assert "unknown engagement_id" in result["error"]
    assert seen == []


async def test_http_request_stops_when_the_login_fails(db, serve, monkeypatch):
    async def app(request):
        return web.Response(status=401 if request.path == "/login" else 200)

    home, seen = await serve(app)
    use_profile(monkeypatch, flow="form_post", login_url=f"{home}/login")
    eng = await db.create_engagement(target=home, scope="web")

    result = await probes.http_request("GET", f"{home}/admin", eng["id"], auth_profile="p")
    assert "no usable credentials" in result["error"]
    assert "/admin" not in {r.path for r in seen}


async def test_http_request_works_for_an_engagement_on_a_bare_host(db, serve):
    home, seen = await serve()
    other, other_seen = await serve()
    eng = await db.create_engagement(target=home.removeprefix("http://"), scope="web")
    assert (await probes.http_request("GET", f"{home}/a", eng["id"]))["status"] == 200
    assert "out_of_scope" in (await probes.http_request("GET", f"{other}/a", eng["id"]))["error"]
    assert ([r.path for r in seen], other_seen) == (["/a"], [])


@pytest.fixture
def fresh_pacing():
    """A pause belongs to the host, and every server here is on the same one."""
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("retry_after,then", [("1", "sent"), ("300", "not sent"), ("86400", "asked to wait")])
async def test_http_request_does_what_a_429_asks(db, serve, fresh_pacing, retry_after, then):
    """The answer reached the caller only, so the next request went straight out."""
    times = []

    async def app(request):
        times.append(time.monotonic())
        return web.Response(status=429, headers={"Retry-After": retry_after})

    home, _ = await serve(app)
    eng = await db.create_engagement(target=home, scope="web")
    first, second = [await probes.http_request("GET", f"{home}/", eng["id"]) for _ in range(2)]
    assert first["status"] == 429 and first["headers"]["Retry-After"] == retry_after
    if then == "sent":
        assert second["status"] == 429 and times[1] - times[0] >= 0.9
    else:
        assert then in second["error"] and len(times) == 1


async def test_http_request_returns_every_cookie(db, serve):
    async def app(request):
        resp = web.Response(text="in")
        resp.headers.add("Set-Cookie", "sid=abc; HttpOnly")
        resp.headers.add("Set-Cookie", "theme=dark")
        return resp

    home, _ = await serve(app)
    eng = await db.create_engagement(target=home)
    sent = (await probes.http_request("GET", home, eng["id"]))["headers"]["Set-Cookie"]
    assert "sid=abc; HttpOnly" in sent and "theme=dark" in sent


@pytest.mark.parametrize("path,sent", [
    ("/static/../../etc/passwd", "/static/../../etc/passwd"), ("/s/%2e%2e/etc/passwd?x=%27", "/s/%2e%2e/etc/passwd?x=%27"), ("/q?x=<a b>", "/q?x=%3Ca%20b%3E"),
])
async def test_http_request_does_not_rewrite_the_payload_in_an_address(db, serve, path, sent):
    home, seen = await serve()
    eng = await db.create_engagement(target=home)
    assert (await probes.http_request("GET", home + path, eng["id"]))["status"] == 200
    assert [r.raw_path for r in seen] == [sent]


CALLS_ON_A_HOST = {
    "start_engagement": lambda home, eng: srv.start_engagement(home, scope="web", auth_profile="p"),
    "test_web_app": lambda home, eng: srv.test_web_app(home, auth_profile="p"),
    "run_recon": lambda home, eng: srv.run_recon(home),
    "run_probe": lambda home, eng: probes.run_probe("test.echo", home, auth_profile="p"),
    "run_probe in an engagement": lambda home, eng: probes.run_probe("test.echo", home, engagement_id=eng),
    "http_request": lambda home, eng: probes.http_request("GET", home, eng),
    "test_active_directory": lambda home, eng: srv.test_active_directory("corp.invalid", home.split("/")[2].split(":")[0]),
    "browser_inspect": lambda home, eng: srv.browser_inspect(home),
}


def exclude(monkeypatch, *hosts) -> None:
    """As `scope: excluded_targets` in the config file does."""
    from config.settings import PentestConfig

    config = PentestConfig()
    config.scope = {"allowed_targets": [], "excluded_targets": list(hosts)}
    monkeypatch.setattr("config.settings.load_config", lambda path=None: config)


@pytest.mark.parametrize("call", CALLS_ON_A_HOST)
async def test_an_excluded_host_gets_no_request_and_the_caller_is_told(db, serve, echo_probe, monkeypatch, call):
    """The login and http_request reached it. The scans sent nothing, and then ended as completed."""
    home, seen = await serve()
    use_profile(monkeypatch, flow="form_post", login_url=f"{home}/login")
    eng = await db.create_engagement(target=home)
    exclude(monkeypatch, "127.0.0.1")
    result = await CALLS_ON_A_HOST[call](home, eng["id"])
    await drain()
    assert seen == [] and "excluded from scope" in result["error"]


async def test_a_probe_does_not_log_in_on_an_excluded_host(db, serve, echo_probe, monkeypatch):
    home, seen = await serve()
    use_profile(monkeypatch, flow="form_post", login_url=home.replace("127.0.0.1", "localhost") + "/login")
    exclude(monkeypatch, "localhost")
    result = await probes.run_probe("test.echo", home, auth_profile="p")
    assert seen == [] and "login produced no usable credentials" in result["error"]


@pytest.mark.parametrize("strict,target", [(False, "http://other.invalid"), (True, "http://localhost")])
async def test_a_probe_on_a_host_its_engagement_does_not_cover_says_so(db, echo_probe, strict, target):
    """Every request was refused, and the answer was "0 findings"."""
    eng = await db.create_engagement(target="http://127.0.0.1", strict_scope=strict)
    assert "outside the scope" in (await probes.run_probe("test.echo", target, engagement_id=eng["id"]))["error"]


async def test_a_probe_names_the_addresses_it_left_out(db, serve, echo_probe, monkeypatch):
    home, seen = await serve()
    result = await probes.run_probe("test.echo", home, candidate_endpoints=["/a", "http://cdn.invalid/b"])
    assert result["skipped"] == ["http://cdn.invalid/b"] and [r.path for r in seen] == ["/", "/a"]

    async def roast(ctx):
        return []

    spec = registry._PROBES["test.echo"]
    monkeypatch.setitem(registry._PROBES, "ad.test", replace(spec, name="ad.test", fn=roast))
    assert "skipped" not in await probes.run_probe("ad.test", home, candidate_endpoints=["user@CORP.LAB"]), "an account is no address"


async def test_http_request_header_names_ignore_case(db, serve):
    home, seen = await serve()
    eng = await db.create_engagement(target=home, scope="web")
    auth_cache.set_engagement_auth(eng["id"], BEARER)

    await probes.http_request(
        "POST", f"{home}/x", eng["id"], json_body={"a": 1},
        headers={"authorization": "Bearer MINE", "content-type": "application/merge-patch+json"})
    assert seen[0].headers.getall("Authorization") == ["Bearer MINE"]
    assert seen[0].headers.getall("Content-Type") == ["application/merge-patch+json"]


@pytest.mark.needs_real_pacing
async def test_parallel_run_probe_calls_share_one_rate(db, serve, echo_probe):
    home, seen = await serve()
    times: list[float] = []
    eng = await db.create_engagement(target=home, scope="web", program_rps=5.0)

    async def one():
        await probes.run_probe("test.echo", home, eng["id"], candidate_endpoints=["/a", "/b"])
        times.append(time.monotonic())

    start = time.monotonic()
    await asyncio.gather(*(one() for _ in range(4)))
    assert len(seen) == 12
    assert max(times) - start >= 1.8, "12 requests at 5 per second take at least 2 seconds"


# --- every scan runs under an engagement's rules -----------------------------------


@pytest.fixture
def published(monkeypatch):
    """Replaces a sender by one that notes what its requests would inherit."""
    notes = []

    def replace(where, result):
        async def send(*args, **kwargs):
            eng_id, database = get_exec_context()
            scope = get_current_scope()
            notes.append(SimpleNamespace(
                rps=active_scan_rps(), flags=current_scan_safety.get() or {}, engagement=eng_id, db=database,
                allows=scope and (lambda target: scope.check(target)[0])))
            return result

        monkeypatch.setattr(where, send)
        return notes

    return replace


SPECIALISTS = {
    "test_api_security": "agents.api_security.api_security_agent.APISecurityAgent.run_assessment",
    "test_vulnerabilities": "agents.vuln_scanner.vuln_scanner_agent.VulnScannerAgent.run_assessment",
}


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("tool", SPECIALISTS)
async def test_specialists_run_under_the_engagement_they_are_given(db, published, tool):
    notes = published(SPECIALISTS[tool], {"status": "complete"})
    eng = await db.create_engagement(
        target="t.invalid", scope="full", program_rps=3.0, per_host_rps=2.0, strict_scope=True)
    for given in ({"engagement_id": eng["id"]}, {}):
        await getattr(srv, tool)("t.invalid", **given)
    await drain()

    held, own = notes
    assert (held.rps, held.flags["per_host_rps"], held.flags["strict_scope"]) == (3.0, 2.0, True)
    assert (held.engagement, held.db) == (eng["id"], db)
    assert (own.rps, own.flags["respect_rate_limits"]) == (10.0, True) and own.engagement not in ("", eng["id"])
    for note in notes:
        assert note.allows("t.invalid") and not note.allows("other.invalid")


async def test_a_specialist_needs_an_engagement_that_holds_its_target(db, published):
    """Every tool was skipped by the scope, and the assessment ended as completed without findings."""
    notes = published(SPECIALISTS["test_api_security"], {"status": "complete"})
    eng = await db.create_engagement(target="t.invalid", scope="full")
    outside = await srv.test_api_security("other.invalid", engagement_id=eng["id"])
    unknown = await srv.test_api_security("t.invalid", engagement_id="typo")
    no_host = await srv.test_api_security("Acme, Inc.")
    await drain()
    assert "not in the engagement's scope" in outside["error"] and "not in the engagement's scope" in no_host["error"]
    assert "unknown engagement_id" in unknown["error"]
    assert "unknown engagement_id" in (await srv.authenticated_scan("t.invalid", bearer_token="t", engagement_id="typo"))["error"]
    assert notes == [] and len(await db.list_engagements()) == 1


@pytest.mark.parametrize("domain,controller,named", [
    ("corp.acme.test", "192.0.2.10", "corp.acme.test"), ("corp.invalid", "dc.acme.test", "dc.acme.test"), ("corp.invalid", "192.0.2.10", None),
])
async def test_active_directory_asks_about_both_hosts_it_scans(db, published, monkeypatch, domain, controller, named):
    notes = published("agents.ad.ad_agent.ADAgent.run_assessment", {"status": "complete"})
    monkeypatch.setattr("engine.bugbounty.programs_naming", lambda target: ["acme"] if target.endswith("acme.test") else [])
    result = await srv.test_active_directory(domain, controller)
    await drain()
    assert len(notes) == (0 if named else 1)
    assert result.get("error", "").startswith(f"test_active_directory refused: {named}" if named else "")


@pytest.mark.needs_real_pacing
async def test_active_directory_scope_holds_the_controller_it_scans(db, published):
    """The engagement is named for the domain, but every tool is aimed at target_ip."""
    notes = published("agents.ad.ad_agent.ADAgent.run_assessment", {"status": "complete"})
    await srv.test_active_directory("corp.invalid", "192.0.2.10")
    await drain()
    assert notes[0].rps == 10.0
    assert notes[0].allows("corp.invalid") and notes[0].allows("192.0.2.10") and not notes[0].allows("192.0.2.11")


@pytest.mark.needs_real_pacing
async def test_recon_runs_under_its_engagement(db, published):
    notes = published("agents.recon.recon_agent.ReconAgent.run_recon", {})
    result = await srv.run_recon("t.invalid")
    await drain()
    assert (notes[0].rps, notes[0].engagement, notes[0].db) == (10.0, result["engagement_id"], db)
    assert notes[0].allows("t.invalid") and not notes[0].allows("other.invalid")


@pytest.mark.needs_real_pacing
async def test_a_file_or_radio_target_is_paced_and_not_refused(db, published, tmp_path):
    """A scope names hosts, so it refused the APK or interface the caller asked for and nothing ran."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    mobile = published("agents.mobile.mobile_agent.MobileAgent.run_assessment", {})
    published("agents.wireless.wireless_agent.WirelessAgent.run_assessment", {})
    await srv.test_mobile(str(apk))
    await srv.test_wireless("Office Net", interface="wlan0")
    await drain()
    assert [(n.rps, n.allows) for n in mobile] == [(10.0, None)] * 2


class NotingTool:
    def __init__(self, name, notes):
        self.name, self.notes = name, notes

    def is_installed(self):
        return True

    async def execute(self, target, *args, **kwargs):
        self.notes.append((self.name, target, active_scan_rps(), get_current_scope()))
        return {"findings": []}


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("tool,target", [
    ("sherlock", "John O'Neil"), ("social-analyzer", "Jos\u00e9 Garc\u00eda"), ("sherlock", "+1 555 123 4567"), ("airodump-ng", "00:11:22:33:44:55"),
])
async def test_a_tool_that_contacts_no_host_takes_a_name_or_a_radio(db, monkeypatch, tool, target):
    notes = []
    monkeypatch.setattr(srv, "tool_registry", SimpleNamespace(get_tool=lambda name: NotingTool(name, notes)))
    assert await srv.run_tool(tool, target) == {"findings": []}
    assert notes == [(tool, target, 10.0, None)]


@pytest.mark.parametrize("tool,target", [
    ("nmap", "Acme Corp"), ("nmap", "00:11:22:33:44:55"), ("jadx", "./missing.apk"), ("sherlock", "./missing.txt"),
    ("sherlock", "John --proxy=evil"), ("sherlock", "a.test b.test"), ("sherlock", "+1/8"), ("kismet", "http://a.test b"),
])
async def test_a_target_that_is_no_host_is_refused_in_plain_words(db, monkeypatch, tool, target):
    notes = []
    monkeypatch.setattr(srv, "tool_registry", SimpleNamespace(get_tool=lambda name: NotingTool(name, notes)))
    result = await srv.run_tool(tool, target)
    if notes:  # it reads as a host, and then the tool gets a scope that holds it to that host
        assert notes[0][3] is not None
    else:
        assert "not a host" in result["error"]


@pytest.mark.parametrize("share", ["//files.evil.test/s/a.apk", "\\\\files.evil.test\\s\\a.apk"])
async def test_a_network_share_is_not_looked_up(db, published, monkeypatch, share):
    """On Windows only asking whether the path exists sends the user's login to that host."""
    asked = []
    exists = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda path: asked.append(path) if "evil" in str(path) else exists(path))
    monkeypatch.setattr(srv, "tool_registry", SimpleNamespace(get_tool=lambda name: NotingTool(name, [])))
    notes = published("agents.mobile.mobile_agent.MobileAgent.run_assessment", {})
    assert "error" in await srv.run_tool("jadx", share)
    assert "error" in await srv.test_mobile(share)
    await drain()
    assert asked == [] and notes == []


@pytest.mark.parametrize("target,scoped", [("Acme Corp", False), ("acme.test", True)])
async def test_social_engineering_takes_a_company_name(db, monkeypatch, target, scoped):
    notes = []
    monkeypatch.setattr(srv, "tool_registry", SimpleNamespace(get_tool=lambda name: NotingTool(name, notes)))
    await srv.test_social_engineering(target)
    await drain()
    assert len(notes) > 5 and {note[3] is not None for note in notes} == {scoped}


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("sender,call", [
    ("engine.scanners.run_builtin_scan", lambda t: srv.builtin_scan(t)),
    ("engine.scanners.scan_common_paths", lambda t: srv.scan_paths_builtin(t)),
    ("agents.browser.browser_agent.BrowserAgent.get_cookies", lambda t: srv.browser_inspect(t, action="cookies")),
])
async def test_a_call_without_an_engagement_gets_the_normal_rate(db, published, sender, call):
    notes = published(sender, {})
    await call("http://t.invalid")
    assert (notes[0].rps, notes[0].flags["respect_rate_limits"]) == (10.0, True)


@pytest.mark.needs_real_pacing
async def test_a_probe_without_an_engagement_is_paced(db, serve, echo_probe):
    home, seen = await serve()
    paths = [f"/{n}" for n in range(20)]
    start = time.monotonic()
    await probes.run_probe("test.echo", home, candidate_endpoints=paths)
    assert len(seen) == 21
    assert time.monotonic() - start >= 1.8, "21 requests at 10 per second take at least 2 seconds"


async def test_an_assessment_leaves_the_running_scans_halt_in_place(db, published):
    published(SPECIALISTS["test_api_security"], {})
    eng = await db.create_engagement(target="t.invalid", scope="full")
    state = shared_pacing_state()
    srv._LIVE_ORCHESTRATORS[eng["id"]] = object()
    try:
        adaptive_pacing.halt(state, "asked to stop", eng["id"])
        await srv.test_api_security("t.invalid", engagement_id=eng["id"])
        await drain()
        assert adaptive_pacing.halted(state, eng["id"]) == "asked to stop"
    finally:
        del srv._LIVE_ORCHESTRATORS[eng["id"]]
        state.get("_halted", {}).pop(eng["id"], None)


async def test_authenticated_scan_that_was_halted_says_so(db, monkeypatch):
    async def run(**kwargs):
        return {"findings": [], "halted": "asked to wait"}

    monkeypatch.setattr("engine.authenticated_scan.run_authenticated_scan", run)
    result = await srv.authenticated_scan("http://t.invalid", bearer_token="SECRET")
    await drain()
    status = await db.get_engagement(result["engagement_id"])
    assert (status["status"], status["status_reason"]) == ("halted", "asked to wait")


@pytest.mark.parametrize("option", ["--help", " -iLhosts.txt"])
@pytest.mark.parametrize("call", [
    lambda t: srv.start_engagement(t), lambda t: srv.start_campaign(["t.invalid", t]), lambda t: srv.run_recon(t),
    lambda t: srv.test_web_app(t), lambda t: srv.test_vulnerabilities(t), lambda t: srv.run_tool("nmap", t),
    lambda t: probes.run_probe("web.headers", t), lambda t: srv.test_wireless("Office Net", interface=t),
], ids=["start_engagement", "start_campaign", "run_recon", "test_web_app", "specialist", "run_tool", "run_probe", "interface"])
async def test_a_target_a_tool_would_read_as_an_option_is_refused(db, monkeypatch, call, option):
    started = []
    monkeypatch.setattr(srv, "_spawn", lambda coro: (started.append(1), coro.close()))
    result = await call(option)
    assert "read as an option" in result["error"]
    assert started == [] and await db.list_engagements() == []


@pytest.mark.parametrize("call", [
    lambda: srv.start_engagement(""), lambda: srv.start_campaign(["t.invalid", " "]), lambda: srv.run_recon(" "), lambda: srv.test_web_app(""),
    lambda: srv.authenticated_scan("", bearer_token="t"), lambda: srv.test_vulnerabilities(""), lambda: srv.test_active_directory("corp.invalid", ""),
    lambda: srv.builtin_scan(""), lambda: srv.scan_ports_builtin(" "), lambda: srv.scan_dns_builtin(""),
], ids=["start_engagement", "start_campaign", "run_recon", "test_web_app", "authenticated_scan", "specialist", "ad", "builtin", "ports", "dns"])
async def test_an_empty_target_is_refused(db, monkeypatch, call):
    """It started, looked at nothing and read as a clean scan."""
    started = []
    monkeypatch.setattr(srv, "_spawn", lambda coro: (started.append(1), coro.close()))
    for scan in ("run_builtin_scan", "scan_ports", "check_dns"):
        monkeypatch.setattr(f"engine.scanners.{scan}", lambda target, *a: started.append(target))
    assert "target is empty" in (await call())["error"]
    assert started == [] and await db.list_engagements() == []


@pytest.mark.parametrize("given,port", [({}, None), ({"port": 8443}, 8443)])
async def test_ssl_check_leaves_the_port_to_the_target(db, monkeypatch, given, port):
    asked = []

    async def check_ssl(target, port=443):
        asked.append(port)
        return []

    monkeypatch.setattr("engine.scanners.check_ssl", check_ssl)
    await srv.scan_ssl_builtin("https://127.0.0.1:9443", **given)
    assert asked == [port]


# --- test_web_app ---------------------------------------------------------------


@pytest.fixture
def web_runs(monkeypatch):
    runs = []

    async def run_assessment(self, target, credentials, focus_areas, engagement_id=""):
        runs.append({"rps": active_scan_rps(), "auth": self._captured_auth})

    monkeypatch.setattr("agents.web.web_agent.WebAgent.run_assessment", run_assessment)
    return runs


@pytest.mark.needs_real_pacing
async def test_web_app_scan_runs_at_its_intensity(db, web_runs):
    await srv.test_web_app("http://t.invalid", intensity="stealth")
    await drain()
    assert web_runs[0]["rps"] == 2.0


async def test_web_app_scan_refuses_an_unknown_focus_area(db, web_runs):
    """The answer was "running", and the scan then failed or tested nothing."""
    result = await srv.test_web_app("http://t.invalid", focus_areas=["sqli", "cros"])
    assert "cros" in result["error"] and await db.list_engagements() == []
    assert (await srv.test_web_app("http://t.invalid", focus_areas=["SQLi"]))["status"] == "running"


async def test_web_app_scan_that_was_halted_says_so(db, serve, monkeypatch):
    async def app(request):
        return web.Response(status=429, headers={"Retry-After": "86400"})

    home, _ = await serve(app)

    async def run_assessment(self, target, credentials, focus_areas, engagement_id=""):
        async with probes.client_session() as session:
            await http_get(session, target)

    monkeypatch.setattr("agents.web.web_agent.WebAgent.run_assessment", run_assessment)
    result = await srv.test_web_app(home)
    await drain()
    status = await db.get_engagement(result["engagement_id"])
    assert status["status"] == "halted" and "asked to wait" in status["status_reason"]


@pytest.mark.parametrize("profile,token", [
    ({"flow": "form_post", "username_field": "email"}, "sid=ok"),
    ({"flow": "bearer", "username_field": "email", "token_path": "token"}, "ok"),
    ({"flow": "form_post", "username_field": "wrong"}, None),
])
async def test_web_app_logs_in_as_the_profile_says_or_not_at_all(db, serve, web_runs, monkeypatch, profile, token):
    async def app(request):
        if request.method == "GET":
            return web.Response(text="<form>")
        sent = await request.json() if request.content_type == "application/json" else await request.post()
        if sent.get("email") != "u":
            return web.Response(status=401)
        resp = web.json_response({"token": "ok"})
        if profile["flow"] == "form_post":
            resp.set_cookie("sid", "ok")
        return resp

    home, _ = await serve(app)
    use_profile(monkeypatch, login_url=f"{home}/login", **profile)
    result = await srv.test_web_app(home, auth_profile="p")
    await drain()

    status = await srv.get_engagement_status(result["engagement_id"])
    if token:
        assert web_runs[0]["auth"]["token"] == token
        assert status["status"] == "completed"
    else:
        assert web_runs == []
        assert "login failed" in result["error"] and "login failed" in status["status_reason"]
        assert status["status"] == "failed"


async def test_authenticated_scan_logs_in_with_a_bearer_profile(db, serve, monkeypatch):
    """The CLI and test_web_app log in with this profile; here it "resolved no token"."""
    async def app(request):
        if request.path == "/login":
            return web.json_response({"auth": {"key": "T1"}})
        return web.Response(text="<html>hi</html>", content_type="text/html")

    home, seen = await serve(app)
    use_profile(monkeypatch, flow="bearer", login_url=f"{home}/login", token_path="auth.key")
    held = await db.create_engagement(target=home, scope="web", program="acme")
    refused = await srv.authenticated_scan(home, auth_profile="p", engagement_id=held["id"])
    assert "send a login request" in refused["error"] and seen == []

    result = await srv.authenticated_scan(home, auth_profile="p", timeout_seconds=60)
    await drain()
    assert (await db.get_engagement(result["engagement_id"]))["status"] == "completed"
    assert [(r.path, r.headers.get("Authorization")) for r in seen] == [("/login", None), ("/", "Bearer T1")]


# --- statuses ---------------------------------------------------------------------


async def test_resume_does_not_start_a_running_engagement_again(db, monkeypatch):
    """Two runs scanned the target at once, and the first to end took the other's live rate control away."""
    runs, finish = [], asyncio.Event()

    async def run(self, engagement, on_progress=None):
        runs.append(self)
        await finish.wait()

    monkeypatch.setattr(AgentOrchestrator, "start_engagement", run)
    monkeypatch.setattr(AgentOrchestrator, "resume_engagement", run)
    eng_id = (await srv.start_engagement("http://t.invalid", scope="web"))["engagement_id"]
    await db.update_engagement_phase(eng_id, "recon", completed=True)
    answer = await srv.resume_engagement(eng_id)
    assert answer["status"] == "running" and "still running" in answer["message"]
    assert srv._LIVE_ORCHESTRATORS[eng_id] is runs[0]
    finish.set()
    await drain()
    assert len(runs) == 1

    await asyncio.gather(srv.resume_engagement(eng_id), srv.resume_engagement(eng_id))
    await drain()
    assert len(runs) == 2, "an engagement that ended can be resumed, once"


async def test_closing_an_engagement_stops_its_scan(db, monkeypatch):
    """The scan went on sending after the answer said "completed"."""
    started, events = asyncio.Event(), []

    async def scan(self, engagement, on_progress=None):
        started.set()
        try:
            await asyncio.sleep(30)  # far longer than a busy machine needs to close it
            events.append("went on")
        except asyncio.CancelledError:
            events.append("stopped")
            raise

    monkeypatch.setattr(AgentOrchestrator, "start_engagement", scan)
    eng_id = (await srv.start_engagement("http://t.invalid", scope="web"))["engagement_id"]
    await started.wait()
    closed = await srv.close_engagement(eng_id)
    await drain()
    assert events == ["stopped"] and closed["status"] == "interrupted"
    row = await db.get_engagement(eng_id)
    assert row["status"] == "interrupted" and "still running" in row["status_reason"]
    assert (await srv.close_engagement(eng_id))["status"] == "completed", "nothing runs any more"
    assert "unknown engagement_id" in (await srv.close_engagement("typo"))["error"]


async def test_resume_keeps_the_status_the_scan_ended_with(db, monkeypatch):
    async def halts(self, engagement, on_progress=None):
        await self.db.update_engagement_status(engagement["id"], "halted", "target asked us to stop")

    monkeypatch.setattr(AgentOrchestrator, "resume_engagement", halts)
    eng = await db.create_engagement(target="http://t.invalid", scope="web")
    await db.update_engagement_phase(eng["id"], "recon", completed=True)
    await srv.resume_engagement(eng["id"])
    await drain()

    status = await db.get_engagement(eng["id"])
    assert (status["status"], status["status_reason"]) == ("halted", "target asked us to stop")


@pytest.mark.parametrize("outcome,ended,why", [
    ({"status": "ok"}, "completed", ""),
    ({"status": "unsupported", "reason": "needs a shell"}, "failed", "needs a shell"),
    (OSError("agent broke"), "failed", "agent broke"),
])
async def test_only_the_run_that_owns_an_engagement_ends_it(db, outcome, ended, why):
    async def agent(eng_id):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    held = await db.create_engagement(target="http://t.invalid", scope="full")
    await db.update_engagement_status(held["id"], "halted", "rate limited")
    for engagement_id in (held["id"], ""):
        result = await srv._spawn_specialist(target="t.invalid", scope="privesc", engagement_id=engagement_id, coro_factory=agent)
        await drain()
        status = await srv.get_engagement_status(result["engagement_id"])
        assert status["assessments"][0]["status"] == ended
        assert why in status["assessments"][0]["reason"]
        if engagement_id:
            assert (status["status"], status["status_reason"]) == ("halted", "rate limited")
        else:
            assert status["status"] == ended and why in status["status_reason"]


async def test_authenticated_scan_honors_the_engagements_exclusions(db, serve):
    async def app(request):
        return web.Response(text='<form action="/s"><input name="q"></form>', content_type="text/html")

    home, seen = await serve(app)
    eng = await db.create_engagement(
        target="http://t.invalid", scope="web",
        scope_json=json.dumps({"allowed": ["t.invalid", "127.0.0.0/8"], "excluded": ["127.0.0.1"], "mode": "strict"}))
    await srv.authenticated_scan(home, bearer_token="SECRET", engagement_id=eng["id"], timeout_seconds=60)
    await drain()

    assert seen == []
    assert "outside the engagement's scope" in (await srv.get_engagement_status(eng["id"]))["assessments"][0]["reason"]


@pytest.mark.parametrize("scope,intensity", [("everything", "normal"), ("web", "balanced")])
async def test_unknown_scope_or_intensity_creates_nothing(db, monkeypatch, scope, intensity):
    async def scan(self, engagement, on_progress=None):
        pass

    monkeypatch.setattr(AgentOrchestrator, "start_engagement", scan)
    for call in (srv.start_engagement("http://t.invalid", scope=scope, intensity=intensity),
                 srv.start_campaign(["http://t.invalid"], scope=scope, intensity=intensity)):
        assert "invalid" in (await call).get("error", "")
    assert await db.list_engagements() == []


@pytest.mark.needs_real_pacing
async def test_set_intensity_reports_the_engagement_it_changed(db, monkeypatch):
    running, stop, rates = asyncio.Event(), asyncio.Event(), []

    async def phase(engagement):
        running.set()
        await stop.wait()
        rates.append(active_scan_rps())

    monkeypatch.setattr(AgentOrchestrator, "_build_phase_list", lambda self, scope, engagement: [("web", phase)])
    live = await srv.start_engagement("http://t.invalid", scope="web")
    idle = await db.create_engagement(target="http://u.invalid", scope="web")
    await running.wait()

    applied = [(await srv.set_intensity(eng_id, "stealth"))["applied_live"] for eng_id in (idle["id"], live["engagement_id"])]
    stop.set()
    await drain()
    assert applied == [False, True]
    assert rates == [2.0]


async def test_campaign_status_follows_its_engagements(db, monkeypatch):
    release = asyncio.Event()

    async def scan(self, engagement, on_progress=None):
        await release.wait()
        await self.db.update_engagement_status(engagement["id"], "completed")

    monkeypatch.setattr(AgentOrchestrator, "start_engagement", scan)
    campaign = await srv.start_campaign(["http://t.invalid", "http://u.invalid"], scope="web")
    await asyncio.sleep(0.05)
    assert (await srv.get_campaign_summary(campaign["campaign_id"]))["status"] == "running"
    release.set()
    await drain()
    assert (await srv.get_campaign_summary(campaign["campaign_id"]))["status"] == "completed"


# --- reports, evidence, detection rules ------------------------------------------------


@pytest.mark.parametrize("requested,suffix", [("markdown", ".md"), ("JSON", ".json"), ("docx", None)])
async def test_report_returns_the_file_it_wrote(db, tmp_path, requested, suffix):
    eng = await db.create_engagement(target="http://t.invalid", scope="web")
    result = await srv.generate_report(eng["id"], requested)
    await drain()

    written = list(tmp_path.glob("reports/*"))
    if suffix:
        assert written == [Path(result["path"])]
        assert result["status"] == "completed" and written[0].suffix == suffix
    else:
        assert "docx" in result["error"] and written == []


async def test_evidence_and_rules_are_found_through_their_finding(db, tmp_path):
    eng = await db.create_engagement(target="http://t.invalid", scope="web")
    folder = tmp_path / "evidence" / eng["id"]
    folder.mkdir(parents=True)
    for name in ("_unbound_http_1.txt", "_unbound_http_2.txt"):
        (folder / name).write_text("x", encoding="utf-8")
    finding_id = await db.add_finding({
        "engagement_id": eng["id"], "title": "XSS", "severity": "high", "target": "t", "evidence": "e",
        "evidence_artifacts": [{"type": "http_request", "filename": "_unbound_http_2.txt"}]})
    await db.add_detection_rule({"finding_id": finding_id, "engagement_id": eng["id"], "format": "sigma",
                                 "rule": "title: x", "description": "d"})

    evidence = await srv.get_evidence(eng["id"], finding_id=finding_id)
    assert [a["filename"] for a in evidence["artifacts"]] == ["_unbound_http_2.txt"]
    [finding] = await srv.get_findings(eng["id"], include_detection_rules=True)
    assert finding["detection_rules"] == [{"format": "sigma", "rule": "title: x", "description": "d"}]


# --- setup --------------------------------------------------------------------------------


async def test_an_install_does_not_stop_the_running_scans(monkeypatch):
    from mcp_server.security_tools import ensure_tools_installed

    threads = []
    monkeypatch.setattr("engine.tool_installer.audit_named", lambda tools: {"installed": [], "missing": tools, "unknown": []})
    monkeypatch.setattr("engine.tool_installer.install_tool_by_name", lambda name: (threads.append(threading.get_ident()), (True, name))[1])
    result = await ensure_tools_installed(["nmap"], auto_install=True)
    assert result["install_results"] == [{"tool": "nmap", "ok": True, "message": "nmap"}]
    assert threads and threading.get_ident() not in threads


@pytest.mark.parametrize("payload,sent", [
    ([1], None), ("text", None),
    ({"allow_destructive": "false", "json_body": {}}, (False, {})), ({"allow_destructive": True}, (True, None)),
])
async def test_the_rest_relay_takes_only_an_object_and_a_real_yes(monkeypatch, payload, sent):
    from mcp_server import rest

    relayed = []

    async def http_request(**kwargs):
        relayed.append((kwargs["allow_destructive"], kwargs["json_body"]))
        return {"status": 200}

    async def body():
        return {"engagement_id": "e", "method": "DELETE", "url": "http://t.invalid/", **payload} if isinstance(payload, dict) else payload

    monkeypatch.setattr(rest, "http_request", http_request)
    response = await rest.rest_http_request(SimpleNamespace(json=body))
    assert response.status_code == (200 if sent else 400)
    assert relayed == ([sent] if sent else [])


def test_an_empty_token_file_lets_nobody_in(tmp_path):
    from mcp_server.auth_local import get_or_create_token

    path = tmp_path / "mcp-token"
    path.write_text("\n")
    token = get_or_create_token(path)
    assert len(token) >= 32 and get_or_create_token(path) == token


@pytest.mark.parametrize("host,status", [
    ("[::1]:8765", 200), ("[::1]", 200), ("[::1].evil.test", 403), ("evil.test", 403), ("mybox.lan:8765", 200),
])
@pytest.mark.parametrize("token", ["t", "\u00e9"])
def test_only_the_servers_own_host_and_token_are_let_in(host, status, token):
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from mcp_server.auth_local import LocalAuthMiddleware

    async def ok(_request):
        return PlainTextResponse("ok")

    allowed = frozenset({"127.0.0.1", "::1", "MyBox.lan"})
    app = Starlette(routes=[Route("/", ok)], middleware=[Middleware(LocalAuthMiddleware, token="t", allowed_hosts=allowed)])
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        answer = client.get("/", headers={"Authorization": f"Bearer {token}".encode("latin-1"), "Host": host})
    assert answer.status_code == (401 if token != "t" and status == 200 else status)


class _HTTPError(Exception):
    def __init__(self, status_code, detail=""):
        super().__init__(detail)
        self.status_code = status_code


@pytest.fixture
def api(monkeypatch):
    """The REST handlers by (method, path). FastAPI is an optional extra, so a small stand-in collects them."""
    import api.server as server

    routes = {}

    class App:
        def __init__(self, **kwargs):
            self.state = SimpleNamespace()
            self.lifespan = kwargs["lifespan"]

        def __getattr__(self, method):
            return lambda path, **kwargs: lambda fn: routes.setdefault((method, path), fn)

    def default(default=None, **kwargs):
        return default

    monkeypatch.setattr(server, "_import_fastapi", lambda: (
        lambda fn: fn, App, default, _HTTPError, default, object, object))
    return server.create_app(), routes


@pytest.mark.parametrize("variable", ["PTAI_DB_PATH", "PENTEST_DB_PATH", "PENTEST_AI_DB_PATH"])
async def test_every_surface_opens_the_same_db(api, tmp_path, monkeypatch, variable):
    for name in ("PTAI_DB_PATH", "PENTEST_DB_PATH", "PENTEST_AI_DB_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, str(tmp_path / "shared.db"))
    monkeypatch.setattr(srv, "findings_db", None)
    app, _ = api
    async with app.lifespan(app):
        assert app.state.db.db_path == srv.get_findings_db().db_path == FindingsDB().db_path == str(tmp_path / "shared.db")


@pytest.mark.parametrize("old_file,variable,warnings", [(True, "", 1), (True, "PENTEST_DB_PATH", 0), (False, "", 0)])
@pytest.mark.parametrize("surface", ["mcp", "api"])
async def test_an_old_database_in_the_start_directory_is_pointed_out(
    api, tmp_path, monkeypatch, caplog, surface, old_file, variable, warnings
):
    for name in ("PTAI_DB_PATH", "PENTEST_DB_PATH", "PENTEST_AI_DB_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.chdir(tmp_path)
    old = tmp_path / "pentest_findings.db"
    if old_file:
        old.write_bytes(b"not a database, so opening it would fail")
    if variable:
        monkeypatch.setenv(variable, str(tmp_path / "chosen.db"))
    monkeypatch.setattr(srv, "findings_db", None)
    caplog.set_level(logging.WARNING)

    app, _ = api
    if surface == "mcp":
        path = [srv.get_findings_db().db_path for _ in range(2)][0]
    else:
        async with app.lifespan(app):
            path = app.state.db.db_path

    told = [r.getMessage() for r in caplog.records if "PTAI_DB_PATH" in r.getMessage()]
    assert len(told) == warnings
    for message in told:
        assert str(old) in message and path in message
    assert not old_file or old.read_bytes() == b"not a database, so opening it would fail"


async def test_api_creates_a_valid_engagement_where_it_reads(api, tmp_path, monkeypatch):
    monkeypatch.setenv("PENTEST_AI_DB_PATH", str(tmp_path / "api.db"))
    app, routes = api
    async with app.lifespan(app):
        with pytest.raises(_HTTPError) as bad:
            await routes["post", "/engagements"]({"target": "http://t.invalid", "intensity": "balanced"})
        assert bad.value.status_code == 400
        with pytest.raises(_HTTPError, match="as an option"):
            await routes["post", "/engagements"]({"target": "--help"})
        with pytest.raises(_HTTPError, match="not in scope"):
            await routes["post", "/engagements"]({"target": " "})
        await routes["post", "/engagements"]({"target": "http://t.invalid"})
        rows = await routes["get", "/engagements"](limit=50)
    assert [(r["target"], r["scope"], r["intensity"]) for r in rows] == [("http://t.invalid", "full", "normal")]


async def test_the_dashboard_reads_only_fields_the_api_sends(api, db):
    """It read sum.critical, f.confirmed and f.cvss, which no answer has, so every count was 0."""
    import re

    import api.server as server

    app, routes = api
    app.state.db = db
    eng_id = (await db.create_engagement(target="http://t.invalid"))["id"]
    finding = await db.add_finding({"engagement_id": eng_id, "title": "x", "severity": "critical", "target": "http://t.invalid"})
    await db.add_attack_chain({
        "engagement_id": eng_id, "name": "c", "description": "d", "severity": "high", "impact": "i", "finding_ids": [finding],
        "steps": [{"finding_id": finding, "action": "Initial access"}]})
    detail = await routes["get", "/engagements/{engagement_id}"](eng_id)
    [found] = await routes["get", "/engagements/{engagement_id}/findings"](eng_id)
    [chain] = await routes["get", "/engagements/{engagement_id}/chains"](eng_id)
    answers = {
        "eng": detail["engagement"], "sum": detail["summary"], "verdicts": detail["summary"]["by_verdict"], "f": found,
        "chain": chain, "step": chain["steps"][0],
    }
    script = (Path(server.__file__).parent / "static" / "dashboard.js").read_text(encoding="utf-8")
    read = {name: set(re.findall(rf"\b{name}\.([a-z_]+)", script)) for name in answers}
    assert {name: fields - set(answers[name]) for name, fields in read.items() if fields - set(answers[name])} == {}
    assert all(read.values()), "the script no longer uses these names, so this test checks nothing"


async def test_api_stream_sends_each_finding_once(api, monkeypatch):
    app, routes = api
    findings = [{"id": "a", "severity": "low"}]

    async def get_findings(engagement_id):
        return list(findings)

    async def get_summary(engagement_id):
        return {}

    app.state.db = SimpleNamespace(get_findings=get_findings, get_engagement_summary=get_summary)
    sent, rounds = [], []

    class Socket:
        headers: dict[str, str] = {}

        async def accept(self):
            pass

        async def close(self):
            pass

        async def send_json(self, message):
            if message["type"] == "finding":
                sent.append(message["data"]["id"])
                return
            rounds.append(1)
            if len(rounds) == 3:
                raise ConnectionError("client left")
            findings.insert(0, {"id": f"critical-{len(rounds)}", "severity": "critical"})   # sorted by severity

    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda seconds: real_sleep(0))
    await routes["websocket", "/engagements/{engagement_id}/stream"](Socket(), "e")
    assert sent == ["a", "critical-1", "critical-2"]


async def test_an_assessment_of_a_target_that_never_answered_is_not_completed(db):
    result = await srv.test_web_app("http://127.0.0.1:1")
    await drain()
    row = await db.get_engagement(result["engagement_id"])
    assert row["status"] == "failed" and "did not answer" in str(row)


async def test_a_recon_without_any_tool_is_not_completed(db, monkeypatch):
    monkeypatch.setattr("tools.registry.SecurityTool.is_installed", lambda self: False)
    result = await srv.run_recon("127.0.0.1")
    await drain()
    row = await db.get_engagement(result["engagement_id"])
    assert row["status"] == "failed" and "nothing was tested" in str(row)
