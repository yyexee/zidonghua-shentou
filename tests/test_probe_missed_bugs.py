"""Vulnerable sites the web probes used to miss.

Each test runs one probe against a small local server that has the bug, in the
situation that hid it: another endpoint was discovered first, the page is behind
the login, the crawled link already has a query, or the target has a base path.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import re
from typing import Any
from urllib.parse import unquote

import pytest
from aiohttp import web

from engine.http_client import client_session, with_cache
from engine.probes import ProbeContext
from engine.probes.web import sqli_login_bypass

COOKIE = {"token": "session=abc123", "kind": "cookie", "source_endpoint": "test", "role_hint": ""}
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Site:
    """A local server. ``handler(request, body)`` answers, and every request is kept."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.requests: list[web.Request] = []
        self.base = ""

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        self.requests.append(request)
        return await self._handler(request, await request.read())

    async def __aenter__(self) -> Site:
        app = web.Application(client_max_size=2**26)
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self._runner = web.AppRunner(app, access_log=None, shutdown_timeout=0.1)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *_exc) -> None:
        await self._runner.cleanup()


async def run_probe(name: str, base: str, **context: Any) -> list[dict[str, Any]]:
    """Run one probe on the kind of session a scan gives it, which answers repeated GETs from a cache."""
    module = importlib.import_module(f"engine.probes.web.{name}")
    async with client_session(extras=with_cache()) as session:
        return await getattr(module, f"probe_{name}")(ProbeContext(session=session, base=base, **context))


async def scan(name: str, handler, **context: Any) -> list[dict[str, Any]]:
    async with Site(handler) as site:
        return await run_probe(name, site.base, **context)


def page(text: str, status: int = 200, **headers: str) -> web.Response:
    return web.Response(text=text, status=status, content_type="text/html", headers=headers)


def data(value: Any, status: int = 200, **headers: str) -> web.Response:
    return web.json_response(value, status=status, headers=headers)


NOT_FOUND = {"error": "not found"}


def multiplied(text: str) -> str:
    """What a template engine makes of the products in ``text``."""
    return re.sub(r"(\d+)\*(\d+)", lambda m: str(int(m[1]) * int(m[2])), text)


async def cors(request, _body):
    if request.path != "/whoami":
        return data(NOT_FOUND, 404)
    allow = {"Access-Control-Allow-Origin": request.headers["Origin"], "Access-Control-Allow-Credentials": "true"} if "Origin" in request.headers else {}
    return data({"user": 1}, **allow)


async def graphql(request, _body):
    return data({"data": {"__schema": {"types": [{"name": "User"}]}}}) if request.path == "/graphql" else data(NOT_FOUND, 404)


async def template(request, _body):
    return page(f"<p>{multiplied(' '.join(request.query.values()))}</p>") if request.path == "/render" else page("no", 404)


async def download(request, _body):
    if request.path != "/download":
        return page("no", 404)
    return web.Response(text=PASSWD) if any("etc/passwd" in unquote(v) for v in request.query.values()) else page("no such file", 404)


async def captcha(request, _body):
    if request.path == "/rest/captcha/":
        return data({"captchaId": 1, "captcha": "1+1", "answer": "2"})
    return data({"ok": True}, 201) if request.method == "POST" else data(NOT_FOUND, 404)


async def search(request, _body):
    if request.path == "/":
        return page("<a href='/search?q=shoes'>shoes</a>")
    return page(f"<p>Results for {request.query.get('q', '')}</p>") if request.path == "/search" else page("no", 404)


@pytest.mark.parametrize(
    ("probe", "site"),
    [("cors_reflection", cors), ("graphql_introspection", graphql), ("ssti_polyglot", template)],
)
async def test_a_discovered_endpoint_does_not_replace_the_probes_own_list(probe, site):
    assert await scan(probe, site, candidate_endpoints=("/api/health",))


@pytest.mark.parametrize(
    ("probe", "site"),
    [
        ("cors_reflection", cors),
        ("graphql_introspection", graphql),
        ("ssti_polyglot", template),
        ("path_traversal", download),
        ("captcha_replay", captcha),
        ("xss_fuzz", search),
    ],
)
async def test_the_supplied_credential_opens_the_page_behind_the_login(probe, site):
    async def signed_in_only(request, body):
        if "session=abc123" not in request.headers.get("Cookie", ""):
            return web.Response(status=302, headers={"Location": "/login"})
        return await site(request, body)

    assert await scan(probe, signed_in_only, captured_auth=COOKIE)


@pytest.mark.parametrize("probe", ["xxe_upload", "file_upload_validation", "stored_xss", "ssti_stored"])
async def test_the_supplied_credential_stays_on_the_targets_own_origin(probe):
    async def anything(_request, _body):
        return data(NOT_FOUND, 400)

    async with Site(anything) as target, Site(anything) as other:
        await run_probe(probe, target.base, captured_auth=COOKIE, candidate_endpoints=(other.base + "/upload",))

    assert any("Cookie" in request.headers for request in target.requests)
    assert other.requests
    assert not any("Cookie" in request.headers for request in other.requests)


@pytest.mark.parametrize(("probe", "answer"), [
    ("xss_fuzz", lambda q: page(f"<p>Results for {q}</p>")),
    ("sqli_fuzz", lambda q: page("You have an error in your SQL syntax near '''", 500) if "'" in q else page("<p>No results</p>")),
])
async def test_a_link_that_already_has_a_query_keeps_it(probe, answer):
    async def shop(request, _body):
        if request.path == "/":
            return page("<a href='/products/search?cat=1'>all</a>")
        if request.path == "/products/search" and request.query.get("cat") == "1":
            return answer(request.query.get("q", ""))
        return page("no", 404)

    assert await scan(probe, shop)


async def test_a_json_login_that_answers_with_a_redirect_is_injectable_too():
    async def login(request, body):
        if request.path != "/login":
            return web.Response(status=302, headers={"Location": "/login"})
        if request.method != "POST":
            return page("<form method=post><input name=email><input name=password type=password></form>")
        if request.content_type != "application/json":
            return data({"error": "JSON only"}, 415)
        opened = "' OR '1'='1" in json.loads(body).get("email", "")
        return web.Response(status=302, headers={"Location": "/start"}) if opened else data({"error": "Wrong password"}, 401)

    assert await scan("sqli_login_bypass", login)


async def test_a_login_that_works_does_not_sign_the_rest_of_the_scan_in():
    """The session cookie of a bypass stayed in the scan's jar, so the probe's own check of a wrong password was already signed in."""
    signed_in: set[str] = set()

    async def app(request, body):
        if request.path != "/login" or request.method != "POST":
            return page("no", 404)
        if request.cookies.get("session") in signed_in:
            return web.Response(status=302, headers={"Location": "/home"})
        if b"%27+OR+%271%27%3D%271" not in body:
            return page("<form method=post><input name=email><input name=password type=password></form>Wrong password")
        signed_in.add("s1")
        return web.Response(status=302, headers={"Location": "/home", "Set-Cookie": "session=s1; Path=/"})

    # aiohttp keeps no cookies for an IP address.
    async with Site(app) as site, client_session(extras=with_cache()) as session:
        findings = await sqli_login_bypass.probe_sqli_login_bypass(ProbeContext(session=session, base=site.base.replace("127.0.0.1", "localhost")))
        kept = list(session.cookie_jar)

    assert [f["severity"] for f in findings] == ["critical"]
    assert kept == []


@pytest.mark.parametrize(("probe", "attack"), [("sqli_login_bypass", b"%27+OR+%271%27%3D%271"), ("ldap_injection", b"*)(")])
async def test_a_finding_does_not_hold_the_session_it_won(probe, attack):
    async def app(request, body):
        if request.path not in ("/login", "/api/login") or request.method != "POST":
            return page("no", 404)
        if attack not in body:
            return data({"error": "wrong password"}, 401)
        return data({"ok": True}, **{"Set-Cookie": "session=8f14e45f; Path=/"})

    findings = await scan(probe, app)

    assert findings and all("session" in f["evidence"] for f in findings)
    assert "8f14e45f" not in json.dumps(findings)


@pytest.mark.parametrize("probe", ["xss_fuzz", "nosql_fuzz", "sqli_fuzz", "ssti_fuzz", "asset_secrets_scan"])
async def test_no_payload_goes_to_a_link_that_signs_out_or_deletes(probe):
    risky = (
        "/users/logout?next=1", "/signOut?next=1", "/account/log-off?search=1",
        "/users/find/3/delete", "/search/removeItem?q=3", "/search?action=delete&q=3",
    )
    fine = ("/changelog?q=3", "/removed-items/search?q=3")

    async def app(request, _body):
        if request.path == "/":
            return page("".join(f"<a href='{path}'>x</a>" for path in (*risky, *fine)) + "<form action=/cart/remove><input name=id></form>")
        return page("<p>nothing here</p>")

    async with Site(app) as site:
        await run_probe(probe, site.base, captured_auth=COOKIE)

    asked = {request.path for request in site.requests}
    assert {path.partition("?")[0] for path in fine} <= asked
    assert not [path for path in asked if re.search("(?i)out|off|delete|cart|removeItem", path)]
    assert not [request for request in site.requests if "action" in request.query]


async def test_a_loop_that_never_answers_is_found(monkeypatch):
    monkeypatch.setattr("engine.probes.web.deserialization._REQ_TIMEOUT_S", 1.5)
    monkeypatch.setattr("engine.probes.web.deserialization._DOS_TIME_S", 1.0)
    monkeypatch.setattr("engine.probes.web.deserialization._RCE_TIME_DELTA_S", 1.0)

    async def app(request, body):
        if request.path != "/api/parse":
            return data(NOT_FOUND, 404)
        if b"while(true)" in body:
            await asyncio.sleep(3)
        return data({"ok": True})

    assert [f["severity"] for f in await scan("deserialization", app)] == ["critical"]


async def test_a_discovered_reset_page_is_tested_for_a_poisoned_link():
    async def app(request, _body):
        if request.path != "/account/recover" or request.method != "POST":
            return page("no", 404)
        return data({"reset_link": f"https://{request.host}/reset?token=8f14e45f"})

    findings = await scan("host_header_reset_poisoning", app, candidate_endpoints=("/account/recover", "/basket"))

    assert [(f["severity"], f["target"].endswith("/account/recover")) for f in findings] == [("critical", True)]


async def test_the_crawler_returns_paths_below_the_targets_own_path():
    from engine.probes.recon.crawler import run_crawler

    async def app(request, _body):
        if request.path in ("/app", "/app/"):
            return page("<a href='/app/items/1'>item</a><a href='/elsewhere'>x</a><form action='/app/find'><input name=q></form>")
        return page("no", 404)

    async with Site(app) as site, client_session() as session:
        found = await run_crawler(session, site.base + "/app")

    assert "/items/1" in found.discovered_paths
    assert not any(path.startswith(("/app", "/elsewhere")) for path in found.discovered_paths)
    assert [form["action"] for form in found.forms] == ["/find"]


async def test_path_traversal_tries_the_payloads_that_reach_the_root_first():
    async with Site(download) as site:
        assert await run_probe("path_traversal", site.base)

    assert len(site.requests) < 250


@pytest.mark.parametrize("probe", ["file_upload_validation", "xxe_upload"])
async def test_the_page_behind_an_upload_is_asked_for_without_the_uploads_length(probe):
    """The server would wait for that body until the time limit, on every request."""
    async def app(request, _body):
        if request.method == "POST":
            return web.Response(status=302, headers={"Location": "/done"})
        return page("<html>thanks</html>")

    async with Site(app) as site:
        await asyncio.wait_for(run_probe(probe, site.base), 60)
        followed = [request for request in site.requests if request.path == "/done"]

    assert followed
    assert not [request for request in followed if request.can_read_body]


async def test_a_blind_nextjs_delay_is_waited_for():
    async def app(request, body):
        if request.method == "POST" and b"setTimeout(r,6000)" in body:
            await asyncio.sleep(6)
        return page("<html>ok</html>", **{"X-Powered-By": "Next.js"}) if request.path == "/" else page("no", 404)

    findings = await scan("nextjs_rsc_rce", app)

    assert [f["severity"] for f in findings] == ["high"]


async def test_prototype_pollution_is_reported_at_the_endpoint_that_merges():
    polluted: dict[str, Any] = {}

    async def app(request, body):
        if request.path == "/api/preferences" and request.method == "POST":
            polluted.update(json.loads(body).get("__proto__", {}))
            return data({"ok": True})
        return data({"app": "x", **polluted}) if request.path == "/" else data(NOT_FOUND, 404)

    async with Site(app) as site:
        findings = await run_probe("prototype_pollution", site.base)

    assert [f["target"] for f in findings] == [site.base + "/api/preferences"]


async def test_path_discovery_reports_what_only_the_credential_opens():
    async def api(request, _body):
        if request.path != "/api/users":
            return data(NOT_FOUND, 404)
        return data({"users": [{"id": 1}]}) if "Cookie" in request.headers else data({"error": "sign in"}, 401)

    findings = await scan("api_path_discovery", api, captured_auth=COOKIE)

    assert [f["title"] for f in findings] == ["Path discovered (authenticated): /api/users"]


@pytest.mark.parametrize("probe", ["xss_fuzz", "nosql_fuzz", "sqli_fuzz", "ssti_fuzz"])
async def test_every_parameter_the_links_have_is_tested(probe):
    """The names guessed for the first pages filled the list, and a set decided which pages came first."""
    links = {f"/report/search/products/{word}": f"in_{word}" for word in ("ash", "bay", "elm", "fig", "fir", "ivy", "oak", "yew")}
    links |= {"/article.php": "no", "/show.php": "entry"}

    async def shop(request, _body):
        if request.path == "/":
            return page("".join(f"<a href='{path}?{param}=7'>x</a>" for path, param in links.items()))
        return page("<p>nothing here</p>", 200 if request.path in links else 404)

    async with Site(shop) as site:
        await run_probe(probe, site.base)
        tested = {(r.path, name.partition("[")[0]) for r in site.requests for name, value in r.query.items() if value != "7"}

    assert {pair for pair in links.items() if pair not in tested} == set()


async def test_sql_injection_that_only_shows_in_the_response_time_is_found(monkeypatch):
    """The server waits less than it is told to, and so does the limit. The safe one is slow for the words themselves."""
    monkeypatch.setattr("engine.probes.web.sqli_fuzz._DELAY_S", 1.5, raising=False)
    monkeypatch.setattr("engine.probes.web.sqli_fuzz.ALWAYS_PROBED_TEMPLATES", ("/api/search?q={payload}",))

    def app(injectable: bool):
        async def handler(request, _body):
            if request.path != "/api/search":
                return data(NOT_FOUND, 404)
            asked = re.search(r"'.*\bSLEEP\((\d)\)", request.query.get("q", ""))
            if asked and (asked[1] == "5" or not injectable):
                await asyncio.sleep(2)
            return data({"ok": True})

        return handler

    assert await scan("sqli_fuzz", app(injectable=False)) == []
    found = await scan("sqli_fuzz", app(injectable=True))
    assert [f["severity"] for f in found] == ["critical"] and "delay of 0" in found[0]["evidence"]


def mcp_server(open_to_all: bool, closed: list[str]):
    """Answers as the server of the MCP Python SDK does by default: sessions, and results as server-sent events."""

    def event(result: dict[str, Any], **headers: str) -> web.Response:
        message = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result})
        return web.Response(text=f"event: message\r\ndata: {message}\r\n\r\n", content_type="text/event-stream", headers=headers)

    async def handler(request, body):
        if request.path != "/mcp":
            return data(NOT_FOUND, 404)
        session = request.headers.get("Mcp-Session-Id")
        if request.method == "DELETE":
            closed.append(str(session))
            return web.Response()
        method = json.loads(body)["method"] if body else ""
        if "text/event-stream" not in request.headers.get("Accept", ""):
            return data({"error": "Not Acceptable"}, 406)
        if method == "initialize":
            return event({"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "x"}}, **{"Mcp-Session-Id": "s1"})
        if session != "s1":
            return data({"jsonrpc": "2.0", "error": {"code": -32600, "message": "Bad Request: Missing session ID"}}, 400)
        if method.startswith("notifications/"):
            return web.Response(status=202)
        return event({"tools": [{"name": "run_shell"}]}) if open_to_all else data({"error": "unauthorized"}, 401)

    return handler


async def test_an_mcp_server_that_keeps_sessions_is_found():
    closed: list[str] = []

    assert await scan("ai_recon", mcp_server(False, closed)) == []
    assert ["MCP server" in f["title"] for f in await scan("ai_recon", mcp_server(True, closed))] == [True]
    assert closed == ["s1", "s1"]


@pytest.mark.parametrize("probe", ["sqli_fuzz", "xss_fuzz"])
async def test_the_parameters_of_the_page_the_operator_named_are_tested(probe):
    """`ptai start http://shop.test/item.php?ref=1` tested /item.php with guessed names, never with ref."""

    async def item(request, _body):
        ref = unquote(request.query.get("ref", ""))
        if request.path != "/item.php" or not ref:
            return page("<html><title>Shop</title><p>Welcome</p></html>", 200 if request.path == "/" else 404)
        if ref.count("'") % 2:
            return page("You have an error in your SQL syntax near ''' at line 1", 500)
        false = re.search(r"AND\s+'?1'?\s*=\s*'?2", ref, re.IGNORECASE)
        return page(f"<html><title>Item</title><p>{ref}</p>{'' if false else '<p>Red shoes, size 42, 19 EUR, in stock</p>' * 5}</html>")

    async with Site(item) as site:
        assert await run_probe(probe, site.base, extras={"page": "/item.php?ref=1&lang=en"})
        assert any(r.path == "/item.php" and r.query.get("ref", "1") != "1" and r.query.get("lang") == "en" for r in site.requests)
        site.requests.clear()
        await run_probe(probe, site.base, extras={"page": "/item/delete?ref=1"})
        assert not [r for r in site.requests if r.path == "/item/delete"]
