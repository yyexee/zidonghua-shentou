"""A cookie the site hands out must not replace the login the operator gave.

aiohttp puts the cookies of its jar over a Cookie header, but keeps none for a bare IP address. So every local
test passed, while a scan of a target given by name was logged out by the site's first Set-Cookie.
"""

from __future__ import annotations

import json
from dataclasses import replace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

import mcp_server.server  # noqa: F401 - has to come before mcp_server.probes
from agents.web import spa_probes
from agents.web.web_agent import WebAgent
from engine.agents.handlers.registry_bridge import make_handler_for_spec
from engine.http_client import client_session
from engine.probes import ProbeSpec, registry
from engine.probes.auth.runner import acquire_test_auth, auth_headers
from engine.probes.primitives import http_get, http_post_form
from engine.working_memory import make_working_memory
from mcp_server import auth_cache, probes
from tests.test_mcp_api_fixes import db  # noqa: F401
from tests.test_probe_missed_bugs import NOT_FOUND, Site, data, page

LOGIN = {"token": "session=operator", "kind": "cookie", "source_endpoint": "", "role_hint": ""}


async def hands_out_a_cookie(request, _body):
    fresh = {} if request.cookies.get("session") == "operator" else {"Set-Cookie": "session=nobody; Path=/"}
    return data({"id": 7} if request.path == "/api/me" else NOT_FOUND, 200 if request.path in ("/", "/api/me") else 404, **fresh)


async def asks_three_times(ctx):
    await http_get(ctx.session, ctx.base + "/")
    for number in range(2):
        await http_get(ctx.session, f"{ctx.base}/api/me?n={number}", headers=auth_headers(ctx.captured_auth))
    return []


SPEC = ProbeSpec("web.fake", "idor", "high", "A01", (), 30.0, (), False, asks_three_times)


async def _battery(target, _db, monkeypatch):
    monkeypatch.setattr(registry, "all", lambda **kw: [SPEC])
    agent = WebAgent(MagicMock(), MagicMock(get_engagement=AsyncMock(return_value=None)))
    agent._captured_auth = LOGIN
    await agent._run_registry_probes(target, js_urls=[])


async def _mcp(target, db, monkeypatch):  # noqa: F811
    monkeypatch.setitem(registry._PROBES, "web.fake", SPEC)
    engagement = await db.create_engagement(target=target, scope="web")
    auth_cache.set_engagement_auth(engagement["id"], LOGIN)
    await probes.run_probe("web.fake", target, engagement["id"])


async def _agent_mode(target, _db, _monkeypatch):
    await make_handler_for_spec(SPEC)(make_working_memory("e1", target), {"captured_auth": LOGIN})


async def _older_probes(target, _db, _monkeypatch):
    await spa_probes.run_all_probes(target, captured_auth=LOGIN)


@pytest.mark.parametrize("run", [_battery, _mcp, _agent_mode, _older_probes])
async def test_the_site_never_gets_its_own_cookie_back(db, monkeypatch, run):  # noqa: F811
    async with Site(hands_out_a_cookie) as site:
        await run(site.base.replace("127.0.0.1", "localhost"), db, monkeypatch)

    assert {r.cookies.get("session") for r in site.requests} == {None, "operator"}


async def opens_with_its_own_cookie_only(request, _body):
    if request.cookies.get("visited") != "1":
        return web.Response(status=302, headers={"Location": str(request.rel_url), "Set-Cookie": "visited=1; Path=/"})
    return data({"id": 7} if request.path == "/api/me" else NOT_FOUND, 200 if request.path in ("/", "/api/me") else 404)


def sends_you_to(address):
    async def handler(_request, _body):
        return web.Response(status=302, headers={"Location": address, "Set-Cookie": "session=nobody; Path=/"})

    return handler


@pytest.mark.parametrize("run", [_battery, _mcp, _agent_mode, _older_probes])
async def test_a_site_that_needs_its_cookie_back_is_still_tested(db, monkeypatch, run):  # noqa: F811
    """Every request got the same redirect there, and the scan called the site clean."""
    async with Site(opens_with_its_own_cookie_only) as site:
        await run(site.base.replace("127.0.0.1", "localhost"), db, monkeypatch)

    served = [r for r in site.requests if r.cookies.get("visited") == "1"]
    assert len(served) > 1
    assert any(r.cookies.get("session") == "operator" for r in served)


@pytest.mark.parametrize("address", ["https://sso.example.invalid/", "http://[::1"])
async def test_a_redirect_that_leads_elsewhere_is_no_reason_to_keep_cookies(db, monkeypatch, address):  # noqa: F811
    async with Site(sends_you_to(address)) as site:
        await _battery(site.base.replace("127.0.0.1", "localhost"), db, monkeypatch)

    assert {r.cookies.get("session") for r in site.requests} == {None, "operator"}


@pytest.mark.parametrize(("bearer_opens", "expected"), [(False, {"Cookie": "session=operator"}), (True, {"Authorization": "Bearer t0k"})])
async def test_a_login_is_used_the_way_the_site_accepts_it(bearer_opens, expected):
    """The jar sent the cookie along when the token was tried, so a token that opens nothing looked good."""

    async def shop(request, _body):
        if request.method == "POST":
            return data({"token": "t0k", "user": {"id": 7}}, 200, **{"Set-Cookie": "session=operator; Path=/; HttpOnly"})
        by_token = bearer_opens and request.headers.get("Authorization") == "Bearer t0k"
        return data({"id": 7}) if by_token or request.cookies.get("session") == "operator" else data(NOT_FOUND, 401)

    async with Site(shop) as site, client_session() as session:
        auth = await acquire_test_auth(session, site.base.replace("127.0.0.1", "localhost"), "a@corp.test", "pw")

    assert auth_headers(auth) == expected


def shop(needs_cookie, gives_up):
    """An XSS on /search, a login that SQL gets past, and orders for who is signed in. ``needs_cookie`` opens it."""

    async def handler(request, body):
        if needs_cookie and needs_cookie not in request.cookies:
            if gives_up and "off" in request.query:
                return page("<html>Cookies are off</html>")
            address = f"{request.path}?off=1" if gives_up else str(request.rel_url)
            return web.Response(status=302, headers={"Location": address, "Set-Cookie": f"{needs_cookie}=visitor; Path=/"})
        if request.path == "/login" and request.method == "POST":
            won = b"1%27%3D%271" in body or b"'1'='1" in body
            return web.Response(status=302, headers={"Location": "/account", "Set-Cookie": "session=admin; Path=/"}) if won else data(NOT_FOUND, 401)
        if request.path == "/search":
            return page(f"<html><p>{request.query.get('q', '')}</p></html>")
        if request.path == "/api/me":
            who = request.cookies.get("session")
            return data({"id": who}) if who in ("operator", "admin") else data(NOT_FOUND, 401)
        return page("<html><a href='/search?q=a'>search</a></html>") if request.path == "/" else data(NOT_FOUND, 404)

    return handler


@pytest.mark.parametrize("gives_up", [False, True])
@pytest.mark.parametrize("needs_cookie", ["visited", "session"])
async def test_a_site_that_needs_its_cookie_back_gives_the_same_findings(db, monkeypatch, needs_cookie, gives_up):  # noqa: F811
    """Found and VERIFIED as on the same site without that. No login one probe wins may sign the next one in."""
    answers = []

    async def wins_a_login(ctx):
        await http_post_form(ctx.session, ctx.base + "/login", {"email": "' OR '1'='1"}, allow_redirects=False)
        for headers in ({}, auth_headers(ctx.captured_auth)):
            answers.append((await http_get(ctx.session, ctx.base + "/api/me", headers=headers))[2])
        return []

    import engine.probes.web  # noqa: F401 - registers the probes

    real = [registry.get("web.reflected_xss"), registry.get("web.sqli_login_bypass")]
    monkeypatch.setattr(registry, "all", lambda **kw: [replace(SPEC, fn=wins_a_login), *real])
    results = []
    for site in (shop("", False), shop(needs_cookie, gives_up)):
        answers.clear()
        async with Site(site) as target:
            base = target.base.replace("127.0.0.1", "localhost")
            engagement = await db.create_engagement(target=base, scope="web", intensity="aggressive")
            agent = WebAgent(MagicMock(), db)
            agent._captured_auth = LOGIN
            monkeypatch.setattr(spa_probes, "run_all_probes", AsyncMock(return_value=[]))
            await agent._run_spa_probes(base, engagement["id"], [])
        found = await db.get_findings(engagement_id=engagement["id"])
        results.append((sorted((f["title"].replace(base, ""), f["verdict"]) for f in found), [json.loads(a) for a in answers]))

    assert results[1] == results[0]
    assert results[0][1] == [NOT_FOUND, {"id": "operator"}]
    assert "verified" in {verdict for _, verdict in results[0][0]} and any("SQLi login bypass" in title for title, _ in results[0][0])


@pytest.mark.parametrize("needs", [{"visited"}, {"session"}])
async def test_a_token_that_works_only_beside_a_cookie_is_a_login(needs):
    """The site's own cookie, or that of the login: the session that logged in has both, and the oracles read with it."""

    async def api(request, _body):
        if request.method == "POST":
            cookie = f"{next(iter(needs))}=1; Path=/"
            return data({"token": "t0k"}, 200, **{"Set-Cookie": cookie}) if request.path == "/api/login" else data(NOT_FOUND, 404)
        ok = request.headers.get("Authorization") == "Bearer t0k" and needs <= set(request.cookies)
        return data({"id": 7}) if ok else data(NOT_FOUND, 401)

    async with Site(api) as site, client_session() as session:
        base = site.base.replace("127.0.0.1", "localhost")
        auth = await acquire_test_auth(session, base, "a@corp.test", "pw")
        assert auth_headers(auth) == {"Authorization": "Bearer t0k"}
        assert (await http_get(session, base + "/api/me", headers=auth_headers(auth)))[0] == 200
