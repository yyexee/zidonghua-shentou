"""A verified verdict on a harmless server is the one thing ptai must never give.

Every case here runs the same recipe against two small local servers that look
alike. One has the flaw and must be verified. The other only shows what the
oracle used to take for proof, and must not be.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import json
import re
import sqlite3
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import pytest
from aiohttp import web
from yarl import URL

from engine.http_client import client_session
from engine.oracles import build_oracle_from_finding, redirect_canary_host, redirect_canary_mark
from engine.probes import ProbeContext

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]


@contextlib.asynccontextmanager
async def serve(handler: Handler):
    """A local server that sends every request to ``handler``."""
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handler)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    try:
        yield f"http://127.0.0.1:{runner.addresses[0][1]}"
    finally:
        await runner.cleanup()


async def verdict(handler: Handler, recipe: dict[str, Any], intensity: str = "stealth"):
    """Run the recipe's oracle against ``handler``. BASE in a recipe value is the server."""
    async with serve(handler) as base, client_session() as session:
        filled = json.loads(json.dumps(recipe).replace("BASE", base))
        finding = {"title": "t", "target": filled.pop("target", base), "verification_recipe": filled}
        oracle = build_oracle_from_finding(finding, session, intensity)
        return None if oracle is None else await oracle.verify()


async def verified(handler: Handler, recipe: dict[str, Any], intensity: str = "stealth") -> bool:
    result = await verdict(handler, recipe, intensity)
    return bool(result and result.passed)


async def run_probe(probe: Callable[[ProbeContext], Awaitable[list[dict]]], handler: Handler, **ctx: Any) -> list[dict[str, Any]]:
    async with serve(handler) as base, client_session() as session:
        return await probe(ProbeContext(session=session, base=base, **ctx))


class Accounts:
    """Open signup at /api/Users/, bearer tokens, and /api/me to check one."""

    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}

    def who(self, request: web.Request) -> str | None:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        return token if token in self.users else None

    async def answer(self, request: web.Request) -> web.Response | None:
        """The response when the request is about accounts, else None."""
        if request.path == "/api/Users/" and request.method == "POST":
            number = len(self.users) + 100
            user = {"id": number, "email": (await request.json())["email"], "role": "user"}
            self.users[f"tok-{number}"] = user
            return web.json_response({**user, "token": f"tok-{number}"}, status=201)
        if request.path == "/api/me":
            who = self.who(request)
            return web.json_response(self.users[who]) if who else web.json_response({}, status=401)
        return None


def page(text: str, **kw: Any) -> web.Response:
    return web.Response(text=f"<html><body>{text}</body></html>", content_type="text/html", **kw)


# --- the paired servers -----------------------------------------------------


def redirecting(where: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        target = request.query.get("to", "")
        return web.Response(status=302, headers={"Location": where.replace("TARGET", target)})

    return handler


def answering_json(document: Any) -> Handler:
    async def handler(_request: web.Request) -> web.Response:
        return web.json_response(document() if callable(document) else document)

    return handler


def records(fields: Callable[[int], dict[str, Any]], *, public: bool) -> Handler:
    accounts = Accounts()

    async def handler(request: web.Request) -> web.Response:
        about_accounts = await accounts.answer(request)
        if about_accounts is not None:
            return about_accounts
        if not public and not accounts.who(request):
            return web.json_response({"error": "login required"}, status=401)
        return web.json_response(fields(int(request.path.rsplit("/", 1)[-1])))

    return handler


def coupon(kind: str) -> Handler:
    accounts, spent = Accounts(), set()

    async def handler(request: web.Request) -> web.Response:
        about_accounts = await accounts.answer(request)
        if about_accounts is not None:
            return about_accounts
        if request.method != "POST":
            return web.Response(status=404)
        who = accounts.who(request)
        if kind == "any number of posts":
            return web.json_response({"status": "received"}, status=201)
        if who in spent:
            return web.json_response({"success": False}) if kind == "refuses with a 200" else web.json_response({"error": "used"}, status=409)
        if kind == "check and write apart":
            await asyncio.sleep(0.05)
        spent.add(who)
        return web.json_response({"success": True})

    return handler


def comments(kind: str) -> Handler:
    stored = ["<ptaiSX9173>"] if kind == "keeps an old canary" else []

    async def handler(request: web.Request) -> web.Response:
        if request.method == "POST":
            if kind != "keeps an old canary":
                with contextlib.suppress(ValueError):
                    stored.append(str((await request.json()).get("comment")))
            return web.json_response({"id": 1}, status=201)
        if kind == "json":
            return web.json_response([{"comment": text} for text in stored])
        return page("".join(f"<p>{text}</p>" for text in stored))

    return handler


def search(kind: str) -> Handler:
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE p (name TEXT); INSERT INTO p VALUES ('lamp'), ('chair'), ('oak desk');")
    seen = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal seen
        if request.path != "/search":
            return web.Response(status=404)
        seen += 1
        q = request.query.get("q", "")
        if kind == "every other page has an advert":
            return page("no products" + "<p>buy a rug today</p>" * (seen % 2))
        if kind == "looks for the words typed":
            return page("<p>article</p>" * q.count("1"))
        try:
            rows = db.execute(f"SELECT name FROM p WHERE name LIKE '%{q}%'").fetchall()
        except sqlite3.Error:
            rows = []
        return page("".join(f"<p>{name}</p>" for (name,) in rows))

    return handler


def greeting(kind: str) -> Handler:
    seen = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal seen
        seen += 1
        name = html.escape(request.query.get("name", ""), quote=False)
        if kind == "evaluates":
            name = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), name)
        # The number of the visit: 1049 for the payload, 1050 for the control.
        return page(f"Hello {name}, visit {1049 + (seen + 1) % 2}")

    return handler


def order_parser(kind: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        lines = str((await request.json()).get("orderLinesData"))
        if kind == "chokes on braces" and "{" in lines:
            return web.json_response({"error": "unexpected token {"}, status=500)
        if kind == "firewall hangs up" and "while" in lines:
            request.transport.abort()
        if kind == "runs it" and "while(true)" in lines:
            return web.json_response({"error": "worker died"}, status=500)
        return web.json_response({"ok": True})

    return handler


def cart(kind: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        accounts = {"id": 1, "token": "tok"}
        body = await request.json() if request.can_read_body else {}
        quantity = body.get("quantity")
        if request.path != "/api/cart":
            return web.json_response(accounts)
        if isinstance(quantity, str):
            return web.json_response({"error": "quantity"}, status=400)
        if kind == "clamps it":
            return web.json_response({"quantity": max(1, quantity), "price_change": -1, "discount": 0})
        return web.json_response({"cart": {"items": [{"sku": "x", "qty": quantity}]}})

    return handler


def reset_mail(kind: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        host = request.headers.get("X-Forwarded-Host", "")
        if kind == "names the unknown host":
            return web.json_response({"message": f"tenant {host} is not known"})
        return web.json_response({"link": f"https://{host}/reset?t=1"})

    return handler


def express(kind: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        if request.method == "GET":
            return page("ok")
        leak = "at /Users/bob/shop/app.js:12" if kind == "leaks a path" else ""
        return page(f"<pre>Cannot POST {html.escape(request.path)} {leak}</pre>", status=404)

    return handler


def login(kind: str) -> Handler:
    async def handler(request: web.Request) -> web.Response:
        user = str((await request.json()).get("email")) if request.method == "POST" else request.query.get("email", "")
        if "'" not in user and "email[$ne]" not in request.query:
            return web.json_response({"error": "unknown user"})
        if kind == "error text":
            return web.json_response({"error": f"Authentication failed near {user}"})
        return web.json_response({"error": "bad input", "token": None} if kind == "no token" else {"token": "eyJhbGciOiJIUzI1NiJ9.e30.x"})

    return handler


def user_list(kind: str) -> Handler:
    """/api/login?email=x, answered by a list that knows only the plain parameter, or by a database that takes operators."""
    known = {"plain parameter": ("email",), "operators": ("email", "email[$ne]", "email[$ptai]")}[kind]

    async def handler(request: web.Request) -> web.Response:
        everyone = [{"email": "a@shop.example", "role": "user"}]
        filters = [name for name in request.query if name in known]
        return web.json_response(everyone if filters in ([], ["email[$ne]"]) else [])

    return handler


BLIND = {"oracle": "sqli_boolean_blind", "url_template": "BASE/search?q={payload}"}
LOOP = {
    "oracle": "deserialization_bounded",
    "url": "BASE/orders",
    "attack_body": {"orderLinesData": "while(true){}"},
    "control_body": {"orderLinesData": "simple"},
}
WALK = {"oracle": "sequential_idor", "url_template": "BASE/api/orders/{id}", "ids": [1, 2, 3], "identity_fields": ["email", "username", "name"]}
VICTIM = {"oracle": "differential", "victim_url": "BASE/api/orders/7", "id_field": "id", "expect_id": "7"}
RACE = {"oracle": "race_condition", "url": "BASE/api/redeem", "payload": {"code": "SAVE10"}, "burst_size": 8}
XSS = {"oracle": "stored_xss", "store_url": "BASE/comments", "store_param": "comment", "read_url": "BASE/comments"}
RESET = {"oracle": "host_header_poison", "url": "BASE/forgot", "poison_host": "ptai-host-canary.example", "legit_host": "shop.example"}
CART = {"oracle": "type_confusion", "url": "BASE/api/cart", "param": "quantity", "bad_value": -1}
EXPOSED = {"oracle": "data_exposure", "url": "BASE/api/config"}
REDIRECT = {"oracle": "open_redirect", "target": "BASE/go?to=x", "param": "to"}
# What ptai stored before it switched to a longer product.
OLD_SSTI = {"oracle": "ssti", "url": "BASE/hello", "param": "name", "polyglot": "${7*7}{{7*7}}", "marker": "49"}
LOGIN = {
    "oracle": "sqli_login_bypass", "url": "BASE/api/login", "shape": "json", "username_field": "email",
    "true_payload": "' OR 1=1 --", "false_payload": "' OR 1=2 --",
}
NOSQL = {"oracle": "nosql_injection", "url_template": "BASE/api/login?email={payload}", "true_payload": "[$ne]=null", "control_payload": "ptai-nosql-control"}
MAC_PATH = {"oracle": "error_signature", "url": "BASE/api/Users/", "payload": [1], "marker": "/Users/"}

LEAK = {"data": [{"id": 1, "email": "a@shop.example", "passwordHash": "5f4dcc3b5aa765d61d8327deb882cf99"}]}


def order(i: int) -> dict[str, Any]:
    return {"id": i, "email": f"user{i}@shop.example"}


def _changing_token() -> dict[str, Any]:
    _changing_token.calls = getattr(_changing_token, "calls", 0) + 1  # type: ignore[attr-defined]
    return {"user_id": 5, "token": f"guest-session-{_changing_token.calls:08d}"}  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("recipe", "harmless", "vulnerable"),
    [
        pytest.param(REDIRECT, redirecting("/login?next=TARGET"), redirecting("TARGET"), id="redirect-canary-in-query"),
        pytest.param(REDIRECT, redirecting("https://shop.example/out/TARGET"), redirecting("TARGET"), id="redirect-canary-in-path"),
        pytest.param(EXPOSED, answering_json({"login": {"password": True, "sso": False}}), answering_json(LEAK), id="exposure-login-options"),
        pytest.param(EXPOSED, answering_json({"email": "E-Mail", "password": "Passwort"}), answering_json(LEAK), id="exposure-translations"),
        pytest.param(
            EXPOSED, answering_json({"swagger": "2.0", "definitions": {"User": {"example": LEAK}}}), answering_json(LEAK), id="exposure-api-docs"
        ),
        pytest.param(EXPOSED, answering_json({"token": "b1946ac92492d2347c6235b4d2611184"}), answering_json(LEAK), id="exposure-csrf-token"),
        pytest.param(
            EXPOSED,
            answering_json(_changing_token),
            answering_json({"email": "a@shop.example", "token": "5f4dcc3b5aa765d61d8327deb882cf99"}),
            id="exposure-token-made-per-request",
        ),
        pytest.param(WALK, records(order, public=True), records(order, public=False), id="sequential-idor-public-records"),
        pytest.param(
            WALK, records(lambda i: {"id": i, "name": f"Lamp {i}"}, public=False), records(order, public=False), id="sequential-idor-catalogue-for-members"
        ),
        pytest.param(VICTIM, records(order, public=True), records(order, public=False), id="differential-public-record"),
        pytest.param(RACE, coupon("any number of posts"), coupon("check and write apart"), id="race-feedback-form"),
        pytest.param(RACE, coupon("refuses with a 200"), coupon("check and write apart"), id="race-refusal-with-status-200"),
        pytest.param(XSS, comments("json"), comments("html"), id="stored-xss-json-api"),
        pytest.param(XSS, comments("keeps an old canary"), comments("html"), id="stored-xss-canary-of-an-earlier-run"),
        pytest.param(BLIND, search("every other page has an advert"), search("sql"), id="blind-sqli-changing-page"),
        pytest.param(BLIND, search("looks for the words typed"), search("sql"), id="blind-sqli-word-search"),
        pytest.param(LOOP, order_parser("chokes on braces"), order_parser("runs it"), id="deserialization-parser-error"),
        pytest.param(LOOP, order_parser("firewall hangs up"), order_parser("runs it"), id="deserialization-dropped-connection"),
        pytest.param(CART, cart("clamps it"), cart("takes it"), id="type-confusion-same-number-elsewhere"),
        pytest.param(RESET, reset_mail("names the unknown host"), reset_mail("builds the link"), id="host-header-only-named"),
        pytest.param(OLD_SSTI, greeting("counts visits"), greeting("evaluates"), id="ssti-49-of-an-older-recipe"),
        pytest.param(LOGIN, login("error text"), login("lets it in"), id="login-bypass-error-text"),
        pytest.param(LOGIN, login("no token"), login("lets it in"), id="login-bypass-empty-token"),
        pytest.param(NOSQL, login("no token"), login("lets it in"), id="nosql-empty-token"),
        pytest.param(NOSQL, user_list("plain parameter"), user_list("operators"), id="nosql-unknown-parameter-ignored"),
        pytest.param(MAC_PATH, express("quiet"), express("leaks a path"), id="error-signature-own-path-echoed"),
    ],
)
async def test_only_the_vulnerable_server_is_verified(recipe, harmless, vulnerable):
    assert not await verified(harmless, recipe)
    assert await verified(vulnerable, recipe)


@pytest.mark.parametrize("recipe", [WALK, VICTIM], ids=lambda recipe: recipe["oracle"])
async def test_the_receipt_claims_no_more_than_was_shown(recipe):
    """A member directory answers exactly like broken access control."""
    result = await verdict(records(order, public=False), recipe)
    assert result.passed
    assert "a request with no account" in result.evidence.diff
    assert "whether the app means its members to see this" in result.evidence.diff
    assert "private" not in result.evidence.diff


@pytest.mark.parametrize("recipe", [{**WALK, "identity_fields": ["email"]}, VICTIM], ids=lambda recipe: recipe["oracle"])
async def test_a_public_record_is_ruled_out_without_an_account(recipe):
    signups = []
    public = records(order, public=True)

    async def handler(request: web.Request) -> web.StreamResponse:
        if request.method == "POST":
            signups.append(request.path)
        return await public(request)

    assert not await verified(handler, recipe)
    assert not signups


@pytest.mark.parametrize("fetches", [False, True])
async def test_ssrf_needs_more_than_the_submitted_url_back(fetches):
    """The front page is titled after its host, so its title is part of every URL to it."""
    from engine.probes.web.ssrf_echo import probe_ssrf_echo

    async def handler(request: web.Request) -> web.Response:
        url = request.query.get("url", "")
        if request.path == "/":
            return web.Response(text="<html><title>127.0.0.1</title><p>warehouse_status_board</p></html>", content_type="text/html")
        if request.path != "/webhook" or not url:
            return web.Response(status=404)
        if fetches and urlsplit(url).port != 1:
            async with aiohttp.ClientSession() as s, s.get(url) as fetched:
                return web.json_response({"body": await fetched.text()})
        return web.json_response({"queued": url.replace("127.0.0.1:1/", "")})

    old_recipe = {"oracle": "ssrf", "url": "BASE/webhook", "param": "url", "probe_url": "BASE/", "marker": "127.0.0.1", "control_url": "http://127.0.0.1:1/"}
    assert not await verified(handler, old_recipe)

    async with serve(handler) as base, client_session() as session:
        findings = await probe_ssrf_echo(ProbeContext(session=session, base=base))
        assert bool(findings) is fetches
        for finding in findings:
            assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed


@pytest.mark.parametrize(
    ("location", "leaves_the_site"),
    [
        ("//MARK", True),
        ("https:\\\\MARK", True),
        ("https:/MARK", True),
        ("///MARK", True),
        ("http://shop.example@MARK", True),
        ("/MARK", False),
        ("http://HOST@shop.example/MARK", False),
        ("http://HOST.shop.example/MARK", False),
        ("http://[HOST/MARK", False),
    ],
)
async def test_the_redirect_host_is_the_one_a_browser_opens(location, leaves_the_site):
    """MARK is what the oracle looks for: the canary host and this install's id."""
    where = location.replace("HOST", redirect_canary_host()).replace("MARK", redirect_canary_mark())
    assert await verified(redirecting(where), REDIRECT) is leaves_the_site


@pytest.mark.parametrize("needs_login", [True, False])
async def test_unauthenticated_means_without_the_cookie_of_an_earlier_check(needs_login):
    """The signup of one oracle leaves its cookie on the session the next one gets."""

    async def handler(request: web.Request) -> web.Response:
        if needs_login and "sid" not in request.cookies:
            return web.json_response({"error": "login"}, status=401)
        return web.json_response({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "x"}]}})

    jar = aiohttp.CookieJar(unsafe=True)  # the usual one keeps no cookies for an address
    async with serve(handler) as base, client_session(cookie_jar=jar) as session:
        jar.update_cookies({"sid": "1"}, URL(base))
        finding = {"target": base, "verification_recipe": {"oracle": "mcp_exposure", "url": f"{base}/rpc"}}
        assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed is not needs_login


@pytest.mark.parametrize("hangs", [False, True])
async def test_the_wait_for_the_rate_limit_is_not_a_hanging_server(hangs, monkeypatch):
    from engine.probes.primitives import http_get

    monkeypatch.setattr("engine.probes.web.deserialization._DOS_TIME_S", 0.4)

    async def handler(request: web.Request) -> web.Response:
        if request.method == "POST" and "while(true)" in await request.text():
            await asyncio.sleep(0.8 if hangs else 0)
            request.transport.abort()
        return web.json_response({"ok": True})

    async with serve(handler) as base, client_session(extras={"max_rps": 2}) as session:
        await http_get(session, base)
        finding = {"target": base, "verification_recipe": {**LOOP, "url": f"{base}/orders"}}
        assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed is hangs


@pytest.mark.parametrize("open_to_all", [True, False])
async def test_an_mcp_server_that_keeps_sessions_is_asked_the_way_it_wants(open_to_all):
    """It answers 400 until the client has introduced itself."""

    async def handler(request: web.Request) -> web.Response:
        if not open_to_all:
            return web.json_response({"error": "login"}, status=401)
        if request.method != "POST":
            return web.Response()
        call = await request.json()
        if call["method"] == "initialize":
            return web.json_response({"jsonrpc": "2.0", "id": call["id"], "result": {}}, headers={"Mcp-Session-Id": "s1"})
        if request.headers.get("Mcp-Session-Id") != "s1":
            return web.json_response({"error": "no session"}, status=400)
        return web.json_response({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "x"}]}})

    assert await verified(handler, {"oracle": "mcp_exposure", "url": "BASE/mcp"}) is open_to_all


# --- the smuggling and Kerberos oracles have their own sockets ----------------


@pytest.mark.parametrize("stopped_by", [None, "strict scope", "scope", "halt"])
async def test_kerberos_is_asked_only_while_the_scan_may_send(stopped_by, monkeypatch):
    from engine import adaptive_pacing
    from engine.http_client import shared_pacing_state
    from engine.scope import ScopeEnforcer, reset_current_scope, set_current_scope

    asked = []

    def kdc(dc: str, domain: str, principal: str) -> str:
        asked.append(dc)
        return "asrep" if principal == "svc" else "preauth_required"

    monkeypatch.setattr("engine.oracles._asrep_status", kdc)
    recipe = {"oracle": "asrep", "dc": "10.0.0.1", "domain": "corp.lab", "principal": "svc"}
    extras = {"strict_scope": True, "engagement_target": "10.0.0.2"} if stopped_by == "strict scope" else {}
    scope = set_current_scope(ScopeEnforcer(["10.0.0.2" if stopped_by == "scope" else "10.0.0.1"]))
    try:
        async with client_session(extras=extras) as session:
            if stopped_by == "halt":
                adaptive_pacing.halt(shared_pacing_state(), "the operator stopped the scan")
            result = await build_oracle_from_finding({"verification_recipe": recipe}, session, "stealth").verify()
    finally:
        reset_current_scope(scope)
        adaptive_pacing.reset(shared_pacing_state())
    assert result.passed is (stopped_by is None)
    assert bool(asked) is (stopped_by is None)


@pytest.mark.parametrize("stopped_by", [None, "scope", "halt"])
async def test_smuggling_is_replayed_only_while_the_scan_may_send(stopped_by):
    from engine import adaptive_pacing
    from engine.http_client import shared_pacing_state

    asked = []

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        asked.append(await reader.read(4096))
        writer.write(b"HTTP/1.1 200 OK\r\n\r\nDESYNC-SMUGGLED:T1")
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/"
    extras = {"strict_scope": True, "engagement_target": "http://shop.example"} if stopped_by == "scope" else {}
    try:
        async with client_session(extras=extras) as session:
            if stopped_by == "halt":
                adaptive_pacing.halt(shared_pacing_state(), "the target asked to stop")
            oracle = build_oracle_from_finding({"verification_recipe": {"oracle": "http_desync", "url": url, "token": "T1"}}, session, "stealth")
            assert (await oracle.verify()).passed is (stopped_by is None)
    finally:
        adaptive_pacing.reset(shared_pacing_state())
        server.close()
    assert bool(asked) is (stopped_by is None)


async def test_the_race_for_likes_is_paid_into_the_rate():
    from engine.http_client import shared_pacing_state
    from engine.probes.web.race_condition import RACE_BURST_SIZE, _review_like_race

    likes = coupon("check and write apart")

    async def handler(request: web.Request) -> web.StreamResponse:
        return web.json_response({"data": [{"_id": "r1"}]}) if request.method == "GET" else await likes(request)

    findings: list[dict[str, Any]] = []
    async with serve(handler) as base, client_session(extras={"max_rps": 20}) as session:
        started = asyncio.get_running_loop().time()
        await _review_like_race(ProbeContext(session=session, base=base, captured_auth={"token": "t" * 30}), findings)
        assert findings
        assert shared_pacing_state()["_last_http_monotonic"] >= started + RACE_BURST_SIZE / 20


# --- blind stored XSS: the callback ------------------------------------------


@pytest.fixture
async def oob(tmp_path, monkeypatch):
    """A local collaborator with one parked stored-XSS probe. Yields (address, poll)."""
    from engine.findings_db import FindingsDB
    from engine.oob import registry
    from engine.oob.poll import poll_pending_oob

    monkeypatch.setenv("PENTEST_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("PTAI_OAST_SERVER", "local://127.0.0.1:0")
    import mcp_server.server as srv

    db = FindingsDB(str(tmp_path / "db.sqlite"))
    monkeypatch.setattr(srv, "findings_db", db)
    engagement = await db.create_engagement(target="http://shop.example")

    async def park(probe: str, category: str) -> str:
        template = {"title": f"Blind {category} on /{probe}", "severity": "high", "category": category, "target": f"http://shop.example/{probe}"}
        return await registry.register_oob_probe(
            engagement_id=engagement["id"], probe_name=probe, target=template["target"], finding_template=template
        )

    async def poll() -> dict[str, dict[str, Any]]:
        await poll_pending_oob(engagement_id=engagement["id"], db=db, timeout=1, interval=1, evidence_dir=str(tmp_path / "evidence"))
        return {row["title"]: row for row in await db.get_findings(engagement["id"])}

    try:
        yield park, poll, tmp_path / "evidence" / engagement["id"]
    finally:
        await registry.shutdown_local_collaborator()
        await db.close()


def addresses_in(payload: str) -> list[str]:
    """What a link preview finds in a comment."""
    return re.findall(r"http://[^\s\"'<>+]+", payload)


async def _open(url: str) -> None:
    async with aiohttp.ClientSession() as session, session.get(url) as response:
        assert response.status == 200


async def test_a_link_preview_is_not_a_victims_browser(oob):
    from engine.oob.payloads import stored_xss_oob_payloads

    park, poll, _ = oob
    planted = await park("comments", "xss_stored")
    for payload in stored_xss_oob_payloads(planted):
        for url in addresses_in(payload):
            await _open(url)
    found = await poll()
    assert [(f["verdict"], f["severity"]) for f in found.values()] == [("candidate", "info")]
    assert "browser" not in " ".join(found)

    # The payload does run later, and builds its path as a browser would.
    script = re.search(r"'(http://[^']+)'\+(\d+)\*(\d+)", stored_xss_oob_payloads(planted)[0])
    await _open(f"{script[1]}{int(script[2]) * int(script[3])}?c=")
    found = await poll()
    assert {title: f["verdict"] for title, f in found.items()} == {"Blind xss_stored on /comments": "verified"}


async def test_each_callback_keeps_its_own_evidence_file(oob, monkeypatch):
    import hashlib
    import secrets

    # The hosted service numbers callbacks like this: 20 characters for the session,
    # the same in every probe, and 13 for the probe.
    numbers = iter(range(9))
    monkeypatch.setattr(secrets, "token_hex", lambda _n=None: "c0rre1at10n0123456ab" + f"{next(numbers):013d}")
    park, poll, folder = oob
    for probe in ("ssrf", "xxe", "sqli"):
        await _open(f"http://{await park(probe, probe)}/")
    artifacts = [f["evidence_artifacts"][-1] for f in (await poll()).values()]
    assert len(artifacts) == 3
    for artifact in artifacts:
        assert hashlib.sha256((folder / artifact["filename"]).read_bytes()).hexdigest() == artifact["sha256"]


# --- probes that raised the alarm themselves ----------------------------------


@pytest.mark.parametrize(
    ("kind", "found"), [("any number of posts", []), ("refuses with a 200", []), ("check and write apart", ["high"])]
)
async def test_the_race_probe_wants_the_next_request_refused(kind, found):
    from engine.probes.web.race_condition import probe_race_condition

    redeem = coupon(kind)

    async def handler(request: web.Request) -> web.StreamResponse:
        return await redeem(request) if request.path == "/api/Feedbacks" else web.Response(status=404)

    assert [f["severity"] for f in await run_probe(probe_race_condition, handler)] == found


@pytest.mark.parametrize(("kind", "found"), [("json", False), ("html", True)])
async def test_the_stored_xss_probe_reads_the_content_type(kind, found):
    from engine.probes.web.stored_xss import probe_stored_xss

    board = comments(kind)

    async def handler(request: web.Request) -> web.StreamResponse:
        return await board(request) if request.path == "/comments" else web.Response(status=404)

    findings = await run_probe(probe_stored_xss, handler, candidate_endpoints=("/comments",))
    assert bool(findings) is found


@pytest.mark.parametrize("evaluates", [False, True])
async def test_a_token_with_49_in_it_is_not_template_injection(evaluates):
    from engine.probes.web.ssti_fuzz import probe_ssti_fuzz

    count = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal count
        count += 1
        text = request.query.get("q", "")
        if evaluates and request.path == "/search":
            text = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), text)
        token = "" if request.query_string.endswith("=") else f"{count}49a"
        return page(f"<input name=csrf value={token}>{html.escape(text)}")

    findings = await run_probe(probe_ssti_fuzz, handler)
    assert bool(findings) is evaluates


@pytest.mark.parametrize("evaluates", [False, True])
async def test_a_username_shown_as_typed_is_not_stored_xss(evaluates):
    from engine.oracles import _RECIPE_BUILDERS
    from engine.probes.web.ssti_stored import _csp_img_src_and_pug_xss

    username = ""

    async def handler(request: web.Request) -> web.Response:
        nonlocal username
        if request.method == "POST":
            username = str((await request.post()).get("username") or username)
            return page("saved")
        return page(username.replace(r"\x3c", "<") if evaluates else username)

    findings: list[dict[str, Any]] = []
    async with serve(handler) as base, client_session() as session:
        await _csp_img_src_and_pug_xss(session, base, {"Authorization": "Bearer t"}, findings)
    assert bool(findings) is evaluates
    # A recipe naming an oracle that does not exist could never be verified.
    assert all(f["verification_recipe"]["oracle"] in _RECIPE_BUILDERS for f in findings if "verification_recipe" in f)


@pytest.mark.parametrize("real", [False, True])
async def test_a_long_app_shell_is_not_a_debug_page(real):
    from agents.web.spa_probes import probe_dev_interfaces

    shell = "<!DOCTYPE html><html><head><title>App</title></head><body>" + "<!-- chunk -->" * 350 + "</body></html>"

    async def handler(request: web.Request) -> web.Response:
        text = shell.replace("<body>", "<body><h1>Environment</h1>", 1) if real and request.path == "/debug" else shell
        return web.Response(text=text, content_type="text/html")

    async with serve(handler) as base, client_session() as session:
        findings = await probe_dev_interfaces(session, base)
    assert [urlsplit(f["target"]).path for f in findings] == (["/debug"] if real else [])


@pytest.mark.parametrize(("where", "found"), [("/login?next=TARGET", False), ("TARGET", True)])
async def test_the_redirect_probe_reads_the_host(where, found):
    from agents.web.spa_probes import probe_open_redirect

    async with serve(redirecting(where)) as base, client_session() as session:
        assert bool(await probe_open_redirect(session, base)) is found


# --- safe mode ----------------------------------------------------------------


@pytest.mark.parametrize(
    "recipe",
    [
        {"oracle": "stored_ssti", "store_url": "BASE/p", "read_url": "BASE/p"},
        XSS,
        {"oracle": "xxe", "url": "BASE/import", "xml_payload": "<a/>", "marker": "root:x:0"},
        CART,
        WALK,
        RACE,
        {"oracle": "mass_assignment", "user_template": "BASE/api/users/{id}", "collection_url": "BASE/api/users", "field": "role", "value": "admin"},
    ],
    ids=lambda recipe: recipe["oracle"],
)
async def test_safe_mode_registers_nobody(recipe):
    accounts = Accounts()

    async def handler(request: web.Request) -> web.Response:
        return await accounts.answer(request) or web.json_response({"error": "no"}, status=401)

    await verdict(handler, recipe, "safe")
    assert not accounts.users
    await verdict(handler, recipe, "stealth")
    assert accounts.users
