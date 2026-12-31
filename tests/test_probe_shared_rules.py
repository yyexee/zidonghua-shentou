"""Cookies, discovered endpoints and follow-up steps in the web probes, and the scope of a probe's browser."""
from __future__ import annotations

import asyncio
import base64
import contextvars
import itertools
import json
import random
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web

from engine import scope
from engine.http_client import client_session, with_cache
from engine.playwright_chromium import govern_context
from engine.probes import ProbeContext, registry
from engine.probes import web as _web_probes  # noqa: F401  registers the probes
from engine.probes.payloads import library
from tests.test_probe_missed_bugs import COOKIE, NOT_FOUND, Site, data, page, scan

APP_SHELL = (
    "<!DOCTYPE html><html><head><title>Shop</title></head><body><div id='root'></div>"
    '<script>window.state={"user":null,"quantity":0,"deluxe":false,"confirmation":null}</script></body></html>'
)


async def test_the_anonymous_data_probe_reads_the_discovered_endpoints():
    async def app(request, _body):
        return data([{"id": 1, "iban": "DE00 1234", "phone": "555-0100"}]) if request.path == "/reports/42" else data(NOT_FOUND, 404)

    async with Site(app) as site, client_session(extras=with_cache()) as session:
        ctx = ProbeContext(session=session, base=site.base, candidate_endpoints=("/reports/42",))
        findings = await registry.get("web.unauth_rest_leak").fn(ctx)

    assert [f["target"] for f in findings] == [site.base + "/reports/42"]


def cookies(*values: str):
    """Response headers with one Set-Cookie line for each value."""

    def answer(body: str) -> web.Response:
        response = page(body)
        for value in values:
            response.headers.add("Set-Cookie", value)
        return response

    return answer


def member_area(trims_names: bool):
    """The home page is longer without a cookie it does not know. A parser that trims names knows the changed one too."""
    answer = cookies("__Host-id=abc; Path=/; Secure", "theme=dark; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/")

    async def handler(request, _body):
        sent = request.headers.get("Cookie", "")
        known = not sent or (trims_names and "__Host-" in sent)
        return answer("<p>welcome</p>" * (100 if known else 10))

    return handler


async def test_a_prefixed_cookie_is_found_among_several():
    assert await scan("cookie_prefix_bypass", member_area(trims_names=False)) == []
    assert [f["severity"] for f in await scan("cookie_prefix_bypass", member_area(trims_names=True))][:1] == ["high"]


async def test_a_page_that_changes_by_itself_is_no_prefix_bypass():
    rng = random.Random(3)
    answer = cookies("__Host-id=abc; Path=/; Secure")

    async def changing(_request, _body):
        return answer("<li>story</li>" * rng.randrange(20, 32))

    for _ in range(5):
        assert await scan("cookie_prefix_bypass", changing) == []


@pytest.mark.parametrize("name", ["connect.sid", "ASP.NET_SessionId", "PHPSESSID"])
async def test_an_insecure_session_cookie_is_reported_next_to_a_safe_one(name):
    answer = cookies("lang=en; Path=/; HttpOnly; Secure; SameSite=Lax", f"{name}=8f14e45f; Path=/", "ab=1; Path=/; HttpOnly; Secure; SameSite=Lax")

    async def app(_request, _body):
        return answer("ok")

    findings = await scan("response_headers", app)
    found = [f["title"] for f in findings if "cookie" in f["title"].lower()]

    assert len(found) == 1 and name in found[0]
    assert "8f14e45f" not in json.dumps(findings)


def shop_with_accounts(broken: bool):
    """Sign-up and sign-in work, and the app shell answers every other path. ``broken`` adds the flaws the follow-up steps look for."""
    ids = itertools.count(1)
    accounts: dict[str, int] = {}

    async def handler(request, body):
        sent = json.loads(body) if body and request.method in ("POST", "PUT") else {}
        if request.path == "/api/Users/" and request.method == "POST":
            if not sent.get("email") or not sent.get("password") or sent["email"] in accounts:
                return data({"error": "invalid"}, 400)
            accounts[sent["email"]] = next(ids)
            return data({"data": {"id": accounts[sent["email"]]}}, 201)
        if request.path == "/rest/user/login" and request.method == "POST":
            number = accounts.get(sent.get("email", ""))
            if number is None:
                return data({"error": "Invalid email or password."}, 401)
            claims = base64.urlsafe_b64encode(json.dumps({"email": sent["email"]}).encode()).decode()
            return data({"authentication": {"token": f"eyJhbGciOiJIUzI1NiJ9.{claims}.c2ln", "bid": number}})
        if request.path == "/rest/user/whoami":
            claims = request.headers.get("Authorization", "").split(".")[1:2]
            return data({"user": json.loads(base64.urlsafe_b64decode(claims[0] + "==")) if broken and claims else {}})
        if broken and request.path == "/rest/user/change-password":
            return data({"user": {"id": 1}})
        if broken and request.path == "/rest/deluxe-membership":
            return data({"data": {"confirmation": "Congratulations! You are now a deluxe member!"}})
        if broken and request.path == "/api/BasketItems":
            return data({"data": {**sent, "id": 1}})
        if broken and request.path.endswith("/checkout"):
            return data({"orderConfirmation": "abc"})
        return page(APP_SHELL)

    return handler


async def test_the_follow_up_steps_of_the_business_logic_probe_need_an_answer_from_the_endpoint():
    ordinary = await scan("business_logic_fuzz", shop_with_accounts(broken=False))
    broken = await scan("business_logic_fuzz", shop_with_accounts(broken=True))

    assert [f["check"] for f in ordinary] == []
    assert {
        "negative_quantity_checkout", "deluxe_empty_payment_mode", "password_change_without_current", "cross_user_basket", "unsigned_jwt",
    } <= {f["check"] for f in broken}


@pytest.mark.parametrize(("probe", "paths", "marker", "wait_s"), [
    ("deserialization", "/b2b/v2/orders", "ND_FUNC", 4),
    ("nosql_fuzz", "/rest/products/", "sleep(2000)", 2),
])
async def test_the_wait_a_429_asks_for_is_not_the_servers_delay(probe, paths, marker, wait_s):
    refused = []

    def app(vulnerable: bool):
        async def handler(request, body):
            if not request.path.startswith(paths):
                return data(NOT_FOUND, 404)
            if marker in request.path + body.decode():
                if vulnerable:
                    await asyncio.sleep(wait_s)
                elif not refused:
                    refused.append(request.path)
                    return web.Response(status=429, headers={"Retry-After": str(wait_s)})
            return data({"ok": True})

        return handler

    async def run(vulnerable: bool):
        async with Site(app(vulnerable)) as site, client_session(extras=with_cache({"respect_rate_limits": True})) as session:
            return await registry.get(f"web.{probe}").fn(ProbeContext(session=session, base=site.base))

    assert await run(vulnerable=False) == []
    assert refused
    assert await run(vulnerable=True)


async def test_a_finding_made_while_signed_in_does_not_claim_to_be_anonymous():
    async def members_only(request, _body):
        if "Cookie" not in request.headers:
            return data({"error": "sign in"}, 401)
        owner = {"1": "ann@corp.test", "2": "bob@corp.test", "3": "cat@corp.test"}.get(request.path.rpartition("/")[2])
        return data({"id": 1, "total": 9, "email": owner}) if request.path.startswith("/api/orders/") and owner else data(NOT_FOUND, 404)

    listed = await scan("idor_sequential", members_only, captured_auth=COOKIE)
    read = await scan("idor_authz_differential", members_only, captured_auth=COOKIE)

    assert {f["title"] for f in listed} == {"Authenticated IDOR: sequential IDs return distinct user records"}
    assert any("so check whether the app means its members to see this record" in f.get("description", "") for f in read)
    assert not any("proving it does not enforce" in f.get("description", "") for f in read)


def test_no_fuzz_payload_changes_the_targets_database():
    payloads = [p for name, group in vars(library).items() if name.endswith("_PAYLOADS") and isinstance(group, tuple) for p in group]

    assert len(payloads) > 100
    assert [p for p in payloads if re.search(r"\b(?:drop|insert|update|delete|alter|truncate|create|replace)\s", p, re.IGNORECASE)] == []


async def test_the_browser_of_a_probe_sees_the_programs_scope():
    """Playwright calls the request handler from a task of its own, outside the engagement's context."""
    context = SimpleNamespace(route=AsyncMock())
    enforcer = scope.ScopeEnforcer(allowed_targets=["*.acme.test"], excluded_targets=["pay.acme.test"])
    token = scope.set_current_scope(enforcer)
    try:
        await govern_context(context, {"strict_scope": True, "program": "acme", "engagement_target": "https://www.acme.test"})
    finally:
        scope.reset_current_scope(token)
    handler = context.route.await_args.args[1]

    async def allowed(url: str) -> bool:
        route = SimpleNamespace(request=SimpleNamespace(url=url, headers={}), continue_=AsyncMock(), abort=AsyncMock())
        await contextvars.Context().run(asyncio.get_running_loop().create_task, handler(route))
        assert route.continue_.await_count + route.abort.await_count == 1
        return route.continue_.await_count == 1

    urls = ["https://www.acme.test/", "https://cdn.acme.test/app.js", "https://pay.acme.test/", "https://tracker.test/p.gif"]
    assert [await allowed(url) for url in urls] == [True, True, False, False]
