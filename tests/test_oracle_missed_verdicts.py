"""Real flaws that stayed candidates because of how ptai looked at them.

Each case is a local server that does have the flaw. The harmless twin is here too
wherever the fix could have made the check too easy to pass.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import pytest
from aiohttp import web
from yarl import URL

from engine.http_client import client_session
from engine.oracles import build_oracle_from_finding
from engine.probes import ProbeContext
from tests.test_oracle_false_verdicts import RACE, Accounts, coupon, oob, page, run_probe, serve, verdict, verified  # noqa: F401

_PASSWD = "root:x:0:0:root:/root:/bin/bash"


def evaluate(text: str) -> str:
    """What a template engine makes of {{a*b}}."""
    return re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), text)


# --- mass assignment ----------------------------------------------------------


def profile_api(method: str, *, binds_role: bool, sent: list[Any]):
    accounts = Accounts()

    async def handler(request: web.Request) -> web.Response:
        body = await request.json() if request.content_type == "application/json" and request.can_read_body else {}
        if method == "POST" and request.path == "/api/Users/" and request.method == "POST":
            sent.append(body)
            answer = await accounts.answer(request)
            if binds_role and "role" in body:
                accounts.users[max(accounts.users)]["role"] = body["role"]
            return answer or web.json_response({}, status=500)
        about_accounts = await accounts.answer(request) if request.method in ("GET", "POST") else None
        if about_accounts is not None:
            return about_accounts
        who = accounts.who(request)
        if not who:
            return web.json_response({}, status=401)
        if request.method == method != "POST":  # the POST case signs up and has no update route
            sent.append(body)
            if binds_role:
                accounts.users[who].update(body)
        elif request.method != "GET":
            return web.json_response({"error": "method"}, status=405)
        asked_for = request.path.rsplit("/", 1)[-1]
        return web.json_response(accounts.users[f"tok-{asked_for}" if asked_for.isdigit() else who])

    return handler


@pytest.mark.parametrize("binds_role", [True, False], ids=["binds-role", "ignores-role"])
@pytest.mark.parametrize(
    ("method", "user_url", "collection"),
    [
        ("PATCH", "BASE/api/users/{id}", "BASE/api/users"),
        ("PUT", "BASE/api/users/me", "BASE/api/me"),
        ("POST", "BASE/api/Users/{id}", "BASE/api/Users/"),
    ],
    ids=["patch", "own-record-without-an-id", "signup"],
)
async def test_mass_assignment(method, user_url, collection, binds_role):
    sent: list[Any] = []
    recipe = {
        "oracle": "mass_assignment", "user_template": user_url, "collection_url": collection, "method": method.lower(), "field": "role", "value": "admin",
    }
    result = await verdict(profile_api(method, binds_role=binds_role, sent=sent), recipe)
    assert result is not None
    assert result.passed is binds_role
    # The receipt may only speak of requests that were sent, and no control write was.
    if method != "POST":
        assert sent and all(body == {"role": "admin"} for body in sent)
        assert "control" not in result.evidence.diff


async def test_mass_assignment_when_the_database_keeps_true_as_1():
    accounts = Accounts()

    async def handler(request: web.Request) -> web.Response:
        about_accounts = await accounts.answer(request)
        if about_accounts is not None:
            return about_accounts
        user = accounts.users["tok-" + request.path.rsplit("/", 1)[-1]]
        user.setdefault("isAdmin", 0)
        if request.method == "PATCH":
            user["isAdmin"] = int((await request.json())["isAdmin"])
        return web.json_response(user)

    recipe = {"oracle": "mass_assignment", "user_template": "BASE/api/users/{id}", "collection_url": "BASE/api/users", "field": "isAdmin", "value": True}
    assert await verified(handler, recipe)


# --- what the scan itself does in between -------------------------------------


@pytest.mark.parametrize(
    "recipe",
    [
        {"oracle": "trusted_header_bypass", "header_name": "X-Forwarded-For", "header_value": "127.0.0.1"},
        {"oracle": "jwt_alg_none", "forged_token": "eyJhbGciOiJub25lIn0.e30."},
    ],
    ids=lambda recipe: recipe["oracle"],
)
async def test_the_cookie_of_an_earlier_signup_does_not_open_the_path(recipe):
    async def handler(request: web.Request) -> web.Response:
        fooled = request.headers.get("X-Forwarded-For") == "127.0.0.1" or request.headers.get("Authorization", "").endswith("e30.")
        if fooled or "sid" in request.cookies:
            return web.json_response({"orders": [1, 2, 3]})
        return web.json_response({"error": "login"}, status=401)

    jar = aiohttp.CookieJar(unsafe=True)  # the usual one keeps no cookies for an address
    async with serve(handler) as base, client_session(cookie_jar=jar) as session:
        jar.update_cookies({"sid": "1"}, URL(base))
        finding = {"target": base, "verification_recipe": {**recipe, "url": f"{base}/admin"}}
        assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed


async def test_a_race_is_proven_at_the_rate_of_a_normal_scan():
    async with serve(coupon("check and write apart")) as base, client_session(extras={"max_rps": 10}) as session:
        finding = {"target": base, "verification_recipe": {**RACE, "url": f"{base}/api/redeem"}}
        assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed


async def test_a_recipe_with_a_broken_address_does_not_stop_the_others():
    from engine.verifier import stamp_oracle_verdicts

    class Db:
        verified: list[str] = []

        async def update_finding_verdict(self, finding_id: str, _verdict: str, _receipt: str) -> None:
            self.verified.append(finding_id)

    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=302, headers={"Location": request.query.get("to", "/")})

    recipe = {"oracle": "open_redirect", "param": "to"}
    async with serve(handler) as base:
        findings = [
            {"id": "broken", "target": "http://[::1/go?to=x", "verification_recipe": recipe},
            {"id": "good", "target": f"{base}/go?to=x", "verification_recipe": recipe},
        ]
        assert await stamp_oracle_verdicts(Db(), findings, "stealth") == 1
    assert Db.verified == ["good"]


# --- callbacks as real clients send them --------------------------------------


@pytest.mark.parametrize(
    ("header", "body", "upper"),
    [
        (b"User-Agent: Caf\xe9/1\r\n", b"", False),
        (b"", b"\xff\xfe\x00\x80", False),
        (b"Content-Type: text/plain; charset=x-none\r\n", b"abc", False),
        (b"", b"a" * 1_200_000, False),
        (b"", b"", True),
    ],
    ids=["latin-1-header", "binary-body", "unknown-charset", "large-body", "upper-case"],
)
async def test_every_callback_counts(oob, header, body, upper):  # noqa: F811
    park, poll, _ = oob
    for probe in ("first", "second"):
        address = urlsplit("http://" + await park(probe, "ssrf"))
        reader, writer = await asyncio.open_connection(address.hostname, address.port)
        path = address.path.upper() if upper else address.path
        size = f"Content-Length: {len(body)}\r\n" if body else ""
        writer.write(f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{size}".encode() + header + b"\r\n" + body)
        await writer.drain()
        assert b" 200 " in await reader.readline()
        writer.close()
        header, body, upper = b"", b"", False  # the second one is plain
    assert [f["verdict"] for f in (await poll()).values()] == ["verified", "verified"]


# --- login bypass -------------------------------------------------------------


@pytest.mark.parametrize("key", ["access_token", "accessToken", "id_token", "sessionToken"])
async def test_login_bypass_knows_the_usual_token_names(key):
    async def handler(request: web.Request) -> web.Response:
        if "OR 1=1" in str((await request.json()).get("email")):
            return web.json_response({key: "eyJhbGciOiJIUzI1NiJ9.e30.x"})
        return web.json_response({"error": "invalid"}, status=401)

    recipe = {
        "oracle": "sqli_login_bypass",
        "url": "BASE/api/login",
        "shape": "json",
        "username_field": "email",
        "password_field": "password",
        "true_payload": "' OR 1=1 --",
        "false_payload": "' OR 1=2 --",
    }
    assert await verified(handler, recipe)


# --- template injection and path traversal ------------------------------------


@pytest.mark.parametrize("evaluates", [True, False])
async def test_stored_ssti_on_a_page_that_keeps_every_entry(evaluates):
    entries = [evaluate("{{137*97}}")]  # what the probe left behind

    async def handler(request: web.Request) -> web.Response:
        if request.method == "POST":
            form = await request.post()
            if "bio" in form:
                entries.append(evaluate(str(form["bio"])) if evaluates else str(form["bio"]))
            return page("saved")
        return page("".join(f"<p>{html.escape(entry)}</p>" for entry in entries))

    recipe = {"oracle": "stored_ssti", "store_url": "BASE/wall", "read_url": "BASE/wall", "store_param": "bio", "payload": "{{137*97}}", "marker": "13289"}
    assert await verified(handler, recipe) is evaluates


def freemarker(text: str) -> str:
    """FreeMarker prints 13289 as 13,289."""
    return re.sub(r"\$\{(\d+)\*(\d+)\}", lambda m: f"{int(m[1]) * int(m[2]):,}", text)


@pytest.mark.parametrize("evaluates", [True, False])
async def test_freemarker_groups_the_digits(evaluates, monkeypatch):
    from engine.probes.web.ssti_stored import probe_ssti_stored

    monkeypatch.setattr("engine.probes.web.ssti_stored.DEFAULT_CANDIDATES", ("/profile",))
    bio = ""

    async def handler(request: web.Request) -> web.Response:
        nonlocal bio
        if request.method == "POST":
            bio = str((await request.post()).get("bio", bio))
        text = request.query.get("name", bio)
        return page(html.escape(freemarker(text) if evaluates else text)) if request.path == "/profile" else web.Response(status=404)

    # What ptai stored before it switched to a longer product.
    assert await verified(handler, {"oracle": "ssti", "url": "BASE/profile", "param": "name", "polyglot": "${7*7}{{7*7}}", "marker": "49"}) is evaluates
    async with serve(handler) as base, client_session() as session:
        findings = await probe_ssti_stored(ProbeContext(session=session, base=base, captured_auth={"token": "t" * 30}))
        assert bool(findings) is evaluates
        for finding in findings:
            assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed


@pytest.mark.parametrize(
    "recipe",
    [
        {"oracle": "ssti", "url": "BASE/view?lang=en", "param": "name", "polyglot": "{{41*271}}", "marker": "11111"},
        {"oracle": "path_traversal", "url": "BASE/view?lang=en", "param": "name", "payload": "../../etc/passwd", "marker": "root:x:0:0:"},
    ],
    ids=lambda recipe: recipe["oracle"],
)
async def test_the_other_parameters_of_the_url_are_kept(recipe):
    async def handler(request: web.Request) -> web.Response:
        if request.query.get("lang") != "en":
            return page("unknown language", status=404)
        name = request.query.get("name", "")
        return page(_PASSWD if name.endswith("etc/passwd") else evaluate(name))

    assert await verified(handler, recipe)


async def test_ssti_fuzz_on_a_long_page_behind_a_link_and_a_login():
    """The result comes after 600 characters, only with ?lang=en and the user's cookie."""
    from engine.probes.web.ssti_fuzz import probe_ssti_fuzz

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/":
            return page("<a href='/render?lang=en'>card</a>")
        if request.path != "/render" or request.query.get("lang") != "en":
            return web.Response(status=404)
        if request.headers.get("Cookie") != "session=abc":
            return page("please sign in", status=401)
        return page("<!-- padding -->" * 40 + evaluate(request.query.get("template", "")))

    cookie = {"kind": "cookie", "token": "session=abc"}
    async with serve(handler) as base, client_session() as session:
        findings = await probe_ssti_fuzz(ProbeContext(session=session, base=base, captured_auth=cookie))
        recipes = [f["verification_recipe"] for f in findings]
        assert [r["url"] for r in recipes] == [f"{base}/render?lang=en"]
    assert "session=abc" not in str(findings)


async def test_ssti_fuzz_keeps_the_cookie_on_the_target():
    from engine.probes.web.ssti_fuzz import probe_ssti_fuzz

    seen: dict[str, set[str | None]] = {"target": set(), "other": set()}

    def recording(name: str, text: str = ""):
        async def handler(request: web.Request) -> web.Response:
            if request.query_string:
                seen[name].add(request.headers.get("Cookie"))
            return page(text)

        return handler

    async with serve(recording("other")) as other, serve(recording("target")) as base, client_session() as session:
        await probe_ssti_fuzz(
            ProbeContext(session=session, base=base, candidate_endpoints=(f"{other}/orders/1001?a=1",), captured_auth={"kind": "cookie", "token": "s=1"})
        )
    assert seen["target"] == {"s=1"}
    assert "s=1" not in seen["other"]


async def test_ssti_fuzz_injects_into_the_parameter_each_link_has():
    """Five pages, and the last one renders its own parameter, which no list of guesses has."""
    from engine.probes.web.ssti_fuzz import probe_ssti_fuzz

    pages = ("/greet", "/preview-a", "/preview-b", "/render-a", "/render-b")

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/":
            return page("".join(f"<a href='{path}?card=hello&amp;lang=en'>card</a>" for path in pages))
        if request.path in pages and request.query.get("lang") == "en":
            card = request.query.get("card", "")
            return page(evaluate(card) if request.path == pages[-1] else html.escape(card))
        return web.Response(status=404)

    async with serve(handler) as base, client_session() as session:
        findings = await probe_ssti_fuzz(ProbeContext(session=session, base=base))
        assert [(f["target"], f["verification_recipe"]["param"]) for f in findings] == [(f"{base}/render-b", "card")]
        assert (await build_oracle_from_finding(findings[0], session, "stealth").verify()).passed


async def test_an_engine_error_is_recognised_in_its_own_spelling():
    from engine.probes.web.ssti_fuzz import probe_ssti_fuzz

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/render" and "{" in request.query_string.replace("%7B", "{"):
            return page("TemplateSyntaxError: unexpected char", status=500)
        return page("ok")

    assert await run_probe(probe_ssti_fuzz, handler)


# --- the rest -----------------------------------------------------------------


@pytest.mark.parametrize(("user", "leaks"), [({"id": 1, "email": "a@shop.example", "passwordHash": "5f4dcc3b5aa765d61d8327deb882cf99"}, True), ({}, False)])
async def test_a_leak_wrapped_in_jsonp(user, leaks):
    async def handler(request: web.Request) -> web.Response:
        plain, callback = json.dumps({"user": user}), request.query["callback"]
        return web.Response(text=f"/**/ typeof {callback} === 'function' && {callback}({plain});", content_type="text/javascript")

    assert await verified(handler, {"oracle": "data_exposure", "url": "BASE/whoami?callback=ptaiJsonp"}) is leaks


async def test_a_page_of_spaces_does_not_stall_the_scan():
    async def handler(_request: web.Request) -> web.Response:
        return web.Response(text="cb()" + " " * 40_000 + "x")

    used = time.process_time()
    assert not await verified(handler, {"oracle": "data_exposure", "url": "BASE/x"})
    assert time.process_time() - used < 5


BCRYPT = "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"


@pytest.mark.parametrize(
    ("fields", "leaks"),
    [
        ({"services": {"password": {"bcrypt": BCRYPT}}}, True),
        ({"password": {"hash": BCRYPT, "rounds": 10}}, True),
        ({"creditCard": {"number": "4111 1111 1111 1111", "exp": "12/29"}}, True),
        ({"token": ["5f4dcc3b5aa765d61d8327deb882cf99"]}, True),
        ({"password": {"label": "Password", "hint": "8 characters", "hashAlgorithm": "bcrypt-sha256", "changedAt": "2026-01-01T00:00:00Z"}}, False),
        ({"creditCard": {"number": "**** 1111", "exp": "12/29"}}, False),
    ],
)
async def test_a_secret_inside_an_object(fields, leaks):
    async def handler(_request: web.Request) -> web.Response:
        return web.json_response({"users": [{"_id": "a1", "username": "bob", **fields}]})

    assert await verified(handler, {"oracle": "data_exposure", "url": "BASE/users"}) is leaks


async def test_forced_error_still_tries_its_own_list_after_discovery():
    from engine.probes.web.forced_error import probe_forced_error

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/api/Orders" and request.method == "POST":
            return page("SequelizeDatabaseError at /Users/bob/shop/node_modules/sequelize/lib/query.js", status=500)
        return web.json_response({"ok": True})

    findings = await run_probe(probe_forced_error, handler, candidate_endpoints=("/api/found",))
    assert ["/api/Orders" in f["target"] for f in findings] == [True]


@pytest.mark.parametrize("vulnerable", [True, False])
async def test_the_demo_runs_on_any_system(vulnerable, tmp_path, monkeypatch):
    """`ptai demo` needs a folder for uploads and a file for its path traversal to read."""
    import tempfile

    from engine.demo.app import make_app
    from engine.probes.web.path_traversal import probe_path_traversal

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    runner = web.AppRunner(make_app(vulnerable=vulnerable), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    try:
        async with client_session() as session:
            base = f"http://127.0.0.1:{runner.addresses[0][1]}"
            findings = await probe_path_traversal(ProbeContext(session=session, base=base, candidate_endpoints=("/files",)))
            assert bool(findings) is vulnerable
            for finding in findings:
                assert (await build_oracle_from_finding(finding, session, "stealth").verify()).passed
    finally:
        await runner.cleanup()
    assert not list(tmp_path.iterdir())
