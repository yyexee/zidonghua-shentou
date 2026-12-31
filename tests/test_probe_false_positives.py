"""Ordinary sites the web probes used to report as vulnerable.

Every case pairs a safe site with one that has the bug, so a fix that merely
silenced the probe fails the second half. Safe means no finding above low.
"""
from __future__ import annotations

import asyncio
import base64
import html
import itertools
import json
import random
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

import aiohttp
import pytest
from aiohttp import web

from tests.test_probe_missed_bugs import COOKIE, NOT_FOUND, PASSWD, data, multiplied, page, scan

BEARER = {"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "kind": "bearer", "source_endpoint": "test", "role_hint": ""}

LOGIN_FORM = "<html><form method=post action=/login><input name=email><input name=password type=password></form></html>"
APP_SHELL = (
    "<!DOCTYPE html><html><head><title>App</title></head><body><nav role='navigation'></nav>"
    "<div id='root'></div><script src='/app.js'></script></body></html>"
)


# --- Safe sites that answer every request ---------------------------------------


async def everything_redirects_to_login(request, _body):
    return page(LOGIN_FORM) if request.path == "/login" else web.Response(status=302, headers={"Location": "/login"})


async def single_page_app(_request, _body):
    return page(APP_SHELL)


async def login_page_everywhere(request, _body):
    return page(f"<html><form action=/login><input type=hidden name=next value=\"{html.escape(str(request.rel_url))}\"><input name=email></form></html>")


async def maintenance(_request, _body):
    return page("<html>Service temporarily not available, please try later</html>", 503)


def changing_page():
    """A page with a fresh token and a different length on every load."""
    rng = random.Random(1)

    async def handler(_request, _body):
        stories = "".join("<li>story</li>" for _ in range(rng.randrange(5, 60)))
        return page(f"<html><input type=hidden name=csrf value={rng.getrandbits(256):064x}><ul>{stories}</ul></html>")

    return handler


# --- Pairs: the first handler is safe, the second has the bug ---------------------


def shop(injectable: bool):
    """Product search. An empty term lists everything, as many shops do."""
    items = [{"id": i, "name": f"Product {i}", "description": "nice thing to buy"} for i in range(1, 41)]

    async def handler(request, _body):
        if request.path != "/api/search":
            return data(NOT_FOUND, 404)
        term = request.query.get("q", "").lower()
        if injectable and "'" in term:
            return data({"data": items if "1=1" in term else []})
        return data({"data": [item for item in items if term in json.dumps(item).lower()]})

    return handler


async def home_page_redirect(request, _body):
    return page("<html>Home</html>") if request.path == "/" else web.Response(status=302, headers={"Location": "/"})


def login(injectable: bool):
    """Checks the address first: a malformed one gets the form back, a wrong password a redirect to it."""

    async def handler(request, body):
        if request.path != "/login" or request.method != "POST":
            return page("no", 404)
        email = parse_qs(body.decode("utf-8", "replace")).get("email", [""])[0]
        if injectable and "'1'='1" in email:
            return web.Response(status=302, headers={"Location": "/account"})
        if "@" not in email or " " in email:
            return page("<form method=post><span>Invalid email address.</span></form>")
        return web.Response(status=302, headers={"Location": "/login"})

    return handler


async def evaluates_templates(request, _body):
    return page(f"<p>{multiplied(' '.join(request.query.values()))}</p>") if request.path == "/render" else page("no", 404)


async def everyones_orders(request, _body):
    owner = {"1": "ann@corp.test", "2": "bob@corp.test", "3": "cat@corp.test"}.get(request.path.rpartition("/")[2])
    if request.path.startswith("/api/orders/") and owner:
        return data({"id": 1, "total": 9, "email": owner})
    return data(NOT_FOUND, 404)


async def takes_any_upload(request, _body):
    return data({"stored": "file"}, 201) if request.path == "/file-upload" and request.method == "POST" else data(NOT_FOUND, 404)


async def takes_any_write(request, _body):
    return data({"id": 1, "saved": True}) if request.method in ("POST", "PUT") and request.path.startswith("/api/") else data(NOT_FOUND, 404)


async def empty_registration(request, _body):
    return data({"id": 7}, 201) if request.path == "/api/Users/" and request.method == "POST" else data(NOT_FOUND, 404)


def cached_account_page():
    """The page is private, but a cache keeps what looks like a static file."""
    private = "<html><h1>Account of Ann</h1><p>IBAN DE00 1234, phone 555-0100, address 1 Main Street</p></html>"
    cache: set[str] = set()

    async def handler(request, _body):
        static = request.path.endswith((".css", ".js", ".json"))
        if not request.path.startswith("/account"):
            return page("no", 404)
        if "Cookie" in request.headers:
            if static:
                cache.add(request.path)
            return page(private)
        return page(private) if request.path in cache else web.Response(status=302, headers={"Location": "/login"})

    return handler


async def trusts_the_key_url_in_the_token(request, _body):
    if request.path == "/api/me":
        return data({"id": 1, "role": "admin"}) if "Authorization" in request.headers else data({}, 401)
    return data(NOT_FOUND, 404)


async def fetches_metadata(request, _body):
    if request.path == "/api/fetch" and "169.254.169.254" in request.query.get("url", ""):
        return web.Response(text="ami-id\ninstance-id\nlocal-ipv4\n")
    return data({"error": "url required"}, 400) if request.path == "/api/fetch" else data(NOT_FOUND, 404)


async def quotes_rejected_input(request, body):
    """FastAPI's 422 repeats what was sent."""
    try:
        sent = json.loads(body)
    except ValueError:
        sent = body.decode("utf-8", "replace")
    return data({"detail": [{"type": "missing", "loc": ["body", "customer"], "input": sent}]}, 422)


async def unserializes(request, body):
    if request.path == "/api/orders" and b"_$$ND_FUNC$$_" in body:
        return page("ReferenceError: child_process is not defined at eval", 500)
    return data({"ok": True}) if request.path == "/api/orders" else data(NOT_FOUND, 404)


def nextjs(evaluates: bool):
    """A download page that names platforms, as the leaked process.versions would."""
    home = "<html><h1>Download</h1><a href='/dl/app-linux-x64.tar.gz'>Linux</a><p>macOS arm64</p></html>"

    async def handler(request, body):
        if request.path != "/":
            return page("no", 404)
        if evaluates and b"process.versions" in body:
            return web.Response(text='{"node":"20.1.0","v8":"11.3","openssl":"3.0.8"}', headers={"X-Powered-By": "Next.js"})
        return page(home, **{"X-Powered-By": "Next.js"})

    return handler


def profile_api(accepts_role: bool):
    me = {"id": 7, "email": "u@corp.test", "role": "user", "verified": True, "email_verified": True, "active": True}

    async def handler(request, body):
        if request.path not in ("/api/users/me", "/api/users/7"):
            return data(NOT_FOUND, 404)
        if accepts_role and request.method in ("PUT", "PATCH"):
            me.update({k: v for k, v in json.loads(body).items() if k == "role"})
        return data(me)

    return handler


def signup_api(accepts_role: bool):
    ids = itertools.count(1)

    async def handler(request, body):
        if request.method != "POST" or request.path != "/api/Users/":
            return data(NOT_FOUND, 404)
        sent = json.loads(body)
        role = sent.get("role", "user") if accepts_role else "user"
        return data({"id": next(ids), "email": sent.get("email"), "role": role, "active": True}, 201)

    return handler


def search_api(as_html: bool):
    async def handler(request, _body):
        if request.path != "/api/search":
            return data(NOT_FOUND, 404)
        term = request.query.get("q", "")
        return page(f"<p>{term}</p>") if as_html else data({"query": term, "results": []}, **{"X-Content-Type-Options": "nosniff"})

    return handler


def forgot_password(trusts_host: bool):
    async def handler(request, body):
        if request.path != "/forgot-password" or request.method != "POST":
            return data(NOT_FOUND, 404)
        link = f" https://{request.headers['X-Forwarded-Host']}/reset?t=1" if trusts_host and "X-Forwarded-Host" in request.headers else ""
        return data({"message": f"If {json.loads(body)['email']} has an account we sent a link.{link}"})

    return handler


def absolute_redirects(in_mail: bool):
    """Sends every form to the next page with an absolute URL made from the Host header, as Rails and many proxies do."""

    async def handler(request, _body):
        if request.path != "/forgot-password" or request.method != "POST":
            return page("no", 404)
        target = f"https://{request.host}/{'reset?reset_token=8f14e45f' if in_mail else 'login'}"
        return web.Response(status=302, text=f"<a href='{target}'>redirected</a>", content_type="text/html", headers={"Location": target})

    return handler


async def redirects_home(request, _body):
    """An app that sends whoever may not do something to its start page."""
    if request.path == "/":
        return page("<html><h1>Home</h1><p>News of the day</p></html>")
    return web.Response(status=302, headers={"Location": "/"}) if request.path.startswith(("/api/", "/rest/")) else page("no", 404)


def reset_by_question(weak: bool):
    """A restaurant's site, or an account API whose reset asks for a public answer."""

    async def handler(request, _body):
        if not weak:
            return page("<html><h1>Our restaurant</h1><form><input type=hidden name=csrf_token value=1></form></html>")
        if request.path == "/rest/user/security-question":
            return data({"question": "Your favorite color?"}) if "@" in request.query.get("email", "") else data({}, 200)
        return data({"user": {"id": 1}}) if request.path == "/rest/user/reset-password" else data(NOT_FOUND, 404)

    return handler


def directory_login(injectable: bool):
    """Checks the characters of the name first: a strange one gets the form back, a wrong password a 401."""

    async def handler(request, body):
        if request.path != "/login" or request.method != "POST":
            return page("no", 404)
        if "*" not in body.decode():
            return page("Wrong name or password", 401)
        if injectable:
            return web.Response(status=302, headers={"Location": "/dashboard"})
        return page(LOGIN_FORM.replace("<form", "<p>Invalid name</p><form data-csrf-token=1"))

    return handler


def home(stuck_on_header: bool):
    """Redirects to sign in with an empty body, which a stalled request looks like too."""

    async def handler(request, _body):
        if stuck_on_header and len(request.headers.get("Cache-Control", "")) > 1000:
            await asyncio.sleep(4)
        return web.Response(status=302, headers={"Location": "/login"}) if request.path == "/" else page("no", 404)

    return handler


async def expands_entities(request, body):
    if request.path != "/api/import" or b"<!ENTITY" not in body:
        return data({"ok": True}) if request.path == "/api/import" else data(NOT_FOUND, 404)
    return web.Response(text=PASSWD) if b"/etc/passwd" in body else page("Sorry, we are temporarily not available!", 503)


def bundle(script: str):
    async def handler(request, _body):
        if request.path == "/":
            return page("<html><script src='/static/main.js'></script></html>")
        return web.Response(text=script, content_type="application/javascript") if request.path == "/static/main.js" else page("no", 404)

    return handler


def reviews(operator_runs: bool):
    async def handler(request, body):
        if request.path != "/rest/products/reviews" or request.method != "PATCH":
            return data({"message": "Sign in to edit a review"}) if request.path == "/rest/products/reviews" else data(NOT_FOUND, 404)
        return data({"modified": 28, "original": []}) if operator_runs and b"$ne" in body else data({"message": "Sign in to edit a review"})

    return handler


def graphql(introspection: bool):
    refused = {"errors": [{"message": "Field '__schema' doesn't exist on type 'Query'", "path": ["query", "__schema"]}]}
    schema = {"data": {"__schema": {"types": [{"name": "User"}]}}}

    async def handler(request, _body):
        return data(schema if introspection else refused) if request.path == "/graphql" else data(NOT_FOUND, 404)

    return handler


def inline_blob(text: str):
    async def handler(request, _body):
        return page(f"<img src='data:image/svg+xml;base64,{base64.b64encode(text.encode()).decode()}'>") if request.path == "/" else page("no", 404)

    return handler


REACT_BUNDLE = (
    "var ReactPropTypesSecret='SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED';"
    'var en={placeholders:{email:"you@example.com",password:"Enter your password"},labels:{clientSecret:"Client secret"}};'
)


def flag_column(stored: Any, accepts: bool):
    """Sign-up and profile of an app that keeps its flags in a number column. ``active`` is set on every account."""
    ids = itertools.count(1)
    me = {"id": 0, "email": "u@corp.test", "is_admin": 0, "active": stored}

    async def handler(request, body):
        if request.path not in ("/api/Users/", "/api/users/me"):
            return data(NOT_FOUND, 404)
        elevated = {"is_admin": stored} if accepts and body and json.loads(body).get("is_admin") is True else {}
        if request.method == "POST":
            return data({**me, "id": next(ids), "is_admin": 0, **elevated}, 201)
        me.update(elevated)
        return data(me)

    return handler


def search_page(prints_term: str):
    """Repeats the term with < and > removed. More results make more tags."""

    async def handler(request, _body):
        if request.path != "/search":
            return page("no", 404)
        term = request.query.get("q", "").replace("<", "").replace(">", "")
        results = "<h2>Results</h2><ul><li>try another word</li></ul>" if term else ""
        return page(f"<html>{prints_term.format(raw=term, escaped=html.escape(term))}{results}</html>")

    return handler


async def pages_about_databases(request, _body):
    """A plain word search, which our payloads match too."""
    if request.path != "/api/search":
        return page("no", 404)
    titles = ("Read the PostgreSQL version", "Install the ODBC Driver", "What an OLE DB connection is", "Catch a SQLException", "Water plants")
    words = request.query.get("q", "").lower().replace("(", " ").replace(")", " ").split()
    found = [title for title in titles if any(word in title.lower() for word in words)]
    return page(f"<html><ul>{''.join(f'<li>{title}</li>' for title in found)}</ul>{'<p>help</p>' * 40}</html>")


async def shows_sqlite_errors(request, _body):
    """What Python's sqlite3 says, and nothing about the rows."""
    if request.path != "/api/search":
        return data(NOT_FOUND, 404)
    database = sqlite3.connect(":memory:")
    try:
        database.execute("create table items(id int, name text)")
        database.execute(f"select id from items where name = '{request.query.get('q', '')}'").fetchall()
    except (sqlite3.Error, sqlite3.Warning) as exc:
        return data({"detail": str(exc)}, 500)
    finally:
        database.close()
    return data({"detail": "The search was saved"})


def item_page(injectable: bool):
    """One item by its number. The safe one reads the 1 out of ``1 AND 1=1`` the way PHP and JavaScript do."""
    database = sqlite3.connect(":memory:")
    database.execute("create table items(id int, text text)")
    database.executemany("insert into items values(?, ?)", [(i, "a long description of the item " * 9) for i in range(1, 9)])

    async def handler(request, _body):
        if request.path != "/item":
            return page("<a href='/item?id=1'>item</a>" if request.path == "/" else "no", 200 if request.path == "/" else 404)
        asked = request.query.get("id", "")
        number = re.match(r"\d*", asked)[0] or "0"
        try:
            rows = database.execute(f"select text from items where id = {asked if injectable else number}").fetchall()
        except sqlite3.Error:
            rows = []
        return page(f"<html><h1>Item</h1>{''.join(row[0] for row in rows) or 'Not found'}</html>")

    return handler


async def matches_any_word(request, _body):
    """A blog search that lists every article with one of the words, "or" and "1" included."""
    if request.path != "/api/search":
        return page("no", 404)
    words = set(re.findall(r"\w+", request.query.get("q", "").lower()))
    articles = ("Tomatoes and peppers, or herbs. 1 plant per pot.", "Trains or planes in 1 day") * 9
    found = [text for text in articles if words & set(re.findall(r"\w+", text.lower()))]
    return page(f"<html><h1>Search</h1>{''.join(f'<li>{text}</li>' for text in found) or 'No results'}</html>")


def review_by_id(runs_script: bool):
    """The safe one is slow at the first request for a page, and never again."""
    seen: set[str] = set()

    async def handler(request, _body):
        if not request.path.startswith("/rest/products/"):
            return data(NOT_FOUND, 404)
        if request.path.endswith("/sleep(2000)/reviews") and (runs_script or request.path not in seen):
            seen.add(request.path)
            await asyncio.sleep(2)
        return data({"data": []})

    return handler


async def quotes_the_request_text(request, body):
    """An error that holds the request as text, so every quote in it is escaped once more."""
    return data({"error": "cannot parse", "input": body.decode()}, 400) if request.path == "/api/orders" else data(NOT_FOUND, 404)


def user_list(operators: bool):
    """Filters by the parameters it knows, and shows everyone when there is none."""
    users = [{"id": i, "email": f"u{i}@corp.test", "role": "user"} for i in range(1, 20)]

    async def handler(request, _body):
        if request.path != "/api/users":
            return data(NOT_FOUND, 404)
        operator = next((name for name in request.query if name.startswith("email[$")), "")
        if operator and operators:
            return data(users) if operator in ("email[$ne]", "email[$gt]", "email[$regex]") else data({"error": "unknown operator"}, 500)
        return data([user for user in users if user["email"] == request.query["email"]] if "email" in request.query else users)

    return handler


def admin_page(trusts_header: bool):
    """Refuses the first request, for its number or for its sender."""
    refused = itertools.count()

    async def handler(request, _body):
        if request.path != "/admin":
            return page("no", 404)
        allowed = request.headers.get("X-Forwarded-For") == "127.0.0.1" if trusts_header else next(refused) > 0
        return page("<html>" + "<p>a page of the site</p>" * 90 + "</html>") if allowed else page("denied", 403)

    return handler


@dataclass
class Case:
    probe: str
    safe: Any
    vulnerable: Any
    context: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return f"{self.probe}-{getattr(self.safe, '__qualname__', '').split('.')[0]}"


SIGNED_IN = {"captured_auth": COOKIE}

CASES = [
    Case("sqli_fuzz", shop(False), shop(True)),
    Case("sqli_fuzz", changing_page(), shop(True)),
    Case("sqli_login_bypass", home_page_redirect, login(True)),
    Case("sqli_login_bypass", login(False), login(True)),
    Case("ssti_polyglot", changing_page(), evaluates_templates),
    Case("idor_authz_differential", everything_redirects_to_login, everyones_orders, SIGNED_IN),
    Case("idor_authz_differential", single_page_app, everyones_orders, SIGNED_IN),
    Case("file_upload_validation", everything_redirects_to_login, takes_any_upload, SIGNED_IN),
    Case("business_logic_fuzz", single_page_app, empty_registration),
    Case("web_cache_deception", single_page_app, cached_account_page(), {**SIGNED_IN, "endpoint_hints": ("/account",)}),
    Case("jwt_jku_x5u_ssrf", single_page_app, trusts_the_key_url_in_the_token, {"captured_auth": BEARER}),
    Case("ssrf_cloud_metadata", login_page_everywhere, fetches_metadata),
    Case("ssrf_cloud_metadata", changing_page(), fetches_metadata),
    Case("deserialization", quotes_rejected_input, unserializes, SIGNED_IN),
    Case("deserialization", quotes_the_request_text, unserializes, SIGNED_IN),
    Case("nextjs_rsc_rce", nextjs(False), nextjs(True)),
    Case("privilege_escalation_patch", profile_api(False), profile_api(True), SIGNED_IN),
    Case("mass_assignment", signup_api(False), signup_api(True)),
    Case("xss_fuzz", search_api(as_html=False), search_api(as_html=True)),
    Case("mass_assignment", flag_column(1, False), flag_column(1, True)),
    Case("mass_assignment", flag_column("1", False), flag_column("1", True)),
    Case("privilege_escalation_patch", flag_column(1, False), flag_column(1, True), SIGNED_IN),
    Case("privilege_escalation_patch", flag_column("1", False), flag_column("1", True), SIGNED_IN),
    Case("xss_fuzz", search_page("<p>{escaped}</p>"), search_page('<input name="q" value="{raw}">')),
    Case("xss_fuzz", search_page('<a href="/login?next={escaped}">Sign in</a>'), search_page('<a href="{escaped}">Go on</a>')),
    Case("sqli_fuzz", pages_about_databases, shows_sqlite_errors),
    Case("sqli_fuzz", item_page(False), item_page(True)),
    Case("sqli_fuzz", matches_any_word, shop(True)),
    Case("nosql_fuzz", user_list(False), user_list(True)),
    Case("nosql_fuzz", review_by_id(False), review_by_id(True)),
    Case("trusted_header_bypass", admin_page(False), admin_page(True)),
    Case("host_header_reset_poisoning", forgot_password(False), forgot_password(True)),
    Case("host_header_reset_poisoning", absolute_redirects(False), absolute_redirects(True)),
    Case("idor_authz_differential", redirects_home, takes_any_write, SIGNED_IN),
    Case("business_logic_fuzz", redirects_home, takes_any_write),
    Case("password_reset_weak", reset_by_question(False), reset_by_question(True), {"endpoint_hints": ("/rest/user/reset-password",)}),
    Case("ldap_injection", directory_login(False), directory_login(True)),
    Case("xxe_upload", maintenance, expands_entities),
    Case("leaked_credentials", bundle(REACT_BUNDLE), bundle('var dev={email:"ops@corp.test",password:"hunter2!x"};')),
    Case("nosql_fuzz", reviews(False), reviews(True)),
    Case("graphql_introspection", graphql(False), graphql(True)),
    Case(
        "asset_secrets_scan",
        inline_blob('<svg xmlns="http://www.w3.org/2000/svg" width="8"><path d="M0 0h8v8H0z"/></svg>'),
        inline_blob("https://internal.corp.test/build/list"),
    ),
]


@pytest.fixture(autouse=True)
def one_endpoint_each(monkeypatch):
    """These walk a dozen paths with dozens of payloads. One path is enough here."""
    monkeypatch.setattr("engine.probes.web.sqli_login_bypass.DEFAULT_LOGIN_PATHS", ("/login",))
    monkeypatch.setattr("engine.probes.web.sqli_fuzz.ALWAYS_PROBED_TEMPLATES", ("/api/search?q={payload}",))
    monkeypatch.setattr("engine.probes.web.ssrf_cloud_metadata.DEFAULT_PATHS", ("/api/fetch",))


def claims(findings):
    return [(f["severity"], f["title"], f["evidence"]) for f in findings if f["severity"] in ("medium", "high", "critical")]


@pytest.mark.parametrize("case", CASES, ids=str)
async def test_only_the_vulnerable_site_is_reported(case):
    assert claims(await scan(case.probe, case.safe, **case.context)) == []
    assert claims(await scan(case.probe, case.vulnerable, **case.context))


async def test_a_regex_stall_is_told_from_an_empty_answer(monkeypatch):
    # Three seconds instead of eight until a request counts as stalled.
    monkeypatch.setattr("engine.probes.primitives._DEFAULT_TIMEOUT", aiohttp.ClientTimeout(total=3))
    monkeypatch.setattr("engine.probes.web.cve_poc_primitives._STALL_S", 2.0, raising=False)

    assert claims(await scan("cve_poc_primitives", home(False))) == []
    assert claims(await scan("cve_poc_primitives", home(True)))


async def test_public_author_names_are_a_lead_and_other_peoples_orders_a_finding():
    async def blog(request, _body):
        author = {"1": "ann", "2": "bob", "3": "cat"}.get(request.path.rpartition("/")[2])
        return data({"id": 1, "title": "Post", "username": author}) if request.path.startswith("/api/posts/") and author else data(NOT_FOUND, 404)

    lead = await scan("idor_sequential", blog)
    finding = await scan("idor_sequential", everyones_orders)

    assert [(f["severity"], "verification_recipe" in f) for f in lead] == [("low", False)]
    assert finding[0]["severity"] in ("high", "critical") and "verification_recipe" in finding[0]


async def test_the_owners_name_on_an_order_is_proof():
    async def orders(request, _body):
        owner = {"1": "ann", "2": "bob", "3": "cat"}.get(request.path.rpartition("/")[2])
        return data({"id": 1, "total": 9, "username": owner}) if request.path.startswith("/api/orders/") and owner else data(NOT_FOUND, 404)

    assert [(f["severity"], "verification_recipe" in f) for f in await scan("idor_sequential", orders)] == [("high", True)]


async def test_a_site_that_builds_all_its_links_from_the_host_header_is_a_lead():
    async def absolute_links(request, _body):
        return page(f"<html><link rel=canonical href='https://{request.headers.get('X-Forwarded-Host', request.host)}{request.path}'><h1>Shop</h1></html>")

    findings = await scan("host_header_reset_poisoning", absolute_links)

    assert [(f["severity"], "verification_recipe" in f) for f in findings] == [("low", False)]


async def test_hidden_discovery_ignores_the_page_an_app_serves_for_every_path():
    async def one_real_path(request, _body):
        return page("<h1>Buy our token</h1>") if request.path == "/promotion" else page("no", 404)

    assert await scan("hidden_discovery", single_page_app) == []
    assert [f["title"] for f in await scan("hidden_discovery", one_real_path)] == ["Promotion page reachable (/promotion)"]


async def test_path_discovery_labels_a_path_by_its_status():
    async def api(request, _body):
        return {
            "/api/users": data({"error": "missing", "token": None}, 401),
            "/admin": page("<html><title>Admin</title><h1>Users</h1>" + "<tr><td>row</td></tr>" * 80 + "</html>"),
            "/api/keys": data([{"id": 1, "api_key": "k"}]),
            "/webhook": data({"error": "callback required"}, 400),
        }.get(request.path, data(NOT_FOUND, 404))

    found = {f["title"].rpartition(" ")[2]: f for f in await scan("api_path_discovery", api)}

    assert {path: f["severity"] for path, f in found.items()} == {"/api/users": "info", "/admin": "low", "/api/keys": "medium", "/webhook": "info"}
    assert [path for path, f in found.items() if "verification_recipe" in f] == ["/api/keys"]
    assert "requires auth (401)" in found["/api/users"]["evidence"]
    assert "(400)" in found["/webhook"]["evidence"]
