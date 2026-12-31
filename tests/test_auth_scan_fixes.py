"""Authenticated scan, form login and credential profiles against real localhost servers."""
from __future__ import annotations

import json
import sys
import time
from urllib.parse import parse_qsl

import httpx
import pytest
from aiohttp import web

from engine.auth_session import AuthError, AuthSession, WebAuthenticator
from engine.authenticated_scan import run_authenticated_scan
from engine.exec_context import exec_context
from engine.findings_db import FindingsDB
from engine.http_client import reset_shared_pacing_state
from engine.mcp_client import MCPServerConfig, add_server, list_servers, list_tools
from engine.probes.auth import runner
from engine.scope import ScopeEnforcer
from mcp_server.auth import credentials_to_captured_auth, resolve_auth_to_credentials


@pytest.fixture
async def serve():
    """Start a server for a handler. Returns its base URL and the requests it received."""
    runners = []

    async def _serve(handler):
        seen: list[web.Request] = []

        async def record(request):
            await request.read()
            seen.append(request)
            return await handler(request)

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", record)
        app_runner = web.AppRunner(app)
        await app_runner.setup()
        runners.append(app_runner)
        site = web.TCPSite(app_runner, "127.0.0.1", 0)
        await site.start()
        return f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", seen

    yield _serve
    for app_runner in runners:
        await app_runner.cleanup()


def page(body: str) -> web.Response:
    return web.Response(text=f"<html>{body}</html>", content_type="text/html")


def scan(target: str, authenticator=None, **kwargs):
    # No test here is about a timeout, and Python can stall for ten seconds on a busy machine.
    kwargs.setdefault("timeout_seconds", 60)
    authenticator = authenticator or WebAuthenticator(flow="bearer_static", bearer_token="SECRET")
    return run_authenticated_scan(target, authenticator, **kwargs)


def site(monkeypatch, answer) -> str:
    """A site in memory. `answer` gets the request and returns the page, or a status and the page."""
    def respond(request: httpx.Request) -> httpx.Response:
        body = answer(request)
        status, body = body if isinstance(body, tuple) else (200, body)
        return httpx.Response(status, headers={"content-type": "text/html"}, text=f"<html>{body}</html>")

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(**kw, transport=httpx.MockTransport(respond)))
    return "http://app.example.test"


async def found(target: str) -> list[str]:
    return [f["title"].split(" in parameter")[0] for f in (await scan(target))["findings"]]


# --- the session stays on the target's host -------------------------------


async def test_redirect_to_another_host_is_not_followed(serve):
    """The other host must not receive one request, let alone the session or a payload."""
    async def other(request):
        return page('<form action="/x" method="get"><input name="q"></form>')

    foreign, foreign_seen = await serve(other)

    async def app(request):
        if request.path in ("/out", "/go"):
            raise web.HTTPFound(f"{foreign}/landing")
        return page('<a href="/out">o</a><form action="/go" method="get"><input name="next" value="1"></form>')

    target, seen = await serve(app)
    await scan(target)

    assert foreign_seen == []
    assert any(r.path == "/go" and "'" in r.query.get("next", "") for r in seen), "the redirecting form was not probed"


async def test_redirect_on_the_same_host_is_followed(serve):
    async def app(request):
        if request.path == "/":
            raise web.HTTPFound("/home")
        if request.path == "/home":
            return page('<form action="/s" method="get"><input name="q" value="a"></form>')
        return page(f"you searched {request.query['q']}")

    target, seen = await serve(app)

    assert await found(target) == ["Reflected XSS"]
    assert all(r.headers.get("Authorization") == "Bearer SECRET" for r in seen)


async def test_unreachable_or_moved_target_is_an_error(serve):
    async def other(request):
        return page("")

    foreign, foreign_seen = await serve(other)

    async def moved(request):
        raise web.HTTPFound(foreign)

    target, _ = await serve(moved)
    with pytest.raises(AuthError, match="another host"):
        await scan(target)
    assert foreign_seen == []
    with pytest.raises(AuthError, match="could not read"):
        await scan("http://127.0.0.1:9", timeout_seconds=5)


# --- the shared rate limiter ------------------------------------------------


@pytest.fixture
def fresh_pacing():
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("program_rps,rate", [(4.0, 4.0), (None, 10.0)])
async def test_login_crawl_and_probes_share_the_engagements_rate(serve, tmp_path, fresh_pacing, program_rps, rate):
    """As the CLI calls it: no engagement context, and either the saved row or nothing says what the rate is."""
    times = []

    async def app(request):
        times.append(time.monotonic())
        resp = page('<form action="/s" method="get"><input name="q" value="a"></form>')
        if request.path == "/login":
            resp.set_cookie("sid", "1")
        return resp

    target, seen = await serve(app)
    login = WebAuthenticator(
        flow="form_post", login_url=f"{target}/login", username="u", password="p", timeout_seconds=60)
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        row = await db.create_engagement(target=target, scope="web", program_rps=program_rps) if program_rps else {"id": ""}
        with exec_context(row["id"], db):
            await scan(target, login)
    finally:
        await db.close()

    assert [r.path for r in seen[:3]] == ["/login", "/login", "/"] and len(seen) > 15
    assert times[-1] - times[0] >= (len(times) - 1) / rate * 0.9


@pytest.mark.parametrize("retry_after,halted", [("1", ""), ("86400", "asked to wait")])
async def test_a_429_is_waited_out_or_ends_the_scan(serve, fresh_pacing, retry_after, halted):
    arrivals = []

    async def app(request):
        arrivals.append(time.monotonic())
        if len(arrivals) == 4:
            return web.Response(status=429, headers={"Retry-After": retry_after})
        return page(f'<form method="get"><input name="q" value="a"></form>{request.query.get("q", "")}')

    target, _ = await serve(app)
    result = await scan(target)

    assert halted in result["halted"] and bool(result["halted"]) == bool(halted)
    if halted:
        assert len(arrivals) == 4
        await scan(target)   # an old halt must not stop the next scan in this process
        assert len(arrivals) > 5
    else:
        assert arrivals[4] - arrivals[3] >= 0.9
        assert [f["title"] for f in result["findings"]] == ["Reflected XSS in parameter 'q'"]


# --- probes ----------------------------------------------------------------


@pytest.mark.parametrize("escape,expected", [(True, []), (False, ["Reflected XSS"])])
async def test_xss_needs_an_unescaped_reflection(serve, escape, expected):
    from html import escape as html_escape

    async def app(request):
        q = request.query.get("q", "")
        return page(f'<form method="get"><input name="q" value="a"></form>{html_escape(q) if escape else q}')

    target, _ = await serve(app)
    assert await found(target) == expected


@pytest.mark.parametrize("answer,expected", [
    (lambda q: "Our docs mention sqlite3 and the ORA-01756 code", []),
    (lambda q: "sqlite3.OperationalError: unrecognized token" if "'" in q else "ok", ["SQL injection"]),
    # The form's own empty default already breaks this query.
    (lambda q: "sqlite3.OperationalError: syntax error" if not q or "'" in q else "ok", ["SQL injection"]),
])
async def test_sqli_ignores_markers_the_page_always_shows(serve, answer, expected):
    async def app(request):
        if request.path == "/item":
            return page(answer(request.query.get("id", "")))
        return page('<form action="/item" method="get"><input name="id"></form>')

    target, _ = await serve(app)
    assert await found(target) == expected


@pytest.mark.parametrize("kind,expected", [("application/json", []), ("text/plain", []), ("text/html", ["Reflected XSS"])])
async def test_an_echo_no_browser_would_run_is_no_xss(serve, kind, expected):
    async def app(request):
        if request.path == "/":
            return page('<a href="/echo?q=1">e</a>')
        return web.Response(text=request.query.get("q", ""), content_type=kind)

    target, _ = await serve(app)
    assert await found(target) == expected


@pytest.mark.parametrize("vulnerable", [True, False])
async def test_a_page_that_was_longer_once_is_no_sql_injection(monkeypatch, vulnerable):
    asked = []

    def answer(request):
        q = request.url.params.get("q", "")
        asked.append(q)
        if request.url.path == "/":
            return '<a href="/list?q=1">l</a>'
        # Each payload is sent once to look for an error text, and only then to compare lengths.
        return "a row of the table " * (100 if "OR" in q and (vulnerable or asked.count(q) < 3) else 1)

    assert await found(site(monkeypatch, answer)) == (["SQL injection"] if vulnerable else [])


async def test_the_parameter_in_the_start_address_is_tested(monkeypatch):
    """Only parameters that a page links to were, so the address the operator gave came back clean."""
    target = site(monkeypatch, lambda request: "sqlite3.OperationalError" if "'" in request.url.params.get("id", "") else "item")
    assert await found(f"{target}/item.php?id=1") == ["SQL injection"]


async def test_a_renewed_session_cookie_replaces_the_logins(serve):
    """Both were sent, the old one first, so the rest of the scan ran logged out."""
    sessions = ["s0"]

    async def app(request):
        own = request.headers.get("Cookie", "").partition(";")[0]
        if own != f"sid={sessions[-1]}":
            return page("please log in")
        sessions.append(f"s{len(sessions)}")
        resp = page(f'<a href="/a?q=1">a</a>{request.query.get("q", "")}')
        resp.set_cookie("sid", sessions[-1])
        return resp

    target, _ = await serve(app)
    result = await run_authenticated_scan(target, session=AuthSession(cookies={"sid": "s0"}), timeout_seconds=60)
    assert [f["title"] for f in result["findings"]] == ["Reflected XSS in parameter 'q'"]


async def test_a_token_that_http_refuses_is_not_quoted(serve):
    target, seen = await serve(None)
    with pytest.raises(AuthError, match="could not read") as refused:
        await scan(target, WebAuthenticator(flow="bearer_static", bearer_token="SECRET\nsecond line"))
    assert seen == [] and "SECRET" not in str(refused.value)


async def test_destructive_get_form_is_not_submitted(serve):
    async def app(request):
        return page('<form action="/wipe" method="get"><input name="delete_id" value="1"></form>'
                    '<form action="/find" method="get"><input name="q" value="1"></form>')

    target, seen = await serve(app)
    await scan(target)
    paths = {r.path for r in seen}
    assert "/wipe" not in paths and "/find" in paths


@pytest.mark.parametrize("control", [
    '<a href="/item?delete=5">x</a>',
    '<a href="/items?id=5&amp;do=delete">x</a>',
    '<a href="/users/7/remove">x</a>',
    '<form action="/comments/delete" method="post"><input type="hidden" name="id" value="5"></form>',
    '<form action="/comments" method="post"><input type="hidden" name="_method" value="DELETE"><input name="id" value="5"></form>',
    '<form action="/logout" method="post"><input type="hidden" name="csrf" value="1"></form>',
    '<a href="/account?do=logout&amp;id=1">x</a>',
    '<a href="/users/sign_out">x</a>',
    '<a href="/Account/LogOff">x</a>',
])
async def test_the_scan_deletes_nothing_and_stays_logged_in(monkeypatch, control):
    """A probe sent `' OR '1'='1` to a delete form, and one logout left the rest of the scan without its session."""
    acted = []

    def answer(request):
        if request.url.path == "/":
            return f'{control}<a href="/next">n</a><a href="/search?q=1">s</a>'
        if request.url.path not in ("/next", "/search"):
            acted.append(str(request.url))
        return "please log in" if acted else f"you searched {request.url.params.get('q', '')}"

    assert await found(site(monkeypatch, answer)) == ["Reflected XSS"]
    assert acted == []


@pytest.mark.parametrize("links", [
    '<a href="/s?q=">s</a>',
    '<form action="/s"><input name="q" value="a">',
    '<form action="/s"><input name="q" value="a"><form action="/other"><input name="z" value="1"></form>',
    '<a href="http://[your-domain]/">docs</a><a href="/s?q=1">s</a>',
], ids=["empty value", "no end tag", "no end tag before another form", "after a broken link"])
async def test_an_input_is_found_on_a_sloppy_page(monkeypatch, links):
    target = site(monkeypatch, lambda request: links if request.url.path == "/" else request.url.params.get("q", ""))
    assert await found(target) == ["Reflected XSS"]


async def test_the_start_page_is_read_or_the_scan_fails(monkeypatch):
    """Skipped or refused, it gave a completed scan without findings."""
    asked = []

    def answer(request):
        asked.append(request.url.path)
        if request.url.path == "/expired":
            return 401, "expired"
        return f'<a href="/s?q=1">s</a>{request.url.params.get("q", "")}'

    target = site(monkeypatch, answer)
    assert await found(f"{target}/login.php") == ["Reflected XSS"]
    with pytest.raises(AuthError, match="HTTP 401"):
        await scan(f"{target}/expired")
    with pytest.raises(AuthError, match="end the session"):
        await scan(f"{target}/logout")
    assert "/logout" not in asked


async def test_a_host_named_after_a_logout_is_scanned(monkeypatch):
    asked = []

    def answer(request):
        asked.append(request.url.path)
        return '<a href="/a">a</a><a href="/logout">x</a>'

    site(monkeypatch, answer)
    await scan("http://signout.example.test/")
    assert asked == ["/", "/a"]


# --- form login --------------------------------------------------------------


LOGIN_FORM = '<form method="post"><input name="username"><input type="password" name="password"></form>'


@pytest.mark.parametrize("login_path,answer,marker,logged_in", [
    ("/login", LOGIN_FORM + "wrong password", "", False),
    ("/login", "redirect:/login?error=1", "", False),
    ("/login", "welcome", "", True),
    ("/login", "redirect:/home", "", True),
    ("/", "redirect:/", "", True),
    ("/login", LOGIN_FORM + "hello u", "hello u", True),
    ("/login", "redirect:", "", True),
], ids=["form again", "back to the form", "page", "redirect", "form and start page share an address", "marker decides", "redirect to nowhere"])
async def test_a_login_that_only_shows_the_form_again_was_refused(login_path, answer, marker, logged_in):
    """The form's own GET sets a cookie, so a refused login passed for one and the scan ran without a session."""
    def respond(request):
        if request.method == "GET":
            body = "your account" if "user=u" in request.headers.get("cookie", "") else LOGIN_FORM
            return httpx.Response(200, headers={"Set-Cookie": "sid=anonymous"}, text=body)
        headers = {"Set-Cookie": "user=u"} if logged_in else {}
        if answer.startswith("redirect:"):
            location = answer.partition(":")[2]
            return httpx.Response(302, headers={**headers, "Location": location} if location else headers)
        return httpx.Response(200, headers=headers, text=answer)

    login = WebAuthenticator(
        flow="form_post", login_url=f"http://app.example.test{login_path}", username="u", password="p", success_marker=marker)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        if logged_in:
            assert (await login.login(client)).cookies["user"] == "u"
        else:
            with pytest.raises(AuthError, match="refused"):
                await login.login(client)


async def test_form_login_sends_unquoted_fields_and_the_buttons_name():
    posted = []

    def respond(request):
        if request.method == "GET":
            return httpx.Response(200, text=(
                '<input type=hidden name=csrf value=abc><button name="login" value="1">Log in</button><button type="button" name="show">'))
        posted.append(dict(parse_qsl(request.content.decode())))
        return httpx.Response(200, headers={"Set-Cookie": "sid=S1"}, text="welcome")

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        await WebAuthenticator(flow="form_post", login_url="http://app.example.test/login", username="u", password="p").login(client)
    assert posted == [{"username": "u", "password": "p", "csrf": "abc", "login": "1"}]


async def test_form_login_sends_the_login_form_and_not_the_pages_others():
    """It sent the newsletter's token instead of its own, and with "forgot password" pressed as well."""
    posted = []

    def respond(request):
        if request.method == "GET":
            return httpx.Response(200, text=(
                '<input type="hidden" name="page_token" value="P"><form><input type="hidden" name="title" value="Search"><button name="go" value="1"></form>'
                '<form><input name="username"><input type="password" name="password"><input type="password" name="again"><button name="signup"></form>'
                '<form><input type="hidden" name="csrf" value="T1"><input name="username"><input type="password" name="password">'
                '<button name="do" value="login">Log in</button><button name="do" value="forgot">Forgot?</button></form>'
                '<form><input type="hidden" name="csrf" value="T2"><button name="subscribe" value="yes"></form>'))
        posted.append(dict(parse_qsl(request.content.decode())))
        return httpx.Response(200, headers={"Set-Cookie": "sid=S1"}, text="welcome")

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        await WebAuthenticator(flow="form_post", login_url="http://app.example.test/login", username="u", password="p").login(client)
    assert posted == [{"username": "u", "password": "p", "page_token": "P", "csrf": "T1", "do": "login"}]


@pytest.mark.parametrize("excluded,logins", [("sso.example.test", 0), ("other.example.test", 1)])
async def test_a_password_is_not_sent_to_an_excluded_host(monkeypatch, excluded, logins):
    """A login host the scope does not name is fine, since the operator named it as the login."""
    asked = []

    def answer(request):
        asked.append((request.method, request.url.host))
        return "ok"

    target = site(monkeypatch, answer)
    login = WebAuthenticator(flow="form_post", login_url="http://sso.example.test/login", username="u", password="p")
    scope = ScopeEnforcer(allowed_targets=["app.example.test"], excluded_targets=[excluded])
    with pytest.raises(AuthError, match="no cookies" if logins else "login not sent.*excluded"):
        await scan(target, login, scope=scope)
    assert asked.count(("POST", "sso.example.test")) == logins and (logins or asked == [])


async def test_form_login_keeps_the_first_cookie_and_decodes_csrf(serve):
    """The session is set by the GET, the POST only adds to it, and the token is HTML-escaped in the form."""
    posted = {}

    async def app(request):
        if request.method == "GET":
            resp = page('<input type="hidden" name="csrf" value="a&amp;b&#43;c">')
            resp.set_cookie("sid", "S1")
            return resp
        posted.update(await request.post())
        resp = page("welcome")
        resp.set_cookie("remember", "R1")
        return resp

    target, _ = await serve(app)
    session = await WebAuthenticator(
        flow="form_post", login_url=f"{target}/login", username="u", password="p", timeout_seconds=60).login()

    assert session.cookies == {"sid": "S1", "remember": "R1"}
    assert posted["csrf"] == "a&b+c"


@pytest.mark.parametrize("status,logged_in", [(404, False), (500, False), (302, True)])
async def test_an_error_page_with_a_cookie_is_not_a_login(monkeypatch, status, logged_in):
    async def post_json(session, url, payload, **kw):
        return 404, {}, ""

    async def post_form(session, url, payload, **kw):
        return status, {"Set-Cookie": "visitor=1", "Location": "/home"}, ""

    async def get(session, url, headers=None, **kw):
        return 404, {}, ""

    monkeypatch.setattr(runner, "http_post_json", post_json)
    monkeypatch.setattr(runner, "http_post_form", post_form)
    monkeypatch.setattr(runner, "http_get", get)
    assert (await runner.acquire_test_auth(None, "http://t.invalid") is not None) is logged_in


@pytest.mark.parametrize("sent", ["Bearer abc.def", "bearer  abc.def", "abc.def", "abc.def\n"])
async def test_a_token_with_its_scheme_is_not_sent_with_two(monkeypatch, sent):
    async def post_json(session, url, payload, **kw):
        return 200, {}, json.dumps({"data": {"token": sent}})

    checked = []

    async def get(session, url, headers=None, **kw):
        checked.append(headers["Authorization"])
        return 200, {}, ""

    monkeypatch.setattr(runner, "http_post_json", post_json)
    monkeypatch.setattr(runner, "http_get", get)
    auth = await runner.acquire_test_auth(None, "http://t.invalid", "u", "p")
    creds = await resolve_auth_to_credentials({"type": "bearer", "token": sent})
    session = await WebAuthenticator(flow="bearer_static", bearer_token=sent).login()
    headers = [*checked, *(h["Authorization"] for h in (
        runner.auth_headers(auth), runner.auth_headers({"token": sent}), runner.auth_headers(credentials_to_captured_auth(creds)),
        {"Authorization": f"Bearer {session.bearer_token}"}))]
    assert set(headers) == {"Bearer abc.def"}


# The primitives join the response's cookies with ", " and put the last one first.
@pytest.mark.parametrize("set_cookie,cookie", [
    ("theme=dark; Path=/, session=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly, connect.sid=s1", "session=abc; connect.sid=s1; theme=dark"),
    ("session=new; Path=/, session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "session=new"),
    ("session=; Max-Age=0, session=old", ""),
    ("flash=; Max-Age=0, session=abc", "session=abc"),
])
async def test_a_form_login_keeps_every_cookie_it_was_given(monkeypatch, set_cookie, cookie):
    async def post_json(session, url, payload, **kw):
        return 404, {}, ""

    async def post_form(session, url, payload, **kw):
        return 302, {"Set-Cookie": set_cookie, "Location": "/home"}, ""

    async def get(session, url, headers=None, **kw):
        return 404, {}, ""

    monkeypatch.setattr(runner, "http_post_json", post_json)
    monkeypatch.setattr(runner, "http_post_form", post_form)
    monkeypatch.setattr(runner, "http_get", get)
    auth = await runner.acquire_test_auth(None, "http://t.invalid", "u", "p")
    assert runner.auth_headers(auth).get("Cookie", "") == cookie
    if cookie:  # with the flags, which the check for insecure cookies reads
        assert auth["set_cookie_raw"] == set_cookie


# --- credential profiles -------------------------------------------------------


@pytest.mark.parametrize("field,secret,expected", [
    ("staging_pw", {"staging_pw": "right", "password": "other"}, "right"),
    ("user_pass", {"password": "right"}, "right"),   # names only the form's input
    (None, {"password": "right"}, "right"),
])
def test_password_field_reaches_the_vault_resolver(monkeypatch, field, secret, expected):
    from cli.auth_profiles import AuthProfile, resolve

    monkeypatch.setenv("VAULT_TOKEN", "t")
    monkeypatch.setenv("VAULT_ADDR", "http://vault.invalid")
    monkeypatch.setattr(httpx, "get", lambda url, **kw: httpx.Response(200, json={"data": {"data": secret}}))
    data = {"flow": "form_post", "login_url": "http://t.invalid/login", "username": "u",
            "password_source": "vault", "password_ref": "secret/data/x"}
    if field:
        data["password_field"] = field

    profile = AuthProfile.from_dict("p", data)
    assert resolve(profile).password.reveal() == expected
    assert profile.password_field == (field or "password")
    assert AuthProfile.from_dict("p", profile.to_dict()).password_field == profile.password_field


def test_a_profile_file_is_read_as_utf8(tmp_path):
    """Edited by hand on Windows, a name came out wrong, and every login with it was refused."""
    from cli.auth_profiles import load_profiles_file

    path = tmp_path / "auth-profiles.yaml"
    path.write_bytes(
        "version: 1\nprofiles:\n  p:\n    flow: form_post\n    username: jos\u00e9\n    login_url: http://t.invalid\n"
        "    password_source: env\n    password_ref: X\n".encode())
    path.chmod(0o600)
    assert load_profiles_file(path).profiles["p"].username == "jos\u00e9"


# --- external MCP servers --------------------------------------------------------


@pytest.mark.parametrize("broken", ['{"servers": [{"name": "one", "command": "x"},]}', '[{"name": "one", "command": "x"}]'])
def test_adding_a_server_does_not_drop_a_file_with_a_typo(tmp_path, broken):
    path = tmp_path / "mcp_servers.json"
    path.write_text(broken, encoding="utf-8")
    with pytest.raises(ValueError):
        add_server(MCPServerConfig(name="two", command="y", transport="stdio"), path)
    assert path.read_text(encoding="utf-8") == broken and list_servers(path) == []


async def test_mcp_client_starts_a_stdio_command(tmp_path):
    script = tmp_path / "my server.py"
    script.write_text(
        "from fastmcp import FastMCP\nm = FastMCP('x')\n\n@m.tool\ndef ping() -> str:\n    '''Ping.'''\n    return 'pong'\n\n"
        "m.run(show_banner=False)\n", encoding="utf-8")
    server = MCPServerConfig(name="x", command=f'"{sys.executable}" "{script}"', transport="stdio")
    assert [t["name"] for t in await list_tools(server)] == ["ping"]
