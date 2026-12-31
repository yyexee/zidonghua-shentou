"""Tests for SPA hash-route discovery (no live browser required)."""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def test_extract_spa_routes_from_routerlink_and_security_txt():
    from engine.probes.web.spa_hash_routes import extract_spa_routes

    js = '["mat-list-item",``,`routerLink`,`/score-board`,`aria-label`]'
    security = "Acknowledgements: /#/score-board\nHiring: /#/jobs\n"
    nested = "var h1=()=>[`privacy-security/privacy-policy`];"
    admin = "selectors:[[`app-administration`]]"
    routes = extract_spa_routes(js, security, nested, admin)
    joined = " ".join(routes)
    assert "/score-board" in joined
    assert "/jobs" in joined
    assert "/privacy-security/privacy-policy" in joined
    assert "/administration" in joined


def test_extract_spa_routes_skips_empty():
    from engine.probes.web.spa_hash_routes import extract_spa_routes

    assert extract_spa_routes("", None) == []  # type: ignore[arg-type]


def test_extract_absolute_http_urls_drops_origin():
    from engine.probes.web.spa_hash_routes import extract_absolute_http_urls

    blob = "https://blockchain.info/address/abc http://127.0.0.1:3000/foo https://github.com/juice-shop/juice-shop"
    urls = extract_absolute_http_urls(blob, "127.0.0.1")
    assert any("blockchain.info" in u for u in urls)
    assert any("github.com" in u for u in urls)
    assert not any("127.0.0.1" in u for u in urls)


@pytest.mark.asyncio
async def test_spa_hash_routes_emits_when_browser_renders_content():
    from engine.probes import ProbeContext
    from engine.probes.web.spa_hash_routes import probe_spa_hash_routes

    page = MagicMock()
    page.goto = AsyncMock(return_value=None)
    page.wait_for_timeout = AsyncMock(return_value=None)
    page.content = AsyncMock(return_value="<html><body>" + ("Score Board challenge list " * 20) + "</body></html>")

    browser = MagicMock()
    browser.close = AsyncMock(return_value=None)
    context = MagicMock()
    context.new_page = AsyncMock(return_value=page)
    context.route = AsyncMock(return_value=None)
    chromium = MagicMock()
    chromium.launch = AsyncMock(return_value=browser)
    browser.new_context = AsyncMock(return_value=context)
    p_obj = SimpleNamespace(chromium=chromium)
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=p_obj)
    cm.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock()

    async def fake_get(_session, url, **_kwargs):
        if "security.txt" in url:
            return 200, {}, "Acknowledgements: /#/score-board\n"
        if url.rstrip("/").endswith(":3000") or url.endswith("/"):
            return 200, {}, '<html><script src="main.js"></script></html>'
        if url.endswith("main.js"):
            return 200, {}, "`routerLink`,`/score-board`"
        return 404, {}, ""

    fake_module = SimpleNamespace(async_playwright=MagicMock(return_value=cm))
    with (
        patch.dict("sys.modules", {"playwright.async_api": fake_module}),
        patch("engine.probes.web.spa_hash_routes.http_get", fake_get),
    ):
        ctx = ProbeContext(session=session, base="http://localhost:3000")
        findings = await probe_spa_hash_routes(ctx)

    assert findings
    assert any("score-board" in f["target"] for f in findings)
    assert findings[0]["bug_class"] == "exposed_admin"


def test_spa_hash_routes_is_registered():
    import engine.probes.web.spa_hash_routes as mod
    from engine.probes import registry

    if registry.get("web.spa_hash_routes") is None:
        importlib.reload(mod)
    spec = registry.get("web.spa_hash_routes")
    assert spec is not None
    assert spec.bug_class == "exposed_admin"
    assert spec.severity_max == "medium"
    assert "playwright" in spec.tags
    assert spec.runtime_budget_s == 45.0


NAV = "<nav>" + "<a href='#'>link</a>" * 12 + "</nav>"
NO_SUCH_PAGE = f"<html><body>{NAV}<h1>Page not found</h1><p>{'Go back to the start page. ' * 20}</p></body></html>"
ADMIN = f"<html><body>{NAV}<table>{'<tr><td>one more user of this shop</td></tr>' * 20}</table></body></html>"


async def _visit(render, files: dict[str, str], base: str = "http://localhost:3000") -> list[str]:
    """The routes the probe reports. ``render(route)`` gives the route the app ends on and its document."""
    from engine.probes import ProbeContext
    from engine.probes.web.spa_hash_routes import probe_spa_hash_routes

    page = MagicMock()
    page.wait_for_timeout = AsyncMock(return_value=None)

    async def goto(url, **_kwargs):
        route, document = render(url.partition("#")[2])
        page.url = f"{base}/#{route}"
        page.content = AsyncMock(return_value=document)

    async def fake_get(_session, url, **_kwargs):
        path = url.removeprefix("http://localhost:3000")
        return (200, {}, files[path]) if path in files else (404, {}, "")

    page.goto = goto
    context = MagicMock(new_page=AsyncMock(return_value=page), route=AsyncMock(return_value=None))
    browser = MagicMock(close=AsyncMock(return_value=None), new_context=AsyncMock(return_value=context))
    manager = MagicMock()
    manager.__aenter__ = AsyncMock(return_value=SimpleNamespace(chromium=MagicMock(launch=AsyncMock(return_value=browser))))
    manager.__aexit__ = AsyncMock(return_value=None)
    with (
        patch.dict("sys.modules", {"playwright.async_api": SimpleNamespace(async_playwright=MagicMock(return_value=manager))}),
        patch("engine.probes.web.spa_hash_routes.http_get", fake_get),
    ):
        findings = await probe_spa_hash_routes(ProbeContext(session=MagicMock(), base=base))
    return [f["target"].partition("#")[2] or f["target"] for f in findings]


@pytest.mark.asyncio
@pytest.mark.parametrize(("bundle", "render", "reported"), [
    ("location='/#/administration'", lambda route: ("/login", ADMIN), []),
    ("location='/#/administration'", lambda route: (route, ADMIN), ["/administration"]),
    ("selectors:[[`app-administration`]]", lambda route: (route, NO_SUCH_PAGE), []),
    ("selectors:[[`app-administration`]]", lambda route: (route, ADMIN if route == "/administration" else NO_SUCH_PAGE), ["/administration"]),
    ("img.src='assets/19px.png'", lambda route: (route, ADMIN), []),
], ids=["guard_redirects", "open", "guess_not_found", "guess_open", "image"])
async def test_only_a_route_the_app_really_opens_is_reported(bundle, render, reported):
    files = {"/": "<script src='main.js'></script>", "/main.js": bundle, "/assets/19px.png": "PNG"}

    assert await _visit(render, files) == reported


@pytest.mark.asyncio
async def test_a_script_address_that_starts_at_the_host_is_read_below_a_base_path():
    files = {"/shop/": "<script src='/shop/main.js'></script>", "/shop/main.js": "location='/#/administration'"}
    files["/shop"] = files["/shop/"]

    assert await _visit(lambda route: (route, ADMIN), files, "http://localhost:3000/shop") == ["/administration"]
