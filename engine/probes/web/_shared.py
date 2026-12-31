"""Request and response helpers shared by the web probes.

Each one replaces a rule several probes had copied or missed: which endpoints to
walk, where a supplied credential may go, how to put a payload into a link that
already has a query, and how to tell a real answer from the page a target serves
for everything.
"""
from __future__ import annotations

import html
import itertools
import json
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import asynccontextmanager
from time import monotonic
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

import aiohttp
from yarl import URL

from engine.http_client import client_session, shared_pacing_state
from engine.probes.auth.runner import auth_headers
from engine.probes.context import ProbeContext
from engine.probes.primitives import _redirect_target, _session_extras, http_get
from engine.probes.recon.crawler import CrawlResult

logger = logging.getLogger("zidonghua-shentou.probes.web.shared")

Response = tuple[int, dict[str, str], str]

_DEFAULT_PORTS = {"http": 80, "https": 443}
_UNKNOWN_PATH = "/this-path-definitely-does-not-exist-ptai-canary"
_REPEATS = itertools.count(1)
_NEXT_COOKIE_RE = re.compile(r", (?=[^\s;,=]+=)")
_OPERATOR_RE = re.compile(r"(\[\$\w+\])=(.*)")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_ROWS_RE = re.compile(r"\[\s*\{")
_TAG_RE = re.compile(r"</?[a-zA-Z][\w-]*")
_ASSET_RE = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf)$", re.IGNORECASE)
_CHANGES_STATE_RE = re.compile(r"(?<![a-z])(?:(?:log|sign)[-_]?(?:out|off)|delete|remove|destroy)(?![a-z])")
_PASSWORD_INPUT_RE = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?password\b""", re.IGNORECASE)


def merge_candidates(discovered: Iterable[str] | None, defaults: Iterable[str], cap: int | None = None) -> list[str]:
    """Discovered endpoints first, then the probe's own list, without repeats.

    Under a cap, up to a third of the slots stay reserved for the probe's own
    list, so a long discovery result cannot push every default out.
    """
    first = list(dict.fromkeys(discovered or ()))
    own = [path for path in dict.fromkeys(defaults) if path not in first]
    if cap is None or len(first) + len(own) <= cap:
        return first + own
    reserved = min(len(own), cap // 3)
    first = first[: cap - reserved]
    return (first + own)[:cap]


@asynccontextmanager
async def cookieless(session: Any) -> AsyncIterator[Any]:
    """``session`` with the same guards and no cookie jar.

    The jar of a scan session keeps what the target sets, so after a login that
    works every later request is signed in, this probe's own controls included.
    """
    if not isinstance(session, aiohttp.ClientSession):
        yield session
        return
    async with client_session(extras=_session_extras(session), headers=session.headers, cookie_jar=aiohttp.DummyCookieJar()) as bare:
        yield bare


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = -1
    return parts.scheme, (parts.hostname or "").lower(), port or _DEFAULT_PORTS.get(parts.scheme)


def own_origin(ctx: ProbeContext, url: str) -> bool:
    """True when ``url`` (absolute, or a path to join to the base) is on the target's own origin."""
    return not url.startswith(("http://", "https://")) or _origin(url) == _origin(ctx.base)


def credential_for(ctx: ProbeContext, url: str = "") -> dict[str, str]:
    """The supplied credential as headers, or {} when ``url`` is not the target's own origin."""
    return auth_headers(ctx.captured_auth) if own_origin(ctx, url) else {}


def fresh(headers: dict[str, str] | None = None) -> dict[str, str]:
    """``headers`` for a GET that repeats an earlier one and has to reach the server again.

    A scan's session answers a repeated GET from its cache, so a check that a
    page keeps its size would compare the page with itself. The cache keys on
    the headers, hence a number that differs on every call.
    """
    return {**(headers or {}), "Cache-Control": f"no-cache, min-fresh={next(_REPEATS)}"}


async def admit_site_cookies(session: Any, url: str) -> None:
    """Send the site its own cookies from now on, when it opens for nobody who sends none back.

    Such a site redirects every visitor until its cookie returns. The sessions of a
    scan keep no cookies, so all probes got that redirect, and the site looked clean.
    """
    extras = _session_extras(session)
    status, headers, _ = await http_get(session, url)
    moved = _redirect_target(url, status, headers)
    # A redirect to another host is a sign-in.
    if extras is None or not (moved and header(headers, "Set-Cookie") and _origin(moved) == _origin(url)):
        return
    async with client_session(extras=extras, headers=session.headers, cookie_jar=aiohttp.CookieJar(unsafe=True)) as visitor:
        await http_get(visitor, url, headers=fresh(), allow_redirects=True)
        status, headers, _ = await http_get(visitor, url, headers=fresh())
        # Still sent to the same page: that is a home page behind a login. Java puts ;jsessionid=... in the first one.
        if not status or re.split("[;?#]", _redirect_target(url, status, headers))[0] == re.split("[;?#]", moved)[0]:
            return
        cookies = visitor.cookie_jar.filter_cookies(URL(url))
    shared_pacing_state().setdefault("_site_cookies", {})[urlsplit(url)[:2]] = {name: cookie.coded_value for name, cookie in cookies.items()}


def payload_template(path: str, param: str) -> str:
    """``path`` with ``param={payload}`` in its query, replacing the value the link already has for it."""
    bare, _, query = path.split("#", 1)[0].partition("?")
    kept = [pair for pair in query.split("&") if pair and pair.split("=", 1)[0] != param]
    return f"{bare}?{'&'.join([*kept, param + '={payload}'])}"


def query_templates(path: str, params: Iterable[str]) -> Iterator[tuple[str, str]]:
    """``(template, param)`` for each parameter the link already has, then for each of ``params``."""
    query = path.split("#", 1)[0].partition("?")[2]
    own = [pair.split("=", 1)[0] for pair in query.split("&") if pair]
    for param in dict.fromkeys([*own, *params]):
        yield payload_template(path, param), param


def changes_state(path: str) -> bool:
    """True for a link that by its name ends the session or removes something.

    Fuzzed with the operator's login, ``/logout?next=x`` signs the scan out and
    ``/items/delete?id=3`` deletes: a server reads the 1 out of ``1 AND 1=1``.
    """
    return bool(_CHANGES_STATE_RE.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", path).lower()))


def crawled_links(crawl: CrawlResult) -> list[str]:
    """The links of a crawl that a probe may fuzz, in the same order on every run."""
    return sorted(path for path in crawl.api_paths | crawl.discovered_paths if not changes_state(path))


def linked_params(paths: Iterable[str], hints: Iterable[str]) -> list[tuple[str, str]]:
    """``(template, param)`` for the parameters the links really have, the best first.

    A fuzzer cuts its list off, so the order decides what is tested, and a set
    gives another one on every run. Links with a hint come first, and a second
    link to the same page and parameter (``/item?id=2&cat=3``) comes last.
    """
    words = tuple(hints)
    links = sorted(path for path in set(paths) if not _ASSET_RE.search(path.partition("?")[0]))
    links.sort(key=lambda path: not any(word in path.lower() for word in words))
    found: dict[tuple[str, str], tuple[str, str]] = {}
    repeated: list[tuple[str, str]] = []
    for path in links:
        for template, param in query_templates(path, ()):
            if found.setdefault((path.partition("?")[0], param), (template, param))[0] != template:
                repeated.append((template, param))
    return [*found.values(), *repeated]


def named_page_params(ctx: ProbeContext) -> list[tuple[str, str]]:
    """``(template, param)`` for the page the operator named: ``/item.php?id=1`` says itself what to test.

    A probe puts these first, before its own list and outside the cap on it.
    """
    page = str(ctx.extras.get("page") or "")
    return [] if "?" not in page or changes_state(page) else list(query_templates(page, ()))


def operator_url(template: str, payload: str) -> str:
    """``template`` with a NoSQL payload in it.

    An operator such as ``[$ne]=1`` belongs to the parameter's name:
    ``email[$ne]=1``. As its value the server only reads it as text.
    """
    operator = _OPERATOR_RE.fullmatch(payload)
    if operator and "={payload}" in template:
        return template.replace("={payload}", f"{operator.group(1)}={quote(operator.group(2), safe='')}")
    return template.replace("{payload}", quote(payload, safe=""))


def without_payload(template: str) -> str:
    """The template's URL without its payload pair: the url an oracle adds its own value to."""
    bare, _, query = template.partition("?")
    rest = [pair for pair in query.split("&") if pair and not pair.endswith("={payload}")]
    return f"{bare}?{'&'.join(rest)}" if rest else bare


def header(headers: dict[str, str] | None, name: str) -> str:
    """Case-insensitive header lookup; '' when absent. Some servers send every name in lower case."""
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def split_cookies(set_cookie: str) -> list[str]:
    """Each cookie of a Set-Cookie value that joins several with ", ".

    The comma inside ``Expires=Wed, 21 Oct 2026`` is not a border, and a name may
    hold dots (``connect.sid``) or start with one (``.AspNetCore.Session``).
    """
    return [cookie.strip() for cookie in _NEXT_COOKIE_RE.split(set_cookie) if cookie.strip()]


def cookie_names(set_cookie: str) -> str:
    """The names in a Set-Cookie value. A finding never shows the rest: that is a working session, and it ends up in a report."""
    return ", ".join(cookie.partition("=")[0].strip() for cookie in split_cookies(set_cookie))


def content_type(headers: dict[str, str] | None) -> str:
    return header(headers, "Content-Type").lower()


def is_html(headers: dict[str, str] | None, body: str) -> bool:
    """True for an HTML document, by Content-Type or, without one, by how the body starts."""
    declared = content_type(headers)
    if declared:
        return "html" in declared
    return (body or "").lstrip()[:15].lower().startswith(("<!doctype html", "<html"))


def is_login_page(headers: dict[str, str] | None, body: str) -> bool:
    """True for an HTML page with a password field: where a redirect to sign in ends."""
    return is_html(headers, body) and bool(_PASSWORD_INPUT_RE.search(body))


def strip_payload(body: str, payload: str) -> str:
    """``body`` without our own payload, in the forms a server echoes it back.

    A login link that carries the whole requested URL encodes the payload twice.
    """
    escaped = html.escape(payload)
    in_json = json.dumps(payload)[1:-1]
    json_escaped = html.escape(in_json)
    encoded = quote(payload, safe="")
    forms = {
        payload,
        escaped,
        escaped.replace("&#x27;", "&#39;").replace("&quot;", "&#34;"),
        html.escape(payload, quote=False),
        in_json,
        in_json.replace("/", "\\/"),
        json_escaped,
        json_escaped.replace("&#x27;", "&#39;").replace("&quot;", "&#34;"),
        encoded,
        quote(payload),
        quote_plus(payload),
        quote(encoded, safe=""),
    }
    for form in sorted(filter(None, forms), key=len, reverse=True):
        body = re.sub(re.escape(form), "", body, flags=re.IGNORECASE)
    return body


def same_page(body: str, other: str) -> bool:
    """True when two bodies are one page: equal, or HTML with the same tags in the same order.

    The second form covers a page that carries a fresh token or the requested
    path on every load.
    """
    if not body or not other:
        return False
    if body == other:
        return True
    tags = _TAG_RE.findall(body)
    return len(tags) >= 10 and tags == _TAG_RE.findall(other)


def _same_kind(body: str, first: str, second: str) -> bool:
    """True when ``body`` is one more page of the kind ``first`` and ``second`` are.

    HTML pages by their title, JSON objects by their keys and by the values the
    two have in common: ``status: error`` on both is not ``status: success``, and
    ``data: null`` on both is not a list of customers.
    """
    pages = [_json_object(text) for text in (body, first, second)]
    answer, one, two = pages
    if answer is not None and one is not None and two is not None:
        if _ROWS_RE.search(body) and not _ROWS_RE.search(first):  # nothing under {} or an empty list is no list of customers
            return False
        common = [key for key, value in one.items() if (value in (None, []) or isinstance(value, (str, int, float))) and value == two.get(key)]
        return answer.keys() == one.keys() == two.keys() and all(answer[key] == one[key] for key in common)
    if any(page is not None for page in pages) or not all(is_html(None, text) for text in (body, first, second)):
        return False
    titles = {(found.group(1).strip() if (found := _TITLE_RE.search(text)) else "") for text in (body, first, second)}
    return len(titles) == 1


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class SendClock:
    """The session, noting when its last request really left.

    A request first waits for the scan's rate limit, and again when the target
    answers 429. Counted as the server's delay, that wait looked like a hit.
    """

    def __init__(self, session: Any) -> None:
        self._session = session
        self.sent: float | None = None

    def __getattr__(self, name: str) -> Any:
        if name in ("get", "post"):
            self.sent = monotonic()
        return getattr(self._session, name)


class CatchAll:
    """The page the target serves for a path that does not exist.

    Single-page apps answer every path with their index, and some sites send
    every path to one sign-in page, so a 200 proves nothing by itself. ``fetch``
    sends the probe's own kind of request, so the comparison is like for like. It
    runs on first use: a probe with nothing to confirm pays nothing. A second
    unknown path tells whether that page changes by itself or names the request.
    """

    def __init__(self, base: str, fetch: Callable[[str], Awaitable[Any]]) -> None:
        self._url = base.rstrip("/") + _UNKNOWN_PATH
        self._fetch = fetch
        self._pages: list[str] = []

    async def _page(self, number: int) -> str:
        while len(self._pages) <= number:
            try:
                status, _, page = await self._fetch(self._url + "-2" * len(self._pages))
            except Exception as exc:  # noqa: BLE001
                logger.debug("unknown-path request failed: %s", exc)
                status, page = 0, ""
            self._pages.append(page if 200 <= status < 300 else "")
        return self._pages[number]

    async def covers(self, body: str) -> bool:
        """True when ``body`` is that page."""
        first = await self._page(0)
        if not body or not first or same_page(body, first):
            return bool(body and first)
        second = await self._page(1)
        return bool(second) and not same_page(first, second) and _same_kind(body, first, second)

    async def answered(self, headers: dict[str, str] | None, body: str) -> bool:
        """True when an answer is a sign-in page or that page: the endpoint itself said nothing."""
        return is_login_page(headers, body) or await self.covers(body)
