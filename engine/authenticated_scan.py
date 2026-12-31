"""Authenticated active web scanner.

Logs into a target, crawls same-host pages under the authenticated session,
extracts query parameters and form fields, and fires deterministic payloads
for SQLi, reflected XSS, and command injection. Each confirmed hit becomes
a structured finding with evidence suitable for a report.

This is intentionally standalone: no LLM, no external tools, just httpx +
response pattern matching. Works on any login form that fits the
``form_post`` flow (with optional CSRF auto-extraction) or static bearer
token. The output is the same finding shape other scanners emit.
"""

from __future__ import annotations

import contextlib
import logging
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse, urlunparse

import httpx

from engine import adaptive_pacing
from engine.auth_session import AuthError, AuthSession, WebAuthenticator, lift_old_halt, pace_client
from engine.http_client import shared_pacing_state

logger = logging.getLogger("zidonghua-shentou.authscan")

SQLI_TRUE_PAYLOADS = [
    "' OR '1'='1",
    "1' OR '1'='1",
    "' OR 1=1-- -",
    "\" OR \"1\"=\"1",
]
SQLI_FALSE_PAYLOADS = [
    "' AND '1'='2",
    "1' AND '1'='2",
    "' AND 1=2-- -",
    "\" AND \"1\"=\"2",
]
SQLI_ERROR_MARKERS = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "sqlite3",
    "microsoft ole db provider for sql server",
)

XSS_PAYLOADS = [
    "<svg/onload=ptai_xss_probe>",
    "\"><script>ptai_xss_probe()</script>",
]

CMDI_PAYLOADS = [
    ";id",
    "|id",
    "127.0.0.1;id",
    "127.0.0.1|id",
    "`id`",
    "$(id)",
]
CMDI_MARKERS = (
    re.compile(r"uid=\d+\([^)]+\)"),
    re.compile(r"gid=\d+\([^)]+\)"),
)

# A request to one of these ends the session, and the rest of the scan would run logged out.
SESSION_END_PATTERNS = (
    "logout", "log-out", "log_out", "logoff", "log-off", "log_off", "signout", "sign-out", "sign_out",
)

DEFAULT_SKIP_PATTERNS = (
    *SESSION_END_PATTERNS,
    "/security.php", "/setup.php", "/login.php", "/phpinfo.php",
)

MAX_REDIRECTS = 10

DESTRUCTIVE_PARAM_KEYWORDS = (
    "password", "passwd", "pwd", "pass_new", "password_new", "password_conf",
    "delete", "drop", "remove", "reset", "destroy", "purge", "clear",
    "admin", "role", "grant", "revoke", "ban", "disable", "enable",
    "create_db", "create_user", "update_user",
    "security",
)
# As a word in an address or a value, as in /users/7/delete or ?do=remove.
DESTRUCTIVE_WORDS = frozenset({"delete", "destroy", "drop", "purge", "remove"})


@dataclass
class ScanConfig:
    target: str
    max_pages: int = 40
    timeout_seconds: float = 10.0
    user_agent: str = "zidonghua-shentou/authscan (+https://yyexee.github.io/zidonghua-shentou)"
    skip_url_substrings: tuple[str, ...] = DEFAULT_SKIP_PATTERNS


@dataclass
class DiscoveredEndpoint:
    method: str
    url: str
    params: dict[str, str] = field(default_factory=dict)
    source: str = ""


class ScanTargetError(AuthError):
    """The start page could not be scanned. An AuthError, so callers that stop on a failed login stop here too."""


def _host_key(url: str) -> str:
    """Host and port, leaving out a scheme's default port: httpx drops it from the URLs it returns."""
    parts = urlparse(url)
    try:
        port = parts.port
    except ValueError:
        return parts.netloc.lower()
    if port == {"http": 80, "https": 443}.get(parts.scheme):
        port = None
    return f"{(parts.hostname or '').lower()}:{port or ''}"


def _same_host(a: str, b: str) -> bool:
    return _host_key(a) == _host_key(b)


def _normalize_url(base: str, link: str) -> str:
    try:
        absolute = urljoin(base, link)
    except ValueError:  # "http://[your-domain]/": one bad link must not cost the rest of the page
        return ""
    absolute, _ = urldefrag(absolute)
    return absolute


def _without_host(url: str) -> str:
    """Path and query in lower case, so that a host named signout.example.com is not skipped as a whole."""
    return urlunparse(urlparse(url)._replace(scheme="", netloc="")).lower()


def _changes_state(url: str, params: dict[str, str]) -> bool:
    """Whether a request there could delete or change something, or end the session.

    A probe would send `' OR '1'='1` to a delete form, which can mean every row.
    """
    if any(kw in name.lower() for name in params for kw in DESTRUCTIVE_PARAM_KEYWORDS):
        return True
    text = " ".join([_without_host(url), *params.values()]).lower()
    return any(s in text for s in SESSION_END_PATTERNS) or not DESTRUCTIVE_WORDS.isdisjoint(re.split(r"[^a-z]+", text))


class _FormLinkParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._in_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and "href" in a:
            self.links.append(_normalize_url(self.base_url, a["href"]))
        elif tag == "form":
            self.handle_endtag("form")  # the last one may have no end tag
            self._in_form = {
                "action": _normalize_url(self.base_url, a.get("action") or self.base_url),
                "method": (a.get("method") or "get").lower(),
                "fields": {},
            }
        elif tag in ("input", "textarea", "select") and self._in_form is not None:
            name = a.get("name")
            if name:
                self._in_form["fields"][name] = a.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._in_form is not None:
            self.forms.append(self._in_form)
            self._in_form = None


def _extract_endpoints(base_url: str, html: str) -> tuple[list[str], list[DiscoveredEndpoint]]:
    parser = _FormLinkParser(base_url)
    try:
        parser.feed(html)
        parser.handle_endtag("form")
    except Exception as e:
        logger.debug(f"html parse error on {base_url}: {e}")
    endpoints: list[DiscoveredEndpoint] = []
    links: list[str] = []

    for link in parser.links:
        if not _same_host(link, base_url):
            continue
        parsed = urlparse(link)
        params = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        if _changes_state(link, params):
            logger.info(f"skipping link that could change something or log out: {parsed.path} (params: {sorted(params)})")
            continue
        links.append(link)
        if not parsed.query:
            continue
        clean_url = urlunparse(parsed._replace(query=""))
        endpoints.append(
            DiscoveredEndpoint(method="GET", url=clean_url, params=params, source=base_url)
        )

    for form in parser.forms:
        if not form["fields"]:
            continue
        if not _same_host(form["action"], base_url):
            continue
        method = form["method"].upper()
        if _changes_state(form["action"], form["fields"]):
            logger.info(f"skipping destructive {method} form at {form['action']} (fields: {sorted(form['fields'])})")
            continue
        endpoints.append(
            DiscoveredEndpoint(
                method=method,
                url=form["action"],
                params=dict(form["fields"]),
                source=base_url,
            )
        )
    return links, endpoints


async def _fetch(
    client: httpx.AsyncClient, method: str, url: str, values: dict[str, str] | None = None
) -> httpx.Response:
    """Send one request and follow redirects only while they stay on its host.

    The client carries the session, so a hop to another host is never sent:
    the redirect itself is returned instead.
    """
    if method == "GET":
        resp = await client.get(url, params=values)
    else:
        resp = await client.post(url, data=values)
    for _ in range(MAX_REDIRECTS):
        hop = getattr(resp, "next_request", None)
        if hop is None or not _same_host(str(hop.url), url):
            break
        resp = await client.send(hop)
    return resp


async def _crawl(
    client: httpx.AsyncClient,
    start_url: str,
    cfg: ScanConfig,
    failures: dict[str, str] | None = None,
) -> list[DiscoveredEndpoint]:
    """Collect parameterized endpoints. ``failures`` receives why a page could not be read, by URL."""
    seen: set[str] = set()
    to_visit: list[str] = [start_url]
    endpoints: list[DiscoveredEndpoint] = []
    endpoint_keys: set[tuple[str, str, tuple[str, ...]]] = set()
    start_status = 0

    while to_visit and len(seen) < cfg.max_pages:
        url = to_visit.pop(0)
        if url in seen:
            continue
        if not _same_host(url, start_url):
            continue
        # The start page is the operator's choice, so only a logout is skipped there.
        if any(s in _without_host(url) for s in (SESSION_END_PATTERNS if url == start_url else cfg.skip_url_substrings)):
            if url == start_url and failures is not None:
                failures[url] = "opening it would end the session"
            continue
        seen.add(url)
        try:
            resp = await _fetch(client, "GET", url)
        except Exception as e:
            logger.debug(f"crawl GET {url} failed: {e}")
            if failures is not None:
                # This one quotes the header it refuses, and that can be the token.
                failures[url] = f"{type(e).__name__}: {'the login gave a header that HTTP does not allow' if isinstance(e, httpx.LocalProtocolError) else e}"
            continue
        if url == start_url:
            start_status = resp.status_code
            start = urlparse(url)
            params = {k: v[0] for k, v in parse_qs(start.query, keep_blank_values=True).items()}
            if params and start_status < 400 and not _changes_state(url, params):
                # Often no page links to the address the operator gave.
                endpoints.append(DiscoveredEndpoint(method="GET", url=urlunparse(start._replace(query="", fragment="")), params=params, source=url))
                endpoint_keys.add(("GET", endpoints[0].url, tuple(sorted(params))))
        hop = getattr(resp, "next_request", None)
        if hop is not None and failures is not None:
            where = f"{hop.url.scheme}://{hop.url.netloc.decode()}"
            failures[url] = (
                "too many redirects" if _same_host(str(hop.url), url)
                else f"it redirects to {where}, another host; scan that one directly if it is authorized"
            )
        ct = resp.headers.get("content-type", "")
        if "html" not in ct and "xml" not in ct:
            continue
        links, found = _extract_endpoints(str(resp.url), resp.text)
        for ep in found:
            key = (ep.method, ep.url, tuple(sorted(ep.params.keys())))
            if key in endpoint_keys:
                continue
            endpoint_keys.add(key)
            endpoints.append(ep)
        for link in links:
            if link not in seen and _same_host(link, start_url):
                to_visit.append(link)
    if failures is not None and not endpoints and start_status >= 400 and not adaptive_pacing.halted(shared_pacing_state()):
        failures.setdefault(start_url, f"it answered HTTP {start_status} and leads to nothing to test; the login may be refused or expired")
    logger.info(f"crawl visited {len(seen)} pages, found {len(endpoints)} parameterized endpoints")
    return endpoints


async def _send_probe(
    client: httpx.AsyncClient,
    ep: DiscoveredEndpoint,
    param: str,
    payload: str,
) -> httpx.Response | None:
    mutated = dict(ep.params)
    mutated[param] = payload
    try:
        return await _fetch(client, ep.method, ep.url, mutated)
    except Exception as e:
        logger.debug(f"probe {ep.method} {ep.url} param={param} failed: {e}")
        return None


def _finding(
    *,
    title: str,
    description: str,
    severity: str,
    category: str,
    target: str,
    evidence: str,
    poc: str = "",
) -> dict[str, Any]:
    return {
        "title": title,
        "description": description,
        "severity": severity,
        "category": category,
        "tool_source": "authenticated_scan",
        "target": target,
        "evidence": evidence[:2000],
        "poc": poc[:1000],
    }


async def _probe_sqli(
    client: httpx.AsyncClient, ep: DiscoveredEndpoint, baseline: httpx.Response
) -> list[dict[str, Any]]:
    """Detect SQLi by (a) SQL error markers, or (b) boolean-based differential.

    Boolean-based: if a TRUE payload (``' OR '1'='1``) makes the response
    measurably different from a FALSE payload (``' AND '1'='2``), and the
    FALSE response is within tolerance of the baseline, that's classic
    condition-controlled behaviour — i.e. the param reaches a SQL context.
    """
    findings: list[dict[str, Any]] = []
    baseline_len = len(baseline.text)
    baseline_text = baseline.text.lower()
    for param in ep.params:
        # A page can name a marker itself (docs that mention sqlite3). If the
        # untouched request already shows one, a plain value tells that apart
        # from a query that breaks on the form's empty default.
        static = {m for m in SQLI_ERROR_MARKERS if m in baseline_text}
        if static:
            plain = await _send_probe(client, ep, param, "1")
            if plain is not None:
                static = {m for m in static if m in plain.text.lower()}
        err_payload, err_trigger = None, None
        for payload in SQLI_TRUE_PAYLOADS:
            resp = await _send_probe(client, ep, param, payload)
            if resp is None:
                continue
            err_hit = next(
                (m for m in SQLI_ERROR_MARKERS if m not in static and m in resp.text.lower()), None
            )
            if err_hit:
                err_payload, err_trigger = payload, f"SQL error: {err_hit!r}"
                break

        if err_payload is None:
            diff_payload, diff_trigger = None, None
            for true_payload, false_payload in zip(SQLI_TRUE_PAYLOADS, SQLI_FALSE_PAYLOADS, strict=False):
                # A hit is asked again: where the length changes by itself, one pair can differ by chance.
                first_len = 0
                for repeated in (False, True):
                    true_resp = await _send_probe(client, ep, param, true_payload)
                    false_resp = await _send_probe(client, ep, param, false_payload)
                    if true_resp is None or false_resp is None:
                        break
                    if true_resp.status_code != 200 or false_resp.status_code != 200:
                        break
                    true_len, false_len = len(true_resp.text), len(false_resp.text)
                    tf_delta = abs(true_len - false_len)
                    fb_delta = abs(false_len - baseline_len)
                    if not (
                        tf_delta > 200
                        and true_len > false_len
                        and fb_delta < max(100, int(0.05 * baseline_len))
                    ):
                        break
                    if repeated and abs(true_len - first_len) < max(100, int(0.05 * first_len)):
                        diff_payload = true_payload
                        diff_trigger = (
                            f"boolean-based differential: TRUE={true_len}B, "
                            f"FALSE={false_len}B, baseline={baseline_len}B"
                        )
                    first_len = true_len
                if diff_payload is not None:
                    break
            if diff_payload is None:
                continue
            err_payload, err_trigger = diff_payload, diff_trigger

        poc = f"{ep.method} {ep.url} param={param} payload={err_payload!r}"
        findings.append(
            _finding(
                title=f"SQL injection in parameter '{param}'",
                description=(
                    f"Parameter '{param}' on {ep.url} is vulnerable to SQL injection. "
                    f"Trigger: {err_trigger}."
                ),
                severity="critical",
                category="injection",
                target=ep.url,
                evidence=f"{err_trigger}\n\n(first 2KB of vulnerable response below)\n",
                poc=poc,
            )
        )
        break
    return findings


async def _probe_xss(
    client: httpx.AsyncClient, ep: DiscoveredEndpoint
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for param in ep.params:
        for payload in XSS_PAYLOADS:
            resp = await _send_probe(client, ep, param, payload)
            if resp is None:
                continue
            # The whole payload: an escaped reflection still contains its bare name.
            # An echo in JSON or plain text is no hit, since a browser runs nothing there.
            kind = (getattr(resp, "headers", None) or {}).get("content-type", "").lower()
            if payload in resp.text and (not kind or "html" in kind or "xml" in kind):
                poc = f"{ep.method} {ep.url} param={param} payload={payload!r}"
                findings.append(
                    _finding(
                        title=f"Reflected XSS in parameter '{param}'",
                        description=(
                            f"Parameter '{param}' on {ep.url} reflects unescaped user input. "
                            f"Payload appeared verbatim in the response body."
                        ),
                        severity="high",
                        category="injection",
                        target=ep.url,
                        evidence=resp.text,
                        poc=poc,
                    )
                )
                break
        else:
            continue
        break
    return findings


async def _probe_cmdi(
    client: httpx.AsyncClient, ep: DiscoveredEndpoint
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for param in ep.params:
        for payload in CMDI_PAYLOADS:
            resp = await _send_probe(client, ep, param, payload)
            if resp is None:
                continue
            matched = next(
                (m.search(resp.text).group(0) for m in CMDI_MARKERS if m.search(resp.text)),
                None,
            )
            if matched:
                poc = f"{ep.method} {ep.url} param={param} payload={payload!r}"
                findings.append(
                    _finding(
                        title=f"Command injection in parameter '{param}'",
                        description=(
                            f"Parameter '{param}' on {ep.url} executes shell commands. "
                            f"`id` output leaked into the response: {matched}"
                        ),
                        severity="critical",
                        category="injection",
                        target=ep.url,
                        evidence=resp.text,
                        poc=poc,
                    )
                )
                break
        else:
            continue
        break
    return findings


def _endpoints_in_scope(endpoints: list, scope: Any) -> list:
    """Drop endpoints the operator's confirmed scope rejects, before any probe
    traffic is sent (exclusions win, fail-closed). No scope -> pass through."""
    if scope is None:
        return endpoints
    return [ep for ep in endpoints if scope.check(ep.url)[0]]


async def run_authenticated_scan(
    target: str,
    authenticator: WebAuthenticator | None = None,
    session: AuthSession | None = None,
    max_pages: int = 40,
    timeout_seconds: float = 10.0,
    scope: Any = None,
) -> dict[str, Any]:
    """Authenticate (if needed), crawl, probe, return findings.

    Either ``authenticator`` or ``session`` must be provided. ``authenticator``
    runs a fresh login; ``session`` reuses an existing one (tests, resume).

    ``scope``, when provided, is a ScopeEnforcer: every crawled endpoint is
    checked against it and out-of-scope URLs are dropped before any probe
    traffic is sent, so an operator's confirmed allow/deny lists actually gate
    the scan (not merely get persisted). Requests, redirects included, stay on
    the target's host; this additionally honors explicit exclusions.

    Every request, the login's included, waits for the shared rate limiter. If
    the target has the scan stopped (a very long Retry-After, or it stays
    degraded), the findings so far come back with the reason in ``halted``.

    Raises ScanTargetError when the target is out of scope or its start page
    cannot be read, because "no findings" would then be untrue.
    """
    cfg = ScanConfig(target=target, max_pages=max_pages, timeout_seconds=timeout_seconds)

    if scope is not None:
        allowed, why = scope.check(target)
        if not allowed:
            raise ScanTargetError(f"{target} is outside the engagement's scope: {why}")

    lift_old_halt()
    if session is None:
        if authenticator is None:
            raise AuthError("run_authenticated_scan requires authenticator or session")
        if scope is not None:
            authenticator.scope = scope
        session = await authenticator.login()

    headers = {"User-Agent": cfg.user_agent}
    if session.bearer_token:
        headers["Authorization"] = f"Bearer {session.bearer_token}"
    headers.update(session.headers)

    async def drop_replaced_cookie(resp: httpx.Response) -> None:
        # The login's cookies carry no host here, so a renewed session id went out beside the old one, which most sites read first.
        for cookie in resp.cookies.jar:
            if (urlparse(target).path or "/").startswith(cookie.path):
                with contextlib.suppress(KeyError):
                    client.cookies.jar.clear("", "/", cookie.name)

    async with httpx.AsyncClient(
        timeout=cfg.timeout_seconds,
        follow_redirects=False,  # _fetch follows them, on this host only
        headers=headers,
        cookies=dict(session.cookies),
        event_hooks={"response": [drop_replaced_cookie]},
    ) as client:
        await pace_client(client)

        failures: dict[str, str] = {}
        endpoints = _endpoints_in_scope(await _crawl(client, target, cfg, failures), scope)
        if target in failures:
            raise ScanTargetError(f"could not read {target}: {failures[target]}")
        findings: list[dict[str, Any]] = []
        for ep in endpoints:
            try:
                baseline = await _fetch(client, ep.method, ep.url, ep.params)
            except Exception:
                continue
            findings.extend(await _probe_sqli(client, ep, baseline))
            findings.extend(await _probe_xss(client, ep))
            findings.extend(await _probe_cmdi(client, ep))

    return {
        "target": target,
        "endpoints_tested": len(endpoints),
        "findings_count": len(findings),
        "findings": findings,
        "halted": adaptive_pacing.halted(shared_pacing_state()) or "",
    }
