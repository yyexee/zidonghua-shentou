"""Authenticated/stateful web scanning primitives.

Holds a live authenticated session (cookies, bearer, custom headers) and
knows how to perform a login flow to obtain one. The resulting session is
convertible to the existing ``AuthCredentials`` so every tool wrapper that
already respects auth flags picks up authenticated scans for free.

Supported flow types:

- ``form_post``: standard HTML login form. POSTs a username/password pair
  to the login URL and captures any Set-Cookie headers.
- ``bearer_static``: static API token in Authorization header. No network
  call; the token is just injected.

OAuth2 ROPC and Playwright-driven SPA logins are intentionally out of
scope here; they're planned as optional follow-ups and shouldn't pull a
heavy dependency (playwright) into the base install.
"""

from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

import httpx

from engine import adaptive_pacing
from engine.auth_handler import AuthCredentials
from engine.exec_context import current_scan_safety, get_exec_context
from engine.http_client import build_extras, shared_pacing_state
from engine.scope import ScopeEnforcer, build_enforcer, get_current_scope


def _extract_path(obj: Any, dotted_path: str) -> Any:
    """Walk a dotted path into a nested dict/list. Returns None on miss."""
    cur: Any = obj
    for key in dotted_path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list):
            try:
                cur = cur[int(key)]
            except (ValueError, IndexError):
                return None
        else:
            return None
        if cur is None:
            return None
    return cur


@dataclass
class AuthSession:
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    bearer_token: str = ""
    created_at: float = 0.0
    expires_at: float | None = None  # absolute epoch seconds; None = no expiry known
    flow: str = ""
    last_login_url: str = ""
    # Raw Set-Cookie header from the login response. httpx normalises
    # cookies into resp.cookies (name -> value) and loses the attribute
    # flags (HttpOnly, Secure, SameSite, Path, Domain). web.response_headers
    # needs the original header to flag insecure-cookie misconfig.
    set_cookie_raw: str = ""

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and time.time() >= self.expires_at

    @property
    def age_seconds(self) -> float:
        return max(0.0, time.time() - self.created_at) if self.created_at else 0.0

    def cookie_string(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def to_credentials(self) -> AuthCredentials:
        auth_type = ""
        if self.bearer_token:
            auth_type = "bearer"
        elif self.cookies:
            auth_type = "cookie"
        elif self.headers:
            auth_type = "header"
        return AuthCredentials(
            auth_type=auth_type,
            cookies=self.cookie_string(),
            bearer_token=self.bearer_token,
            headers=dict(self.headers),
            set_cookie_raw=self.set_cookie_raw,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cookies": dict(self.cookies),
            "headers": dict(self.headers),
            "bearer_token": self.bearer_token,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "flow": self.flow,
            "last_login_url": self.last_login_url,
            "set_cookie_raw": self.set_cookie_raw,
        }


class AuthError(Exception):
    pass


class _FieldParser(HTMLParser):
    """The attributes of a page's inputs and buttons, and which form each is in."""

    def __init__(self) -> None:
        super().__init__()
        self.fields: list[dict[str, str]] = []
        self._forms = 0
        self._form = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "form":
            self._forms += 1
            self._form = str(self._forms)
        elif tag in ("input", "button"):
            found = {k: v or "" for k, v in attrs}
            default = "text" if tag == "input" else "submit"
            self.fields.append({**found, "type": (found.get("type") or default).lower(), "in form": self._form})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = ""


def _form_fields(html: str) -> list[dict[str, str]]:
    parser = _FieldParser()
    with contextlib.suppress(AssertionError):  # how HTMLParser gives up on a broken declaration
        parser.feed(html)
    return parser.fields


def bare_token(token: str) -> str:
    """A token without the "Bearer " it was pasted or answered with: whoever sends it adds that word."""
    token = token.strip()  # a line break from the file it came from is refused by httpx, which quotes the token
    scheme, _, rest = token.partition(" ")
    return rest.strip() if scheme.lower() == "bearer" and rest.strip() else token


def _refuse_excluded_login(login_url: str, scope: ScopeEnforcer | None) -> None:
    """Raise AuthError when the scope rules out the host that would get the password.

    A host that is only missing from the scope is fine: the operator named it
    as the login, and single sign-on often lives on another one.
    """
    if scope is None or not login_url:
        return
    allowed, why = build_enforcer(login_url, excluded=scope.summary()["excluded"]).check(login_url, "login")
    if not allowed:
        raise AuthError(f"login not sent: {why}")


def lift_old_halt() -> None:
    """Forget the last scan's halt when no engagement context is open to do it.

    `ptai chain` and an MCP server run many scans in one process."""
    if current_scan_safety.get() is None:
        adaptive_pacing.reset(shared_pacing_state())


async def _scan_extras() -> dict[str, Any]:
    """The running scan's rate and safety flags, as `http_client` sessions inherit them.

    `ptai start --login-*` and `ptai chain` publish none. Their saved engagement
    then says, or the default engagement's settings, so there is always a rate.
    """
    from engine.orchestrator import scan_wide_settings

    if current_scan_safety.get() is not None:
        return build_extras()
    eng_id, db = get_exec_context()
    row = await db.get_engagement(eng_id) if eng_id and db is not None else None
    rps, flags = scan_wide_settings(row or {"intensity": "normal", "respect_rate_limits": True})
    return build_extras({**flags, "max_rps": rps})


async def pace_client(client: httpx.AsyncClient) -> None:
    """Hold every request of `client` to the limiter the probes' own sessions share.

    The probe primitives are aiohttp, so this takes their pacing step only. httpx
    passes every request it makes through `send`. A 429 is waited out and sent
    again; once the scan is halted nothing more leaves the machine.
    """
    from engine.probes._safety import maybe_backoff_429
    from engine.probes.primitives import _observe_failure, _pace_request

    extras = await _scan_extras()
    send = client.send

    async def paced_send(request: httpx.Request, **kwargs: Any) -> httpx.Response:
        url = str(request.url)
        attempt = 0
        while True:
            try:
                started = await _pace_request(extras, url)
            except adaptive_pacing.ScanHalted as exc:
                raise httpx.RequestError(str(exc), request=request) from exc
            try:
                resp = await send(request, **kwargs)
            except httpx.TransportError as exc:
                _observe_failure(extras, url, exc)
                raise
            if not await maybe_backoff_429(
                resp.status_code, dict(resp.headers), ctx_extras=extras, attempt=attempt, url=url,
                elapsed=time.monotonic() - started,
            ):
                return resp
            attempt += 1

    client.send = paced_send  # type: ignore[method-assign]


class WebAuthenticator:
    """Performs a login flow and returns an ``AuthSession``.

    The success check is deliberately customizable: a ``success_marker``
    substring must appear in the response body, or ``success_status`` must
    match the response code (default 200 or 302). This lets teams wire up
    any login form without code changes.
    """

    def __init__(
        self,
        *,
        flow: str,
        login_url: str = "",
        username: str = "",
        password: str = "",
        username_field: str = "username",
        password_field: str = "password",
        extra_form_fields: dict[str, str] | None = None,
        success_marker: str = "",
        success_status: int | None = None,
        bearer_token: str = "",
        body_shape: str = "json",  # "json" or "form"; used by `bearer` flow
        token_path: str = "token",  # dotted path into JSON response, e.g. "authentication.token"
        default_ttl_seconds: int = 3600,
        timeout_seconds: float = 15.0,
        capture_hidden_fields: bool = True,
    ) -> None:
        self.flow = flow
        self.login_url = login_url
        self.username = username
        self.password = password
        self.username_field = username_field
        self.password_field = password_field
        self.extra_form_fields = dict(extra_form_fields or {})
        self.success_marker = success_marker
        self.success_status = success_status
        self.bearer_token = bearer_token
        self.body_shape = body_shape
        self.token_path = token_path
        self.default_ttl_seconds = default_ttl_seconds
        self.timeout_seconds = timeout_seconds
        self.capture_hidden_fields = capture_hidden_fields
        self.scope: ScopeEnforcer | None = None  # else the running engagement's

    async def login(self, client: httpx.AsyncClient | None = None) -> AuthSession:
        lift_old_halt()
        if self.flow == "bearer_static":
            return self._login_bearer_static()
        _refuse_excluded_login(self.login_url, self.scope or get_current_scope())
        if self.flow == "form_post":
            return await self._login_form_post(client)
        if self.flow == "bearer":
            return await self._login_bearer(client)
        raise AuthError(f"unsupported auth flow: {self.flow}")

    def _login_bearer_static(self) -> AuthSession:
        if not self.bearer_token:
            raise AuthError("bearer_static flow requires a bearer_token")
        now = time.time()
        return AuthSession(
            bearer_token=bare_token(self.bearer_token),
            created_at=now,
            expires_at=now + self.default_ttl_seconds if self.default_ttl_seconds > 0 else None,
            flow="bearer_static",
        )

    async def _login_bearer(self, client: httpx.AsyncClient | None) -> AuthSession:
        """POST credentials, extract token from JSON response, return AuthSession."""
        if not self.login_url:
            raise AuthError("bearer flow requires login_url")
        if not self.username or not self.password:
            raise AuthError("bearer flow requires username and password")
        if not self.token_path:
            raise AuthError("bearer flow requires token_path")

        payload = {
            self.username_field: self.username,
            self.password_field: self.password,
            **self.extra_form_fields,
        }

        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False)
            await pace_client(client)

        try:
            if self.body_shape == "json":
                resp = await client.post(self.login_url, json=payload)
            elif self.body_shape == "form":
                resp = await client.post(self.login_url, data=payload)
            else:
                raise AuthError(f"unsupported body_shape: {self.body_shape}")
            await self._assert_success(resp, client)
            try:
                body = resp.json()
            except ValueError as e:
                raise AuthError(f"bearer login response is not JSON: {e}") from e
            token = _extract_path(body, self.token_path)
            if not token or not isinstance(token, str):
                raise AuthError(
                    f"bearer login response missing token at path '{self.token_path}'"
                )
        finally:
            if owns_client:
                await client.aclose()

        now = time.time()
        return AuthSession(
            bearer_token=bare_token(token),
            created_at=now,
            expires_at=now + self.default_ttl_seconds if self.default_ttl_seconds > 0 else None,
            flow="bearer",
            last_login_url=self.login_url,
        )

    async def _login_form_post(self, client: httpx.AsyncClient | None) -> AuthSession:
        if not self.login_url:
            raise AuthError("form_post flow requires login_url")
        if not self.username or not self.password:
            raise AuthError("form_post flow requires username and password")

        data = {
            self.username_field: self.username,
            self.password_field: self.password,
            **self.extra_form_fields,
        }

        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False)
            await pace_client(client)

        try:
            if self.capture_hidden_fields:
                hidden = await self._fetch_hidden_fields(client)
                for k, v in hidden.items():
                    data.setdefault(k, v)
            resp = await client.post(self.login_url, data=data)
            await self._assert_success(resp, client)
            # The session can be set by the GET that fetched the form, and the
            # POST answer can add to it, so keep both.
            cookies = {c.name: c.value or "" for jar in (client.cookies.jar, resp.cookies.jar) for c in jar}
            # httpx exposes raw Set-Cookie via headers.get_list, comma-joined.
            # web.response_headers parses the cookie-flag attributes back out.
            raw_set_cookie = ", ".join(resp.headers.get_list("Set-Cookie"))
            if not self.success_marker and self.success_status is None and await self._asks_again(resp, client):
                raise AuthError(
                    "the login form came back, so the login was refused; check the credentials, "
                    "or set success_marker if this page also shows the form after a login"
                )
        finally:
            if owns_client:
                await client.aclose()

        if not cookies:
            raise AuthError(
                "login returned no cookies; check credentials or success_marker/success_status"
            )

        now = time.time()
        return AuthSession(
            cookies=cookies,
            created_at=now,
            expires_at=now + self.default_ttl_seconds if self.default_ttl_seconds > 0 else None,
            flow="form_post",
            last_login_url=self.login_url,
            set_cookie_raw=raw_set_cookie,
        )

    async def _fetch_hidden_fields(self, client: httpx.AsyncClient) -> dict[str, str]:
        """GET the login URL and return inputs the form needs beyond user/pass.

        Captures both hidden inputs (CSRF tokens like DVWA's ``user_token`` or
        Rails ``authenticity_token``) and the submit button (DVWA's ``Login=Login``).
        PHP forms frequently require the submit button's name to be posted so
        their handler fires. The username/password fields are skipped so the
        authenticator's caller-provided credentials always win.

        Other forms on the page are left out, and only the first named button is
        sent, as in a browser: a search box has its own token, and a second
        button can ask for a password reset instead of a login.
        """
        try:
            resp = await client.get(self.login_url)
        except Exception:
            return {}
        fields = _form_fields(resp.text)
        login_form = self._login_form(fields)
        skip = {"", self.username_field, self.password_field}
        fields = [f for f in fields if (not login_form or f["in form"] in (login_form, "")) and f.get("name", "") not in skip]
        buttons = sorted((f for f in fields if f["type"] == "submit"), key=lambda f: f["in form"] != login_form)
        return {f["name"]: f.get("value", "") for f in [*(f for f in fields if f["type"] == "hidden"), *buttons[:1]]}

    def _login_form(self, fields: list[dict[str, str]]) -> str:
        """The form with the password, "" if it is in none. Of several, the one with both of our fields and no second password to confirm."""
        def fit(form: str) -> tuple[int, int]:
            own = [f for f in fields if f["in form"] == form]
            return len({self.username_field, self.password_field} & {f.get("name", "") for f in own}), -sum(f["type"] == "password" for f in own)

        forms = dict.fromkeys(f["in form"] for f in fields if f["type"] == "password" or f.get("name") == self.password_field)
        return max(forms, key=fit, default="")

    async def _asks_again(self, resp: httpx.Response, client: httpx.AsyncClient) -> bool:
        """Whether the answer is the login form again: many sites refuse a password with a 200 or a redirect."""
        html = resp.text
        if resp.has_redirect_location:
            login = httpx.URL(self.login_url)
            back = login.join(resp.headers["Location"])
            if (back.host, back.path) != (login.host, login.path):
                return False
            html = await self._follow_login_redirect(resp, client)
        return any(f["type"] == "password" and f.get("name") == self.password_field for f in _form_fields(html))

    async def _follow_login_redirect(
        self, resp: httpx.Response, client: httpx.AsyncClient
    ) -> str:
        """GET the login redirect's target and return its body.

        The client runs with follow_redirects=False on purpose: the login POST
        has to be observed directly to read Set-Cookie off it. That leaves a
        success_marker unsatisfiable on the common POST-then-302 shape, because
        a 302 has an empty body and the marker names something on the landing
        page.

        Same host only. strict_scope cannot reach here (this is httpx inside
        the authenticator, not the probe chokepoint), so an open redirect on a
        login endpoint would otherwise send this fetch to someone else's host
        carrying the session cookie just issued.
        """
        location = resp.headers.get("Location") or ""
        if not location:
            return resp.text

        target = httpx.URL(self.login_url).join(location)
        login_host = httpx.URL(self.login_url).host
        if target.host != login_host:
            raise AuthError(
                f"login redirected off-host to {target.host!r} (login host "
                f"{login_host!r}); refusing to follow"
            )

        try:
            landing = await client.get(target)
        except httpx.HTTPError as exc:
            raise AuthError(f"login redirect to {target} failed: {exc}") from exc
        return landing.text

    async def _assert_success(
        self, resp: httpx.Response, client: httpx.AsyncClient | None = None
    ) -> None:
        """Check whatever the operator declared, and check all of it.

        Both constraints are honoured when both are set. The marker branch used
        to return before the status branch was reached, so `success_status=302`
        could not rescue a marker that a 302's empty body could never contain.
        """
        if self.success_status is not None and resp.status_code != self.success_status:
            raise AuthError(
                f"login returned status {resp.status_code}, expected {self.success_status}"
            )

        if self.success_marker:
            body = resp.text
            if (
                self.success_marker not in body
                and 300 <= resp.status_code < 400
                and client is not None
            ):
                body = await self._follow_login_redirect(resp, client)
            if self.success_marker not in body:
                raise AuthError(
                    f"login success_marker '{self.success_marker}' not in response "
                    f"(status {resp.status_code})"
                )
            return

        if self.success_status is not None:
            return
        # Default: accept 2xx and 3xx.
        if resp.status_code >= 400:
            raise AuthError(f"login returned error status {resp.status_code}")
