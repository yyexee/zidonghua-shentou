"""MCP tools for the iterative LLM-driven path: ``list_probes``,
``run_probe``, ``http_request``.

These three tools turn ptai into an action surface an outer LLM
(Claude Code, Cursor) can drive probe-by-probe, rather than the
fire-and-forget ``start_engagement`` / ``test_web_app`` paths. The
MCP client picks probes, optionally seeds candidate_endpoints from
its own reasoning, and reads findings back between turns.

``http_request`` is the escape hatch for novel chains no canned probe
covers (stored SSTI, PATCH mass-assign, race orchestration). It runs
under a HARD scope guard: the URL host:port must equal the engagement
target's host:port, or the call returns ``out_of_scope`` and never
fires. DELETE / PURGE / TRACE require ``allow_destructive=True``.

Extracted from ``mcp_server.server`` in 0.13.0 cleanup pass
(2026-05-12) so the entrypoint module stays under 1500 lines. Imported
at the bottom of ``server.py`` to trigger the @mcp.tool() decorator
registrations against the shared FastMCP instance.
"""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from typing import Any

import aiohttp

from engine import adaptive_pacing
from engine.http_client import attach_extras, client_session, shared_pacing_state
from engine.orchestrator import engagement_context
from engine.probe_budget import spending
from engine.probes.web._shared import admit_site_cookies
from mcp_server.auth import (
    credentials_to_captured_auth,
    resolve_auth_profile_to_dict,
    resolve_auth_to_credentials,
)

# Late import from server.py: by the time this module runs, server.py has
# already defined `mcp`, `get_findings_db`, `logger`, and
# `_validate_target_arg`. The bottom-of-server.py import of this module
# is what triggers our @mcp.tool() registrations.
from mcp_server.server import (  # noqa: E402  - intentional late binding
    _default_engagement,
    _engagement_refusal,
    _login_refusal,
    _outside_scope,
    _scan_context,
    _validate_target_arg,
    get_findings_db,
    logger,
    mcp,
)

_DESTRUCTIVE_METHODS = {"DELETE", "PURGE", "TRACE"}
_MAX_BODY_BYTES = 64 * 1024
_MAX_RESPONSE_BYTES = 4 * 1024
_MAX_PAUSE_S = 45


async def _stamp_oracle_verdicts(
    engagement_id: str,
    findings: list[dict[str, Any]],
    intensity: str = "normal",
) -> None:
    """Run probe-emitted recipes so Path 1 ``run_probe`` can earn VERIFIED.

    Same law as the orchestrator verify phase: a miss stays candidate,
    never refuted. Findings without a recipe are left alone.
    """
    if not findings:
        return
    from engine.verifier import stamp_oracle_verdicts

    db = get_findings_db()
    await stamp_oracle_verdicts(db, findings, intensity)


def _host_port_key(url: str) -> tuple[str, int] | None:
    """Return (host, port) normalized for scope comparison, or None on parse failure."""
    from urllib.parse import urlparse

    try:
        u = urlparse(url)
    except Exception:  # noqa: BLE001
        return None
    host = (u.hostname or "").lower()
    if not host:
        return None
    try:
        port = u.port
    except ValueError:
        return None
    if port is None:
        port = 443 if u.scheme == "https" else 80
    return host, port


def _same_origin(url: str, home: str) -> bool:
    """Whether ``url`` is on ``home``'s host and port. Anything unclear is a no.

    ``home`` can be a bare host, which start_engagement accepts; without a
    port of its own that stands for 80 and 443.
    """
    if url == home:
        return True
    key = _host_port_key(url)
    if key is None:
        return False
    if "://" in home:
        return key == _host_port_key(home)
    return key in (_host_port_key(f"http://{home}"), _host_port_key(f"https://{home}"))


def _as_written(url: str) -> Any:
    """The address as the caller wrote it.

    aiohttp resolves "/../" and "/%2e%2e/" in a plain string, so the payload of
    a path traversal never left. Only what a request line cannot hold is encoded.
    """
    from urllib.parse import quote

    from yarl import URL

    return URL(quote(url, safe="%:/?#[]@!$&'()*+,;=~"), encoded=True) if url.isascii() else url


def _merge_headers(*layers: dict[str, str]) -> dict[str, str]:
    """Join headers so a later layer replaces an earlier one whatever the letter case."""
    merged: dict[str, tuple[str, str]] = {}
    for layer in layers:
        for name, value in layer.items():
            merged[name.lower()] = (name, value)
    return dict(merged.values())


@mcp.tool()
async def list_probes(
    bug_class: str = "",
    requires_auth_only: bool = False,
) -> list[dict[str, Any]]:
    """List every registered web probe with its metadata.

    Use this to discover what bug classes ptai can test for. The LLM
    driving an engagement picks probes by name and calls ``run_probe``.

    Filters:
    - bug_class: only return probes for this bug class (e.g. ``sqli``,
      ``idor``, ``ssti``, ``race_condition``).
    - requires_auth_only: only return probes that need a logged-in
      session (pass ``auth_profile`` to ``run_probe``).
    """
    # Importing engine.probes.web / engine.probes.ad triggers @probe registrations.
    import engine.probes.ad  # noqa: F401
    import engine.probes.web  # noqa: F401
    from engine.probes import registry

    specs = registry.all()
    if bug_class:
        specs = [s for s in specs if s.bug_class == bug_class]
    if requires_auth_only:
        specs = [s for s in specs if s.requires_auth]
    return [
        {
            "name": s.name,
            "bug_class": s.bug_class,
            "severity_max": s.severity_max,
            "requires_auth": s.requires_auth,
            "runtime_budget_s": s.runtime_budget_s,
            "owasp": s.owasp,
            "tags": list(s.tags),
        }
        for s in sorted(specs, key=lambda s: s.name)
    ]


@mcp.tool()
async def run_probe(
    probe_name: str,
    target: str,
    engagement_id: str = "",
    auth_profile: str = "",
    candidate_endpoints: list[str] | None = None,
    js_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Run a single registered probe against ``target``. AUTHORIZED TARGETS ONLY.

    Returns the probe's findings immediately (no background task). Each
    finding is persisted to the findings DB if ``engagement_id`` is set.

    Iterative LLM workflow:
      1. ``start_engagement(target, auth_profile=...)`` once for the
         engagement record + auth session.
      2. ``list_probes()`` to discover the action surface.
      3. ``run_probe(name, target, engagement_id=..., auth_profile=...)``
         per probe. The LLM can interleave findings analysis between
         calls and pick the next probe based on what fired.
      4. ``get_findings(engagement_id)`` for the cumulative scorecard.
      5. ``close_engagement(engagement_id)`` when done.

    Arguments:
    - candidate_endpoints: paths the probe should test in addition to
      its defaults. Lets the LLM seed discovered endpoints into probes
      that consume them (sqli_fuzz, mass_assignment, idor_sequential).
    - js_urls: JS bundle URLs for probes that mine them for endpoints.

    Returns:
        {"probe", "target", "findings_count", "findings": [...],
         "engagement_id": ..., "error"?: ..., "skipped"?: [...], "halted"?: ...}
        ``skipped`` lists js_urls and endpoints that are outside the scope.
        ``halted`` says why the probe was stopped before it was finished.
    """
    err = _validate_target_arg(target)
    if err:
        return {"error": err}
    # Probes fetch js_urls, and any candidate endpoint given as a full URL, as given.
    sends_to = [target, *(js_urls or []), *(c for c in candidate_endpoints or [] if "://" in c)]
    # What a probe makes of each: it appends anything else to the target as is,
    # so "@other.test/x" or a path without its slash names another host.
    from engine.probes.primitives import split_target, with_scheme

    base, page = split_target(target if "://" in target else f"https://{target}")
    built = [target, *(js_urls or [])]
    built += [c if c.startswith(("http://", "https://")) else base + c for c in candidate_endpoints or []]
    if refusal := await _engagement_refusal([*sends_to, *built[1:]], engagement_id, "run_probe"):
        return refusal

    import engine.probes.ad  # noqa: F401 - register decorators
    import engine.probes.web  # noqa: F401 - register decorators
    from engine.probes import ProbeContext, registry

    spec = registry.get(probe_name)
    if spec is None:
        return {"error": f"unknown probe {probe_name!r}; call list_probes() to enumerate"}

    eng: dict[str, Any] | None = None
    if engagement_id:
        # Its safety flags govern the probe and its row owns the findings, so
        # an engagement that cannot be read is not a reason to run without it.
        eng = await get_findings_db().get_engagement(engagement_id)
        if eng is None:
            return {"error": f"unknown engagement_id {engagement_id!r}", "probe": probe_name}

    # Safe-mode opt-in: when the engagement was started with intensity="safe",
    # destructive probes are blocked at the MCP entry point. Caller can raise
    # intensity (set_intensity) or pick a non-destructive probe.
    if eng:
        from engine.probes._safety import engagement_excluded_tags, probe_blocked

        blocked_by = probe_blocked(spec.tags, {"exclude_probe_tags": engagement_excluded_tags(eng)})
        if blocked_by:
            return {
                "error": f"probe blocked: this engagement refuses '{blocked_by}' probes (bug bounty mode)",
                "probe": probe_name,
                "engagement_id": engagement_id,
            }
        if "destructive-low" in spec.tags and (eng.get("intensity") or "").lower() == "safe":
            return {
                "error": "probe blocked by intensity=safe",
                "probe": probe_name,
                "engagement_id": engagement_id,
                "hint": (
                    "this probe is tagged destructive-low (mutates target state). "
                    "raise intensity to stealth/normal/aggressive via set_intensity, "
                    "or pick a non-destructive probe."
                ),
            }

    # Asked before the login. The probe's own requests are refused one by one, which read as a clean result.
    if why := _outside_scope(eng or _default_engagement(target), target):
        return {"error": f"not run, {target} is outside the scope: {why}", "probe": probe_name, "target": target}
    # An AD probe is given account names there, not paths.
    skipped = [] if spec.name.startswith("ad.") else [u for u in built[1:] if _outside_scope(eng or _default_engagement(target), u)]

    from mcp_server.auth_cache import get_engagement_auth

    captured_auth = None
    auth_note = ""
    # Credentials go to every URL the probe builds, so all of those must be on
    # the credentials' own host: the target a profile was named for, or the
    # engagement's target for its cached session.
    auth_home = target if auth_profile or not eng else str(eng.get("target") or "")
    foreign = [u for u in built if not _same_origin(u, auth_home)]
    if foreign and (auth_profile or get_engagement_auth(engagement_id)):
        auth_note = f"credentials not sent: {foreign[0]} is not on {auth_home}, the host they belong to"
        logger.warning("run_probe %s: %s", probe_name, auth_note)
    elif auth_profile:
        auth_dict = resolve_auth_profile_to_dict(auth_profile)
        if auth_dict is None:
            return {"error": f"auth_profile {auth_profile!r} could not be resolved"}
        if eng and (refusal := _login_refusal(auth_dict, eng.get("program") or "", auth_profile)):
            return refusal
        with engagement_context(eng) if eng else _scan_context(_default_engagement(target), target):
            creds = await resolve_auth_to_credentials(auth_dict)
        captured_auth = credentials_to_captured_auth(creds)
        if captured_auth is None:
            return {"error": f"auth_profile {auth_profile!r} login produced no usable credentials"}
    elif engagement_id:
        captured_auth = get_engagement_auth(engagement_id)

    if spec.requires_auth and captured_auth is None:
        return {
            "probe": probe_name,
            "target": target,
            "findings_count": 0,
            "findings": [],
            "error": f"probe {probe_name!r} requires authentication; " + (auth_note or "pass auth_profile="),
        }

    # Surface engagement-level opt-in safety flags so HTTP primitives
    # honor 429/Retry-After backoff and strict scope during this probe run.
    # Also wire the Phase-1 evidence collector so every HTTP call through
    # the primitives chokepoint persists request/response bytes and the
    # orchestrator can auto-attach them to emitted findings.
    session_extras: dict[str, Any] = {}
    # Shared with the CLI web agent and the registry-bridge handlers so a
    # flag can't reach one probe path and silently skip the others.
    from engine.probes._safety import apply_engagement_safety

    apply_engagement_safety(session_extras, eng or _default_engagement(target))
    if eng:
        if eng.get("strict_scope") and not session_extras.get("engagement_target"):
            session_extras["engagement_target"] = target
        import os

        from engine.evidence import EvidenceCollector

        session_extras["engagement_id"] = engagement_id
        session_extras["evidence_collector"] = EvidenceCollector(
            base_dir=os.getenv("PENTEST_EVIDENCE_DIR", "evidence"),
        )
        # Upstream proxy is honored regardless of intensity so the user
        # can route ptai through Burp / Caido for traffic inspection at
        # any time. CLI flag --upstream-proxy lands separately (task #17).
        if os.getenv("PTAI_UPSTREAM_PROXY"):
            session_extras["proxy"] = os.getenv("PTAI_UPSTREAM_PROXY")

    from engine.probes._safety import probe_timeout_s

    budget = probe_timeout_s(spec.name, max(spec.runtime_budget_s * 2 + 10, 30), session_extras)
    findings: list[dict[str, Any]] = []
    stopped = ""

    def not_run(error: str) -> dict[str, Any]:
        return {"probe": probe_name, "target": target, "findings_count": 0, "findings": [], "error": error}

    # A probe's own sessions inherit only what an engagement publishes, so run
    # it inside that context, or the default one's for a bare MCP call.
    scan_ctx = engagement_context(eng) if eng else _scan_context(_default_engagement(target), target)
    # The oracle replay stays inside too: its requests need the program's
    # header, rate and scope as much as the probe's own do.
    with scan_ctx:
        try:
            # No cookie jar: a cookie from the site would replace the operator's login.
            async with client_session(cookie_jar=aiohttp.DummyCookieJar()) as session:
                if session_extras:
                    attach_extras(session, session_extras)
                if "://" not in target and not spec.name.startswith("ad."):
                    url, answered = await with_scheme(session, target)
                    if not answered:
                        return not_run(adaptive_pacing.halted(shared_pacing_state()) or f"{target} did not answer over https or http")
                    base, page = split_target(url)
                page_path = page.split("?", 1)[0]
                endpoints = [page_path] if page_path not in ("", "/") else []
                ctx = ProbeContext(
                    session=session,
                    base=base,
                    captured_auth=captured_auth,
                    candidate_endpoints=tuple(dict.fromkeys([*endpoints, *(candidate_endpoints or [])])),
                    js_urls=tuple(js_urls or ()),
                    extras={"page": page},
                )
                try:
                    # One request budget for all of the engagement's probes. The oracles below run outside it.
                    with spending(engagement_id, int(session_extras.get("probe_budget") or 0)) as meter:
                        if meter is not None and not meter.affords(spec.name):
                            return not_run(f"not run: {meter.spent} of the engagement's {meter.limit} probe requests are spent")
                        refused = meter.refused if meter is not None else 0
                        if spec.name.startswith("web."):
                            await admit_site_cookies(session, base + page)
                        result = await asyncio.wait_for(spec.fn(ctx), timeout=budget)
                        if meter is not None and meter.refused > refused:
                            stopped = f"the probe budget of {meter.limit} requests ran out"
                except asyncio.TimeoutError:
                    return {
                        "probe": probe_name,
                        "target": target,
                        "findings_count": 0,
                        "findings": [],
                        "error": f"probe timed out after {budget}s",
                    }
                findings = list(result or [])
                # Phase 1: orchestrator-side auto-attach. Drain any HTTP
                # exchanges captured during this probe run and attach to every
                # emitted finding that didn't set its own evidence_artifacts.
                from engine.probes.primitives import _attach_pending_evidence_to_findings

                _attach_pending_evidence_to_findings(session, findings)
        except Exception as e:  # noqa: BLE001
            logger.exception("run_probe %s failed: %s", probe_name, e)
            return {
                "probe": probe_name,
                "target": target,
                "findings_count": 0,
                "findings": [],
                "error": str(e),
            }

        if eng:
            db = get_findings_db()
            intensity = str(eng.get("intensity") or "normal")
            for f in findings:
                f["engagement_id"] = engagement_id
                try:
                    f["id"] = await db.add_finding(f)
                except Exception as e:  # noqa: BLE001
                    logger.warning("run_probe persist failed: %s", e)
            try:
                await _stamp_oracle_verdicts(engagement_id, findings, intensity)
            except Exception as e:  # noqa: BLE001
                logger.warning("run_probe oracle stamp failed: %s", e)
        # The probe did not finish, so no findings does not mean clean.
        stopped = adaptive_pacing.halted(shared_pacing_state()) or stopped

    return {
        "probe": probe_name,
        "target": target,
        "engagement_id": engagement_id or None,
        "findings_count": len(findings),
        "findings": findings,
        **({"auth_note": auth_note} if auth_note else {}),
        **({"skipped": skipped} if skipped else {}),
        **({"halted": stopped} if stopped else {}),
    }


@mcp.tool()
async def http_request(
    method: str,
    url: str,
    engagement_id: str,
    headers: dict[str, str] | None = None,
    body: str = "",
    json_body: dict[str, Any] | None = None,
    auth_profile: str = "",
    allow_destructive: bool = False,
) -> dict[str, Any]:
    """Send an arbitrary HTTP request against the engagement's target.

    AUTHORIZED TARGETS ONLY. This is the raw-HTTP escape hatch for the
    outer LLM driving an engagement (Claude Code, etc) when no existing
    probe matches the attack pattern. Use it to:

    - Chain stored injection (POST a payload, then GET to verify).
    - Probe PATCH/PUT endpoints with custom JSON bodies for mass
      assignment, when the canned probe doesn't cover the route.
    - Race-condition orchestration: kick off N concurrent calls and
      verify the server's TOCTOU guard from the response set.

    Hard rules (enforced server-side):

    - ``url`` must resolve to the same (host, port) as the engagement's
      target. Off-scope URLs return ``{"error": "out_of_scope"}``.
    - ``method`` in DELETE / PURGE / TRACE requires
      ``allow_destructive=True`` (and the engagement still has to be
      authorized for destructive testing per RoE).
    - Request body capped at 64 KB.
    - Response body returned to the caller is truncated to 4 KB; full
      length is reported as ``response_bytes_total``.

    Auth: if ``auth_profile`` is set, ptai logs in once and attaches the
    resulting Cookie / Bearer header automatically. If the engagement
    was started with an auth_profile already, that session is reused.

    Returns:
        {"status", "headers", "response_body", "response_bytes_total",
         "method", "url", "elapsed_ms", "engagement_id"}
        or {"error": ..., "engagement_id": ...}
    """
    method = (method or "").upper().strip()
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"} | _DESTRUCTIVE_METHODS:
        return {"error": f"unsupported HTTP method {method!r}", "engagement_id": engagement_id}
    if method in _DESTRUCTIVE_METHODS and not allow_destructive:
        return {
            "error": (f"{method} requires allow_destructive=True; this is a hard rule. Confirm with the engagement RoE before retrying."),
            "engagement_id": engagement_id,
        }

    if refusal := await _engagement_refusal([url], engagement_id, "http_request"):
        return refusal
    if not engagement_id:
        return {"error": "engagement_id is required for scope enforcement"}

    db = get_findings_db()
    engagement = await db.get_engagement(engagement_id)
    if engagement is None:
        return {"error": f"unknown engagement_id {engagement_id!r}"}

    home = engagement["target"]
    if "://" not in home:  # a bare host stands for both of its web ports
        home = f"{url.partition('://')[0]}://{home}"
    target_key = _host_port_key(home)
    url_key = _host_port_key(url)
    if target_key is None or url_key is None:
        return {
            "error": "could not parse engagement target or request URL",
            "engagement_id": engagement_id,
        }
    if url_key != target_key:
        return {
            "error": (f"out_of_scope: request URL host:port {url_key[0]}:{url_key[1]} != engagement target host:port {target_key[0]}:{target_key[1]}"),
            "engagement_id": engagement_id,
            "url": url,
        }
    if why := _outside_scope(engagement, url):
        return {"error": f"out_of_scope: {why}", "engagement_id": engagement_id, "url": url}

    # Build request body. JSON wins if both passed (LLMs sometimes set
    # both by mistake).
    import json as _json

    out_headers: dict[str, str] = dict(headers or {})
    req_body: Any = None
    if json_body is not None:
        req_body = _json.dumps(json_body)
        out_headers = _merge_headers({"Content-Type": "application/json"}, out_headers)
    elif body:
        req_body = body
    if req_body and len(req_body.encode("utf-8")) > _MAX_BODY_BYTES:
        return {
            "error": f"request body exceeds {_MAX_BODY_BYTES} bytes",
            "engagement_id": engagement_id,
        }

    # Resolve auth: explicit auth_profile wins; otherwise fall back to
    # the engagement's cached session (populated by start_engagement).
    captured: dict[str, Any] | None = None
    if auth_profile:
        auth_dict = resolve_auth_profile_to_dict(auth_profile)
        if auth_dict is None:
            return {
                "error": f"auth_profile {auth_profile!r} could not be resolved",
                "engagement_id": engagement_id,
            }
        if refusal := _login_refusal(auth_dict, engagement.get("program") or "", auth_profile):
            return {**refusal, "engagement_id": engagement_id}
        with engagement_context(engagement):
            creds = await resolve_auth_to_credentials(auth_dict)
        captured = credentials_to_captured_auth(creds)
        if captured is None:
            return {
                "error": f"auth_profile {auth_profile!r} login produced no usable credentials",
                "engagement_id": engagement_id,
            }
    else:
        from mcp_server.auth_cache import get_engagement_auth

        captured = get_engagement_auth(engagement_id)
    if captured:
        from engine.probes.auth.runner import auth_headers as _ah

        out_headers = _merge_headers(_ah(captured), out_headers)

    import os
    import time as _time

    from engine.evidence import EvidenceCollector
    from engine.http_identity import bounty_headers
    from engine.probes._safety import maybe_backoff_429
    from engine.probes.primitives import _header_dict, _pace_request, _proxy, _record_exchange, _request_headers, collect_pending_evidence

    started = _time.monotonic()
    scan_ctx = ExitStack()
    # The engagement's rate and safety flags, as every other probe path has.
    scan_ctx.enter_context(engagement_context(engagement))
    try:
        async with client_session() as session:
            # Phase 1: attach evidence collector + engagement_id so the
            # request/response bytes get persisted alongside probe-driven
            # captures from the primitives chokepoint. Phase 2: pick up
            # any upstream-proxy override the engagement carries (or env).
            extras = session._ptai_extras  # type: ignore[attr-defined]
            extras.update({
                "engagement_id": engagement_id,
                "evidence_collector": EvidenceCollector(
                    base_dir=os.getenv("PENTEST_EVIDENCE_DIR", "evidence"),
                ),
                "proxy": os.getenv("PTAI_UPSTREAM_PROXY", ""),
            })
            # Caller headers win, except attribution: unattributed traffic on
            # a bounty program is indistinguishable from an unsolicited attack.
            out_headers = _merge_headers(_request_headers(extras), out_headers, bounty_headers())
            pause = adaptive_pacing.parked_for(shared_pacing_state(), url_key[0]) if extras.get("respect_rate_limits") else 0
            if pause > _MAX_PAUSE_S:  # longer than an MCP client waits for an answer
                return {
                    "error": f"not sent: the target asked for a pause and {pause:.0f} s of it are left",
                    "engagement_id": engagement_id,
                    "url": url,
                    "method": method,
                }
            sent = await _pace_request(extras, url)
            async with session.request(
                method,
                _as_written(url),
                data=req_body,
                headers=out_headers,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=20),
                proxy=_proxy(extras),
            ) as resp:
                raw = await resp.read()
                resp_headers = _header_dict(resp.headers)
                status = resp.status
            # The next request waits as long as this answer asks; this one is returned as it is.
            # Its time counts only for a refusal: a payload that sleeps is slow on purpose.
            await maybe_backoff_429(
                status, resp_headers, ctx_extras=extras, attempt=0, url=url,
                elapsed=_time.monotonic() - sent if status in (429, 503) else None,
            )
            body_text = raw[:_MAX_RESPONSE_BYTES].decode("utf-8", errors="replace")
            await _record_exchange(
                session,
                method=method,
                url=url,
                req_headers=out_headers,
                req_body=req_body if isinstance(req_body, str) else "",
                status=status,
                resp_headers=resp_headers,
                resp_body=body_text,
            )
            evidence_artifacts = collect_pending_evidence(session)
    except asyncio.TimeoutError:
        return {
            "error": "request timed out after 20s",
            "engagement_id": engagement_id,
            "url": url,
            "method": method,
        }
    except aiohttp.ClientError as e:
        return {
            "error": f"transport error: {e}",
            "engagement_id": engagement_id,
            "url": url,
            "method": method,
        }
    finally:
        scan_ctx.close()
    elapsed_ms = int((_time.monotonic() - started) * 1000)

    return {
        "engagement_id": engagement_id,
        "method": method,
        "url": url,
        "status": status,
        "headers": resp_headers,
        "response_body": body_text,
        "response_bytes_total": len(raw),
        "elapsed_ms": elapsed_ms,
        "evidence_artifacts": evidence_artifacts,
    }
