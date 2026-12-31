"""Fuzzed reflected-XSS probe: 26 payloads against crawler-discovered query endpoints.

Mirror of `web.sqli_fuzz` for cross-site scripting. The legacy `web.reflected_xss`
probe sends ONE payload per shape; this one sends all 26 from `XSS_PAYLOADS`
against every discovered query endpoint plus 7 always-probed canonical templates.

Detection: payload string appears in response body unencoded (no entity-encoded
fallback, no double-encoded artifact). Severity: high for any reflected hit,
critical when the payload lands in an executable context (script tag or
event-handler attribute) inferred by surrounding markers.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from bs4 import BeautifulSoup

from engine.probes import ProbeContext, registry
from engine.probes._safety import fuzz_timeout_s
from engine.probes.payloads.library import XSS_PAYLOADS, fuzz
from engine.probes.primitives import _session_extras
from engine.probes.recon.crawler import path_param_templates, run_crawler
from engine.probes.web._shared import (
    changes_state,
    content_type,
    crawled_links,
    credential_for,
    is_html,
    linked_params,
    named_page_params,
    payload_template,
    query_templates,
    without_payload,
)

logger = logging.getLogger("zidonghua-shentou.probes.web.xss_fuzz")

DEFAULT_QUERY_PARAMS: tuple[str, ...] = (
    "q",
    "query",
    "search",
    "name",
    "msg",
    "message",
    "text",
    "comment",
    "content",
    "ref",
    "next",
    "redirect",
    "callback",
    "wrap",
)

# Canonical reflective endpoints across modern SPAs.
ALWAYS_PROBED_TEMPLATES: tuple[str, ...] = (
    "/search?q={payload}",
    "/q?q={payload}",
    "/api/search?q={payload}",
    "/rest/track-order/{payload}",
    "/track-order/{payload}",
    "/error?msg={payload}",
    "/?ref={payload}",
)

REFLECTIVE_PATH_HINTS: tuple[str, ...] = (
    "/search",
    "/q",
    "/lookup",
    "/find",
    "/track-order",
    "/error",
    "/render",
    "/preview",
    "/echo",
    "/greet",
)


_URL_ATTRIBUTES = ("href", "src", "action", "formaction", "data")


def _scripted_attributes(body: str) -> set[tuple[str, str, str]]:
    """``(tag, attribute, value)`` for each attribute of the page that would run one of our alerts."""
    return {
        (tag.name, name, str(value))
        for tag in BeautifulSoup(body, "html.parser").find_all(True)
        for name, value in tag.attrs.items()
        if (name.startswith("on") and "alert(" in str(value))
        or (name in _URL_ATTRIBUTES and str(value).strip().lower().startswith("javascript:alert"))
    }


def _make_detect_fn():
    """Detect if any meaningful XSS marker appears in body but not baseline.

    Marker substrings we look for (any one is a hit):
      - `<script>alert` literal
      - `onerror=alert`
      - `onload=alert`
      - `javascript:alert`
      - `<svg/onload=`
      - `<iframe src=javascript:`

    All checks require the marker to be ABSENT from baseline so we don't
    flag a page that legitimately renders these substrings (e.g., a docs
    page about XSS). A response that declares a type other than HTML, such as
    a JSON API that repeats the search term, runs no markup.
    """
    markers = (
        "<script>alert",
        "<scrIpt>alert",
        "<ScRiPt>alert",
        "onerror=alert",
        "ONERROR=alert",
        "onload=alert",
        "javascript:alert",
        "JaVaScRiPt:alert",
        "<svg/onload=",
        "<svg onload=",
        "<iframe src=javascript:",
        "ontoggle=alert",
        "onfocus=alert",
        "onclick=alert",
        "onmouseover='alert",
    )

    def detect(status: int, headers: dict[str, str], body: str, baseline: str, _payload: str = "") -> bool:
        if status == 0 or not body:
            return False
        if content_type(headers) and not is_html(headers, body):
            return False
        for m in markers:
            if m not in body or m in baseline:
                continue
            # A tag marker contains '<', so its literal presence already proves
            # the raw '<' survived. A bare attribute or protocol marker
            # (onerror=, javascript:) also matches inert reflected TEXT, and a
            # search page for our term has more tags than an empty one anyway.
            # So that one counts when the page really has such an attribute.
            if "<" in m or _scripted_attributes(body) - _scripted_attributes(baseline):
                return True
            break
        return False
    return detect


def _candidates(crawl, ctx_candidate_endpoints: tuple[str, ...] = ()) -> list[str]:
    """Build a deduped list of url_template strings (with `{payload}`).

    ALWAYS_PROBED_TEMPLATES first so canonical reflectors are never pushed
    off by lower-quality crawler hits. Cap at 25 templates total.
    """
    out: list[str] = []
    seen: set[str] = set()

    for tpl in ALWAYS_PROBED_TEMPLATES:
        if tpl not in seen:
            seen.add(tpl)
            out.append(tpl)

    # Forms with GET method
    for form in crawl.forms:
        action = form.get("action") or "/"
        if (form.get("method") or "get").lower() != "get" or changes_state(action):
            continue
        for field in form.get("fields") or []:
            param = field if isinstance(field, str) else field.get("name", "")
            if not param:
                continue
            tpl = payload_template(action, param)
            if tpl not in seen:
                seen.add(tpl)
                out.append(tpl)

    # The parameters the crawled links have come before guessed names: under the
    # cap below, 14 names guessed for one page push out every other page.
    links = crawled_links(crawl)
    for tpl, _ in linked_params(links, REFLECTIVE_PATH_HINTS):
        if tpl not in seen:
            seen.add(tpl)
            out.append(tpl)

    # Path-parameter positions: rewrite id-like segments of concrete REST paths
    # (ctx candidates + crawler-discovered) with {payload}. Bounded so a long
    # path can't explode the request budget.
    for tpl in path_param_templates([*ctx_candidate_endpoints, *links]):
        if tpl not in seen:
            seen.add(tpl)
            out.append(tpl)

    for path in links:
        if not any(h in path.lower() for h in REFLECTIVE_PATH_HINTS):
            continue
        for tpl, _ in query_templates(path, DEFAULT_QUERY_PARAMS):
            if tpl not in seen:
                seen.add(tpl)
                out.append(tpl)

    return out[:25]


def _emit(
    target: str, payload: str, evidence: str, recipe: dict[str, Any] | None = None
) -> dict[str, Any]:
    finding = {
        "title": f"Reflected XSS on {target} via fuzzed payload",
        "severity": "high",
        "category": "injection",
        "target": target,
        "evidence": f"payload={payload[:80]} :: {evidence[:200]}",
        "bug_class": "xss_reflected",
        "remediation": (
            "HTML-encode user input on output. Set Content-Type charset. "
            "Add a strict CSP (default-src 'self'; script-src 'self')."
        ),
    }
    if recipe:
        # Probe-emitted oracle recipe: the verifier re-injects into this param
        # and confirms the token reflects unescaped (engine.oracles http_reflect).
        finding["verification_recipe"] = recipe
    return finding


@registry.probe(
    name="web.xss_fuzz",
    bug_class="xss_reflected",
    severity_max="high",
    owasp="A03:2021",
    runtime_budget_s=30.0,
    tags=("anonymous", "high-roi", "fuzzing", "uses-crawler"),
    requires_auth=False,
)
async def probe_xss_fuzz(ctx: ProbeContext) -> list[dict[str, Any]]:
    """Crawler-driven 26-payload reflected XSS fuzz."""
    findings: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    try:
        crawl = await run_crawler(ctx.session, ctx.base, auth_headers=credential_for(ctx) or None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("crawler failed during xss_fuzz: %s", exc)
        return findings

    templates = list(dict.fromkeys([*(tpl for tpl, _ in named_page_params(ctx)), *_candidates(crawl, tuple(ctx.candidate_endpoints or ()))]))
    if not templates:
        return findings

    detect = _make_detect_fn()
    base = ctx.base.rstrip("/")

    for path_template in templates:
        url_template = (
            path_template
            if path_template.startswith(("http://", "https://"))
            else base + path_template
        )
        target_id = url_template.split("?", 1)[0].rstrip("/")
        if target_id in seen_targets:
            continue

        try:
            results = await asyncio.wait_for(
                fuzz(
                    ctx.session,
                    url_template,
                    XSS_PAYLOADS,
                    detect,
                    concurrency=6,
                    headers=credential_for(ctx, url_template) or None,
                ),
                timeout=fuzz_timeout_s(12, len(XSS_PAYLOADS), _session_extras(ctx.session)),
            )
        except asyncio.TimeoutError:
            logger.warning("xss_fuzz hit its per-endpoint time limit on %s; that endpoint is untested", target_id)
            continue
        except Exception as exc:  # noqa: BLE001
            logger.debug("fuzz error on %s: %s", target_id, exc)
            continue

        hits = [r for r in results if r.get("hit")]
        if hits:
            seen_targets.add(target_id)
            best = hits[0]
            is_path_template = "?" not in url_template and "{payload}" in url_template
            if is_path_template:
                # Path-positional reflection: no query param for the http_reflect
                # oracle to re-inject through, so emit without a recipe (same
                # contract as reflected_xss path mode). Use a concrete target so
                # the finding doesn't carry the {payload} marker.
                emit_target = url_template.replace("{payload}", best["payload"])
                recipe = None
            else:
                # The reflecting param is the query key in the template
                # (`/path?<param>={payload}`); hand it to the verifier's recipe,
                # with any other parameters the page needs left on the target.
                rest = without_payload(url_template)
                emit_target = rest if "?" in rest else target_id
                param = next((pair[: -len("={payload}")] for pair in url_template.partition("?")[2].split("&") if pair.endswith("={payload}")), "")
                recipe = {"oracle": "http_reflect"}
                if param:
                    recipe["param"] = param
            findings.append(
                _emit(
                    emit_target,
                    best["payload"],
                    best.get("body_snippet", "")[:200],
                    recipe=recipe,
                )
            )

    return findings
