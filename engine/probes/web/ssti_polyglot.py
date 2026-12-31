"""Server-Side Template Injection probe (polyglot payload).

Many SSRF/SSTI hunts rip through engine-specific payloads one by one.
This probe takes a different shape: a single polyglot payload that any
of the common server-side template engines will evaluate to "13289".

Payload: ``${137*97}{{137*97}}<%=137*97%>#{137*97}``

Coverage by engine:
  - Jinja2, Twig, Liquid, Nunjucks: ``{{137*97}}`` -> ``13289``
  - ERB, EJS:                       ``<%=137*97%>`` -> ``13289``
  - Velocity, Spring SpEL, JSP EL:  ``${137*97}`` -> ``13289``
  - Ruby string interp, Pebble:     ``#{137*97}`` -> ``13289``
  - Handlebars/Mustache: usually no eval but exposes literal braces

Two-step shape:

  1. Baseline: GET candidate URL with a benign canary value. Confirm
     status 200 and the body does NOT already contain "13289".
  2. Perturbation: GET same URL with the polyglot payload URL-encoded.
     If the response contains "13289" where the baseline did not, we have
     a server-side evaluation, ie. SSTI.

Severity:
  - high when the body contains a clean "13289" (full evaluation).
  - medium when the body contains "{{13289}}" or similar partial-evaluated
    artefacts (engine evaluated some but not all variants).

Read-only GET; sends the supplied credential, if there is one; modest runtime
budget.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from engine.probes import ProbeContext, registry
from engine.probes.primitives import http_get
from engine.probes.web._shared import credential_for, merge_candidates, payload_template

CANARY = "ptaicanary"
# A product no page shows by itself. "49" appears in prices, dates and counts,
# and a page that changes between two requests then looks like an evaluation.
POLYGLOT = "${137*97}{{137*97}}<%=137*97%>#{137*97}"
EVALUATED = "13289"
# FreeMarker groups the digits of a number by default.
EVALUATED_FORMS: tuple[str, ...] = (EVALUATED, "13,289")

# Partial-evaluation artefacts seen in the wild when only one engine
# variant fires. We treat any of these as a medium-severity signal.
PARTIAL_MARKERS: tuple[str, ...] = (
    "{{13289}}",
    "${13289}",
    "<%=13289%>",
    "#{13289}",
)


def _evaluated(body: str) -> str | None:
    """The evaluated product as the page prints it, else None. Inside a longer number it is chance."""
    return next((form for form in EVALUATED_FORMS if re.search(rf"(?<!\d)(?:{form})+(?!\d)", body)), None)

# Endpoint candidates: pages that historically reflect a query value
# back into a rendered template.
DEFAULT_CANDIDATES: tuple[str, ...] = (
    "/",
    "/search",
    "/api/search",
    "/q",
    "/lookup",
    "/name",
    "/greet",
    "/preview",
    "/render",
    "/template",
    "/msg",
    "/text",
)

# Common reflective parameter names.
DEFAULT_PARAMS: tuple[str, ...] = (
    "q",
    "query",
    "search",
    "name",
    "message",
    "text",
    "greet",
    "template",
    "content",
)


def _build_url(base: str, path: str, param: str, value: str) -> str:
    """Compose the test URL with one URL-encoded query parameter."""
    root = path if path.startswith(("http://", "https://")) else base + path
    return payload_template(root, param).replace("{payload}", quote(value, safe=""))


def _classify(baseline_body: str, attack_body: str) -> str | None:
    """Return 'high', 'medium', or None for the body delta."""
    if _evaluated(baseline_body):
        # Site already had the marker somewhere; any reflection is ambiguous.
        return None
    if not _evaluated(attack_body):
        return None
    # We have a fresh marker in the attack response. Distinguish full vs
    # partial evaluation by looking for the unevaluated wrappers.
    for marker in PARTIAL_MARKERS:
        if marker in attack_body:
            return "medium"
    return "high"


def _emit(
    target: str,
    severity: str,
    param: str,
    evidence: str,
    recipe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    finding = {
        "title": f"Server-Side Template Injection via '{param}' parameter",
        "severity": severity,
        "category": "injection",
        "target": target,
        "evidence": evidence,
        "bug_class": "rce_template",
        "remediation": (
            "Never render user input as a template. Pass values as "
            "context variables to a sandboxed renderer and HTML-escape "
            "all output. Audit every call site that interpolates "
            "request data into template strings."
        ),
    }
    if recipe:
        finding["verification_recipe"] = recipe
    return finding


@registry.probe(
    name="web.ssti_polyglot",
    bug_class="rce_template",
    severity_max="high",
    owasp="A03:2021",
    runtime_budget_s=10.0,
    tags=("anonymous", "high-roi"),
    requires_auth=False,
)
async def probe_ssti_polyglot(ctx: ProbeContext) -> list[dict[str, Any]]:
    """Two-step SSTI probe with a single polyglot payload."""
    candidates = merge_candidates(ctx.candidate_endpoints, DEFAULT_CANDIDATES)
    base = ctx.base
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    for path in candidates:
        auth = credential_for(ctx, path)
        missing = 0
        for param in DEFAULT_PARAMS:
            baseline_url = _build_url(base, path, param, CANARY)
            b_status, _, b_body = await http_get(ctx.session, baseline_url, headers=auth)
            if b_status in (0, 404):
                missing += 1
                if missing == 2:
                    break  # no such page; the other parameter names will not change that
            if b_status != 200:
                continue

            attack_url = _build_url(base, path, param, POLYGLOT)
            a_status, _, a_body = await http_get(ctx.session, attack_url, headers=auth)
            if a_status != 200:
                continue

            severity = _classify(b_body, a_body)
            if severity is None:
                continue

            # Dedupe per (path, param). A single hit per pair is plenty.
            key = f"{path}::{param}"
            if key in seen:
                continue
            seen.add(key)

            # Snip a window around the marker for evidence.
            marker = _evaluated(a_body) or EVALUATED
            idx = a_body.find(marker)
            window_start = max(0, idx - 64)
            window_end = min(len(a_body), idx + 64)
            evidence = a_body[window_start:window_end]

            # The verifier re-proves SSTI by re-injecting the polyglot and a
            # benign control twin into this param (engine.oracles ssti). The
            # recipe url is the bare endpoint; the oracle appends its own query.
            recipe_url = path if path.startswith(("http://", "https://")) else base + path
            recipe = {
                "oracle": "ssti",
                "url": recipe_url,
                "param": param,
                "polyglot": POLYGLOT,
                "marker": marker,
            }
            findings.append(_emit(attack_url, severity, param, evidence, recipe=recipe))

    return findings
