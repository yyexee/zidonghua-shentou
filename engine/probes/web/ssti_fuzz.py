"""Fuzzed SSTI probe: 13 polyglot payloads against render/preview/search endpoints.

Server-Side Template Injection occurs when user input is concatenated into a
template string and evaluated by the engine. Payloads target Jinja2 and Twig
({{41231*48271}} returns 1990261601, and {{7*'7'}} returns 7777777 in Jinja2),
FreeMarker, Thymeleaf, ERB, and Pebble/Velocity.

Detection: response body contains the numeric evaluation result ("1990261601" or
"7777777") absent from baseline, or an engine error traceback string that
reveals the template engine identity.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from engine.probes import ProbeContext, registry
from engine.probes._safety import fuzz_timeout_s
from engine.probes.payloads.library import SSTI_PAYLOADS, fuzz
from engine.probes.primitives import _session_extras
from engine.probes.recon.crawler import path_param_templates, run_crawler
from engine.probes.web._shared import crawled_links, credential_for, linked_params, named_page_params, query_templates, without_payload

logger = logging.getLogger("zidonghua-shentou.probes.web.ssti_fuzz")

ALWAYS_PROBED_TEMPLATES: tuple[str, ...] = (
    "/search?q={payload}",
    "/api/search?q={payload}",
    "/rest/track-order/{payload}",
    "/render?template={payload}",
    "/preview?data={payload}",
    "/api/feedback?comment={payload}",
    "/?name={payload}",
)

SSTI_PATH_HINTS: tuple[str, ...] = (
    "/render",
    "/preview",
    "/template",
    "/compile",
    "/evaluate",
    "/markdown",
    "/feedback",
    "/report",
    "/greet",
)

DEFAULT_PARAMS: tuple[str, ...] = (
    "q",
    "query",
    "template",
    "data",
    "text",
    "input",
    "content",
    "name",
)

# The library's 7*7 answers "49", which any anti-CSRF token or request id can
# contain. This product is ten digits long and still fits a 32-bit integer.
_PRODUCT = "41231*48271"
_PAYLOADS: tuple[str, ...] = tuple(p.replace("7*7", _PRODUCT) for p in SSTI_PAYLOADS)

# Strings present in response body when a template engine evaluates the payload.
SSTI_EVAL_MARKERS: tuple[str, ...] = (
    str(41231 * 48271),  # {{41231*48271}} - Jinja2, FreeMarker, Pebble, Mako
    "7777777",  # {{7*'7'}} - Jinja2
)

# Engine error substrings that indicate template evaluation attempted.
SSTI_ERROR_MARKERS: tuple[str, ...] = (
    "jinja2.exceptions",
    "TemplateSyntaxError",
    "UndefinedError",
    "nunjucks error",
    "FreeMarker template error",
    "org.thymeleaf",
    "com.mitchellbosecke.pebble",
    "velocity error",
)


def _make_detect_fn(rendered: dict[str, str]):
    """Hit when body shows evaluated arithmetic or an engine error traceback.

    ``rendered`` collects payload -> marker. Only here is the whole body known;
    the rows fuzz() returns keep its first 512 characters.
    """

    def detect(status: int, _headers: dict[str, str], body: str, baseline: str, payload: str = "") -> bool:
        if status == 0 or not body:
            return False
        marker = next((m for m in SSTI_EVAL_MARKERS if m in body and m not in baseline), None)
        if marker:
            rendered[payload] = marker
            return True
        body_lc = body.lower()
        baseline_lc = baseline.lower()
        return any(m.lower() in body_lc and m.lower() not in baseline_lc for m in SSTI_ERROR_MARKERS)

    return detect


def _candidates(crawl, ctx_candidate_endpoints: tuple[str, ...] = ()) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for tpl in ALWAYS_PROBED_TEMPLATES:
        if tpl not in seen:
            seen.add(tpl)
            out.append(tpl)

    # The parameters the links have come first: under the cap below, the names
    # guessed for two pages would push out those of every other page.
    links = crawled_links(crawl)
    for tpl, _ in linked_params(links, SSTI_PATH_HINTS):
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
        if not any(h in path.lower() for h in SSTI_PATH_HINTS):
            continue
        for tpl, _ in query_templates(path, DEFAULT_PARAMS):
            if tpl not in seen:
                seen.add(tpl)
                out.append(tpl)

    return out[:25]


def _param_from_template(url_template: str) -> str | None:
    """Extract the query-param name from a ``...?name={payload}`` template.

    Returns None for path-positional templates (e.g. ``/rest/track-order/{payload}``)
    so the recipe is emitted only when the SSTI oracle has a concrete query param
    to re-inject through.
    """
    query = urlsplit(url_template).query
    for name, value in parse_qsl(query, keep_blank_values=True):
        if "{payload}" in value:
            return name
    return None


def _emit(
    target: str, payload: str, evidence: str,
    param: str | None = None, marker: str | None = None, recipe_url: str | None = None,
) -> dict[str, Any]:
    finding = {
        "title": f"Server-side template injection on {target}",
        "severity": "critical",
        "category": "injection",
        "target": target,
        "evidence": f"payload={payload[:80]} :: {evidence[:200]}",
        "bug_class": "ssti",
        "remediation": (
            "Never pass user input to template render functions. "
            "Use a sandboxed template engine or pre-compile templates at deploy time."
        ),
    }
    # False-control-twin re-proof: the verifier re-sends this polyglot plus a
    # benign control and confirms the eval marker renders ONLY for the polyglot
    # (engine.oracles). Emitted only when the param and the rendered marker are
    # both known, so the oracle never builds off a partial recipe.
    if param and marker:
        finding["verification_recipe"] = {
            "oracle": "ssti",
            "url": recipe_url or target,
            "param": param,
            "polyglot": payload,
            "marker": marker,
        }
    return finding


@registry.probe(
    name="web.ssti_fuzz",
    bug_class="ssti",
    severity_max="critical",
    owasp="A03:2021",
    runtime_budget_s=25.0,
    tags=("anonymous", "high-roi", "fuzzing", "uses-crawler"),
    requires_auth=False,
)
async def probe_ssti_fuzz(ctx: ProbeContext) -> list[dict[str, Any]]:
    """Crawler-driven 13-payload SSTI fuzz."""
    findings: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    try:
        crawl = await run_crawler(ctx.session, ctx.base, auth_headers=credential_for(ctx) or None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("crawler failed during ssti_fuzz: %s", exc)
        return findings

    templates = list(dict.fromkeys([*(tpl for tpl, _ in named_page_params(ctx)), *_candidates(crawl, tuple(ctx.candidate_endpoints or ()))]))
    if not templates:
        return findings

    base = ctx.base.rstrip("/")

    for path_template in templates:
        url_template = (
            path_template
            if path_template.startswith(("http://", "https://"))
            else base + path_template
        )
        is_path_template = "?" not in url_template and "{payload}" in url_template
        target_id = (
            url_template if is_path_template
            else url_template.split("?", 1)[0].rstrip("/")
        )
        if target_id in seen_targets:
            continue
        rendered: dict[str, str] = {}
        try:
            results = await asyncio.wait_for(
                fuzz(
                    ctx.session,
                    url_template,
                    _PAYLOADS,
                    _make_detect_fn(rendered),
                    concurrency=6,
                    headers=credential_for(ctx, url_template) or None,
                ),
                timeout=fuzz_timeout_s(10, len(_PAYLOADS), _session_extras(ctx.session)),
            )
        except asyncio.TimeoutError:
            logger.warning("ssti_fuzz hit its per-endpoint time limit on %s; that endpoint is untested", url_template)
            continue
        except Exception:  # noqa: BLE001
            continue

        hits = [r for r in results if r.get("hit")]
        if hits:
            seen_targets.add(target_id)
            # One the oracle can prove, before one that only raised an engine error.
            best = next((r for r in hits if r["payload"] in rendered), hits[0])
            snippet = best.get("body_snippet", "")
            # Path-positional SSTI has no query param for the ssti oracle to
            # re-inject through, so _param_from_template returns None and _emit
            # omits the recipe (same contract as query templates with no param).
            param = _param_from_template(url_template)
            marker = rendered.get(best["payload"])
            emit_target = (
                url_template.replace("{payload}", best["payload"])
                if is_path_template else target_id
            )
            findings.append(
                _emit(emit_target, best["payload"], snippet[:200], param=param, marker=marker, recipe_url=without_payload(url_template))
            )

    return findings
