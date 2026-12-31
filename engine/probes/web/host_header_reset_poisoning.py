"""Host header password-reset poisoning probe.

Direct ATO surface: a reset-link generator that builds the link from a
client-controlled Host header. Attacker triggers a reset for the victim,
the server emails the victim a link pointing to the attacker's host, the
attacker captures the token when the victim clicks.

The probe walks a small list of candidate reset endpoints. For each that
accepts a benign POST, it replays the request with a series of header
override variants (Host, X-Forwarded-Host, X-Forwarded-Server, X-Host,
Forwarded). Detection is response-side: if the server reflects the
attacker host in the body, a redirect Location, or a follow-up status
endpoint, the link generator is poisoned.

Non-destructive in the sense that we POST a benign email; the side
effect is a reset email being sent. We use a probe-controlled victim
address to keep the blast radius bounded.
"""
from __future__ import annotations

import re
from typing import Any

from engine.probes import ProbeContext, registry
from engine.probes.primitives import http_get, http_post_json
from engine.probes.web._shared import header, merge_candidates

ATTACKER_HOST = "ptai-host-canary.example"
# Not at ATTACKER_HOST: a reply that repeats the address would look poisoned.
PROBE_VICTIM_EMAIL = "ptai-canary@example.com"

# A link at the attacker's host that carries a token, in its query or as a long path segment.
_RESET_LINK_RE = re.compile(
    rf"//{re.escape(ATTACKER_HOST)}(?::\d+)?/[^\s\"'<>]*?(?:[?&][\w-]*(?:token|code|key|ticket|hash)[\w-]*=|/[\w.~-]{{16,}})",
    re.IGNORECASE,
)

# A discovered path that belongs to a password reset.
_RESET_PATH_RE = re.compile(r"forgot|recover|(?:lost|reset)[-_/]?password|password[-_/]?reset", re.IGNORECASE)

# Endpoints commonly used to start a password reset across modern SPAs.
DEFAULT_RESET_ENDPOINTS: tuple[str, ...] = (
    "/forgot-password",
    "/api/auth/forgot-password",
    "/api/auth/forgot",
    "/password/reset",
    "/rest/user/reset-password",
    "/api/users/forgot",
    "/api/users/forgot-password",
    "/reset-password",
    "/api/password/forgot",
)

# Header-override variants. Each entry is a (variant_name, headers) tuple.
# The variants cover both clean overrides and the dual-Host CRLF style.
HEADER_VARIANTS: tuple[tuple[str, dict[str, str]], ...] = (
    ("host_override", {"Host": ATTACKER_HOST}),
    ("x_forwarded_host", {"X-Forwarded-Host": ATTACKER_HOST}),
    ("x_forwarded_server", {"X-Forwarded-Server": ATTACKER_HOST}),
    ("x_host", {"X-Host": ATTACKER_HOST}),
    ("forwarded_header", {"Forwarded": f"host={ATTACKER_HOST}"}),
    (
        "dual_host",
        {"Host": ATTACKER_HOST, "X-Forwarded-Host": ATTACKER_HOST},
    ),
)


def _recipe_header(variant_headers: dict[str, str]) -> str | None:
    """Map a variant's override headers to the single override header the oracle
    can replay, or None for variants it cannot express.

    The oracle re-sends ONE header carrying a bare poison host. The dual_host
    variant sets both Host and X-Forwarded-Host; X-Forwarded-Host is the
    reliably-replayable choice (aiohttp reserves Host). The Forwarded variant
    carries ``host=<host>`` rather than a bare host, so the oracle's bare
    poison_host would not match the replayed header value: skip it rather than
    emit an unusable recipe.
    """
    for name in ("X-Forwarded-Host", "Host", "X-Forwarded-Server", "X-Host"):
        if variant_headers.get(name) == ATTACKER_HOST:
            return name
    return None


def _has_reset_link(body: str, headers: dict[str, str]) -> bool:
    return bool(_RESET_LINK_RE.search(body or "") or _RESET_LINK_RE.search(header(headers, "Location")))


def _looks_like_full_url_poisoning(body: str) -> bool:
    """Return True if attacker host shows up inside a full URL in the body."""
    haystack = body or ""
    candidates = (
        f"http://{ATTACKER_HOST}",
        f"https://{ATTACKER_HOST}",
        f"//{ATTACKER_HOST}/",
    )
    return any(c in haystack for c in candidates)


def _body_reflects_attacker(body: str, headers: dict[str, str]) -> bool:
    """Return True if attacker host is anywhere in body or response headers."""
    if body and ATTACKER_HOST in body:
        return True
    if not headers:
        return False
    return any(
        isinstance(value, str) and ATTACKER_HOST in value
        for value in headers.values()
    )


def _emit(
    target: str,
    variant: str,
    severity: str,
    detail: str,
    evidence: str,
    recipe_header: str | None,
) -> dict[str, Any]:
    finding = {
        "title": f"Host header password-reset poisoning ({variant}): {detail}",
        "severity": severity,
        "category": "authentication",
        "target": target,
        "evidence": evidence[:512],
        "bug_class": "auth_bypass",
        "remediation": (
            "Build absolute URLs from a server-side allowlist of canonical "
            "hostnames. Do not trust Host, X-Forwarded-Host, X-Forwarded-Server, "
            "X-Host, or Forwarded headers when generating password-reset links."
        ),
    }
    if recipe_header:
        finding["verification_recipe"] = {
            "oracle": "host_header_poison",
            "url": target,
            "header_name": recipe_header,
            "poison_host": ATTACKER_HOST,
            "method": "post",
            "body": {"email": PROBE_VICTIM_EMAIL},
        }
    return finding


def _classify(status: int, headers: dict[str, str], body: str) -> tuple[str, str] | None:
    """Return (severity, detail) if the response shows poisoning, else None."""
    if status == 0:
        return None
    # 2xx/3xx accepted requests are the only ones that could leak a reset link.
    if not (200 <= status < 400):
        return None
    if _has_reset_link(body, headers):
        return "critical", "Reset link points to attacker-controlled host"
    # Servers and frameworks build every absolute redirect from the Host header,
    # to https or to the next page. That one is not the link in the mail.
    if status >= 300:
        return None
    if _looks_like_full_url_poisoning(body):
        return "critical", "Reset link points to attacker-controlled host"
    if _body_reflects_attacker(body, headers):
        return "high", "Attacker host reflected in reset response"
    return None


@registry.probe(
    name="web.host_header_reset_poisoning",
    bug_class="auth_bypass",
    severity_max="critical",
    owasp="A07:2021",
    runtime_budget_s=10.0,
    tags=("anonymous", "high-roi"),
    requires_auth=False,
)
async def probe_host_header_reset_poisoning(
    ctx: ProbeContext,
) -> list[dict[str, Any]]:
    """Walk reset endpoints, replay with header overrides, detect poisoning."""
    discovered = [path for path in ctx.candidate_endpoints or () if _RESET_PATH_RE.search(path)]
    candidates = ctx.endpoint_hints or merge_candidates(discovered, DEFAULT_RESET_ENDPOINTS, cap=20)
    base = ctx.base
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    payload = {"email": PROBE_VICTIM_EMAIL}

    for path in candidates:
        url = path if path.startswith(("http://", "https://")) else base + path

        for variant, headers in HEADER_VARIANTS:
            status, resp_headers, body = await http_post_json(
                ctx.session, url, payload, headers=headers, allow_redirects=False
            )
            classified = _classify(status, resp_headers, body)
            if classified is None:
                continue
            severity, detail = classified
            key = (url, severity)
            if key in seen:
                continue
            recipe_header = _recipe_header(headers)
            if not _has_reset_link(body, resp_headers):
                _, home_headers, home = await http_get(ctx.session, base + "/", headers=headers)
                if _body_reflects_attacker(home, home_headers):
                    # Every page repeats the header, so this answer says nothing about the reset link.
                    severity, detail, recipe_header = "low", "the site builds its own links from this header; check the link in the reset mail", None
                    key = (base, severity)
                    if key in seen:
                        continue
            seen.add(key)
            findings.append(
                _emit(
                    url,
                    variant,
                    severity,
                    detail,
                    f"Variant {variant!r} status={status} body_excerpt={body[:200]!r}",
                    recipe_header,
                )
            )
            # Critical hit on this URL: stop trying further variants.
            if severity == "critical":
                break

    return findings
