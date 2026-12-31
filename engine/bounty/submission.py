"""Render a verified finding as a platform-ready bug-bounty submission.

Turns a zidonghua-shentou finding (with its evidence, CVSS/CWE enrichment, and
oracle-proven verdict) into copy-pasteable Markdown shaped for a bug-bounty
platform: HackerOne, Bugcrowd, Intigriti, YesWeHack, or a generic report.

The design deliberately leans on zidonghua-shentou's differentiator — *every surfaced
finding is oracle-proven* — so each submission carries a reproducible repro
(a curl built from the captured HTTP exchange) and states the machine verdict.
"""
from __future__ import annotations

import re
from typing import Any

from engine.cvss import calculate_cvss
from engine.evidence import captured_request, exploit_artifact, request_to_curl
from engine.platforms.markdown import md_block, md_code, md_fence, md_text

# Human labels per platform for the severity/weakness line.
_WEAKNESS_LABEL = {
    "hackerone": "Weakness (CWE)",
    "bugcrowd": "VRT / Weakness",
    "intigriti": "Category (CWE)",
    "yeswehack": "CWE",
    "generic": "Weakness (CWE)",
}

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# Headers that carry the researcher's own login, also one given with --header, such as
# X-Access-Token or Ocp-Apim-Subscription-Key. A submission goes to the program.
_LOGIN_HEADER = re.compile(r"auth|cookie|token|session|apikey|[-_]key$|secret|jwt|csrf|xsrf|passw|credential", re.IGNORECASE)


def _made_by_probe(finding: dict[str, Any], value: str) -> bool:
    """True when a login header is the exploit itself: a forged token, a trusted user name.
    The whole value has to match, since a session cookie may contain 'admin' somewhere."""
    recipe = finding.get("verification_recipe")
    sent = value.removeprefix("Bearer ").strip()
    return isinstance(recipe, dict) and sent in (recipe.get("forged_token"), recipe.get("header_value"))


def _curl_from_finding(finding: dict[str, Any]) -> tuple[str, bool] | None:
    """A copy-pasteable curl for the captured request that shows the finding, and
    whether its body is known. None when no capture belongs to the finding."""
    art = exploit_artifact(finding)
    if art is None:
        return None
    request = captured_request(finding, art)
    headers = {
        k: v if not _LOGIN_HEADER.search(k) or _made_by_probe(finding, v) else "<your session>"
        for k, v in request["headers"].items()
    }
    curl = request_to_curl(request["method"], request["url"], headers, request["body"] or "")
    return curl, request["body"] is not None or request["method"].upper() == "GET"


def _severity_block(finding: dict[str, Any], platform: str) -> list[str]:
    sev = (finding.get("severity") or "info").lower()
    score = finding.get("cvss_score")
    if score in (None, 0, 0.0):
        # Derive from the vector / CWE fallback table when not pre-computed.
        try:
            score = calculate_cvss(finding)
        except Exception:  # noqa: BLE001 - never block a submission on scoring
            score = None
    vector = finding.get("cvss_vector") or ""
    cwe = finding.get("cwe_id") or ""
    owasp = finding.get("owasp_category") or ""
    cve = finding.get("cve") or ""

    lines = [f"**Severity:** {sev.capitalize()}"]
    if score:
        lines[-1] += f" (CVSS {score}{' ' + vector if vector else ''})"
    label = _WEAKNESS_LABEL.get(platform, _WEAKNESS_LABEL["generic"])
    weakness_bits = [b for b in (cwe, owasp, finding.get("category")) if b]
    if weakness_bits:
        lines.append(f"**{label}:** {', '.join(md_text(b) for b in weakness_bits)}")
    if cve:
        lines.append(f"**CVE:** {md_text(cve)}")
    return lines


def _proof_block(finding: dict[str, Any]) -> list[str]:
    """State the machine verdict and the oracle that reached it."""
    verdict = (finding.get("verdict") or "").lower()
    receipt = finding.get("receipt") or {}
    oracle = ""
    if isinstance(receipt, dict):
        oracle = receipt.get("oracle_kind") or receipt.get("oracle") or ""
    out = []
    if verdict == "verified":
        out.append(
            "This finding was **machine-verified**: an independent oracle re-ran "
            "the exploit and re-confirmed it"
            + (f" (oracle: `{oracle}`)." if oracle else ".")
        )
    elif verdict == "candidate":
        out.append(
            "_Candidate finding: detected but not oracle-verified. Review the "
            "evidence below before submitting._"
        )
    return out


def build_submission(
    finding: dict[str, Any],
    engagement: dict[str, Any] | None = None,
    platform: str = "hackerone",
) -> str:
    """Render one finding as a Markdown bug-bounty submission for ``platform``."""
    platform = (platform or "hackerone").lower()
    title = finding.get("title") or finding.get("category") or "Security finding"
    target = finding.get("target") or (engagement or {}).get("target") or "the target"

    md: list[str] = [f"# {md_text(title)}", ""]
    md += _severity_block(finding, platform)
    md.append("")

    md.append("## Summary")
    md.append(md_block(finding.get("description") or finding.get("evidence") or
                       f"A {finding.get('category', 'security')} issue was identified on {target}."))
    md.append("")

    md.append("## Steps to Reproduce")
    curl = _curl_from_finding(finding)
    if curl:
        md.append("Reproduce the issue with:")
        md.append("")
        command, body_known = curl
        md.append(md_fence(command, "bash"))
        if not body_known:
            md.append("")
            md.append("_The captured request body is no longer available. Add the payload described in the evidence below._")
    elif finding.get("poc"):
        md.append(md_fence(finding["poc"]))
    else:
        md.append(f"1. Send the request to {md_code(target)}.")
        md.append("2. Observe the behavior described in the evidence below.")
    md.append("")

    md.append("## Impact")
    md.append(md_block(finding.get("impact") or _default_impact(finding)))
    md.append("")

    proof = _proof_block(finding)
    if proof:
        md.append("## Proof")
        md += proof
        md.append("")

    if finding.get("evidence"):
        md.append("## Evidence")
        md.append(md_fence(finding["evidence"]))
        md.append("")

    md.append("## Remediation")
    md.append(md_block(finding.get("remediation") or _default_remediation(finding)))
    md.append("")

    md.append("---")
    # The footer must not claim proof for a finding that has none. The engagement
    # path renders verified findings only, but build_submission can be called
    # on any finding, and only a verified one may carry the oracle-proven line.
    if (finding.get("verdict") or "").lower() == "verified":
        md.append("_Generated by zidonghua-shentou — this finding is oracle-verified (see Proof above)._")
    else:
        md.append("_Generated by zidonghua-shentou — unverified candidate; reproduce before submitting._")
    return "\n".join(md)


def _default_impact(finding: dict[str, Any]) -> str:
    cat = (finding.get("category") or "").lower()
    table = {
        "sqli": "An attacker can read or modify arbitrary database records, "
                "potentially extracting all user data or achieving full DB compromise.",
        "xss_stored": "An attacker can run JavaScript in other users' sessions, "
                      "enabling account takeover and data theft.",
        "xss_reflected": "An attacker can run JavaScript in a victim's session via "
                         "a crafted link, enabling session theft.",
        "idor": "An attacker can access or modify other users' resources by "
                "manipulating object identifiers.",
        "ssrf": "An attacker can make the server issue requests to internal "
                "services or cloud metadata, potentially leaking credentials.",
        "auth_bypass": "An attacker can bypass authentication and access "
                       "protected functionality.",
    }
    return table.get(cat, "An attacker can exploit this issue to compromise the "
                          "confidentiality, integrity, or availability of the application.")


def _default_remediation(finding: dict[str, Any]) -> str:
    cat = (finding.get("category") or "").lower()
    table = {
        "sqli": "Use parameterized queries / prepared statements; never build SQL "
                "by string concatenation. Apply least-privilege DB accounts.",
        "xss_stored": "Context-encode all user-controlled output and apply a strict "
                      "Content-Security-Policy.",
        "xss_reflected": "Context-encode reflected input and set a strict CSP.",
        "idor": "Enforce per-object authorization checks on every request; do not "
                "rely on unguessable identifiers.",
        "ssrf": "Validate and allow-list outbound request destinations; block access "
                "to internal ranges and cloud metadata endpoints.",
    }
    return table.get(cat, "Apply input validation, output encoding, and "
                          "authorization checks appropriate to this vulnerability class.")


def build_engagement_submissions(
    findings: list[dict[str, Any]],
    engagement: dict[str, Any] | None = None,
    platform: str = "hackerone",
) -> list[tuple[str, str]]:
    """Render submissions for an engagement's reportable findings.

    Returns a list of ``(slug, markdown)`` tuples, highest-severity first. Only
    what ``check_reportable`` allows is rendered, the same policy as
    ``ptai bounty-report``: oracle-verified, not informational, titled. There is
    no switch to widen it, because a submitted candidate costs the researcher.
    """
    from engine.platforms.report_draft import NotReportableError, check_reportable

    rows = []
    for f in findings:
        try:
            check_reportable(f)
        except NotReportableError:
            continue
        rows.append(f)
    rows.sort(key=lambda f: _SEV_ORDER.get((f.get("severity") or "info").lower(), 9))
    out: list[tuple[str, str]] = []
    for i, f in enumerate(rows, 1):
        cat = (f.get("category") or "finding").lower().replace(" ", "-")
        slug = f"{i:02d}-{cat}-{(f.get('id') or '')}".rstrip("-")
        out.append((slug, build_submission(f, engagement, platform)))
    return out
