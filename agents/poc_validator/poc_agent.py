"""PoC Agent — LLM-driven safe, non-destructive proof-of-concept validation."""

import contextlib
import json
import logging
import shlex
from typing import Any
from urllib.parse import unquote_plus

from agents.base import BaseAgent
from engine.llm.client import LLMClient

# Imported (not re-declared) so the static PoC reproduces the EXACT token/host
# the oracle injects — keeping the proof and the verifier in lock-step.
from engine.oracles import _REDIRECT_CANARY, _REFLECT_TOKEN

logger = logging.getLogger("zidonghua-shentou.poc")


# Vulnerability kind -> safe, read-only PoC. Keyed on the detected kind, NOT the
# coarse `category`: web probes file XSS under category="injection", so keying
# on category alone handed XSS findings the SQLi SLEEP template.
# {target} and {host} are filled in quoted for the shell; what follows the # is for the reader.
_POC_TEMPLATES = {
    "sqli": "curl -sg {target} --data 'param=1 AND SLEEP(5)'  # time-based blind SQLi detection",
    "injection": "curl -sg {target} --data 'param=1 AND SLEEP(5)'  # time-based blind SQLi detection",
    "xss": "curl -sgG {target} --data-urlencode 'q=<script>alert(document.domain)</script>'  # reflected XSS: payload echoed unescaped in HTML",
    "idor": (
        "curl -sg {target} -H 'Authorization: Bearer <other-principal-token>'  "
        "# IDOR: a different principal reads the object; compare to the owner's response"
    ),
    "ssrf": "curl -sgG {target} --data-urlencode 'url=http://169.254.169.254/latest/meta-data/'  # SSRF to cloud metadata",
    "open_redirect": (
        "curl -sgD - -o /dev/null -G {target} --data-urlencode 'next=http://"
        + _REDIRECT_CANARY
        + "/'  # open redirect: Location points at attacker-controlled host"
    ),
    "path_traversal": "curl -sgG {target} --data-urlencode 'file=../../../../etc/passwd'  # path traversal: file contents returned",
    "authentication": "curl -sg {target}/admin -H 'Authorization: Bearer invalid'  # auth bypass check",
    "auth": "curl -sg {target}/admin -H 'Authorization: Bearer invalid'  # auth bypass check",
    "discovery": "nmap -sV {port}{host}  # service version confirmation",
    "network": "nmap -sV --script vuln {port}{host}  # vulnerability script scan",
}

# Keyword -> kind, checked in priority order (specific before generic). The text
# searched is title + bug_class + category + description, so a finding titled
# "Reflected XSS" routes to xss even when category="injection".
_KEYWORD_KINDS = [
    ("xss", ("xss", "cross-site scripting", "cross site scripting")),
    ("open_redirect", ("open redirect", "open-redirect", "unvalidated redirect")),
    ("ssrf", ("ssrf", "server-side request", "server side request")),
    ("idor", ("idor", "bola", "insecure direct object", "broken object level", "broken object-level")),
    ("path_traversal", ("path traversal", "directory traversal", "local file inclusion")),
    ("sqli", ("sqli", "sql injection", "sql-injection")),
    ("auth", ("jwt", "auth bypass", "authentication bypass", "broken authentication")),
]


def _parse_recipe(finding: dict[str, Any]) -> dict[str, Any] | None:
    raw = finding.get("verification_recipe")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, TypeError):
            return None
    return None


def _detect_poc_kind(finding: dict[str, Any]) -> str:
    text = " ".join(
        str(finding.get(k, "") or "")
        for k in ("title", "bug_class", "category", "description")
    ).lower()
    for kind, keywords in _KEYWORD_KINDS:
        if any(kw in text for kw in keywords):
            return kind
    return (finding.get("category") or "").lower()


def _without_param(url: str, param: str) -> str:
    """``url`` without its own value for ``param``: curl would add a second one, and many servers read the first."""
    base, _, query = url.partition("#")[0].partition("?")
    kept = "&".join(p for p in query.split("&") if p and unquote_plus(p.split("=")[0]) != param)
    return f"{base}?{kept}" if kept else base


def _recipe_poc(recipe: dict[str, Any], finding: dict[str, Any]) -> str | None:
    """A PoC that reproduces the verifier's own oracle, so a 'verified' verdict
    ships a proof that matches it. Returns None for oracles we don't template,
    letting the caller fall back to kind detection.
    """
    oracle = recipe.get("oracle")
    target = str(finding.get("target") or "TARGET")
    # Without a hint the oracle takes the first parameter of the target.
    first = unquote_plus(target.partition("#")[0].partition("?")[2].split("&")[0].split("=")[0])
    if oracle == "http_reflect":
        param = str(recipe.get("param") or first or "q")
        return (
            f"curl -sgG {shlex.quote(_without_param(target, param))} --data-urlencode {shlex.quote(f'{param}={_REFLECT_TOKEN}')} "
            f"| grep -F '{_REFLECT_TOKEN}'  # the raw '<' survives unescaped in the "
            f"HTML body => XSS-capable reflection"
        )
    if oracle == "open_redirect":
        param = str(recipe.get("param") or first or "url")
        return (
            f"curl -sgD - -o /dev/null -G {shlex.quote(_without_param(target, param))} "
            f"--data-urlencode {shlex.quote(f'{param}=http://{_REDIRECT_CANARY}/')} "
            f"| grep -i '^location:.*{_REDIRECT_CANARY}'  # 3xx Location points at the "
            f"canary host => open redirect"
        )
    if oracle == "differential":
        victim = recipe.get("victim_url") or target
        id_field = recipe.get("id_field", "id")
        expect_id = recipe.get("expect_id", "<victim-id>")
        text = (
            f"IDOR/BOLA: two unrelated accounts each GET {victim} and both see "
            f"{id_field}=={expect_id}, and a request without an account does not => "
            f"any member can read it. Rule out that it is shared content."
        )
        return "# " + " ".join(text.split())  # one line, or the rest of a value would be a command
    return None


class PoCAgent(BaseAgent):
    agent_type = "poc_validator"

    def __init__(self, db: Any, llm: LLMClient | None = None, scope: Any = None):
        super().__init__(registry=None, db=db, llm=llm, scope=scope)

    async def validate_finding(self, finding_id: str, engagement_id: str = "") -> dict[str, Any]:
        """Generate a PoC for one finding and persist it against that finding.

        Nothing here executes the PoC, so the persisted ``poc_status`` is
        ``recipe`` or ``template``, never ``confirmed``. Confirmation is the
        verifier's job and comes from a machine oracle. Callers that want a
        verdict should read ``verdict``, not ``poc_status``.
        """
        finding = None
        if not engagement_id:
            # Without an engagement id the old code called get_findings(""),
            # which does not filter, so it pulled every finding in the database
            # and scanned the list in Python on each call.
            finding = await self.db.get_finding_by_id(finding_id)
        else:
            findings = await self.db.get_findings(engagement_id=engagement_id)
            finding = next((f for f in findings if f.get("id") == finding_id), None)
        if not finding:
            return {"error": f"Finding {finding_id} not found"}

        if self.llm:
            prompt = (
                f"Generate a safe, non-destructive proof of concept for this finding:\n\n"
                f"Title: {finding.get('title', '')}\n"
                f"Severity: {finding.get('severity', '')}\n"
                f"Category: {finding.get('category', '')}\n"
                f"Target: {finding.get('target', '')}\n"
                f"Description: {finding.get('description', '')}\n\n"
                f"Rules:\n"
                f"- NEVER use destructive payloads\n"
                f"- NEVER exfiltrate real data\n"
                f"- NEVER persist access\n"
                f"- Use read-only operations (SELECT version(), id, whoami)\n"
                f"- Provide the exact request/command and expected response"
            )
            return await self.run_tool_loop(prompt, engagement_id)

        result = self._generate_static_poc(finding)
        # Persist it. The generated PoC used to be returned and dropped: the
        # only MCP caller discards the return value, so a validate_finding call
        # wrote nothing anywhere and the finding looked untouched afterwards.
        with contextlib.suppress(Exception):
            await self.db.update_finding_poc_status(
                finding_id, result.get("poc_status", "template"), poc=result.get("poc")
            )
        return result

    async def validate_all(self, engagement_id: str) -> list[dict[str, Any]]:
        findings = await self.db.get_findings(engagement_id=engagement_id)
        results = []
        for f in findings:
            if f.get("severity") in ("critical", "high"):
                result = await self.validate_finding(f["id"], engagement_id)
                results.append(result)
        return results

    async def validate_chains(self, engagement_id: str) -> list[dict[str, Any]]:
        """Mark each attack chain confirmed or unvalidated based on its findings.

        Rule: a chain is 'confirmed' iff every finding it references has
        status='confirmed' on the finding row (evidence-gated at ingest time)
        AND none of those findings are scanner-noise titles. Anything else is
        'unvalidated'. Chains with no resolvable findings are marked 'rejected'.
        """
        chains = await self.db.get_attack_chains(engagement_id)
        findings = await self.db.get_findings(engagement_id=engagement_id)
        by_id = {f["id"]: f for f in findings}

        # Local copy of the noise check to avoid a circular import on the
        # exploit_chain module.
        noise_substrings = (
            "no web server found", "0 host(s) tested", "no host",
            "no open port", "scan complete: 0", "no findings",
            "host unreachable", "connection refused", "connection timed out",
        )

        def _is_noise(f: dict[str, Any]) -> bool:
            t = (f.get("title") or "").lower()
            return any(s in t for s in noise_substrings)

        results: list[dict[str, Any]] = []
        for chain in chains:
            fids = chain.get("finding_ids") or []
            referenced = [by_id.get(fid) for fid in fids]
            if not fids or not all(referenced) or any(_is_noise(f) for f in referenced):
                new_status = "rejected"
            elif all((f.get("status") == "confirmed") for f in referenced):
                new_status = "confirmed"
            else:
                new_status = "unvalidated"

            await self.db.update_chain_status(chain["id"], new_status)
            results.append({"chain_id": chain["id"], "status": new_status})
        return results

    def _generate_static_poc(self, finding: dict[str, Any]) -> dict[str, Any]:
        recipe = _parse_recipe(finding)
        if recipe:
            recipe_poc = _recipe_poc(recipe, finding)
            if recipe_poc:
                return {
                    "finding_id": finding["id"],
                    "poc": recipe_poc,
                    "poc_status": "recipe",
                    "validated": False,
                }

        kind = _detect_poc_kind(finding)
        target = str(finding.get("target") or "TARGET")
        template = _POC_TEMPLATES.get(kind)
        if template:
            from tools.registry import _host_and_port

            # nmap takes a host, not a URL.
            host, port = _host_and_port(target)
            port = finding.get("port") or port or {"http": 80, "https": 443}.get(target.partition("://")[0].lower())
            poc_text = template.format(
                target=shlex.quote(target), host=shlex.quote(host), port=f"-p {shlex.quote(str(port))} " if port else "",
            )
        else:
            poc_text = f"Manual verification required for {target}"

        return {
            "finding_id": finding["id"],
            "poc": poc_text,
            "poc_status": "template",
            "validated": False,
        }
