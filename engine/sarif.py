"""SARIF v2.1.0 export for pentest findings.

Converts zidonghua-shentou findings into Static Analysis Results Interchange Format
for CI/CD integration with GitHub Code Scanning, Azure DevOps, etc.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from engine.dedup import CWE_PATTERNS
from engine.evidence import exploit_artifact

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
# What a URI may hold besides letters and digits; a payload in a target often has more.
_URI_CHARS = "%:/?#[]@!$&'()*+,;="

SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _level(finding: dict[str, Any]) -> str:
    return SEVERITY_TO_LEVEL.get((finding.get("severity") or "info").lower(), "note")


def _rule_id(finding: dict[str, Any]) -> str:
    return finding.get("cwe_id") or f"zidonghua-shentou/{finding.get('category') or 'general'}"


def _rule(rule_id: str, group: list[dict[str, Any]]) -> dict[str, Any]:
    """One rule for every finding that shares its id.

    GitHub shows the rule text on each of those alerts, so text that is true for
    one finding only (its title, its fix) is left out when the findings differ.
    """
    def shared(key: str) -> str:
        values = {f.get(key) or "" for f in group}
        return values.pop() if len(values) == 1 else ""

    label = next((name for _, cwe, name in CWE_PATTERNS if cwe == rule_id), rule_id.removeprefix("zidonghua-shentou/").replace("_", " "))
    title = shared("title") or label
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": title},
        "fullDescription": {"text": shared("description")[:1000] or title},
        "defaultConfiguration": {
            "level": _level(group[0]),
        },
    }
    if shared("remediation"):
        rule["help"] = {"text": shared("remediation")[:2000]}
    return rule


def findings_to_sarif(
    findings: list[dict[str, Any]],
    engagement: dict[str, Any],
    verified_only: bool = False,
) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}

    if verified_only:
        findings = [f for f in findings if f.get("verdict") == "verified"]

    by_rule: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_rule.setdefault(_rule_id(finding), []).append(finding)
    for rule_id, group in by_rule.items():
        rule_index[rule_id] = len(rules)
        rules.append(_rule(rule_id, group))

    for finding in findings:
        rule_id = _rule_id(finding)
        title = finding.get("title") or "Unknown"
        description = finding.get("description") or ""
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": _level(finding),
            "message": {"text": f"{title}: {description}" if description else title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": quote(finding.get("target") or engagement.get("target") or "", safe=_URI_CHARS, errors="replace"),
                        },
                    },
                },
            ],
        }

        props: dict[str, Any] = {}
        if finding.get("cvss_score"):
            props["cvss_score"] = finding["cvss_score"]
        if finding.get("cwe_id"):
            props["cwe_id"] = finding["cwe_id"]
        if finding.get("compliance_mapping"):
            props["compliance"] = finding["compliance_mapping"]
        if verified_only:
            from engine.exporters.contract import export_properties
            props.update(export_properties(finding))
        if props:
            result["properties"] = props

        # SARIF v2.1.0 DAST extension: surface the captured HTTP exchange
        # so GitHub Code Scanning's Security tab renders the request and
        # response inline with the finding. Headers and body stay on disk:
        # they can hold the tester's own login, and SARIF is uploaded.
        http_artifact = exploit_artifact(finding)
        if http_artifact:
            result["webRequest"] = {
                "protocol": "HTTP",
                "version": "1.1",
                "method": http_artifact["method"],
                "target": http_artifact["url"],
            }
            if http_artifact.get("status_code") is not None:
                result["webResponse"] = {
                    "protocol": "HTTP",
                    "version": "1.1",
                    "statusCode": http_artifact["status_code"],
                }

        results.append(result)

    # Resolve the installed package version dynamically so SARIF doesn't lie
    # about the tool that produced it. Falls back to "unknown" only if the
    # package metadata is genuinely missing (editable install during dev).
    try:
        from importlib.metadata import version as _pkg_version
        _ptai_version = _pkg_version("ptai")
    except Exception:
        _ptai_version = "unknown"

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "zidonghua-shentou",
                        "version": _ptai_version,
                        "informationUri": "https://github.com/yyexee/zidonghua-shentou",
                        "rules": rules,
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "engagement_id": engagement.get("id", ""),
                            "target": engagement.get("target", ""),
                            "scope": engagement.get("scope", "full"),
                        },
                    },
                ],
            },
        ],
    }
