"""JUnit XML export for pentest findings.

Converts findings into JUnit XML format so CI systems (Jenkins, GitHub Actions,
GitLab CI) can display security findings as test results.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

FAILURE_SEVERITIES = frozenset({"critical", "high"})

# XML 1.0 has no way to write these, not even as an entity.
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _text(value: Any) -> str:
    """Printable form: a control character from a banner becomes a visible \\x1b."""
    return _NOT_XML.sub(lambda m: f"\\x{ord(m.group()):02x}", "" if value is None else str(value))


def _severity(finding: dict[str, Any]) -> str:
    return (finding.get("severity") or "info").lower()


def findings_to_junit(
    findings: list[dict[str, Any]],
    engagement: dict[str, Any],
) -> str:
    suite = ET.Element("testsuite")
    suite.set("name", _text(f"zidonghua-shentou: {engagement.get('target', 'unknown')}"))
    suite.set("tests", str(len(findings)))

    failures = sum(1 for f in findings if _severity(f) in FAILURE_SEVERITIES)
    suite.set("failures", str(failures))
    suite.set("errors", "0")

    for finding in findings:
        tc = ET.SubElement(suite, "testcase")
        title = _text(finding.get("title") or "Unknown")
        tc.set("name", title)
        tc.set("classname", _text(f"zidonghua-shentou.{finding.get('category') or 'general'}"))
        tc.set("time", "0")

        severity = _severity(finding)
        if severity in FAILURE_SEVERITIES:
            fail = ET.SubElement(tc, "failure")
            fail.set("message", f"[{severity.upper()}] {title}")
            fail.set("type", _text(finding.get("cwe_id") or severity))
            parts = [finding.get("description") or ""]
            if finding.get("target"):
                parts.append(f"Target: {finding['target']}")
            if finding.get("cvss_score"):
                parts.append(f"CVSS: {finding['cvss_score']}")
            if finding.get("remediation"):
                parts.append(f"Remediation: {finding['remediation']}")
            fail.text = _text("\n".join(parts))
        else:
            props = ET.SubElement(tc, "system-out")
            props.text = _text(f"[{severity.upper()}] {finding.get('description') or ''}")

    # Written out because some Python versions put the locale's encoding here.
    return "<?xml version='1.0' encoding='utf-8'?>\n" + ET.tostring(suite, encoding="unicode")
