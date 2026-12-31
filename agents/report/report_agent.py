"""Report Agent — LLM-driven professional pentest report generation."""

import json
import logging
import os
import re
from datetime import datetime
from typing import Any

from agents.base import BaseAgent
from engine.exporters.contract import shareable_finding
from engine.llm.client import LLMClient
from engine.platforms.markdown import md_block, md_fence, md_text, printable

logger = logging.getLogger("zidonghua-shentou.report")


def _no_live_content(markdown: str) -> str:
    """Show HTML tags and images in a model-written report as text. The model read
    text from the target, and may have copied a tag out of a banner or a title.

    Code blocks keep their content as it is, but only those that start at the
    margin: whether an indented or nested fence opens or closes a block depends on
    the lines around it, so after one of those everything is treated as prose.
    """
    out: list[str] = []
    fence, sure = "", True
    for line in re.split(r"\r\n?|\n", markdown):
        if fence:
            if re.fullmatch(rf" {{0,3}}{fence}{fence[0]}*[ \t]*", line):
                fence = ""
            out.append(line)
            continue
        opening = re.fullmatch(r"(`{3,})[^`]*|(~{3,}).*", line)
        if opening and sure:
            fence = opening.group(1) or opening.group(2)
            out.append(line)
            continue
        sure = sure and "```" not in line and "~~~" not in line
        out.append(re.sub(r"<(?=[A-Za-z/!?])(?!https?://)", "&lt;", line).replace("![", "!\\["))
    return "\n".join(out)


class ReportAgent(BaseAgent):
    agent_type = "report"

    def __init__(self, db: Any, llm: LLMClient | None = None, scope: Any = None):
        super().__init__(registry=None, db=db, llm=llm, scope=scope)

    async def generate_report(
        self,
        engagement_id: str,
        format: str = "all",
        include_pocs: bool = True,
        include_detections: bool = True,
        output: str | None = None,
    ) -> dict[str, Any]:
        engagement = await self.db.get_engagement(engagement_id)
        findings = await self.db.get_findings(engagement_id=engagement_id)
        # A rejected chain rests only on findings that did not hold up.
        chains = [c for c in await self.db.get_attack_chains(engagement_id) if c.get("status") != "rejected"]
        summary = await self.db.get_engagement_summary(engagement_id)
        detection_rules = await self.db.get_detection_rules(engagement_id) if include_detections else []

        if self.llm:
            md_report = await self._llm_generate_report(
                engagement, findings, chains, summary, include_pocs, include_detections, detection_rules
            )
        else:
            md_report = self._build_markdown_report(
                engagement, findings, chains, summary, include_pocs, include_detections, detection_rules
            )

        date_str = datetime.now().strftime("%Y%m%d")
        base = f"pentest-{engagement_id}-{date_str}"
        output_paths: dict[str, str] = {}

        # Honor an explicit --output path, but only when a single format was
        # requested (an "all" run writes several files, so the override can't
        # apply to one). _dest picks the override for the requested format.
        def _dest(fmt: str, default: str) -> str:
            if output and format == fmt:
                parent = os.path.dirname(output)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                return output
            os.makedirs("reports", exist_ok=True)
            return default

        if format in ("markdown", "all"):
            md_path = _dest("markdown", f"reports/{base}.md")
            # A model's text or a chain step may hold half of an emoji.
            with open(md_path, "w", encoding="utf-8", errors="replace") as f:
                f.write(printable(md_report))
            output_paths["markdown"] = md_path

        if format == "json":
            md_path = _dest("json", f"reports/{base}.json")
            payload = {
                "engagement": engagement,
                "summary": summary,
                "findings": [shareable_finding(f) for f in findings],
                "attack_chains": chains,
                "detection_rules": detection_rules,
            }
            with open(md_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, default=str)
            output_paths["json"] = md_path

        if format in ("html", "pdf", "all"):
            from agents.report.renderer import render_html, render_pdf

            html_content = printable(render_html(engagement, findings, chains, summary, detection_rules))

            if format in ("html", "all"):
                html_path = _dest("html", f"reports/{base}.html")
                with open(html_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(html_content)
                output_paths["html"] = html_path

            if format in ("pdf", "all"):
                try:
                    pdf_bytes = render_pdf(html_content)
                    pdf_path = _dest("pdf", f"reports/{base}.pdf")
                    with open(pdf_path, "wb") as f:
                        f.write(pdf_bytes)
                    output_paths["pdf"] = pdf_path
                except RuntimeError as e:
                    logger.warning(f"PDF generation skipped: {e}")

        # Report the path for the requested single format first, so callers
        # (and the CLI display) see the file that was actually written.
        requested = output_paths.get(format) if format != "all" else None
        return {
            "engagement_id": engagement_id,
            "format": format,
            "output_path": requested or output_paths.get("markdown", output_paths.get("html", "")),
            "output_paths": output_paths,
            "total_findings": summary["total_findings"],
            "attack_chains": summary["attack_chains"],
        }

    async def _llm_generate_report(
        self, engagement, findings, chains, summary, include_pocs, include_detections, detection_rules=()
    ) -> str:
        findings_text = "\n".join(
            f"- [{f.get('severity', 'info').upper()}] {md_text(f.get('title'))} on {md_text(f.get('target'))} "
            f"(category: {f.get('category', '')}) — {md_text((f.get('description') or '')[:200])}"
            for f in findings
        )
        chains_text = "\n".join(
            f"- {md_text(c.get('name'))}: {md_text(c.get('impact'))} ({len(c.get('steps', []))} steps)"
            for c in chains
        ) if chains else "No attack chains discovered."

        prompt = (
            f"Write a professional penetration test report in Markdown.\n\n"
            f"Engagement: {engagement.get('target', '')} | Scope: {engagement.get('scope', '')}\n"
            f"Summary: {summary['total_findings']} findings, {summary.get('attack_chains', 0)} chains\n"
            f"Severity breakdown: {summary.get('by_severity', {})}\n\n"
            f"Findings (escaped for Markdown; keep the backslashes when you quote them outside code):\n{findings_text}\n\n"
            f"Attack Chains:\n{chains_text}\n\n"
            f"Sections required:\n"
            f"1. Executive Summary (business impact, non-technical)\n"
            f"2. Scope and Methodology\n"
            f"3. Risk Rating Summary (table)\n"
            f"4. Detailed Findings (each with: description, impact, evidence, remediation, CVSS)\n"
            f"5. Attack Chains (narrative showing multi-step paths)\n"
            f"{'6. Detection Rules' + chr(10) if include_detections else ''}"
            f"{'7. PoC Evidence' + chr(10) if include_pocs else ''}"
            f"8. Remediation Roadmap (prioritized)\n"
            f"9. Appendix (methodology, tools used)\n\n"
            f"Write for a CISO audience. Lead with business risk, not technical jargon."
        )
        # The findings are already proven and stored, so a report always comes out:
        # without a usable answer from the model, the built-in one.
        try:
            text = (await self.run_tool_loop(prompt, engagement.get("id", ""))).get("summary") or ""
        except Exception as e:  # noqa: BLE001
            logger.warning("LLM report failed, writing the built-in report instead: %s", e)
            text = ""
        # think() answers with this sentence instead of raising after its first call.
        if not text.strip() or text.startswith("LLM unavailable ("):
            return self._build_markdown_report(engagement, findings, chains, summary, include_pocs, include_detections, detection_rules)
        return _no_live_content(text)

    def _build_markdown_report(self, engagement, findings, chains, summary, include_pocs, include_detections, detection_rules=()):
        verified_count = sum(1 for f in findings if (f.get("verdict") or "") == "verified")
        candidate_count = sum(1 for f in findings if (f.get("verdict") or "candidate") != "verified")
        lines = [
            "# Penetration Test Report",
            "",
            f"**Target:** {md_text(engagement['target'])}",
            f"**Date:** {datetime.now().strftime('%Y-%m-%d')}",
            f"**Scope:** {md_text(engagement['scope'])}",
            f"**Status:** {engagement['status']}",
            "",
            "## Executive Summary",
            "",
            f"Vulnerability findings: {summary.get('vulnerability_findings', summary['total_findings'])}",
            f"Informational / recon: {summary.get('informational_findings', 0)}",
            # The earned-verdict layer: VERIFIED findings were re-proven by a
            # machine-checkable oracle; candidates are reported but unproven.
            f"Verified by oracle: {verified_count}  ·  Candidates: {candidate_count}",
            f"Attack chains discovered: {summary['attack_chains']}",
            "",
            "### Severity Breakdown",
            "",
        ]

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = summary["by_severity"].get(sev, 0)
            lines.append(f"- **{sev.upper()}:** {count}")

        from engine.finding_triage import partition

        def _verdict_label(f):
            return "✅ VERIFIED" if (f.get("verdict") or "") == "verified" else "candidate"

        def _render(f):
            block = [
                f"### [{f['severity'].upper()}] {md_text(f['title'])}  —  {_verdict_label(f)}",
                "",
                md_block(f["description"]),
                "",
                f"- **Verdict:** {_verdict_label(f)}"
                + ("  (re-proven by an oracle)" if (f.get('verdict') or '') == 'verified' else "  (reported, not oracle-confirmed)"),
                f"- **Target:** {md_text(f['target'])}",
                f"- **Category:** {md_text(f['category'])}",
                f"- **Tool:** {md_text(f.get('tool_source', 'N/A'))}",
                "",
            ]
            if f.get("remediation"):
                block.extend([f"**Remediation:** {md_block(f['remediation'])}", ""])
            return block

        vulns, info = partition(findings)

        lines.extend(["", "## Findings", ""])
        if vulns:
            for f in vulns:
                lines.extend(_render(f))
        else:
            lines.extend(["No vulnerability findings.", ""])

        if info:
            lines.extend([
                "## Informational & Recon",
                "",
                "Context and hardening observations, not vulnerability findings.",
                "",
            ])
            for f in info:
                lines.extend(_render(f))

        if chains:
            lines.extend(["## Attack Chains", ""])
            for c in chains:
                lines.extend([
                    f"### {md_text(c['name'])}",
                    "",
                    md_block(c.get("description", c.get("impact", ""))),
                    "",
                    f"**Impact:** {md_block(c['impact'])}",
                    "",
                    "**Steps:**",
                    "",
                ])
                for i, step in enumerate(c["steps"], 1):
                    action = md_text(step.get("action", ""))
                    sev = step.get("severity", "")
                    sev_str = f" ({sev})" if sev else ""
                    lines.append(f"{i}. {action}{sev_str}")
                lines.append("")

        if include_detections and detection_rules:
            lines.extend(["## Detection Rules", ""])
            for rule in detection_rules:
                lines.extend([f"### [{md_text(rule['format'].upper())}] {md_text(rule['description'])}", "", md_fence(rule["rule"]), ""])

        return "\n".join(lines)
