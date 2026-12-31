"""What the agent-loop handlers share: the target's URL, and saving what they find."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from engine.exec_context import current_findings_db
from engine.http_client import client_session
from engine.probes.primitives import with_scheme
from engine.working_memory import FindingRef, WorkingMemory

logger = logging.getLogger("zidonghua-shentou.handlers.persistence")


async def settle_target(memory: WorkingMemory) -> bool:
    """Give a target without a scheme the one it answers on, for the rest of the
    engagement. False when it answers on neither, and then nothing can be tested."""
    if "://" in memory.target:
        return True
    async with client_session() as session:
        url, answered = await with_scheme(session, memory.target)
    if answered:
        memory.target = url
    return answered


async def record_findings(
    memory: WorkingMemory,
    findings: list[dict[str, Any]],
    bug_class_for: Callable[[dict[str, Any]], str],
) -> None:
    """Add findings to working memory and to the findings DB together.

    Handlers used to write to working memory only. The CLI reads the DB, so it
    reported zero findings and dropped everything the model had found (#58).

    A finding the engagement already has (same title and target) is skipped,
    since the model may run a probe twice. Without a DB in context, as in a
    standalone probe run, working memory is still updated.
    """
    db = current_findings_db.get()
    known: dict[tuple[str, str], str] = {}
    if db is not None and findings:
        rows = await db.get_findings(engagement_id=memory.engagement_id, include_unverified=True)
        known = {finding_key(row): row["id"] for row in rows}

    for finding in findings:
        if db is not None:
            if finding_key(finding) in known:
                continue
            finding["engagement_id"] = memory.engagement_id
            try:
                finding["id"] = known[finding_key(finding)] = await db.add_finding(finding)
            except Exception as exc:  # noqa: BLE001 - a full disk must not end the scan
                logger.error("could not save finding %r: %s", finding.get("title"), exc)
        memory.add_finding(
            FindingRef(
                id=finding.get("id") or "",
                severity=finding.get("severity", "info"),
                category=finding.get("category", "discovery"),
                bug_class=bug_class_for(finding),
                target=finding.get("target", ""),
                poc_status=finding.get("poc_status", "pending"),
            )
        )


def finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    """What makes two findings the same one within an engagement."""
    return finding.get("title") or "", finding.get("target") or ""
