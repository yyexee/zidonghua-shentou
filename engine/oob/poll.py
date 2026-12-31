"""Poll an OAST collaborator and materialize pending OOB findings.

Shared by MCP ``poll_oob`` and the CLI (``ptai oast poll``, and auto-poll
at the end of ``ptai start --oast-server``). Verdicts still come from
``OASTCallbackOracle``, never from the LLM.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("zidonghua-shentou.oob.poll")


def _storable(text: str | None) -> str:
    """Bytes outside UTF-8 arrive as lone surrogates, which no file or report can hold."""
    return (text or "").encode("utf-8", "backslashreplace").decode()


def _claim_shown_by(pending: dict[str, Any], inter: Any) -> tuple[dict[str, Any], bool]:
    """The finding this callback supports, and whether it proves the probe's claim.

    A callback shows that something opened the planted address. For SSRF, XXE and
    SQL injection that is the claim. For stored XSS the claim is that a browser ran
    the payload, and only the path the script works out shows that.
    """
    from engine.oob.payloads import STORED_XSS_SCRIPT_PATH

    template = dict(pending.get("finding_template") or {})
    if "xss_stored" not in (template.get("bug_class"), template.get("category")):
        return template, True
    # Both claims share one id, so the proven one replaces the other.
    template["id"] = f"oob-{pending['id']}"
    if STORED_XSS_SCRIPT_PATH in (inter.raw_request or ""):
        return template, True
    template.update(
        title=f"Address in stored content was opened from outside: {template.get('target', '')}",
        severity="info",
        evidence=(
            "Something opened the address inside the stored payload, but not the path its script would have built. "
            "Link previews, mail filters and crawlers do that too, so this does not show that the payload ran in a browser."
        ),
    )
    return template, False


async def poll_pending_oob(
    *,
    engagement_id: str,
    db: Any,
    event_bus: Any = None,
    timeout: int = 60,
    interval: int = 5,
    evidence_dir: str | None = None,
) -> dict[str, Any]:
    """Poll Interactsh / the local collaborator for callbacks.

    Returns ``confirmed``, ``unproven``, ``expired``, ``server``. ``unproven``
    holds callbacks that arrived without proving the probe's claim; they are
    stored as candidates. When no OOB session is
    live, still expires stale pending rows so a later poll is not dragged
    by leftovers.
    """
    import engine.oast_severity as oast_severity
    from engine.evidence import EvidenceCollector
    from engine.oob import registry as oob_registry
    from engine.oob.client import OOBClient
    from engine.oob.registry import cached_session
    from engine.receipt import Verdict
    from engine.verifier import OASTCallbackOracle, Verifier

    timeout = max(1, min(int(timeout), 300))
    interval = max(1, min(int(interval), 60))

    local = oob_registry._local_mode()
    session = None if local else cached_session(engagement_id)
    collab = oob_registry.running_local_collaborator() if local else None

    if (not local and session is None) or (local and collab is None):
        expired = await db.expire_pending_oob(
            engagement_id, datetime.now(timezone.utc).isoformat(),
        )
        return {
            "engagement_id": engagement_id,
            "confirmed": [],
            "unproven": [],
            "expired": expired,
            "server": None,
            "message": "no OOB session — fire an OOB-enabled probe first",
        }

    collector = EvidenceCollector(
        base_dir=evidence_dir or os.getenv("PENTEST_EVIDENCE_DIR", "evidence"),
    )
    verifier = Verifier(event_bus=event_bus)
    server_url_str = (
        f"local://{collab.host}:{collab.port}" if local else session.server_url
    )
    client = None if local else OOBClient(
        server_url=session.server_url, token=session.token,
    )
    confirmed: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    unproven: list[dict[str, Any]] = []
    seen: set[tuple[str, bool]] = set()

    async def _fetch() -> list[Any]:
        if local:
            return await oob_registry.poll_local(engagement_id)
        try:
            return await client.poll(session)
        except Exception as exc:  # noqa: BLE001
            logger.warning("poll_oob: poll failed: %s", exc)
            return []

    async def _handle(inter: Any) -> None:
        if (inter.full_id, True) in seen:
            return
        inter = replace(inter, raw_request=_storable(inter.raw_request), raw_response=_storable(inter.raw_response))
        pending = await db.find_pending_oob_by_full_id(engagement_id, inter.full_id)
        if not pending:
            logger.info(
                "poll_oob: orphan interaction full_id=%s remote=%s",
                inter.full_id, inter.remote_address,
            )
            seen.add((inter.full_id, True))
            return
        template, proves_claim = _claim_shown_by(pending, inter)
        if (inter.full_id, proves_claim) in seen:
            return
        seen.add((inter.full_id, proves_claim))

        record_text = (
            f"PROTOCOL: {inter.protocol}\n"
            f"FULL_ID: {inter.full_id}\n"
            f"REMOTE_ADDRESS: {inter.remote_address}\n"
            f"TIMESTAMP: {inter.timestamp}\n"
            f"Q_TYPE: {inter.q_type}\n"
            f"{'=' * 60}\n"
            f"RAW_REQUEST:\n{inter.raw_request}\n"
            f"{'=' * 60}\n"
            f"RAW_RESPONSE:\n{inter.raw_response}\n"
        )
        # The whole id: its first 20 characters are the same for every probe of a session.
        finding_id_stub = "oob-" + inter.full_id
        artifact = await collector.store_raw(
            engagement_id=engagement_id,
            finding_id=finding_id_stub,
            artifact_type="oob_interaction",
            filename=f"oob_{inter.full_id}.txt",
            content=record_text,
        )

        template["engagement_id"] = engagement_id
        existing_evidence = template.get("evidence_artifacts") or []
        template["evidence_artifacts"] = list(existing_evidence) + [{
            "artifact_id": artifact.id,
            "type": "oob_interaction",
            "sha256": artifact.sha256,
            "filename": artifact.filename,
            "protocol": inter.protocol,
            "remote_address": inter.remote_address,
            "timestamp": inter.timestamp,
        }]

        finding_id = await db.add_finding(template)
        summary = {
            "finding_id": finding_id,
            "title": template.get("title", "(unknown)"),
            "severity": template.get("severity", "info"),
            "probe_name": pending.get("probe_name", ""),
            "interaction": {
                "protocol": inter.protocol,
                "full_id": inter.full_id,
                "remote_address": inter.remote_address,
            },
        }
        if not proves_claim:
            # Still pending, so the callback that does prove it can come later.
            unproven.append(summary)
            return
        unproven[:] = [u for u in unproven if u["finding_id"] != finding_id]
        await db.mark_pending_oob_matched(pending["id"])

        try:
            planted = str(pending.get("payload_subdomain", "")).split(".", 1)[0]
            oracle = OASTCallbackOracle(planted_token=planted, interactions=[inter])
            receipt = await verifier.verify_candidate(
                engagement_id=engagement_id, finding_id=finding_id, oracle=oracle,
            )
            if receipt.verdict == Verdict.verified:
                await db.update_finding_verdict(
                    finding_id, receipt.verdict.value, receipt.model_dump_json(),
                )
                try:
                    if oast_severity.oast_severity_calibration_enabled():
                        new_sev = oast_severity.calibrate_oast_severity(
                            oracle_kind="oast",
                            verdict="verified",
                            severity=template.get("severity", "info"),
                            impact_proven=False,
                            bug_class=(
                                template.get("bug_class")
                                or template.get("category")
                                or ""
                            ),
                        )
                        if new_sev and new_sev != template.get("severity"):
                            await db.update_finding_severity(finding_id, new_sev)
                            template["severity"] = new_sev
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "poll_oob: oast severity calibration failed for %s: %s",
                        finding_id, exc,
                    )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "poll_oob: oast verdict stamp failed for %s: %s", finding_id, exc,
            )

        confirmed.append({**summary, "severity": template.get("severity", "info")})

    try:
        async with contextlib.AsyncExitStack() as stack:
            if client is not None:
                await stack.enter_async_context(client)
            while time.monotonic() < deadline:
                for inter in await _fetch():
                    try:
                        await _handle(inter)
                    except Exception as exc:  # noqa: BLE001
                        # Each one is handed out once, so the others must not be lost with it.
                        logger.warning("poll_oob: interaction %r not stored: %s", inter.full_id, exc)
                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(interval)
    except Exception as exc:  # noqa: BLE001
        logger.exception("poll_oob failed: %s", exc)

    expired = await db.expire_pending_oob(
        engagement_id, datetime.now(timezone.utc).isoformat(),
    )

    return {
        "engagement_id": engagement_id,
        "confirmed": confirmed,
        "unproven": unproven,
        "expired": expired,
        "server": server_url_str,
    }
