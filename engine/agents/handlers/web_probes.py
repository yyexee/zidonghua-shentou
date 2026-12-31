"""Agent-loop handlers wrapping SPA probes.

Each handler:
  1. Calls the underlying probe (which talks to the live target).
  2. Translates the probe's finding dicts into FindingRef rows in
     working memory.
  3. Marks coverage on the (endpoint, bug-class) pair.
  4. Returns an Observation describing what happened.
"""
from __future__ import annotations

import logging
from typing import Any

from agents.web.spa_probes import (
    probe_ftp_leak,
    probe_jwt_alg_none,
    probe_login_sqli_bypass,
)
from engine.agent_loop import Observation, register_handler
from engine.agents.handlers.persistence import record_findings, settle_target
from engine.http_client import client_session
from engine.probes.primitives import split_target
from engine.working_memory import EndpointKey, WorkingMemory

logger = logging.getLogger("zidonghua-shentou.handlers.web_probes")

HANDLER_BUG_CLASSES: tuple[str, ...] = (
    "jwt_alg_none",
    "sqli",
    "auth_bypass",
    "exposed_admin",
    "vulnerable_dep",
)


def _bug_class_for_finding(f: dict[str, Any], default: str) -> str:
    title = (f.get("title") or "").lower()
    if "jwt" in title and "alg" in title and "none" in title:
        return "jwt_alg_none"
    if "sql injection" in title or "sqli" in title:
        return "sqli"
    if "without authentication" in title or "without auth" in title:
        return "auth_bypass"
    if "vulnerable npm dependencies" in title or "known advisories" in title:
        return "vulnerable_dep"
    return default


def _not_answering(memory: WorkingMemory, action_name: str) -> Observation:
    return Observation(action_name=action_name, success=False, error=f"probe not run: {memory.target} answers neither https nor http")


async def handle_jwt_alg_none_probe(
    memory: WorkingMemory, args: dict[str, Any]
) -> Observation:
    endpoints = args.get("endpoints") or [
        "/api/Users/", "/rest/admin/application-configuration", "/rest/user/whoami",
    ]
    if not await settle_target(memory):
        return _not_answering(memory, "probe.jwt_alg_none")
    base = split_target(memory.target)[0]
    findings_before = len(memory.findings)
    try:
        async with client_session() as session:
            findings = await probe_jwt_alg_none(session, base, endpoints)
    except Exception as e:
        logger.warning("probe_jwt_alg_none failed: %s", e)
        return Observation(action_name="probe.jwt_alg_none", success=False, error=str(e))

    await record_findings(memory, findings, lambda f: _bug_class_for_finding(f, default="jwt_alg_none"))

    for ep in endpoints:
        memory.add_endpoint(EndpointKey("GET", ep))
        memory.coverage.mark_tried(
            EndpointKey("GET", ep), "jwt_alg_none", hit=any(
                _bug_class_for_finding(f, default="") == "jwt_alg_none" for f in findings
            ),
        )

    return Observation(
        action_name="probe.jwt_alg_none",
        success=True,
        findings_added=len(memory.findings) - findings_before,
        endpoints_added=len(endpoints),
    )


async def handle_sqli_login_probe(
    memory: WorkingMemory, args: dict[str, Any]
) -> Observation:
    if not await settle_target(memory):
        return _not_answering(memory, "probe.sqli_login")
    base = split_target(memory.target)[0]
    findings_before = len(memory.findings)
    endpoints_before = len(memory.endpoints_seen)
    try:
        async with client_session() as session:
            findings = await probe_login_sqli_bypass(session, base)
    except Exception as e:
        logger.warning("probe_login_sqli_bypass failed: %s", e)
        return Observation(action_name="probe.sqli_login", success=False, error=str(e))

    await record_findings(memory, findings, lambda _f: "sqli")
    for f in findings:
        target = f.get("target") or ""
        if target.startswith(base):
            path = target[len(base):]
            memory.add_endpoint(EndpointKey("POST", path))
            memory.coverage.mark_tried(EndpointKey("POST", path), "sqli", hit=True)

    return Observation(
        action_name="probe.sqli_login",
        success=True,
        findings_added=len(memory.findings) - findings_before,
        endpoints_added=len(memory.endpoints_seen) - endpoints_before,
    )


async def handle_ftp_leak_probe(
    memory: WorkingMemory, args: dict[str, Any]
) -> Observation:
    if not await settle_target(memory):
        return _not_answering(memory, "probe.ftp_leak")
    base = split_target(memory.target)[0]
    findings_before = len(memory.findings)
    try:
        async with client_session() as session:
            findings = await probe_ftp_leak(session, base)
    except Exception as e:
        logger.warning("probe_ftp_leak failed: %s", e)
        return Observation(action_name="probe.ftp_leak", success=False, error=str(e))

    await record_findings(memory, findings, lambda f: _bug_class_for_finding(f, default="exposed_admin"))

    memory.add_endpoint(EndpointKey("GET", "/ftp/"))
    memory.coverage.mark_tried(
        EndpointKey("GET", "/ftp/"), "exposed_admin", hit=bool(findings)
    )
    return Observation(
        action_name="probe.ftp_leak",
        success=True,
        findings_added=len(memory.findings) - findings_before,
        endpoints_added=1,
    )


# Register at import time so importing this module wires the handlers in.
register_handler("probe.jwt_alg_none", handle_jwt_alg_none_probe)
register_handler("probe.sqli_login", handle_sqli_login_probe)
register_handler("probe.ftp_leak", handle_ftp_leak_probe)
