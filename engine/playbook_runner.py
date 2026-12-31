"""Execute a playbook: walk planned phases and run tools against the target.

Dry-run stays in ``engine.playbook.plan_phases``. This runner is what
``ptai playbook run --execute`` calls. Scope is the engagement target.
Missing binaries and manual wrap-up phases are skipped, not faked.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import replace
from typing import Any

import httpx

from engine import adaptive_pacing
from engine.exec_context import exec_context
from engine.http_client import shared_pacing_state
from engine.orchestrator import engagement_context
from engine.playbook import Phase, Playbook, PlaybookError, check_args, decide_phase, tool_flags
from engine.playbook_conditions import ConditionContext
from engine.scope import ScopeEnforcer, build_enforcer, reset_current_scope, set_current_scope

logger = logging.getLogger("zidonghua-shentou.playbook")

_TARGET_BAD_CHARS = set(";|&`$<>\n\r\t\\")

_BUILTIN = {
    "builtin_http_headers": "scan_http_headers",
    "builtin_ssl_check": "check_ssl",
    "builtin_dns_enum": "check_dns",
    "builtin_port_scan": "scan_ports",
    "builtin_path_scan": "scan_common_paths",
    "builtin_secret_scan": "scan_secrets_in_response",
}


# SecurityTool.execute defaults to 600s, which only became reachable once
# 621e78e paced the scanners to the declared rate.
_TOOL_TIMEOUT_S = 120.0

def _validate_target(target: str) -> None:
    if not (target or "").strip():
        raise PlaybookError("required input 'target' is empty")
    found = _TARGET_BAD_CHARS.intersection(target)
    if found:
        raise PlaybookError(f"target contains shell metacharacters: {sorted(found)}")


class _NotRunError(Exception):
    """A tool did not run, or gave no usable result. The text says why."""


def _with_flags(tool: Any, flags: list[tuple[str, str | None]], target: str) -> Any:
    """A copy of ``tool`` that also passes a phase's flags, each in place of the wrapper's own value for it."""
    from tools.registry import _host_and_port

    if _host_and_port(target)[1]:
        # The target names its port: scan that one, as the wrapper does.
        flags = [f for f in flags if f[0] not in ("-p", "--top-ports")]
    base = tool.build_args

    def build(t: str, a: dict[str, Any] | None) -> list[str]:
        argv = list(base(t, a))
        for flag, value in flags:
            if value is None:
                argv += [] if flag in argv else [flag]
                continue
            if flag in argv:
                at = argv.index(flag)
                del argv[at:at + 2]
            if flag == "-p":
                argv = [w for w in argv if not re.match(r"-p[\d-]", w)] + [f"-p{value}"]
            else:
                argv += [flag, value]
        return argv

    return replace(tool, build_args=build)


async def _llm_redteam(target: str, schema: str) -> list[dict[str, Any]]:
    from agents.llm_redteam import LLMRedTeamAgent, LLMTargetAdapter
    from engine.auth_session import pace_client

    if schema not in ("openai", "simple"):
        raise _NotRunError(f"schema {schema!r} is not supported here; use openai or simple")
    found: list[dict[str, Any]] = []

    class _Collect:
        async def add_finding(self, finding: dict[str, Any]) -> None:
            found.append(finding)

    adapter = LLMTargetAdapter(url=target, schema=schema)
    async with httpx.AsyncClient(timeout=adapter.timeout) as client:
        await pace_client(client)
        report = await LLMRedTeamAgent(adapter, db=_Collect(), concurrency=1).run(engagement_id="playbook", client=client)
    errors = [r.error for r in report.results if r.error]
    if errors and len(errors) == report.total:
        raise _NotRunError(f"no probe got an answer from the model: {errors[0]}")
    if errors:
        logger.warning("llm_redteam: %d of %d probes got no answer from the model: %s", len(errors), report.total, errors[0])
    for finding in found:
        del finding["engagement_id"]
    return found


class PlaybookRunner:
    """``authenticator`` is the login for the playbook's ``auth_profile``; the caller resolves the profile."""

    def __init__(self, registry: Any, db: Any, scope: ScopeEnforcer | None = None, authenticator: Any = None):
        self.registry = registry
        self.db = db
        self.scope = scope
        self.authenticator = authenticator

    async def execute(self, playbook: Playbook, inputs: dict[str, str]) -> dict[str, Any]:
        target = (inputs.get("target") or "").strip()
        _validate_target(target)
        intensity = playbook.intensity or "normal"
        scope = self.scope or build_enforcer(target)
        allowed, why = scope.check(target)
        if not allowed:
            raise PlaybookError(f"refusing to run against {target}: {why}")
        check_args(playbook)
        self._check_auth(playbook)

        eng: dict[str, Any] = {"id": "", "target": target, "intensity": intensity}
        if self.db is not None:
            eng = await self.db.create_engagement(
                target=target,
                scope="playbook",
                rules_of_engment="",
                intensity=intensity,
                scope_json=json.dumps(scope.summary()),
            )
        engagement_id = eng["id"]
        # The playbook's own intensity and scope, for every tool and scanner in it.
        with engagement_context(eng), exec_context(engagement_id, self.db):
            token = set_current_scope(scope)
            try:
                return await self._run_phases(playbook, target, scope, engagement_id, inputs)
            except asyncio.CancelledError:
                if self.db is not None:
                    await self.db.update_engagement_status(engagement_id, "interrupted")
                raise
            finally:
                reset_current_scope(token)

    def _check_auth(self, playbook: Playbook) -> None:
        """Raise unless the playbook's login is there and has a tool that uses it."""
        used = any("authenticated_scan" in p.tools for p in playbook.phases)
        if used != bool(playbook.auth_profile):
            raise PlaybookError(
                f"{playbook.name}: auth_profile and the authenticated_scan tool go together. "
                "Only that tool logs in; every other tool runs without the session."
            )
        if used and self.authenticator is None:
            raise PlaybookError(f"{playbook.name}: auth_profile {playbook.auth_profile!r} was not resolved to a login")

    async def _run_phases(
        self, playbook: Playbook, target: str, scope: ScopeEnforcer, engagement_id: str, inputs: dict[str, str]
    ) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        tools_run: list[str] = []
        tools_skipped: list[str] = []
        skip_reasons: dict[str, str] = {}
        phases_run: list[str] = []
        phases_skipped: list[str] = []

        ctx = ConditionContext(findings=findings, phase_results={})
        skipped: set[str] = set()
        for phase in playbook.phases:
            will_run, reason = decide_phase(phase, ctx, skipped)
            if phase.manual or not will_run:
                phases_skipped.append(phase.id)
                logger.info("playbook skip phase %s (%s)", phase.id, reason or "manual")
                continue
            phases_run.append(phase.id)
            for name in phase.tools:
                allowed, why = scope.check(target, name)
                if not allowed:
                    tools_skipped.append(name)
                    skip_reasons[name] = why
                    logger.warning("playbook scope blocked %s: %s", name, why)
                    continue
                try:
                    emitted = await self._run_one(name, target, phase, scope, inputs)
                except Exception as exc:  # noqa: BLE001
                    tools_skipped.append(name)
                    skip_reasons[name] = str(exc) or type(exc).__name__
                    logger.warning("playbook tool %s did not run: %s", name, skip_reasons[name])
                    continue
                if emitted and all(f.get("category") == "error" for f in emitted):
                    # A built-in scanner reports that it could not look as a finding. It is kept, but it is no result.
                    tools_skipped.append(name)
                    skip_reasons[name] = str(emitted[0].get("title") or "it failed")
                else:
                    tools_run.append(name)
                for finding in emitted:
                    finding.setdefault("engagement_id", engagement_id)
                    finding.setdefault("tool_source", name)
                    findings.append(finding)
                    if self.db is not None:
                        await self.db.add_finding(finding)

        halted = adaptive_pacing.halted(shared_pacing_state()) or ""
        if halted:
            logger.warning("playbook %s halted: %s", playbook.name, halted)
        if self.db is not None and engagement_id:
            if halted:
                await self.db.update_engagement_status(engagement_id, "halted", halted)
            else:
                await self.db.update_engagement_status(engagement_id, "completed")

        return {
            "playbook": playbook.name,
            "target": target,
            "engagement_id": engagement_id,
            "status": "halted" if halted else "complete",
            "findings_count": len(findings),
            "phases_run": phases_run,
            "phases_skipped": phases_skipped,
            "tools_run": tools_run,
            "tools_skipped": tools_skipped,
            "skip_reasons": skip_reasons,
        }

    async def _run_one(
        self, name: str, target: str, phase: Phase, scope: ScopeEnforcer, inputs: dict[str, str]
    ) -> list[dict[str, Any]]:
        if name == "llm_redteam":
            return await _llm_redteam(target, inputs.get("schema") or "openai")
        if name == "authenticated_scan":
            from engine.authenticated_scan import run_authenticated_scan

            scan = await run_authenticated_scan(target, authenticator=self.authenticator, scope=scope)
            return list(scan["findings"])
        builtin = _BUILTIN.get(name)
        if builtin:
            from engine import scanners

            result = await getattr(scanners, builtin)(target)
            return list(result or []) if isinstance(result, list) else []

        tool = self.registry.get_tool(name) if self.registry else None
        if tool is None and name == "builtin_whois" and self.registry:
            tool = self.registry.get_tool("whois")
        if tool is None:
            raise _NotRunError("no tool of this name")
        if not tool.is_installed():
            raise _NotRunError("not installed")
        if flags := tool_flags(phase, name):
            # As args too, so the result cache tells this run from one with other flags.
            result = await _with_flags(tool, flags, target).execute(
                target, args={"flags": [list(f) for f in flags]}, timeout=_TOOL_TIMEOUT_S
            )
        else:
            result = await tool.execute(target, timeout=_TOOL_TIMEOUT_S)
        found = list(result.get("findings") or [])
        if result.get("skipped") or (result.get("error") and not found):
            raise _NotRunError(str(result.get("skip_reason") or result.get("error") or "skipped"))
        return found
