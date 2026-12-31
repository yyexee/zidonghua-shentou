"""
zidonghua-shentou MCP Server

Exposes 52 security tools via the Model Context Protocol.
Connects to Claude, GPT, Copilot, or any MCP-compatible client.

AUTHORIZED TARGETS ONLY. Every tool exposed here performs real network
or host operations. Calling client (the LLM agent) and the operator
behind it are solely responsible for ensuring written authorization
exists for every target. See https://yyexee.github.io/zidonghua-shentou/aup.
"""

import asyncio
import inspect
import logging
import os
import re
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from fastmcp import Context, FastMCP
from pydantic import BaseModel, Field

from engine import adaptive_pacing
from engine.auth_handler import AuthCredentials
from engine.events import EventBus
from engine.exec_context import exec_context
from engine.exporters.contract import shareable_finding
from engine.findings_db import FindingsDB
from engine.http_client import client_session, shared_pacing_state
from engine.orchestrator import AgentOrchestrator, engagement_context
from engine.probes._safety import host_allowed
from engine.scope import build_enforcer, get_current_scope, set_current_scope
from mcp_server.old_database import warn_about_old_database
from tools.registry import ToolRegistry, _is_local_path

logger = logging.getLogger("zidonghua-shentou.mcp")

# Server start anchor for the health() tool's uptime calculation.
_SERVER_START_MONOTONIC = time.monotonic()

class _FullDocstringFastMCP(FastMCP):
    # fastmcp publishes only the docstring text before its first Args:,
    # Returns: or other "Title:" block, and fastmcp 4 cuts at any of them.
    # These docstrings are written for the outer LLM, so publish them whole.
    def tool(self, name_or_fn=None, **kwargs):
        if name_or_fn is not None or "description" in kwargs:
            return super().tool(name_or_fn, **kwargs)
        register = super().tool
        return lambda fn: register(description=inspect.getdoc(fn), **kwargs)(fn)


# Initialize MCP server
mcp = _FullDocstringFastMCP("zidonghua-shentou")


# Detached background engagements. asyncio keeps only a weak reference to a
# task, so a fire-and-forget create_task() can be garbage-collected mid-run,
# silently leaving an engagement stuck "running". Hold a strong reference until
# the task finishes, then drop it.
_BACKGROUND_TASKS: set[asyncio.Task] = set()


# Ceiling for an operator-invoked single tool run (MCP run_tool).
_RUN_TOOL_TIMEOUT_S = 600.0

# How long generate_report waits for the file, below MCP clients' ~60s timeout.
_REPORT_WAIT_S = 20.0

# How long close_engagement waits for a stopped scan to end its tools.
_CLOSE_WAIT_S = 20.0

_SCOPES = ("recon", "web", "ad", "cloud", "mobile", "full")
_INTENSITIES = ("stealth", "safe", "normal", "aggressive")


def _invalid_choice(scope: str, intensity: str) -> str:
    """Why a scan cannot start with these, or "". An unknown scope ran no phase and still completed."""
    if scope not in _SCOPES:
        return f"invalid scope: {scope!r}; valid: {', '.join(_SCOPES)}"
    if intensity not in _INTENSITIES:
        return f"invalid intensity: {intensity!r}; valid: {', '.join(_INTENSITIES)}"
    return ""


def _spawn(coro: Any) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    return task


# The scans started here, by engagement id, so that close_engagement can stop them.
_SCAN_TASKS: dict[str, list[asyncio.Task]] = {}


def _spawn_scan(eng_id: str, coro: Any) -> None:
    _SCAN_TASKS.setdefault(eng_id, []).append(_spawn(coro))


# The orchestrator of each engagement running in this process, by engagement id.
_LIVE_ORCHESTRATORS: dict[str, AgentOrchestrator] = {}

# Assessments started here, by engagement id: what each one is and how it ended.
_ASSESSMENTS: dict[str, list[dict[str, str]]] = {}


def _run_orchestrator() -> AgentOrchestrator:
    """An orchestrator for one run, configured like the shared one.

    Credentials and recon context live on the orchestrator and runs overlap
    here, so on a shared one a scan logged in with the previous scan's session.
    """
    shared = get_orchestrator()
    if not isinstance(shared, AgentOrchestrator):
        return shared
    return AgentOrchestrator(shared.db, llm=shared.llm, scope=shared.scope, event_bus=shared._events)


def _run_assessment(eng_id: str, name: str, work: Callable[[], Awaitable[str | None]], owns_status: bool) -> None:
    """Run one assessment as a detached task and record how it ended.

    ``owns_status`` is False when the caller named an existing engagement. The
    scan that created it sets its status, and may still be running or have been
    halted, so this one reports only through get_engagement_status.

    ``work`` returns why the scan was halted, or None when it ran to its end.
    """
    entry = {"assessment": name, "status": "running", "reason": ""}
    _ASSESSMENTS.setdefault(eng_id, []).append(entry)
    db = get_findings_db()

    async def _run() -> None:
        from engine.auth_session import AuthError
        from engine.authenticated_scan import ScanTargetError

        try:
            halt_reason = await work()
        except asyncio.CancelledError:
            entry.update(status="interrupted", reason="stopped before it was finished")
            raise
        except Exception as exc:  # noqa: BLE001 - a background task must not escape
            logger.exception("%s on engagement %s failed", name, eng_id)
            login_failed = isinstance(exc, AuthError) and not isinstance(exc, ScanTargetError)
            reason = f"{'authentication failed' if login_failed else type(exc).__name__}: {exc}"
            entry.update(status="failed", reason=reason)
            if owns_status:
                await db.update_engagement_status(eng_id, "failed", reason=reason)
            return
        entry.update(status="halted" if halt_reason else "completed", reason=halt_reason or "")
        if owns_status and halt_reason:
            await db.update_engagement_status(eng_id, "halted", reason=halt_reason)
        elif owns_status:
            await db.update_engagement_status(eng_id, "completed")

    _spawn_scan(eng_id, _run())


def _default_engagement(target: str, engagement_id: str = "") -> dict[str, Any]:
    """What a call with no saved engagement runs under: its own target at the normal rate, never no rate."""
    return {"id": engagement_id, "target": target, "intensity": "normal", "respect_rate_limits": True}


@contextmanager
def _scan_context(engagement: dict[str, Any], target: str, *, local: bool = False) -> Iterator[None]:
    """The engagement's rate, safety flags, scope and database, as the orchestrator sets them for a phase.

    `local` means the target is no host: a file, a radio, a person's name. A
    scope names hosts, so it would refuse even the target the caller gave.
    """
    eng_id = engagement["id"]

    def lift_halt() -> None:
        # The halt is the engagement's: another scan still running on it has to see it.
        running = [a for a in _ASSESSMENTS.get(eng_id, []) if a["status"] == "running"]
        if eng_id not in _LIVE_ORCHESTRATORS and len(running) <= 1:
            adaptive_pacing.reset(shared_pacing_state())

    with engagement_context(engagement), exec_context(eng_id, get_findings_db()):
        if local or (_is_local_path(target) and not build_enforcer(target).check(target)[0]):
            set_current_scope(None)
        lift_halt()
        try:
            yield
        finally:
            lift_halt()


def _outside_scope(engagement: dict[str, Any], target: str) -> str:
    """Why the engagement's scope refuses this target, or "".

    The scanners skip what the scope refuses, so without asking first a scan of
    an excluded host ended as completed, without a word about it.
    """
    if _is_local_path(target):
        return ""
    if engagement.get("strict_scope") and not engagement.get("program") and not host_allowed(target, engagement["target"]):
        return f"strict_scope allows only {engagement['target']}"
    try:
        with engagement_context(engagement):
            scope = get_current_scope()
    except (OSError, ValueError) as exc:
        return str(exc)
    allowed, why = scope.check(target, "MCP call") if scope else (True, "")
    return "" if allowed else why


async def _login_for(engagement: dict[str, Any], auth: dict[str, Any]) -> AuthCredentials | None:
    """Log in at the engagement's own rate. None when that gives no session."""
    try:
        with engagement_context(engagement):
            return await _resolve_auth_to_credentials(auth)
    except (OSError, ValueError) as exc:
        logger.warning("engagement %s: login not attempted: %s", engagement["id"], exc)
        return None


def _launch_engagement(
    engagement: dict[str, Any],
    auth_creds: AuthCredentials | None = None,
) -> None:
    """Run the orchestrator as a detached task. Callers poll status/findings.

    A fire-and-forget create_task() can be GC'd mid-run; ``_spawn`` holds a
    strong reference until the task finishes.
    """
    eng_id = engagement["id"]
    db = get_findings_db()

    async def _run() -> None:
        try:
            orch = _LIVE_ORCHESTRATORS[eng_id] = _run_orchestrator()
            orch.set_auth(auth_creds or AuthCredentials())
            await orch.start_engagement(engagement, on_progress=None)
        except Exception as e:
            logger.exception("engagement %s failed: %s", eng_id, e)
            await db.update_engagement_status(eng_id, "failed", reason=f"{type(e).__name__}: {e}")
        finally:
            _LIVE_ORCHESTRATORS.pop(eng_id, None)

    _spawn_scan(eng_id, _run())


async def _guarding_programs(target: str, tool: str) -> list[str]:
    """Programs whose rules a request to ``target`` has to run under.

    A host named by a saved profile is guarded whether or not a scan is
    running: the guard used to lapse when the engagement finished, which is
    when a host model makes its follow-up calls. Loopback is exempt from that
    match and guarded only while a program engagement on it is running.
    """
    from engine.bugbounty import program_scope, programs_naming

    names = programs_naming(target)
    if names:
        return names
    for eng_id, prog in await get_findings_db().running_programs():
        try:
            enforcer = program_scope({"program": prog})
        except (FileNotFoundError, ValueError) as exc:
            logger.warning("engagement %s: program %r has no usable profile: %s", eng_id, prog, exc)
            continue
        # may_reach also says yes to a range, a list or a malformed target that check refuses.
        if prog not in names and (enforcer.may_reach(target) or enforcer.check(target, f"bounty-guard:{tool}")[0]):
            names.append(prog)
    return names


async def _bounty_refusal(target: Any, tool: str) -> dict[str, Any] | None:
    """Refuse a call aimed at a bug bounty program's host.

    These tools send outside an engagement's controls: no program rate, no
    attribution, no strict scope, and some fire concurrently
    (scan_paths_builtin sends ~60 requests at once). In bug bounty mode the
    governed paths are start_engagement(program=...), then run_probe and
    http_request under that engagement. Non-HTTP targets match no program
    and pass.
    """
    targets = [target] if isinstance(target, str) else list(target or [])
    for t in targets:
        programs = await _guarding_programs(t, tool) if t else []
        if programs:
            return {
                "error": (
                    f"{tool} refused: {t} is named in the scope or exclusions of bug bounty "
                    f"program '{programs[0]}', and this call would send outside the program's "
                    f"rate, scope and attribution. Use start_engagement(program='{programs[0]}'), "
                    f"then run_probe or http_request with that engagement's id."
                )
            }
    return None


async def _engagement_refusal(targets: list[str], engagement_id: str, tool: str) -> dict[str, Any] | None:
    """Refuse run_probe or http_request on a program's host outside that program's engagement.

    Both tools are governed only by the engagement they are handed. With no
    engagement, or one that is not under a program covering the host, they
    would send to a program's asset under none of its rules.
    """
    from engine.bugbounty import program_scope

    held = ""
    if engagement_id:
        held = ((await get_findings_db().get_engagement(engagement_id)) or {}).get("program") or ""
    for t in targets:
        programs = await _guarding_programs(t, tool)
        if not programs:
            continue
        if held:
            try:
                if program_scope({"program": held}).check(t, f"bounty-guard:{tool}")[0]:
                    continue
            except (FileNotFoundError, ValueError):
                pass
        return {
            "error": (
                f"{tool} refused: {t} is named in the scope or exclusions of bug bounty "
                f"program '{programs[0]}', and engagement_id {engagement_id!r} is not an "
                f"engagement under a program that covers it. Use "
                f"start_engagement(program='{programs[0]}') and pass that engagement's id."
            )
        }
    return None


def _login_refusal(creds: dict[str, Any] | None, program: str, auth_profile: str) -> dict[str, Any] | None:
    """Refuse credentials that would log in outside a program engagement's controls.

    The login is sent by the authenticator's own httpx client, which knows
    nothing of the program: no scope check and no researcher header. A token,
    cookie or header that is simply attached sends no login and stays allowed.
    """
    if not program or not _auth_sends_login(creds):
        return None
    what = f"auth_profile {auth_profile!r}" if auth_profile else "these credentials"
    return {
        "error": (
            f"{what} refused: they send a login request, and under bug bounty program "
            f"'{program}' that login would go out unscoped and unattributed. Use a "
            f"profile that holds a static token or cookie, or "
            f"start_engagement(program='{program}', auto_auth=True)."
        )
    }


# Global state
findings_db: FindingsDB | None = None
orchestrator: AgentOrchestrator | None = None
tool_registry: ToolRegistry | None = None

# Verdict events from poll_oob's OAST oracle flow here. No MCP-side consumer
# subscribes today; the bus exists so one can attach with zero producer edits
# (the C2 contract), and emit is a safe no-op when there are no subscribers.
event_bus = EventBus()


def get_findings_db() -> FindingsDB:
    global findings_db
    if findings_db is None:
        # Its own default, so the CLI, this server and the REST API share one file.
        findings_db = FindingsDB()
        logger.info("findings DB resolved to %s", findings_db.db_path)
        warn_about_old_database(findings_db.db_path, logger)
    return findings_db


def get_orchestrator() -> AgentOrchestrator:
    global orchestrator
    if orchestrator is None:
        orchestrator = AgentOrchestrator(get_findings_db())
    return orchestrator


def get_tool_registry() -> ToolRegistry:
    global tool_registry
    if tool_registry is None:
        tool_registry = ToolRegistry()
    return tool_registry


# ─── Engagement Management ───────────────────────────────────────────────


class EngagementParams(BaseModel):
    target: str = Field(description="Target hostname, IP, or URL")
    scope: str = Field(default="full", description="Scope: recon, web, ad, cloud, full")
    rules_of_engment: str = Field(default="", description="Rules of engagement / exclusions")
    intensity: str = Field(default="normal", description="Scan intensity: stealth, normal, aggressive")


@mcp.tool()

async def start_engagement(
    target: str,
    scope: str = "",
    rules_of_engment: str = "",
    intensity: str = "normal",
    auth_profile: str = "",
    respect_rate_limits: bool = True,
    strict_scope: bool = False,
    auto_auth: bool = False,
    program: str = "",
    dry_run: bool = False,
    scanner_ban_acknowledged: bool = False,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Start a new pentest engagement against a target. AUTHORIZED TARGETS ONLY.

    This is the AI path. You (the MCP host model) are the LLM. Do not shell
    out to ``ptai start --no-llm``; that flag is a CI hatch and turns the
    planner off.

    This initiates reconnaissance and begins the automated assessment.
    All findings are stored and correlated in the findings database.
    Poll get_engagement_status(eng_id) for phase progress.

    The caller (LLM agent and the human operator behind it) MUST have
    written authorization to test the target. See yyexee.github.io/zidonghua-shentou/aup.

    Pass ``auth_profile`` to log into the target before scanning. Use
    the secure credential-resolver path (``zidonghua-shentou auth profile add``)
    so secrets never enter the MCP/LLM payload. Without it, auth-gated
    bug classes (race conditions, mass assignment, type confusion,
    authenticated SQLi/XXE/IDOR) cannot be reached.

    ``respect_rate_limits`` (default on) honours HTTP 429 / Retry-After
    with exponential backoff.

    Pass ``strict_scope=True`` to refuse any request whose host is
    outside the engagement target's host. Redirects are followed only
    while they stay in scope, so a 302 to attacker.com cannot pull the
    scan off-target.

    Pass ``program`` to run in bug bounty mode under the profile at
    ``~/.zidonghua-shentou/programs/<program>.toml``: the program's rate, scope
    and exclusions, attribution on every request, strict scope, no blind
    path guessing, and no probes or payloads that could hurt availability,
    touch accounts you do not own, or change state every user shares. It
    overrides ``intensity``, ``strict_scope`` and ``respect_rate_limits``.
    Pass ``dry_run=True`` with it first: that returns the plan and sends
    nothing. A program that bans scanners is refused unless
    ``scanner_ban_acknowledged=True``; scanning it voids safe harbour, and
    only the human operator can make that call, so ask them.

    ``scope`` is one of recon, web, ad, cloud, full. Left empty it is
    ``full``, or ``web`` under a ``program``.
    """
    from engine.bugbounty import resolve_engagement_scope

    db = get_findings_db()
    scope = resolve_engagement_scope(scope or None, program)
    scope, intensity = scope.lower().strip(), (intensity or "normal").lower().strip()
    if error := _invalid_choice(scope, intensity):
        return {"error": error}
    if bad := _target_error(target):
        return {"error": f"invalid target: {bad}"}
    bounty_fields: dict[str, Any] = {}
    if dry_run and not program:
        return {"error": "dry_run needs program: a dry run is a bug bounty plan"}
    auth_dict = _resolve_auth_profile_to_dict(auth_profile) if auth_profile else None
    if program:
        from engine.bugbounty import ScanPlan, load_profile

        try:
            profile = load_profile(program)
        except (FileNotFoundError, ValueError) as exc:
            return {"error": str(exc)}
        if refusal := _login_refusal(auth_dict, program, auth_profile):
            return refusal
        if profile.requires_scanner_consent and not scanner_ban_acknowledged:
            return {
                "error": "program bans scanners; pass scanner_ban_acknowledged=True only after the human operator decides",
                "warning": profile.scanner_ban_warning(),
            }
        if dry_run:
            # Same projection as `ptai start --dry-run`.
            plan = ScanPlan(
                profile=profile, hosts=[target], estimated_requests=7700, auto_auth=auto_auth, engagement_scope=scope
            )
            return {"dry_run": True, "program": program, "plan": plan.render()}
        # Same pinning as the CLI: never `aggressive` (unpaced), never `safe`
        # (which drops 13 probes); safety comes from engagement_fields().
        intensity = "normal"
        bounty_fields = profile.engagement_fields()
    else:
        if refusal := await _bounty_refusal(target, "start_engagement"):
            return refusal
        bounty_fields = {"respect_rate_limits": respect_rate_limits, "strict_scope": strict_scope}
    engagement = await db.create_engagement(
        target=target,
        scope=scope,
        rules_of_engment=rules_of_engment,
        intensity=intensity,
        auto_auth=auto_auth,
        **bounty_fields,
    )
    eng_id = engagement["id"]

    # Resolve auth_profile up-front so failures surface as an engagement
    # failure rather than a silent skip of auth-gated probes. None
    # (profile_name unset, or resolution failed) means unauthenticated
    # scan — caller has been warned in the docstring.
    auth_creds = None
    if auth_profile:
        why = _outside_scope(engagement, target)
        auth_creds = None if why else await _login_for(engagement, auth_dict)
        if auth_creds is None:
            error = f"engagement not started: {why}" if why else f"auth_profile {auth_profile!r} could not be resolved or login failed; see server log"
            await db.update_engagement_status(eng_id, "failed", reason=error)
            return {"engagement_id": eng_id, "error": error}
        # Stash captured form so http_request/run_probe can reuse the
        # session without the caller re-passing auth_profile every call.
        _set_engagement_auth(eng_id, _credentials_to_captured_auth(auth_creds))

    # Detached: the pipeline takes 1-5 minutes and MCP clients time out
    # around 60-120s if this tool blocks. Poll get_engagement_status(eng_id).
    _launch_engagement(engagement, auth_creds)

    return {
        "engagement_id": eng_id,
        "target": target,
        "scope": scope,
        "status": "running",
        "message": (
            f"Engagement {eng_id} started against {target}. "
            f"Pipeline runs asynchronously (1-5 min depending on scope/tools). "
            f"Poll get_engagement_status('{eng_id}') for progress and "
            f"get_findings(engagement_id='{eng_id}') for results."
        ),
    }


@mcp.tool()
async def get_engagement_status(engagement_id: str) -> dict[str, Any] | None:
    """Get the current status of a pentest engagement."""
    db = get_findings_db()
    engagement = await db.get_engagement(engagement_id)
    if engagement and engagement_id in _ASSESSMENTS:
        # One run on an existing engagement leaves the status above alone, so
        # this is where its progress and failure show.
        engagement = {**engagement, "assessments": [dict(a) for a in _ASSESSMENTS[engagement_id]]}
    return engagement


@mcp.tool()
async def get_findings(
    engagement_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    url: str | None = None,
    since: str | None = None,
    include_detection_rules: bool = False,
) -> list[dict[str, Any]]:
    """Get findings from current or specific engagement.

    Filter by severity (critical, high, medium, low, info), status
    (confirmed, pending, false_positive, unverified), URL substring
    (plain text, any case, against the finding's target),
    or ISO-8601 timestamp (returns findings created_at >= since).

    The url + since filters were added for proxy-extension consumers
    (Caido / Burp / ZAP plugins) that need to:
      - scope the Findings tab to the URL the user is inspecting in
        the proxy ("show me findings that touched this endpoint")
      - poll incrementally without re-downloading the full list each
        refresh (pass last seen created_at as since=)

    Each finding carries its verdict (candidate / verified / refuted) so a
    caller distinguishes an oracle-proven finding from an unproven candidate;
    when an oracle earned the verdict, a parsed "receipt" dict is included.

    Pass ``include_detection_rules=True`` to fill each finding's
    ``detection_rules`` with the rules generate_detection_rules wrote for it.
    They are long, so they are left out by default.
    """
    db = get_findings_db()
    findings = await db.get_findings(
        engagement_id=engagement_id,
        severity=severity,
        status=status,
        url=url,
        since=since,
    )
    if include_detection_rules:
        rules: dict[str, list[dict[str, Any]]] = {}
        for eng_id in {f["engagement_id"] for f in findings}:
            for rule in await db.get_detection_rules(eng_id):
                rules.setdefault(rule["finding_id"], []).append({k: rule[k] for k in ("format", "rule", "description")})
        for f in findings:
            f["detection_rules"] = [*(f.get("detection_rules") or []), *rules.get(f["id"], [])]
    return [shareable_finding(f) for f in findings]


@mcp.tool()
async def health() -> dict[str, Any]:
    """Liveness probe for plugin / dashboard consumers.

    Returns server version, ISO timestamp, monotonic uptime in seconds,
    and the count of currently-running engagements. No side effects;
    safe to poll repeatedly from a proxy plugin's status indicator.
    Always returns 200 unless the server is wholly unreachable —
    callers should treat any error as "MCP unreachable."
    """
    try:
        from importlib.metadata import version as _pkg_version

        ver = _pkg_version("ptai")
    except Exception:  # noqa: BLE001
        ver = "unknown"

    active = 0
    try:
        db = get_findings_db()
        conn = await db._get_db()  # noqa: SLF001 — internal but stable
        async with conn.execute(
            "SELECT COUNT(*) FROM engagements WHERE status = 'running'",
        ) as cursor:
            row = await cursor.fetchone()
            active = int(row[0]) if row else 0
    except Exception as exc:  # noqa: BLE001
        # Health must never raise — degrade to "active count unavailable."
        logger.debug("health: active-engagement count failed: %s", exc)

    return {
        "status": "ok",
        "version": ver,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "uptime_seconds": round(time.monotonic() - _SERVER_START_MONOTONIC, 3),
        "active_engagements": active,
    }


@mcp.tool()
async def get_attack_chains(engagement_id: str) -> list[dict[str, Any]]:
    """Get discovered attack chains for an engagement.

    Shows how individual findings chain together into full compromise paths.
    """
    db = get_findings_db()
    return await db.get_attack_chains(engagement_id)


# ─── Tool Execution ──────────────────────────────────────────────────────


@mcp.tool()
async def list_tools(category: str | None = None) -> list[dict[str, Any]]:
    """List all available security tools, optionally filtered by category.

    Categories: network, web, password, binary, cloud, osint
    """
    registry = get_tool_registry()
    tools = registry.list_tools(category=category)
    return [
        {
            "name": t.name,
            "category": t.category,
            "description": t.description,
            "required_deps": t.required_deps,
            "installed": t.is_installed(),
        }
        for t in tools
    ]


_TARGET_BAD_CHARS = set(";|&`$<>\n\r\t\\")


# Auth helpers extracted to mcp_server.auth in the 0.13.0 cleanup pass
# (2026-05-12). Re-exported here under their underscore-prefixed names
# so the existing call sites in start_engagement / test_web_app /
# authenticated_scan don't have to change.
from mcp_server.auth import (  # noqa: E402
    auth_sends_login as _auth_sends_login,
)
from mcp_server.auth import (  # noqa: E402
    captured_auth_to_credentials as _captured_auth_to_credentials,
)
from mcp_server.auth import (  # noqa: E402
    credentials_to_captured_auth as _credentials_to_captured_auth,
)
from mcp_server.auth import (  # noqa: E402
    profile_auth_dict as _profile_auth_dict,
)
from mcp_server.auth import (  # noqa: E402
    resolve_auth_profile_to_dict as _resolve_auth_profile_to_dict,
)
from mcp_server.auth import (  # noqa: E402
    resolve_auth_to_credentials as _resolve_auth_to_credentials,
)
from mcp_server.auth_cache import (  # noqa: E402
    clear_engagement_auth as _clear_engagement_auth,
)
from mcp_server.auth_cache import (  # noqa: E402
    get_engagement_auth as _get_engagement_auth,
)
from mcp_server.auth_cache import (  # noqa: E402
    set_engagement_auth as _set_engagement_auth,
)


def _option_error(target: str) -> str | None:
    """Why a tool would read this target as one of its options, or None. Wrappers strip spaces first."""
    if target.strip().startswith("-"):
        return f"{target!r} starts with '-', which a command-line tool would read as an option"
    return None


def _target_error(target: str) -> str | None:
    """Why there is nothing to scan at this target, or None. An empty one would read as a clean scan."""
    return _option_error(target) if target.strip() else "target is empty"


def _validate_target_arg(target: str) -> str | None:
    """Return None if target is acceptable, else an error string explaining why.

    Rejects shell metacharacters, empty strings, and excessively long inputs.
    Tools are launched without shell=True, but defense-in-depth + clearer errors
    are worth a few extra lines.
    """
    if not target or not target.strip():
        return "target is empty"
    if len(target) > 506:
        return f"target too long ({len(target)} chars; max 506)"
    found = _TARGET_BAD_CHARS.intersection(target)
    if found:
        return f"target contains shell metacharacters: {sorted(found)}"
    return _option_error(target)


# Tools that look up a person, a phone number, a radio or a hash. They never contact their target.
_NO_HOST_TOOLS = frozenset({
    "aireplay-ng", "airodump-ng", "bluelog", "btscanner", "cupp", "hashcat",
    "haveibeenpwned", "john", "kismet", "sherlock", "social-analyzer", "wash",
})
# A MAC address, a phone number, or several words. Without ".", "/", ",", "@" or a word
# that starts with "-", it cannot be a URL, an address, a list of hosts or an option.
_NO_HOST_TARGET = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|\+[0-9][0-9 ()-]{5,24}|\w['\w-]*(?: \w['\w-]*)+", re.IGNORECASE)


def _names_no_host(target: str) -> bool:
    return bool(_NO_HOST_TARGET.fullmatch(target.strip()))


@mcp.tool()
async def run_tool(
    tool_name: str,
    target: str,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run a specific security tool against a target.

    Returns structured results that are automatically stored in the findings database.
    """
    if refusal := await _bounty_refusal(target, "run_tool"):
        return refusal
    bad = _validate_target_arg(target)
    if bad:
        return {"error": f"invalid target: {bad}", "tool": tool_name, "target": target}

    registry = get_tool_registry()
    tool = registry.get_tool(tool_name)

    if tool is None:
        return {"error": f"Tool '{tool_name}' not found. Use list_tools to see available tools."}

    if not tool.is_installed():
        return {"error": f"Tool '{tool_name}' is not installed on this system."}

    local = tool.name in _NO_HOST_TOOLS and _names_no_host(target)
    if not (local or _is_local_path(target) or build_enforcer(target).summary()["allowed"]):
        return {
            "error": f"invalid target: {target!r} is not a host, a URL, an address range or an existing file; {tool_name} was not started",
            "tool": tool_name,
            "target": target,
        }

    # Explicit rather than inheriting execute()'s 600s default. This path is a
    # single tool the operator asked for by name, so a long ceiling is intended
    # here, unlike the agent phases that run a whole battery unattended.
    with _scan_context(_default_engagement(target), target, local=local):
        result = await tool.execute(target, args or {}, timeout=_RUN_TOOL_TIMEOUT_S)

    # Auto-store findings
    if result.get("findings"):
        db = get_findings_db()
        for finding in result["findings"]:
            await db.add_finding(finding)

    return result


# ─── Reconnaissance ──────────────────────────────────────────────────────


@mcp.tool()
async def run_recon(target: str, depth: str = "standard") -> dict[str, Any]:
    """Start a reconnaissance scan against a target.

    Returns immediately with an engagement_id while the recon agent runs
    asynchronously. Poll get_engagement_status(engagement_id) for status
    and get_findings(engagement_id=...) for results.

    Depth levels:
    - passive: OSINT only, no direct interaction
    - standard: Passive + light active scanning
    - deep: Full active scanning including port scans, vuln scans
    """
    if refusal := await _bounty_refusal(target, "run_recon"):
        return refusal
    if bad := _target_error(target):
        return {"error": f"invalid target: {bad}"}
    if depth not in ("passive", "standard", "deep"):
        return {"error": f"invalid depth: {depth!r}; valid: passive, standard, deep"}
    if why := _outside_scope(_default_engagement(target), target):
        return {"error": f"recon not started: {why}", "target": target}
    from agents.recon.recon_agent import ReconAgent

    db = get_findings_db()
    engagement = await db.create_engagement(
        target=target,
        scope="recon",
        rules_of_engment="",
        intensity="normal",
    )
    eng_id = engagement["id"]

    async def _work() -> str | None:
        agent = ReconAgent(get_tool_registry(), db)
        with _scan_context(engagement, target):
            _specialist_result_or_raise(await agent.run_recon(target, depth=depth, engagement_id=eng_id))
            return adaptive_pacing.halted(shared_pacing_state())

    _run_assessment(eng_id, "recon", _work, owns_status=True)

    return {
        "engagement_id": eng_id,
        "target": target,
        "depth": depth,
        "status": "running",
        "message": (
            f"Recon scan {eng_id} started against {target} (depth={depth}). "
            f"Runs asynchronously. Poll get_engagement_status('{eng_id}') for "
            f"progress and get_findings(engagement_id='{eng_id}') for results."
        ),
    }


# MCP tools `list_probes`, `run_probe`, `http_request` live in
# `mcp_server.probes` (extracted in the 0.13.0 cleanup pass, 2026-05-12).
# They register themselves against the shared `mcp` instance via the
# late-import at the bottom of this file.


# ─── Web Application Testing ─────────────────────────────────────────────


@mcp.tool()
async def test_web_app(
    target: str,
    auth_profile: str = "",
    auth_credentials: dict[str, str] | None = None,
    focus_areas: list[str] | None = None,
    intensity: str = "normal",
) -> dict[str, Any]:
    """Run a full deterministic web application scan against ``target``.

    Fire-and-forget. Returns immediately with an ``engagement_id``; poll
    ``get_engagement_status`` and pull results with ``get_findings``.

    Coverage when ``auth_profile`` is set (recommended):
        SQL injection (reflected + blind + login-bypass), reflected and
        stored XSS, SSRF, XXE, path traversal, IDOR (sequential +
        authenticated), JWT alg-confusion, race conditions / TOCTOU,
        type confusion (negative-quantity, etc), trusted-header bypass,
        mass assignment via PATCH, host-header poisoning, insecure
        session cookies, missing security headers, directory listings,
        info disclosure, and the OWASP API Top 10. Internally runs the
        WebAgent registry sweep (64 probes) + content discovery, with
        ``WebAgent.set_auth`` populated so requires_auth probes actually
        fire (regression-fixed 2026-05-11; see CHANGELOG 0.13.0).

    Coverage without auth: discovery + unauthenticated probes only.
    Race conditions, mass assignment, authenticated IDOR, type
    confusion, authenticated SQLi, and stored XSS will all be skipped.

    Credential handling:
      - ``auth_profile``: profile name from ``zidonghua-shentou auth profile add``.
        Credentials resolve server-side; never enter MCP/LLM context.
      - ``auth_credentials`` (deprecated, legacy): inline dict.
        Tolerated for back-compat but logs a warning. Will be removed.

    For iterative LLM-driven testing (Claude Code driving probe-by-probe
    rather than fire-and-forget), prefer ``run_probe`` + ``http_request``
    keyed on a shared ``engagement_id``.

    Args:
        focus_areas: Restrict to a subset (``sqli``, ``xss``, ``ssrf``,
            ``idor``, ``auth``, ``api``, ``all``). Defaults to ``["all"]``.
        intensity: ``stealth``, ``safe``, ``normal``, or ``aggressive``.
            Catch-rate CI and Juice Shop use ``aggressive`` so the ScanProfile
            rps cap does not turn a 4-minute sweep into a timeout.
    """
    if refusal := await _bounty_refusal(target, "test_web_app"):
        return refusal
    if bad := _target_error(target):
        return {"error": f"invalid target: {bad}"}
    from agents.web.web_agent import WebAgent, check_areas

    try:
        check_areas(focus_areas)
    except ValueError as e:
        return {"error": str(e)}
    if auth_profile:
        if auth_credentials:
            return {"error": "auth_profile is mutually exclusive with auth_credentials"}
        try:
            from cli.auth_profiles import (
                ProfileError,
                get_profile,
            )
            from cli.auth_profiles import (
                resolve as resolve_profile,
            )
            from cli.credential_resolvers import SecurityError

            prof = get_profile(auth_profile)
            resolved = resolve_profile(prof)
        except (ProfileError, SecurityError) as e:
            return {"error": f"profile {auth_profile!r}: {e}"}
        auth_credentials = _profile_auth_dict(prof, resolved)
        if auth_credentials is None:
            return {"error": f"profile {auth_profile!r} resolved no credential"}
    elif auth_credentials:
        logger.warning("test_web_app: raw auth_credentials in MCP call. Migrate to auth_profile (will be removed in ptai 0.11).")

    intensity_l = (intensity or "normal").lower().strip()
    if intensity_l not in {"stealth", "safe", "normal", "aggressive"}:
        return {"error": f"invalid intensity: {intensity!r}"}
    if why := _outside_scope(_default_engagement(target), target):
        return {"error": f"web assessment not started: {why}", "target": target}

    db = get_findings_db()
    engagement = await db.create_engagement(
        target=target,
        scope="web",
        rules_of_engment="",
        intensity=intensity_l,
    )
    eng_id = engagement["id"]

    # Log in first, as start_engagement does: a scan that goes on without the
    # session it was given skips every authenticated probe and still completes.
    auth_creds = None
    if auth_credentials:
        auth_creds = await _login_for(engagement, auth_credentials)
        if auth_creds is None:
            what = f"auth_profile {auth_profile!r}" if auth_profile else "auth_credentials"
            error = f"{what}: login failed or gave no usable session; see server log"
            await db.update_engagement_status(eng_id, "failed", reason=error)
            return {"engagement_id": eng_id, "error": error}

    async def _work() -> str | None:
        agent = WebAgent(get_tool_registry(), db)
        # Bridge auth_credentials → AuthCredentials → WebAgent.set_auth
        # so registry probes marked requires_auth=True actually fire.
        # Without this, requires_auth probes skip silently at
        # agents/web/web_agent.py: `if spec.requires_auth and
        # self._captured_auth is None: return []`, which is the bug
        # that capped the MCP catch rate at 6/10 on the in-process
        # honeypot (race, type_confusion, mass_assignment, xxe all
        # skipped). The orchestrator path already does this at
        # engine/orchestrator.py:_configure_agent.
        if auth_creds is not None:
            agent.set_auth(auth_creds)
        # Publishes the engagement's rate and safety flags, without which the
        # crawler and the tools ran unpaced at any intensity.
        with _scan_context(engagement, target):
            await agent.run_assessment(target, auth_credentials, focus_areas, engagement_id=eng_id)
            halt = adaptive_pacing.halted(shared_pacing_state())
            if not agent.target_answered and not halt:
                raise RuntimeError(f"{target} did not answer over HTTP, so it was not tested")
            return halt

    _run_assessment(eng_id, "web", _work, owns_status=True)

    return {
        "engagement_id": eng_id,
        "target": target,
        "status": "running",
        "message": (
            f"Web-app assessment {eng_id} started against {target}. "
            f"Runs asynchronously (1-5 min). Poll get_engagement_status('{eng_id}') "
            f"and get_findings(engagement_id='{eng_id}')."
        ),
    }


# ─── Authenticated Web Scanner ───────────────────────────────────────────


@mcp.tool()
async def authenticated_scan(
    target: str,
    auth_profile: str = "",
    login_url: str = "",
    username: str = "",
    password: str = "",
    username_field: str = "username",
    password_field: str = "password",
    success_marker: str = "",
    success_status: int | None = None,
    bearer_token: str = "",
    max_pages: int = 40,
    timeout_seconds: float = 10.0,
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run a deterministic authenticated web scan (no LLM required).

    Logs in, crawls same-host pages, probes each parameterized endpoint with
    SQLi/XSS/command-injection payloads. Returns structured findings suitable
    for the findings database.

    Recommended (secure): pass ``auth_profile`` = name of a profile created
    via ``zidonghua-shentou auth profile add``. Credentials are resolved server-side
    and never enter the MCP request payload (so they never reach the LLM).

    Deprecated (insecure, removed in 0.11): ``login_url`` + ``username`` +
    ``password`` for form login, or ``bearer_token`` for a static API token.
    These pass the credential value through the MCP/LLM context.

    When ``engagement_id`` is set, findings are persisted to the DB.
    """
    if refusal := await _bounty_refusal(target, "authenticated_scan"):
        return refusal
    if bad := _target_error(target):
        return {"error": f"invalid target: {bad}"}
    from engine.auth_session import WebAuthenticator
    from engine.authenticated_scan import run_authenticated_scan

    # If a profile name was supplied, resolve it server-side (credentials
    # never enter the MCP request payload).
    if auth_profile:
        if password or bearer_token:
            return {
                "error": (
                    "auth_profile is mutually exclusive with password/bearer_token. "
                    "Pick one: pass auth_profile (recommended) or the legacy raw "
                    "credential params (deprecated, removed in 0.11)."
                ),
                "target": target,
            }
        try:
            from cli.auth_profiles import (
                ProfileError,
                get_profile,
            )
            from cli.auth_profiles import (
                resolve as resolve_profile,
            )
            from cli.credential_resolvers import SecurityError

            prof = get_profile(auth_profile)
            resolved = resolve_profile(prof)
        except (ProfileError, SecurityError) as e:
            return {"error": f"profile {auth_profile!r}: {e}", "target": target}
        # Pull the resolved value into local vars; do not echo into logs.
        if prof.flow == "bearer" and (resolved.token is not None or resolved.password is None):
            if resolved.token is None:
                return {
                    "error": f"profile {auth_profile!r}: bearer profile resolved no token",
                    "target": target,
                }
            flow = "bearer_static"
            bearer_token = resolved.token.reveal()
            login_url = ""
            username = ""
            password = ""
        else:
            if resolved.password is None:
                return {
                    "error": f"profile {auth_profile!r}: form profile resolved no password",
                    "target": target,
                }
            flow = "bearer" if prof.flow == "bearer" else "form_post"
            login_url = prof.login_url
            username = prof.username
            password = resolved.password.reveal()
            username_field = prof.username_field or username_field
            password_field = prof.password_field or password_field
            success_marker = prof.success_marker or success_marker
    else:
        # Legacy path: warn but accept.
        if password or bearer_token:
            logger.warning(
                "authenticated_scan: raw password/bearer_token in MCP call. "
                "Migrate to auth_profile (will be removed in ptai 0.11). "
                "See: zidonghua-shentou auth profile add"
            )
        flow = "bearer_static" if bearer_token else "form_post"

    existing = (await get_findings_db().get_engagement(engagement_id)) if engagement_id else None
    if engagement_id:
        held = (existing or {}).get("program") or ""
        if engagement_id and existing is None:
            return {"error": f"unknown engagement_id {engagement_id!r}", "target": target}
        sent = {"flow": "bearer_dynamic" if flow == "bearer" else flow, "token": bearer_token}
        if refusal := _login_refusal(sent, held, auth_profile):
            return {**refusal, "target": target}

    authenticator = WebAuthenticator(
        flow=flow,
        login_url=login_url,
        username=username,
        password=password,
        username_field=username_field,
        password_field=password_field,
        success_marker=success_marker,
        success_status=success_status,
        bearer_token=bearer_token,
        body_shape=(prof.body_shape or "json") if auth_profile else "json",
        token_path=(prof.token_path if auth_profile else "") or "token",
    )

    # Async-task pattern: a real authenticated scan is the same >60s
    # class of pathology as start_engagement (commit f2c58d3) and the
    # 13 specialist tools (commit b8d2f10). Returning sync used to mean
    # MCP clients hit "Connection closed" before findings landed. Now
    # the scan runs in the background; callers poll get_findings.
    db = get_findings_db()
    engagement = existing or _default_engagement(target, engagement_id)
    owns_status = not engagement_id
    if owns_status:
        engagement = await db.create_engagement(
            target=target,
            scope="web_authenticated",
            rules_of_engment="",
            intensity="normal",
        )
    eng_id = engagement["id"]

    async def _work() -> str | None:
        from engine.scope import get_current_scope

        with _scan_context(engagement, target):
            result = await run_authenticated_scan(
                target=target,
                authenticator=authenticator,
                max_pages=max_pages,
                timeout_seconds=timeout_seconds,
                scope=get_current_scope(),
            )
        for f in result.get("findings", []) or []:
            f["engagement_id"] = eng_id
            await db.add_finding(f)
        return result.get("halted") or None

    _run_assessment(eng_id, "web_authenticated", _work, owns_status=owns_status)

    return {
        "engagement_id": eng_id,
        "target": target,
        "status": "running",
        "message": (
            f"Authenticated scan {eng_id} started against {target}. "
            f"Runs asynchronously. Poll get_engagement_status('{eng_id}') for "
            f"progress and get_findings(engagement_id='{eng_id}') for results."
        ),
    }


# ─── Active Directory Testing ────────────────────────────────────────────


@mcp.tool()
async def test_active_directory(
    domain: str,
    target_ip: str,
    auth_profile: str = "",
    credentials: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run Active Directory security assessment.

    Includes: BloodHound enumeration, Kerberoasting, AS-REP roasting,
    privilege escalation paths, delegation attacks, and domain dominance.

    Recommended (secure): pass ``auth_profile`` = name of an ntlm profile
    created via ``zidonghua-shentou auth profile add``. The password is resolved
    server-side and never enters the MCP/LLM context. Resolved credentials
    are passed into ``ADAgent.run_assessment``, which runs ``ad.asrep_roast``
    using the profile username as a principal (the password is never sent
    to the KDC). Path 1: ``run_probe("ad.asrep_roast", target=dc,
    candidate_endpoints=["user@REALM.LAB"])``. Lab notes in
    ``docs/labs/asrep-samba.md``.

    Deprecated (insecure, removed in 0.11): ``credentials`` dict literal.
    """
    # Both are in the scope of this scan, and both get requests.
    if refusal := await _bounty_refusal([domain, target_ip], "test_active_directory"):
        return refusal
    if bad := _target_error(target_ip):
        return {"error": f"invalid target_ip: {bad}"}
    from agents.ad.ad_agent import ADAgent

    if auth_profile:
        if credentials:
            return {"error": "auth_profile is mutually exclusive with credentials"}
        try:
            from cli.auth_profiles import (
                ProfileError,
                get_profile,
            )
            from cli.auth_profiles import (
                resolve as resolve_profile,
            )
            from cli.credential_resolvers import SecurityError

            prof = get_profile(auth_profile)
            resolved = resolve_profile(prof)
        except (ProfileError, SecurityError) as e:
            return {"error": f"profile {auth_profile!r}: {e}"}
        if resolved.password is None:
            return {"error": f"profile {auth_profile!r} resolved no password"}
        credentials = {
            "username": prof.username,
            "domain": prof.domain or domain,
            "password": resolved.password.reveal(),
        }
    elif credentials:
        logger.warning("test_active_directory: raw credentials in MCP call. Migrate to auth_profile (will be removed in ptai 0.11).")

    agent = ADAgent(get_tool_registry(), get_findings_db())
    creds = credentials

    async def _run_ad(eng: str) -> dict[str, Any]:
        return await agent.run_assessment(target=target_ip, domain=domain, engagement_id=eng, credentials=creds)

    return await _spawn_specialist(
        target=domain,
        scope="active_directory",
        engagement_id="",
        # Keywords, not positions. This read `run_assessment(domain, target_ip)`
        # against `run_assessment(self, target, domain)`, so the two were swapped:
        # every AD tool executed against the domain string while the actual host
        # was carried along as a label and never touched.
        coro_factory=_run_ad,
        also=target_ip,
        extras={"domain": domain, "target_ip": target_ip},
    )


# ─── Cloud Security ──────────────────────────────────────────────────────


@mcp.tool()
async def test_cloud(
    provider: str,
    target: str,
    auth_profile: str = "",
    credentials: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run cloud security assessment.

    Providers: aws, azure, gcp

    Tests for: Misconfigurations, exposed secrets, overly permissive IAM,
    vulnerable services, and privilege escalation paths.

    Recommended (secure): pass ``auth_profile`` = name of a profile that
    references the cloud credential (env var, op://, vault path, AWS-SM ARN).
    Resolved credentials are passed into ``CloudAgent.run_assessment``.
    Until a credentialed cloud probe exists, that path returns an error
    and the engagement is marked failed rather than completing empty.

    Deprecated (insecure, removed in 0.11): ``credentials`` dict literal.
    """
    if refusal := await _bounty_refusal(target, "test_cloud"):
        return refusal
    from agents.cloud.cloud_agent import CloudAgent

    if auth_profile:
        if credentials:
            return {"error": "auth_profile is mutually exclusive with credentials"}
        try:
            from cli.auth_profiles import (
                ProfileError,
                get_profile,
            )
            from cli.auth_profiles import (
                resolve as resolve_profile,
            )
            from cli.credential_resolvers import SecurityError

            prof = get_profile(auth_profile)
            resolved = resolve_profile(prof)
        except (ProfileError, SecurityError) as e:
            return {"error": f"profile {auth_profile!r}: {e}"}
        secret_value = ""
        if resolved.token is not None:
            secret_value = resolved.token.reveal()
        elif resolved.password is not None:
            secret_value = resolved.password.reveal()
        if not secret_value:
            return {"error": f"profile {auth_profile!r} resolved no credential"}
        credentials = {"profile_name": auth_profile, "secret": secret_value}
    elif credentials:
        logger.warning("test_cloud: raw credentials in MCP call. Migrate to auth_profile (will be removed in ptai 0.11).")

    agent = CloudAgent(get_tool_registry(), get_findings_db())
    creds = credentials

    async def _run_cloud(eng: str) -> dict[str, Any]:
        return await agent.run_assessment(provider, target, engagement_id=eng, credentials=creds)

    return await _spawn_specialist(
        target=target,
        scope="cloud",
        engagement_id="",
        coro_factory=_run_cloud,
        extras={"provider": provider},
    )


# ─── Exploit Chaining ────────────────────────────────────────────────────


@mcp.tool()
async def discover_attack_chains(engagement_id: str) -> dict[str, Any]:
    """Discover attack chains from existing findings.

    Analyzes all findings for an engagement and identifies how they can
    be chained together to achieve full system compromise.
    """
    from agents.exploit_chain.chain_agent import ExploitChainAgent

    agent = ExploitChainAgent(get_findings_db())
    chains = await agent.discover_chains(engagement_id)

    return {
        "engagement_id": engagement_id,
        "chains_found": len(chains),
        "chains": chains,
    }


# ─── Report Generation ───────────────────────────────────────────────────


@mcp.tool()
async def generate_report(
    engagement_id: str,
    format: str = "markdown",
    include_pocs: bool = True,
    include_detections: bool = True,
) -> dict[str, Any]:
    """Generate a professional pentest report (asynchronous).

    Formats: markdown, html, pdf, json

    Includes executive summary, technical findings, attack chains,
    proof of concepts, remediation guidance, and detection rules.

    Returns status='completed' with the ``path`` that was written, or
    status='failed' with the error. A report still being written after a
    few seconds (PDF can take 30-60s) returns status='running'; call again
    with the same arguments to write it and get its path.
    """
    from agents.report.report_agent import ReportAgent

    fmt = {"md": "markdown"}.get(format.lower().strip(), format.lower().strip())
    if fmt not in ("markdown", "html", "pdf", "json"):
        return {
            "engagement_id": engagement_id,
            "format": format,
            "error": f"unknown report format {format!r}; valid: markdown, html, pdf, json",
        }

    db = get_findings_db()
    agent = ReportAgent(db)

    async def _run() -> dict[str, Any]:
        try:
            report = await agent.generate_report(engagement_id, fmt, include_pocs, include_detections)
        except Exception as exc:  # noqa: BLE001 - a background task must not escape
            logger.warning("generate_report failed for %s: %s", engagement_id, exc)
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
        path = (report.get("output_paths") or {}).get(fmt)
        if not path:
            return {"status": "failed", "error": f"no {fmt} report was written; see server log"}
        return {"status": "completed", "path": os.path.abspath(path), "message": f"Report written to {os.path.abspath(path)}"}

    task = _spawn(_run())
    done, _ = await asyncio.wait({task}, timeout=_REPORT_WAIT_S)
    outcome = task.result() if done else {
        "status": "running",
        "message": f"The {fmt} report for {engagement_id} is still being written under {os.path.abspath('reports')}.",
    }
    return {"engagement_id": engagement_id, "format": format, **outcome}


# ─── Detection Rule Generation ───────────────────────────────────────────


@mcp.tool()
async def generate_detection_rules(engagement_id: str) -> dict[str, Any]:
    """Generate detection rules (Sigma, SPL, KQL) for all discovered attacks.

    Every offensive technique gets a corresponding detection rule for blue
    teams. Runs asynchronously; returns immediately with status='running'.
    Pull them with get_findings(engagement_id, include_detection_rules=True).
    """
    from agents.detection.detection_agent import DetectionAgent

    db = get_findings_db()
    agent = DetectionAgent(db)

    async def _run() -> None:
        try:
            await agent.generate_rules(engagement_id)
        except Exception as exc:
            logger.warning("generate_detection_rules failed for %s: %s", engagement_id, exc)

    _spawn(_run())

    return {
        "engagement_id": engagement_id,
        "status": "running",
        "message": (
            f"Detection rule generation started for {engagement_id}. "
            f"Poll get_findings(engagement_id='{engagement_id}', "
            f"include_detection_rules=True) for each finding's detection_rules."
        ),
    }


# ─── PoC Validation ──────────────────────────────────────────────────────


@mcp.tool()
async def validate_finding(finding_id: str) -> dict[str, Any]:
    """Generate a safe, non-destructive proof-of-concept for one finding.

    This WRITES a PoC, it does not run one. The MCP server hosts no LLM, so
    this always takes the deterministic path: if the finding carries a
    verification recipe the PoC is derived from that recipe and the stored
    poc_status is 'recipe'; otherwise it is a per-class template and the status
    is 'template'. Neither executes anything, so neither is evidence.

    For an actual verdict read the finding's ``verdict`` field, which only a
    machine oracle can set to 'verified'. poc_status never becomes 'confirmed'
    on this path, and an earlier version of this docstring promising that it
    would was wrong.

    Runs asynchronously; returns immediately. Pull the finding via get_findings
    to read the generated PoC.
    """
    from agents.poc_validator.poc_agent import PoCAgent

    db = get_findings_db()
    agent = PoCAgent(db)

    async def _run() -> None:
        try:
            result = await agent.validate_finding(finding_id)
            if isinstance(result, dict) and result.get("error"):
                logger.warning("validate_finding: %s", result["error"])
            else:
                logger.info(
                    "validate_finding wrote a %s PoC for %s",
                    (result or {}).get("poc_status", "unknown"),
                    finding_id,
                )
        except Exception as exc:
            logger.warning("validate_finding failed for %s: %s", finding_id, exc)

    _spawn(_run())

    return {
        "finding_id": finding_id,
        "status": "generating",
        "message": (
            f"PoC generation started for finding {finding_id}. Pull the finding "
            f"via get_findings to read the PoC and its poc_status "
            f"(recipe / template). This does not execute the PoC; read `verdict` "
            f"for oracle-backed proof."
        ),
    }


# ─── Specialist Agents Not Wired Above ───────────────────────────────────


def _specialist_result_or_raise(result: Any) -> Any:
    """Turn an agent ``status=error`` or ``unsupported`` dict into a failed engagement.

    ``_spawn_specialist`` marks the engagement completed whenever the
    coroutine returns. AD/Cloud agents return an error dict when
    ``auth_profile`` credentials were resolved but cannot be applied, and
    the privesc agent returns ``unsupported`` because it tested nothing;
    raising here makes that a failed engagement instead of a silent
    green empty run.
    """
    if isinstance(result, dict) and result.get("status") in ("error", "unsupported"):
        raise RuntimeError(str(result.get("error") or result.get("reason") or "specialist could not apply credentials"))
    return result


async def _spawn_specialist(
    *,
    target: str,
    scope: str,
    engagement_id: str,
    coro_factory: Any,
    extras: dict[str, Any] | None = None,
    local: bool = False,
    also: str = "",
) -> dict[str, Any]:
    """Shared async-task pattern for the specialist test_* MCP tools.

    Creates an engagement (or reuses the caller-provided one), spawns the
    agent's run_assessment coroutine as a detached background task, and
    returns immediately with status='running'. The pattern matches what
    start_engagement already does (commit f2c58d3) — this helper just
    factors out the boilerplate so the 8+ specialist wrappers stay terse.

    `coro_factory(eng_id)` must return the awaitable that runs the agent
    against `eng_id`. The wrapping task marks an engagement created here
    completed on success or failed on exception; a caller-provided one
    keeps its own status. Either way the agent runs under that engagement's
    rate, safety flags and scope; `local` is explained at `_scan_context`.
    `also` is a second host the call names, such as a domain's controller: the
    tools are aimed at it, so the engagement's scope has to hold it too.
    """
    if bad := (_option_error if local else _target_error)(target) or _option_error(also):
        return {"error": f"invalid target: {bad}"}
    db = get_findings_db()
    owns_status = not engagement_id
    engagement = _default_engagement(target) if owns_status else await db.get_engagement(engagement_id)
    if engagement is None:
        return {"error": f"unknown engagement_id {engagement_id!r}", "target": target}
    refused, why = target, "" if local else _outside_scope(engagement, target)
    named: dict[str, Any] = {}
    if also and not why:
        import json

        from config.settings import load_config

        named["scope_json"] = json.dumps(build_enforcer([target, also], config_scope=load_config().scope).summary())
        refused, why = also, _outside_scope({**engagement, **named}, also)
    if why:
        # Every tool would be skipped, and the assessment would end as completed without findings.
        return {"error": f"{scope} assessment not started, {refused!r} is not in the engagement's scope: {why}", "target": target}
    if owns_status:
        engagement = await db.create_engagement(
            target=target,
            scope=scope,
            rules_of_engment="",
            intensity="normal",
            **named,
        )
        engagement_id = engagement["id"]

    eng_id = engagement_id

    async def _work() -> str | None:
        with _scan_context(engagement, target, local=local):
            _specialist_result_or_raise(await coro_factory(eng_id))
            return adaptive_pacing.halted(shared_pacing_state())

    _run_assessment(eng_id, scope, _work, owns_status=owns_status)

    return {
        "engagement_id": eng_id,
        "target": target,
        "scope": scope,
        "status": "running",
        "message": (
            f"{scope} assessment {eng_id} started against {target}. "
            f"Runs asynchronously. Poll get_engagement_status('{eng_id}') for "
            f"progress and get_findings(engagement_id='{eng_id}') for results."
        ),
        **(extras or {}),
    }


@mcp.tool()
async def test_api_security(
    target: str,
    spec_url: str = "",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run API security testing (REST + GraphQL) following OWASP API Top 10.

    Tests for: BOLA/IDOR, JWT alg-confusion, OAuth callback validation,
    rate-limit bypass, mass assignment, GraphQL introspection. Returns
    immediately with engagement_id; agent runs asynchronously.
    """
    if refusal := await _bounty_refusal(target, "test_api_security"):
        return refusal
    from agents.api_security.api_security_agent import APISecurityAgent

    agent = APISecurityAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="api_security",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, spec_url=spec_url, engagement_id=eng),
    )


@mcp.tool()
async def test_credentials(
    target: str,
    userlist: str = "",
    wordlist: str = "",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Identify hashes and build word lists for a target. Tries no login itself.

    The engagement ends as failed with that reason. Test logins with a tool such as hydra.
    Returns immediately with engagement_id; agent runs asynchronously.
    """
    if refusal := await _bounty_refusal(target, "test_credentials"):
        return refusal
    from agents.credential_tester.credential_tester_agent import CredentialTesterAgent

    agent = CredentialTesterAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="credentials",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, userlist=userlist, wordlist=wordlist, engagement_id=eng),
    )


@mcp.tool()
async def test_vulnerabilities(
    target: str,
    templates: str = "cves,vulnerabilities,misconfiguration,exposures",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run vulnerability scanning (Nuclei + nikto; nuclei CVE templates are the primary known-CVE path).

    De-duplicates against findings already in the engagement, filters
    false positives, scores by CVSS v3.1 base score. Returns
    immediately with engagement_id; agent runs asynchronously.
    """
    if refusal := await _bounty_refusal(target, "test_vulnerabilities"):
        return refusal
    from agents.vuln_scanner.vuln_scanner_agent import VulnScannerAgent

    agent = VulnScannerAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="vulnerabilities",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, templates=templates, engagement_id=eng),
    )


@mcp.tool()
async def test_privesc(
    target: str,
    platform: str = "linux",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run privilege escalation enumeration on a compromised host.

    Platforms: linux, windows, container. Uses linpeas/winpeas/deepce
    plus kernel-exploit-suggester. Enumeration only by default. Returns
    immediately with engagement_id; agent runs asynchronously.
    """
    if refusal := await _bounty_refusal(target, "test_privesc"):
        return refusal
    from agents.privesc.privesc_agent import PrivescAdvisorAgent

    agent = PrivescAdvisorAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="privesc",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, platform=platform, engagement_id=eng),
    )


@mcp.tool()
async def test_mobile(
    target: str,
    platform: str = "android",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run mobile app security testing (Android or iOS).

    Static + dynamic analysis. OWASP Mobile Top 10 coverage. Returns
    immediately with engagement_id; agent runs asynchronously.
    """
    if refusal := await _bounty_refusal(target, "test_mobile"):
        return refusal
    from agents.mobile.mobile_agent import MobileAgent

    agent = MobileAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="mobile",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, platform=platform, engagement_id=eng),
    )


@mcp.tool()
async def test_wireless(
    target: str,
    interface: str = "wlan0",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run wireless security assessment (WiFi + Bluetooth). Returns
    immediately with engagement_id; agent runs asynchronously."""
    if refusal := await _bounty_refusal(target, "test_wireless"):
        return refusal
    if bad := _option_error(interface):
        return {"error": f"invalid interface: {bad}"}
    from agents.wireless.wireless_agent import WirelessAgent

    agent = WirelessAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="wireless",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(target, interface=interface, engagement_id=eng),
        local=True,
    )


@mcp.tool()
async def test_social_engineering(
    target: str,
    campaign_type: str = "phishing",
    targets_list: list[str] | None = None,
    engagement_id: str = "",
) -> dict[str, Any]:
    """Run a social engineering assessment (phishing simulation, OSINT, DMARC audit).
    Returns immediately with engagement_id; agent runs asynchronously."""
    if refusal := await _bounty_refusal(target, "test_social_engineering"):
        return refusal
    from agents.social_engineer.social_engineer_agent import SocialEngineerAgent

    agent = SocialEngineerAgent(get_tool_registry(), get_findings_db())
    return await _spawn_specialist(
        target=target,
        scope="social_engineering",
        engagement_id=engagement_id,
        coro_factory=lambda eng: agent.run_assessment(
            target,
            campaign_type=campaign_type,
            targets_list=targets_list,
            engagement_id=eng,
        ),
        # A company or a person. Without an LLM the agent aims every tool at this target only.
        local=agent.llm is None and _names_no_host(target),
    )


@mcp.tool()
async def browser_inspect(
    url: str,
    action: str = "headers",
) -> dict[str, Any]:
    """Inspect a URL with the headless browser.

    Actions: headers (security headers), dom (forms+links+scripts),
    network (request log), forms, cookies, screenshot.
    """
    if refusal := await _bounty_refusal(url, "browser_inspect"):
        return refusal
    if why := _outside_scope(_default_engagement(url), url):
        return {"error": f"browser_inspect did not open {url}: {why}"}
    from agents.browser.browser_agent import BrowserAgent

    agent = BrowserAgent()
    with _scan_context(_default_engagement(url), url):
        if action == "headers":
            return {"url": url, "result": await agent.check_security_headers(url)}
        if action == "dom":
            return {"url": url, "result": await agent.inspect_dom(url)}
        if action == "network":
            return {"url": url, "result": await agent.capture_network(url)}
        if action == "forms":
            return {"url": url, "result": await agent.extract_forms(url)}
        if action == "cookies":
            return {"url": url, "result": await agent.get_cookies(url)}
        if action == "screenshot":
            return {"url": url, "result": "screenshot captured", "bytes": len(await agent.capture_screenshot(url))}
    return {"error": f"unknown action: {action}", "valid": ["headers", "dom", "network", "forms", "cookies", "screenshot"]}


# ─── Selection / Router ──────────────────────────────────────────────────


@mcp.tool()
async def select_agent(target: str, intent: str = "") -> dict[str, Any]:
    """Pick the right specialist agent for a target + optional intent hint.

    Heuristic, deterministic, no LLM call. Returns
    {"target", "agent", "reason", "confidence"}. Use this as a first
    step when an MCP client gets a free-form request and needs to know
    which test_* tool to invoke (e.g. test_web_app vs test_active_directory
    vs test_api_security).
    """
    from agents.selection.selection_agent import route_target

    return route_target(target, intent=intent)


# ─── Process Control ─────────────────────────────────────────────────────


@mcp.tool()
async def list_processes() -> list[dict[str, Any]]:
    """List running tool subprocesses tracked by the engine.

    Each entry includes pid, tool, target, runtime_seconds, engagement_id,
    and cmd. Useful for monitoring long-running scans (nuclei, masscan,
    full-portscan nmap) and deciding whether to kill them.
    """
    from engine.process_registry import get_default_registry

    return [r.to_dict() for r in get_default_registry().list_records()]


@mcp.tool()
async def kill_process(pid: int, grace_seconds: float = 2.0) -> dict[str, Any]:
    """Terminate a running tool subprocess by PID.

    Sends SIGTERM, waits up to grace_seconds, then escalates to SIGKILL.
    Returns {"killed": bool, "pid": int}. Use list_processes first to
    confirm the PID is one ptai owns.
    """
    from engine.process_registry import get_default_registry

    killed = await get_default_registry().kill(pid, grace_seconds=grace_seconds)
    return {"killed": killed, "pid": pid}


# ─── Built-in Scanners (No External Tools Required) ──────────────────────


def _empty_refusal(target: str) -> dict[str, Any] | None:
    return None if target.strip() else {"error": "invalid target: target is empty"}


@mcp.tool()
async def builtin_scan(
    target: str,
    scan_type: str = "all",
) -> dict[str, Any]:
    """Run built-in security scans without requiring any external tools.

    Works immediately after install. Scan types: all, ports, headers, ssl, paths, dns, secrets.
    Includes: port scanning, HTTP header analysis, SSL/TLS checks, sensitive path discovery,
    DNS enumeration, and secret/credential detection in responses.
    """
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "builtin_scan"):
        return refusal
    from engine.scanners import run_builtin_scan

    with _scan_context(_default_engagement(target), target):
        result = await run_builtin_scan(target, scan_type)

    # Auto-store findings
    if result.get("findings"):
        db = get_findings_db()
        for f in result["findings"]:
            f["engagement_id"] = ""
            await db.add_finding(f)

    return result


@mcp.tool()
async def scan_ports_builtin(target: str) -> dict[str, Any]:
    """Scan common ports on a target (built-in, no nmap required)."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_ports_builtin"):
        return refusal
    from engine.scanners import scan_ports

    with _scan_context(_default_engagement(target), target):
        findings = await scan_ports(target)
    return {"target": target, "findings_count": len(findings), "findings": findings}


@mcp.tool()
async def scan_headers_builtin(target: str) -> dict[str, Any]:
    """Analyze HTTP security headers (built-in)."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_headers_builtin"):
        return refusal
    from engine.scanners import scan_http_headers

    with _scan_context(_default_engagement(target), target):
        findings = await scan_http_headers(target)
    return {"target": target, "findings_count": len(findings), "findings": findings}


@mcp.tool()
async def scan_ssl_builtin(target: str, port: int | None = None) -> dict[str, Any]:
    """Check SSL/TLS configuration (built-in) on `port`, else the port in the target, else 443."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_ssl_builtin"):
        return refusal
    from engine.scanners import check_ssl

    with _scan_context(_default_engagement(target), target):
        findings = await check_ssl(target, port)
    return {"target": target, "findings_count": len(findings), "findings": findings}


@mcp.tool()
async def scan_paths_builtin(target: str) -> dict[str, Any]:
    """Scan for common sensitive paths (built-in)."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_paths_builtin"):
        return refusal
    from engine.scanners import scan_common_paths

    with _scan_context(_default_engagement(target), target):
        findings = await scan_common_paths(target)
    return {"target": target, "findings_count": len(findings), "findings": findings}


@mcp.tool()
async def scan_dns_builtin(target: str) -> dict[str, Any]:
    """Perform DNS enumeration (built-in)."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_dns_builtin"):
        return refusal
    from engine.scanners import check_dns

    with _scan_context(_default_engagement(target), target):
        findings = await check_dns(target)
    return {"target": target, "findings_count": len(findings), "findings": findings}


@mcp.tool()
async def scan_secrets_builtin(target: str) -> dict[str, Any]:
    """Scan HTTP responses for leaked secrets and credentials (built-in)."""
    if refusal := _empty_refusal(target) or await _bounty_refusal(target, "scan_secrets_builtin"):
        return refusal
    from engine.scanners import scan_secrets_in_response

    with _scan_context(_default_engagement(target), target):
        findings = await scan_secrets_in_response(target)
    return {"target": target, "findings_count": len(findings), "findings": findings}


# ─── Engagement Management Extras ────────────────────────────────────────


@mcp.tool()
async def get_engagement_summary(engagement_id: str) -> dict[str, Any]:
    """Get a summary of an engagement including finding counts, chains, and rules."""
    db = get_findings_db()
    return await db.get_engagement_summary(engagement_id)


@mcp.tool()
async def list_engagements(
    limit: int = 20,
    status_filter: str | None = None,
) -> list[dict[str, Any]]:
    """List all pentest engagements, optionally filtered by status."""
    db = get_findings_db()
    return await db.list_engagements(limit=limit, status_filter=status_filter)


@mcp.tool()
async def resume_engagement(engagement_id: str) -> dict[str, Any]:
    """Resume an interrupted engagement from its last checkpoint.

    Returns immediately with status='running' and runs the resume in a
    background task — same async-task pattern as start_engagement
    (commit f2c58d3) so the MCP client doesn't time out on long
    resumes. Poll get_engagement_status / get_findings to track progress.
    """
    db = get_findings_db()
    eng = await db.get_engagement(engagement_id)
    if not eng:
        return {"error": f"Engagement {engagement_id} not found"}

    if eng.get("program"):
        from engine.bugbounty import load_profile

        try:
            load_profile(eng["program"])
        except FileNotFoundError as exc:
            return {"error": f"Cannot resume {engagement_id}: {exc}"}
    elif refusal := await _bounty_refusal(eng.get("target") or "", "resume_engagement"):
        return refusal

    checkpoint = await db.get_checkpoint(engagement_id)
    if not checkpoint:
        return {"error": f"No checkpoint found for {engagement_id}"}

    if checkpoint["status"] == "completed":
        return {"engagement_id": engagement_id, "status": "already_completed"}

    if engagement_id in _LIVE_ORCHESTRATORS:
        return {
            "engagement_id": engagement_id,
            "status": "running",
            "message": f"{engagement_id} is still running in this server; a second run was not started.",
        }
    # Only this engagement's own session, and only while this server still holds it.
    auth_creds = _captured_auth_to_credentials(_get_engagement_auth(engagement_id))
    orch = _LIVE_ORCHESTRATORS[engagement_id] = _run_orchestrator()

    async def _run() -> None:
        try:
            orch.set_auth(auth_creds or AuthCredentials())
            await orch.resume_engagement(eng)
            # The orchestrator records how the run ended (completed, halted...).
            ended = await db.get_engagement(engagement_id) or {}
            if ended.get("status", "running") == "running":
                await db.update_engagement_status(engagement_id, "completed")
        except Exception as e:
            logger.exception("resume of engagement %s failed", engagement_id)
            await db.update_engagement_status(engagement_id, "failed", reason=f"{type(e).__name__}: {e}")
        finally:
            _LIVE_ORCHESTRATORS.pop(engagement_id, None)

    _spawn_scan(engagement_id, _run())

    return {
        "engagement_id": engagement_id,
        "status": "running",
        "resumed_from": checkpoint.get("completed_phases", []),
        "authenticated": auth_creds is not None,
        "message": (f"Resume started for {engagement_id}. Runs asynchronously. Poll get_engagement_status('{engagement_id}') for progress."),
    }


@mcp.tool()
async def close_engagement(engagement_id: str) -> dict[str, Any]:
    """Close an engagement and mark it as completed.

    A scan this server still runs for it is stopped first. The engagement is
    then marked as interrupted, and resume_engagement can continue it.
    """
    db = get_findings_db()
    if await db.get_engagement(engagement_id) is None:
        return {"error": f"unknown engagement_id {engagement_id!r}"}
    running = [task for task in _SCAN_TASKS.pop(engagement_id, []) if not task.done()]
    for task in running:
        task.cancel()
    if running:
        await asyncio.wait(running, timeout=_CLOSE_WAIT_S)
        await db.update_engagement_status(engagement_id, "interrupted", reason="closed while a scan was still running")
    else:
        await db.update_engagement_status(engagement_id, "completed")
    _clear_engagement_auth(engagement_id)
    return {"engagement_id": engagement_id, "status": "interrupted" if running else "completed"}


# ─── Compliance & Evidence ───────────────────────────────────────────────


@mcp.tool()
async def query_compliance(
    engagement_id: str,
    framework: str = "all",
) -> dict[str, Any]:
    """Query compliance mapping for an engagement's findings.

    Frameworks: pci_dss, hipaa, soc2, owasp, all
    Returns findings grouped by compliance control.
    """
    db = get_findings_db()
    findings_list = await db.get_findings(engagement_id=engagement_id)
    from engine.compliance import map_finding_compliance

    results: dict[str, list[dict]] = {}
    for f in findings_list:
        mapping = map_finding_compliance(f)
        for fw, controls in mapping.items():
            if framework != "all" and fw != framework:
                continue
            for ctrl in controls:
                key = f"{fw}:{ctrl}"
                results.setdefault(key, []).append({"title": f.get("title"), "severity": f.get("severity")})
    return {"engagement_id": engagement_id, "framework": framework, "controls": results}


@mcp.tool()
async def get_evidence(
    engagement_id: str,
    finding_id: str | None = None,
    include_content: bool = False,
    as_curl: bool = False,
) -> dict[str, Any]:
    """Retrieve evidence artifacts for an engagement or specific finding.

    Always returns the on-disk SHA-256 per artifact so callers can compare
    it against the hash stored in a finding's `evidence_artifacts` field
    to detect tampering.

    Args:
        include_content: read each artifact's file contents into `content`.
        as_curl: for http_request artifacts, parse the captured exchange
            and emit a copy-pasteable curl one-liner in `curl`.
    """
    import hashlib
    import os
    from pathlib import Path

    from engine.evidence import request_to_curl, resolve_engagement_dir

    try:
        evidence_dir = resolve_engagement_dir(
            Path(os.getenv("PENTEST_EVIDENCE_DIR", "evidence")),
            engagement_id,
        )
    except ValueError:
        return {
            "engagement_id": engagement_id,
            "artifacts": [],
            "error": "invalid engagement_id: must be a single path component",
        }
    if not evidence_dir.exists():
        return {"engagement_id": engagement_id, "artifacts": [], "message": "No evidence directory found"}

    # A probe's requests are captured before its finding exists, so their file
    # names do not carry its id; the finding lists the files instead.
    listed: set[str] = set()
    if finding_id:
        for finding in await get_findings_db().get_findings(engagement_id=engagement_id, include_unverified=True):
            if finding.get("id") == finding_id:
                listed = {a.get("filename", "") for a in finding.get("evidence_artifacts") or [] if isinstance(a, dict)}

    artifacts: list[dict[str, Any]] = []
    for f in sorted(evidence_dir.iterdir()):
        if finding_id and f.name not in listed and finding_id not in f.name:
            continue
        data = f.read_bytes()
        entry: dict[str, Any] = {
            "filename": f.name,
            "size_bytes": len(data),
            "path": str(f),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if include_content or as_curl:
            text = data.decode("utf-8", errors="replace")
            if include_content:
                entry["content"] = text
            if as_curl and f.name.startswith("http_"):
                parsed = _parse_http_artifact(text)
                if parsed:
                    entry["curl"] = request_to_curl(
                        parsed["method"],
                        parsed["url"],
                        parsed["headers"],
                        parsed["body"],
                    )
        artifacts.append(entry)
    return {"engagement_id": engagement_id, "artifacts": artifacts}


def _parse_http_artifact(content: str) -> dict[str, Any] | None:
    """Parse the REQUEST/RESPONSE block format written by
    EvidenceCollector.store_http_exchange(). Returns None if the file
    isn't in the expected shape (e.g. tool_output artifact)."""
    if not content.startswith("REQUEST:\n"):
        return None
    body = content[len("REQUEST:\n") :]
    parts = body.split("\n\nRESPONSE:\n", 1)
    if len(parts) != 2:
        return None
    request_section = parts[0]
    header_part, _, body = request_section.partition("\n\n")
    header_lines = header_part.split("\n")
    if not header_lines:
        return None
    method_url = header_lines[0].split(" ", 1)
    if len(method_url) != 2:
        return None
    method, url = method_url
    headers = {}
    for line in header_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return {"method": method, "url": url, "headers": headers, "body": body}


@mcp.tool()
async def list_plugins() -> list[dict[str, Any]]:
    """List installed YAML plugins from ~/.zidonghua-shentou/plugins/."""
    from tools.plugin_loader import load_plugins

    return load_plugins()


@mcp.tool()
async def poll_oob(
    engagement_id: str,
    timeout: int = 60,
    interval: int = 5,
) -> dict[str, Any]:
    """Poll the OOB collaborator server for callbacks raised by recent
    probes; materialize confirmed findings.

    Call after firing probes that emit OOB payloads (blind SSRF / SQLi /
    XXE / RCE / stored XSS / SSTI / Log4Shell). The tool polls the
    configured Interactsh server every ``interval`` seconds up to
    ``timeout`` seconds; for each interaction received it looks up the
    originating pending_oob row and materializes the parked finding with
    the interaction record (timestamp, source IP, raw bytes) as an
    on-disk evidence artifact.

    Args:
        engagement_id: engagement to poll for
        timeout: total seconds to wait (capped at 300 to prevent runaway)
        interval: seconds between polls (server default = 5)

    Returns dict with ``confirmed`` (list of materialized findings),
    ``expired`` (count of pending rows that timed out), and
    ``server`` (the OAST server URL used).
    """
    from engine.oob.poll import poll_pending_oob

    return await poll_pending_oob(
        engagement_id=engagement_id,
        db=get_findings_db(),
        event_bus=event_bus,
        timeout=timeout,
        interval=interval,
    )


@mcp.tool()
async def prove_attack_chain(chain_id: str, intensity: str = "normal") -> dict[str, Any]:
    """Re-prove a discovered attack chain end to end and write one
    tamper-evident file bundling every hop plus the receipt the oracle
    issued for it.

    Takes a chain from discover_attack_chains, re-runs the existing machine oracle
    for each hop's finding (a verdict comes only from an oracle, never an LLM
    assertion), and writes the results into a single file.
    `ptai replay` takes single findings, not this file. Returns the capsule path, hop count, and whether every hop earned
    a VERIFIED verdict.
    """
    import json as _json
    import os as _os
    from pathlib import Path as _Path

    from engine.chain_capsule import build_chain_capsule, prove_chain

    try:
        db = get_findings_db()
        chain = await db.get_chain_by_id(chain_id)
        if not chain:
            return {"chain_id": chain_id, "status": "error", "error": "chain not found"}

        try:
            from importlib.metadata import version as _pkg_version

            ptai_version = _pkg_version("ptai")
        except Exception:  # noqa: BLE001
            ptai_version = ""

        # A chain's oracles send to its engagement's target, so they run under
        # that engagement's rate, scope and researcher header.
        engagement = await db.get_engagement(chain.get("engagement_id") or "")
        with engagement_context(engagement) if engagement else _scan_context(_default_engagement(""), ""):
            async with client_session() as session:
                hops = await prove_chain(chain, db, session, intensity)
                capsule = build_chain_capsule(
                    chain,
                    hops,
                    ptai_version=ptai_version,
                    created_at=datetime.now(timezone.utc).isoformat(),
                )

        ev_dir = _Path(_os.getenv("PENTEST_EVIDENCE_DIR", "evidence"))
        ev_dir.mkdir(parents=True, exist_ok=True)
        cap_path = ev_dir / f"chain-{chain_id}-capsule.json"
        cap_path.write_text(_json.dumps(capsule, indent=2))

        all_verified = bool(hops) and all(h.get("receipt") is not None and h["receipt"].verdict.value == "verified" for h in hops)
        return {
            "chain_id": chain_id,
            "status": "ok",
            "capsule_path": str(cap_path),
            "hop_count": len(capsule.get("hops", [])),
            "all_verified": all_verified,
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("prove_attack_chain failed: %s", exc)
        return {"chain_id": chain_id, "status": "error", "error": str(exc)}


@mcp.tool()
async def get_config() -> dict[str, Any]:
    """Get current zidonghua-shentou configuration (secrets masked)."""
    from config.settings import load_config

    return load_config().to_dict(mask_secrets=True)


@mcp.tool()
async def set_intensity(engagement_id: str, intensity: str) -> dict[str, Any]:
    """Change scan intensity (stealth, normal, aggressive) mid-engagement.

    Persists to DB. If the engagement is currently running, also updates the
    live rate limiter so subsequent phases respect the new pace immediately.
    """
    db = get_findings_db()
    eng = await db.get_engagement(engagement_id)
    if not eng:
        return {"error": f"engagement not found: {engagement_id}", "engagement_id": engagement_id}

    orch = _LIVE_ORCHESTRATORS.get(engagement_id) or _run_orchestrator()
    try:
        applied = await orch.set_intensity(engagement_id, intensity)
    except ValueError as e:
        return {"error": str(e), "engagement_id": engagement_id}
    return {
        "engagement_id": engagement_id,
        "intensity": intensity,
        "applied_live": bool(applied),
    }


# ─── Campaign Management ────────────────────────────────────────────────


@mcp.tool()
async def start_campaign(
    targets: list[str],
    scope: str = "full",
    intensity: str = "normal",
) -> dict[str, Any]:
    """Start a multi-target campaign. Creates and launches one engagement per target.

    Accepts a list of IPs, hostnames, or URLs. Each child runs the same
    background orchestrator path as ``start_engagement``. Poll
    ``get_campaign_summary`` or ``get_engagement_status`` on each id.
    """
    if refusal := await _bounty_refusal(targets, "start_campaign"):
        return refusal
    if not targets:
        return {"error": "targets is empty"}
    for target in targets:
        if bad := _target_error(target):
            return {"error": f"invalid target: {bad}"}
    scope, intensity = (scope or "full").lower().strip(), (intensity or "normal").lower().strip()
    if error := _invalid_choice(scope, intensity):
        return {"error": error}
    db = get_findings_db()
    campaign_id = await db.create_campaign(
        name=f"Campaign ({len(targets)} targets)",
        targets=targets,
    )

    engagements = []
    for target in targets:
        eng = await db.create_engagement(
            target=target,
            scope=scope,
            intensity=intensity,
            campaign_id=campaign_id,
        )
        _launch_engagement(eng)
        engagements.append(eng["id"])

    return {
        "campaign_id": campaign_id,
        "targets": len(targets),
        "engagement_ids": engagements,
        "status": "running",
        "message": (
            f"Campaign {campaign_id} started {len(engagements)} engagements. "
            f"Poll get_campaign_summary('{campaign_id}') or "
            f"get_engagement_status on each engagement_id."
        ),
    }


@mcp.tool()
async def get_campaign_summary(campaign_id: str) -> dict[str, Any]:
    """Get aggregated summary across all engagements in a campaign."""
    db = get_findings_db()
    summary = await db.get_campaign_summary(campaign_id)
    children = summary.get("engagements")
    if isinstance(children, list) and children:
        # Nothing updates the campaign's own row, so its engagements say where it is.
        statuses = {c["status"] for c in children}
        if "running" not in statuses:
            summary["status"] = statuses.pop() if len(statuses) == 1 else "completed"
        elif any(c["id"] in _LIVE_ORCHESTRATORS for c in children):
            summary["status"] = "running"
    return summary


# ─── Late MCP tool registration ──────────────────────────────────────────
#
# Submodules whose tools register against the shared `mcp` instance must
# be imported AFTER `mcp` is fully constructed (top of this file) and
# AFTER the helpers / constants they depend on (`get_findings_db`,
# `_validate_target_arg`, `logger`). Importing here at module bottom
# guarantees both ordering invariants. The lint-suppression markers are
# intentional: the import has side effects (registration), not a
# value to use here.
from mcp_server import (  # noqa: E402, F401
    probes,
    rest,
    security_tools,
)

# ─── Server Entry Point ──────────────────────────────────────────────────


def run_server(
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
    auth: bool = True,
    token_path: str = "",
):
    """Start the MCP server.

    stdio transport stays auth-less by design (caller already has process
    access). SSE/HTTP transports enforce a Bearer-token + loopback-Host
    allowlist by default to harden against CVE-2025-49596-style DNS
    rebinding from a same-host browser. Pass auth=False for trusted dev
    environments.
    """
    from engine.process_registry import stop_tools_with_ptai

    stop_tools_with_ptai()
    logging.basicConfig(level=logging.INFO)

    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version

    try:
        _version = _pkg_version("ptai")
    except PackageNotFoundError:  # running from a checkout without an install
        _version = "unknown"

    logger.info(f"Starting zidonghua-shentou MCP server v{_version} ({transport})")

    if transport == "stdio":
        mcp.run(transport="stdio")
        return

    if not auth:
        logger.warning("MCP server running without auth — only safe on a trusted host.")
        mcp.run(transport="sse", host=host, port=port)
        return

    from pathlib import Path

    from starlette.middleware import Middleware

    from mcp_server.auth_local import (
        _DEFAULT_ALLOWED_HOSTS,
        TOKEN_PATH,
        LocalAuthMiddleware,
        get_or_create_token,
    )

    tpath = Path(token_path) if token_path else TOKEN_PATH
    token = get_or_create_token(tpath)
    # Include the bind host in the allowlist so non-loopback binds still work
    # (e.g. operator deliberately exposes ptai on a LAN IP). Loopback set
    # stays the default.
    allowed = set(_DEFAULT_ALLOWED_HOSTS) | {host}
    logger.info(
        "MCP auth ready. Token at %s (chmod 600). Allowed Host: header values: %s",
        tpath,
        sorted(allowed),
    )

    middleware = [
        Middleware(LocalAuthMiddleware, token=token, allowed_hosts=frozenset(allowed)),
    ]
    mcp.run(transport="sse", host=host, port=port, middleware=middleware)


if __name__ == "__main__":
    run_server()
