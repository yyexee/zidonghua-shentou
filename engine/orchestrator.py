"""
Agent Orchestrator — Coordinates multiple specialist agents across an engagement.

Manages the lifecycle: recon -> analysis -> exploitation -> chaining -> reporting.
Each agent runs in sequence or parallel depending on scope and findings.
Supports checkpoint/resume for interrupted engagements.
"""

import asyncio
import json
import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from engine import adaptive_pacing, probe_budget
from engine.auth_handler import AuthCredentials
from engine.bugbounty import load_profile
from engine.events import (
    CandidateFound,
    EngagementCompleted,
    EngagementFailed,
    Event,
    EventBus,
    PhaseCompleted,
    PhaseFailed,
    PhaseStarted,
)
from engine.exec_context import (
    current_bounty_header,
    current_engagement_id,
    current_findings_db,
    current_scan_rps,
    current_scan_safety,
    set_live_rps,
)
from engine.findings_db import FindingsDB
from engine.http_client import client_session, shared_pacing_state
from engine.http_identity import bounty_header_name
from engine.llm.client import LLMClient
from engine.llm.cost import (
    CostLimitError,
    make_tracker_from_env,
    reset_current_tracker,
    set_current_tracker,
)
from engine.probes._safety import host_allowed
from engine.probes.primitives import split_target
from engine.rate_limiter import RateLimiter, ScanProfile
from engine.scope import ScopeEnforcer, engagement_scope, reset_current_scope, set_current_scope

logger = logging.getLogger("zidonghua-shentou.orchestrator")

# Pre-verify target-recovery wait. An aggressive sweep can knock a fragile target
# over (a single Juice Shop container under load), and verifying against a dead
# target fails every oracle, reporting 0 verified for what is really a wobble.
# Bounded by a deadline rather than an attempt count so the worst case is
# predictable: this used to be 40 attempts of (4s timeout + 3s sleep), up to
# ~4.7 minutes of silent blocking before any verification began.
_TARGET_RECOVERY_BUDGET_S = 60.0
_TARGET_RECOVERY_POLL_S = 3.0
_TARGET_PROBE_TIMEOUT_S = 4.0


async def _wait_for_target(session: Any, target: str) -> bool:
    """Block until ``target`` answers, it stops being worth waiting for, or the
    recovery budget runs out.

    Returns True if the oracle loop should run. That includes a target that
    answered, an empty target, and permanent failures (DNS / invalid URL) where
    waiting cannot help and unit tests still need mocked ``http_get`` oracles
    to run. Returns False only when the budget ran out on a refused/timeout
    target — a dead process, not a wobble. Replaying recipes against
    connection-refused reports 0 verified for findings that were already proven
    while the target was up.

    A hostname that does not resolve will not start resolving inside this window,
    so DNS failure ends the wait immediately instead of sleeping through the whole
    budget. Refusals and timeouts are genuine post-sweep wobbles and still retry
    until the deadline. Any HTTP status is an answer, 5xx included.
    """
    if not target:
        return True
    from engine.adaptive_pacing import ScanHalted
    from engine.probes import primitives

    # Raw on purpose, since http_get folds DNS failure into status 0, but it
    # still pays the limiter and carries ptai's identity and attribution.
    extras = primitives._session_extras(session)
    deadline = time.monotonic() + _TARGET_RECOVERY_BUDGET_S
    while True:
        try:
            await primitives._pace_request(extras, target)
            async with session.get(
                target,
                headers=primitives._request_headers(extras),
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=_TARGET_PROBE_TIMEOUT_S),
                proxy=primitives._proxy(extras),
            ) as r:
                if r.status:
                    return True
        except ScanHalted:
            return False
        except (aiohttp.ClientConnectorDNSError, aiohttp.InvalidURL) as exc:
            # Permanent by construction: a name that does not resolve will not
            # start resolving, and a malformed URL (e.g. a schemeless target)
            # will not become valid, inside this window. Retrying either turns a
            # typo'd target into a minutes-long silent stall before any
            # verification runs.
            logger.warning(
                "target %r unusable (%s); skipping recovery wait",
                target,
                type(exc).__name__,
            )
            return True
        except Exception:  # noqa: BLE001 - target still recovering
            pass
        if time.monotonic() >= deadline:
            logger.warning(
                "target %s still unreachable after %.0fs; skipping verify",
                target,
                _TARGET_RECOVERY_BUDGET_S,
            )
            return False
        await asyncio.sleep(_TARGET_RECOVERY_POLL_S)


# Prove-or-kill trust boundary lives in one place: engine.tool_trust. A finding
# whose source needs_proof (third-party vuln scanner or unrecognized tool) is
# gated unless an oracle confirms it; native probes/builtins and recon tools are
# exempt. Replaces the old {nikto, nuclei} denylist with a drift-safe allowlist.
from engine.tool_trust import needs_proof  # noqa: E402

ProgressCallback = Callable[[str, str, float], None]


def _noop_progress(phase: str, message: str, percent: float) -> None:
    pass


def scan_wide_settings(engagement: dict[str, Any]) -> tuple[float, dict[str, Any]]:
    """The rate and the safety flags every session in this engagement inherits.

    Published scan-wide because most session call sites pass no extras: with
    the rate alone published, they paced but followed redirects outside the
    scope check and the limiter. A program's own rate wins over the intensity
    ladder; publishing it only on the probe session left the crawler and verify
    phases at the ladder's rate (measured 2.1 rps overall on a 10 rps program).
    Start and resume share this so a resumed scan keeps the program's rate.
    """
    from engine.probes._safety import apply_engagement_safety

    flags: dict[str, Any] = {}
    apply_engagement_safety(flags, engagement)
    rps = float(flags.pop("max_rps", 0.0))
    # Probe-battery settings, read where the battery runs.
    flags.pop("max_concurrent_probes", None)
    flags.pop("probe_budget", None)
    if engagement.get("no_oast"):
        flags["no_oast"] = True
    # For the external tools. Only `ptai start` tells them the intensity itself.
    # `aggressive` is no rate at all, which no program ever gets.
    intensity = engagement.get("intensity")
    if intensity:
        flags["intensity"] = "normal" if engagement.get("program") and intensity == "aggressive" else intensity
    return rps, flags


# What the archived paths are saved as, so that a resumed scan has them again.
_PASSIVE_RESULT = "passive-recon"


async def run_passive_phase(db: Any, engagement: dict[str, Any]) -> list[str]:
    """Passive recon for a bug bounty engagement. Returns archived paths on the target.

    Shared by the orchestrator and the CLI agent loop so both learn hosts and
    paths from third parties before the first packet to the target. Other live
    in-scope hosts are recorded for the operator to scan as their own engagements.
    """
    from engine import passive_recon

    profile = load_profile(engagement["program"])
    enforcer = profile.to_enforcer()
    base = split_target(engagement["target"])[0]
    target = urlsplit(base if "://" in base else f"//{base}")
    host = (target.hostname or "").lower()
    roots = passive_recon.scope_roots(profile.scope)
    if host and passive_recon.scope_roots([host]) and not any(host == r or host.endswith("." + r) for r in roots):
        roots.append(host)

    result = await passive_recon.gather(roots, enforcer)

    def ports(u: Any) -> set[int]:
        # A target without a scheme or a port may answer on either.
        known = u.port or {"https": 443, "http": 80}.get(u.scheme)
        return {known} if known else {80, 443}

    # Probes put a path behind the target's own, so http://h/app wants what is
    # below /app, written without it.
    prefix = target.path.rstrip("/")
    paths: list[str] = []
    for url in result.urls:
        u = urlsplit(url)
        if (u.hostname or "").lower() == host and ports(u) & ports(target) and f"{u.path}/".startswith(f"{prefix}/"):
            path = (u.path[len(prefix):] or "/") + (f"?{u.query}" if u.query else "")
            if path not in paths:
                paths.append(path)
    try:
        await db.add_tool_result({
            "engagement_id": engagement["id"], "tool_name": _PASSIVE_RESULT, "target": engagement["target"], "output": json.dumps(paths),
        })
    except Exception as exc:  # noqa: BLE001 - only a resumed scan needs them
        logger.warning("could not save the archived paths of %s: %s", engagement["id"], exc)

    live = await passive_recon.live_hosts([h for h in result.hosts if h != host])
    await db.add_finding({
        "id": f"passive-{engagement['id'][:8]}",
        "engagement_id": engagement["id"],
        "title": f"Passive recon: {len(live)} other live in-scope hosts, {len(paths)} archived paths on the target",
        "description": (
            "Sources: " + ", ".join(f"{k} {v}" for k, v in sorted(result.sources.items())) + ". "
            "Other live in-scope hosts: " + (", ".join(live[:50]) or "none") + "."
        ),
        "severity": "info",
        "category": "recon",
        "tool_source": "zidonghua-shentou-passive-recon",
        "target": engagement["target"],
        "evidence": "",
        "remediation": "",
    })
    logger.info("Passive recon: %d live hosts, %d archived target paths", len(live), len(paths))
    return paths


@contextmanager
def engagement_context(engagement: dict[str, Any]) -> Iterator[None]:
    """Publish an engagement's id, rate, safety flags, scope and researcher header inside the block.

    The orchestrator runs every phase inside one; MCP run_probe and
    http_request each run inside one too, because a probe's own sessions
    inherit only what is published here and a bare MCP call publishes nothing.

    Raises if the program's profile has gone missing, or the saved scope cannot
    be read: an engagement must not fall back to a looser scope or go out
    unattributed.
    """
    rps, safety = scan_wide_settings(engagement)
    program = engagement.get("program") or ""
    profile = load_profile(program) if program else None
    scope = profile.to_enforcer() if profile else engagement_scope(engagement)
    token_eid = current_engagement_id.set(engagement.get("id") or current_engagement_id.get())
    token_rps = current_scan_rps.set(rps)
    token_safety = current_scan_safety.set(safety)
    token_scope = set_current_scope(scope)
    token_header = current_bounty_header.set((bounty_header_name(), profile.researcher) if profile else None)
    try:
        yield
    finally:
        current_bounty_header.reset(token_header)
        reset_current_scope(token_scope)
        current_scan_safety.reset(token_safety)
        current_scan_rps.reset(token_rps)
        current_engagement_id.reset(token_eid)


PHASE_ORDER = [
    "recon",
    "web",
    "ad",
    "cloud",
    "mobile",
    "chaining",
    "validation",
    "detection",
    "report",
]


# What runs on findings already in the DB, without scanning for more.
CLOSING_PHASES = frozenset({"chaining", "validation", "detection", "report"})


class AgentOrchestrator:
    def __init__(
        self,
        db: FindingsDB,
        llm: LLMClient | None = None,
        scope: ScopeEnforcer | None = None,
        event_bus: EventBus | None = None,
    ):
        self.db = db
        self.llm = llm
        self.scope = scope
        self._events = event_bus
        self._running = False
        self._active: set[str] = set()
        self._current_phase: str | None = None
        self._recon_context: dict[str, Any] = {}
        self._rate_limiter: RateLimiter | None = None
        self._auth: AuthCredentials = AuthCredentials()
        self._phase_errors: dict[str, str] = {}
        self._announced: set[str] = set()

    def _emit(self, event: Event) -> None:
        """Fire an engagement event if a bus is attached; otherwise a no-op."""
        if self._events is not None:
            self._events.emit(event)

    async def _announce_new_findings(self, engagement_id: str) -> None:
        """Emit CandidateFound for findings discovered since the last check, so
        the live view fills in as each phase completes."""
        if self._events is None:
            return
        for f in await self.db.get_findings(engagement_id=engagement_id):
            fid = f.get("id")
            if fid and fid not in self._announced:
                self._announced.add(fid)
                self._emit(
                    CandidateFound(
                        engagement_id,
                        fid,
                        (f.get("title") or "")[:80],
                        f.get("severity") or "",
                    )
                )

    async def set_intensity(self, engagement_id: str, intensity: str) -> bool:
        """Save a new scan intensity. Returns True if a scan is running that now uses it."""
        if intensity not in ("stealth", "safe", "normal", "aggressive"):
            raise ValueError(f"intensity must be stealth|safe|normal|aggressive, got: {intensity}")
        await self.db.update_engagement_intensity(engagement_id, intensity)
        if engagement_id not in self._active:
            return False
        # Through the engagement row, because a program's own rate still wins.
        engagement = await self.db.get_engagement(engagement_id) or {}
        set_live_rps(engagement_id, scan_wide_settings({**engagement, "intensity": intensity})[0])
        logger.info(f"Engagement {engagement_id} intensity changed live to {intensity}")
        return True

    def set_auth(self, creds: AuthCredentials) -> None:
        self._auth = creds

    async def _require_target_in_scope(self, engagement: dict[str, Any]) -> None:
        """Refuse to start on a target the engagement's own scope rules out, or
        under a scope that cannot be read. The reason goes on the engagement."""
        engagement_id = engagement["id"]
        try:
            allowed, reason = engagement_scope(engagement).check(engagement["target"], "start_engagement")
            if not allowed:
                raise ValueError(f"engagement not started: {reason}")
        except (OSError, ValueError) as exc:
            logger.error("Engagement %s: %s", engagement_id, exc)
            await self.db.update_engagement_status(engagement_id, "failed", str(exc))
            self._emit(EngagementFailed(engagement_id, str(exc)))
            raise

    async def start_engagement(
        self,
        engagement: dict[str, Any],
        on_progress: ProgressCallback | None = None,
        only: frozenset[str] | None = None,
    ) -> None:
        await self._require_target_in_scope(engagement)
        phases = self._build_phase_list(engagement.get("scope", "full"), engagement)
        if only is not None:
            phases = [p for p in phases if p[0] in only]
        logger.info(
            f"Starting engagement {engagement['id']} against {engagement['target']} (intensity={engagement.get('intensity', 'normal')})"
        )
        # Per engagement: the MCP server reuses one orchestrator, and recon and
        # the passive phase both add to this rather than replacing it.
        self._recon_context = {}
        with engagement_context(engagement):
            await self._run_phases(engagement, phases, on_progress)

    async def finish_engagement(
        self,
        engagement: dict[str, Any],
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """Chain, verify, write detections and report on findings already saved.

        For a scan the agent loop drove: it finds, but earns no verdicts and
        leaves the engagement open.
        """
        await self.start_engagement(engagement, on_progress, only=CLOSING_PHASES)

    async def resume_engagement(
        self,
        engagement: dict[str, Any],
        on_progress: ProgressCallback | None = None,
    ) -> None:
        await self._require_target_in_scope(engagement)
        engagement_id = engagement["id"]
        checkpoint = await self.db.get_checkpoint(engagement_id)
        completed = set(checkpoint["completed_phases"]) if checkpoint else set()
        phases = self._build_phase_list(engagement.get("scope", "full"), engagement)
        remaining = [p for p in phases if p[0] not in completed]

        logger.info(f"Resuming engagement {engagement_id}, completed phases: {completed}")
        # What the phases that will not run again found for the ones that will.
        self._recon_context = {}
        if "passive" in completed:
            self._recon_context["passive_paths"] = await self._saved_passive_paths(engagement_id)
        if "recon" in completed:
            await self._add_recon_facts(engagement)
        await self.db.update_engagement_status(engagement_id, "running")
        with engagement_context(engagement):
            await self._run_phases(engagement, remaining, on_progress, total=len(phases))

    async def _run_phases(
        self,
        engagement: dict[str, Any],
        phases: list[tuple[str, Any]],
        on_progress: ProgressCallback | None,
        total: int = 0,
    ) -> None:
        """Run the phases, and record on the engagement how that ended.

        `total` counts the phases a resumed engagement already completed too.
        Runs inside the engagement's context.
        """
        engagement_id = engagement["id"]
        progress = on_progress or _noop_progress
        profile = ScanProfile.from_intensity(engagement.get("intensity", "normal"))
        self._rate_limiter = RateLimiter(profile)
        self._running = True
        self._active.add(engagement_id)
        self._phase_errors = {}
        total = total or len(phases)
        done = total - len(phases)

        token_db = current_findings_db.set(self.db)
        adaptive_pacing.reset(shared_pacing_state())
        cost_tracker = make_tracker_from_env()
        token_cost = set_current_tracker(cost_tracker)

        try:
            for idx, (phase_name, runner) in enumerate(phases):
                if adaptive_pacing.halted(shared_pacing_state()):
                    break
                pct = (done + idx) / total
                self._current_phase = phase_name
                await self.db.update_engagement_phase(engagement_id, phase_name)
                progress(phase_name, f"Running {phase_name} phase", pct)
                self._emit(PhaseStarted(engagement_id, phase_name, pct))

                if profile.delay_between_phases > 0 and idx > 0:
                    await asyncio.sleep(profile.delay_between_phases)

                try:
                    await runner(engagement)
                except asyncio.CancelledError:
                    # SIGINT/SIGTERM bubbled up. Mark as interrupted so the
                    # engagement isn't left in 'running' forever, then re-raise.
                    logger.warning(f"Engagement {engagement_id} cancelled during {phase_name}")
                    await self.db.update_engagement_status(engagement_id, "interrupted")
                    progress(phase_name, "cancelled by signal", pct)
                    raise
                except CostLimitError as cost_err:
                    # PTAI_PRICE_LIMIT crossed: stop spending immediately,
                    # mark engagement aborted, surface cost summary in logs.
                    logger.warning(
                        "Engagement %s aborted at %s by PTAI_PRICE_LIMIT: %s",
                        engagement_id,
                        phase_name,
                        cost_err,
                    )
                    await self.db.update_engagement_status(engagement_id, "aborted_cost_limit")
                    progress(phase_name, f"aborted: {cost_err}", pct)
                    raise
                except Exception as phase_err:
                    logger.error(f"Phase {phase_name} failed: {phase_err}")
                    self._phase_errors[phase_name] = str(phase_err)
                    progress(phase_name, f"{phase_name} failed, continuing", pct)
                    self._emit(PhaseFailed(engagement_id, phase_name, str(phase_err)))
                    continue

                if adaptive_pacing.halted(shared_pacing_state()):
                    # Cut short, so not completed: resume has to run it again.
                    await self._announce_new_findings(engagement_id)
                    break
                pct = (done + idx + 1) / total
                await self.db.update_engagement_phase(engagement_id, phase_name, completed=True)
                progress(phase_name, f"{phase_name} complete", pct)
                self._emit(PhaseCompleted(engagement_id, phase_name, pct))
                await self._announce_new_findings(engagement_id)

            halt_reason = adaptive_pacing.halted(shared_pacing_state())
            if halt_reason:
                # The target asked for more than we will wait, or stayed degraded:
                # findings so far are kept, nothing more is sent, and the reason
                # is on the engagement for the operator.
                logger.warning("Engagement %s halted: %s", engagement_id, halt_reason)
                await self.db.update_engagement_status(engagement_id, "halted", halt_reason)
                progress("halted", halt_reason, 1.0)
                return
            # Over MCP and the API the row is all a caller sees: without this, a scan whose
            # phases tested nothing reads as a clean target. `ptai resume` looks for this text.
            failed = "failed phases: " + ", ".join(sorted(self._phase_errors)) if self._phase_errors else ""
            await self.db.update_engagement_status(engagement_id, "completed", failed)
            progress("done", "Engagement complete", 1.0)
            self._emit(EngagementCompleted(engagement_id))

        except asyncio.CancelledError:
            # Mid-engagement cancel: also mark interrupted at the outer scope
            # so we cover phase code that doesn't itself await runner().
            logger.warning(f"Engagement {engagement_id} cancelled at {self._current_phase}")
            await self.db.update_engagement_status(engagement_id, "interrupted")
            raise
        except CostLimitError:
            # Already handled inside the loop; outer raise is a re-raise.
            raise
        except Exception as e:
            logger.error(f"Engagement {engagement_id} failed during {self._current_phase}: {e}")
            await self.db.update_engagement_status(engagement_id, "failed")
            self._emit(EngagementFailed(engagement_id, str(e)))
            raise
        finally:
            logger.info("LLM cost summary: %s", cost_tracker.summary())
            reset_current_tracker(token_cost)
            self._active.discard(engagement_id)
            set_live_rps(engagement_id, None)
            self._running = bool(self._active)
            self._current_phase = None
            # Inside the engagement's context: it says whose halt to lift.
            adaptive_pacing.reset(shared_pacing_state())
            probe_budget.forget(engagement_id)
            current_findings_db.reset(token_db)
            if self.llm and hasattr(self.llm, "close"):
                await self.llm.close()

    @property
    def phase_errors(self) -> dict[str, str]:
        return dict(self._phase_errors)

    def _build_phase_list(
        self,
        scope: str,
        engagement: dict[str, Any],
    ) -> list[tuple[str, Any]]:
        phases: list[tuple[str, Any]] = [("recon", self._run_recon)]
        if engagement.get("program"):
            # Before recon: nothing reaches a target until the free sources are done.
            phases.insert(0, ("passive", self._run_passive))

        if scope in ("web", "full"):
            phases.append(("web", self._run_web_assessment))
        if scope in ("ad", "full"):
            phases.append(("ad", self._run_ad_assessment))
        if scope in ("cloud", "full"):
            phases.append(("cloud", self._run_cloud_assessment))
        if scope == "mobile" or (scope == "full" and engagement.get("mobile_target")):
            phases.append(("mobile", self._run_mobile_assessment))

        phases.extend(
            [
                ("chaining", self._run_exploit_chaining),
                ("validation", self._run_poc_validation),
                ("detection", self._run_detection_generation),
                ("report", self._generate_report),
            ]
        )
        return phases

    def _get_registry(self):
        from tools.registry import ToolRegistry

        return ToolRegistry()

    async def _run_passive(self, engagement: dict[str, Any]) -> None:
        """Hosts and paths from third parties, before the first packet to the target.

        Archived paths on the target feed the probe battery; other live in-scope
        hosts are recorded for the operator to scan as their own engagements.
        """
        self._recon_context["passive_paths"] = await run_passive_phase(self.db, engagement)

    @staticmethod
    def _require_tested(engagement: dict[str, Any], phase: str, result: dict[str, Any]) -> None:
        """Fail the one phase a scan is about when its agent tested nothing: "0 findings" would read as a clean target."""
        if engagement.get("scope") == phase and result.get("status") in ("error", "unsupported"):
            raise RuntimeError(result.get("reason") or result.get("error") or "nothing was tested")

    async def _run_recon(self, engagement: dict[str, Any]) -> None:
        from agents.recon.recon_agent import ReconAgent

        registry = self._get_registry()
        agent = ReconAgent(registry, self.db, llm=self.llm, scope=self.scope)
        agent.set_rate_limiter(self._rate_limiter)
        agent.set_auth(self._auth)
        result = await agent.run_recon(engagement["target"], engagement_id=engagement["id"])

        self._recon_context.update({
            "findings_count": result.get("findings_count", 0),
            "summary": result.get("summary", ""),
        })
        await self._add_recon_facts(engagement)

        logger.info(f"Recon complete: {result.get('findings_count', 0)} findings")
        self._require_tested(engagement, "recon", result)

    async def _saved_passive_paths(self, engagement_id: str) -> list[str]:
        """The archived paths an earlier run of this engagement learned. An
        engagement from before they were saved has none."""
        rows = await self.db.get_tool_results(engagement_id)
        return next((json.loads(r["output"]) for r in rows if r["tool_name"] == _PASSIVE_RESULT), [])

    async def _add_recon_facts(self, engagement: dict[str, Any]) -> None:
        """What the saved findings tell the later phases about the target."""
        findings = await self.db.get_findings(engagement_id=engagement["id"])
        open_ports = []
        services = []
        for f in findings:
            title = f.get("title", "").lower()
            if "open port" in title or "port" in f.get("category", "").lower():
                open_ports.append(f.get("title", ""))
            if "service" in title or "technology" in title:
                services.append(f.get("title", ""))
        self._recon_context.update({"target": engagement["target"], "open_ports": open_ports, "services": services})

    def _configure_agent(self, agent: Any) -> None:
        if hasattr(agent, "set_rate_limiter") and self._rate_limiter:
            agent.set_rate_limiter(self._rate_limiter)
        if hasattr(agent, "set_auth") and self._auth.is_set:
            agent.set_auth(self._auth)

    async def _run_web_assessment(self, engagement: dict[str, Any]) -> None:
        from agents.web.web_agent import WebAgent

        registry = self._get_registry()
        agent = WebAgent(registry, self.db, llm=self.llm, scope=self.scope)
        if self._recon_context:
            agent.set_context(self._recon_context)
        self._configure_agent(agent)
        result = await agent.run_assessment(engagement["target"], engagement_id=engagement["id"])
        logger.info(f"Web assessment complete: {result.get('findings_count', 0)} findings")
        web_expected = "://" in engagement["target"] or engagement.get("scope") == "web"
        if web_expected and not agent.target_answered and not adaptive_pacing.halted(shared_pacing_state()):
            # A failed phase, so that resume runs it again: "0 findings" would read
            # as a clean target. In a full scan a bare host may simply have no web
            # server, and after a halt it was the scan that stopped asking.
            raise RuntimeError(f"{engagement['target']} did not answer over HTTP, so it was not tested")

    async def _run_ad_assessment(self, engagement: dict[str, Any]) -> None:
        from agents.ad.ad_agent import ADAgent

        registry = self._get_registry()
        agent = ADAgent(registry, self.db, llm=self.llm, scope=self.scope)
        if self._recon_context:
            agent.set_context(self._recon_context)
        self._configure_agent(agent)
        result = await agent.run_assessment(engagement["target"], engagement.get("domain", engagement["target"]), engagement_id=engagement["id"])
        logger.info(f"AD assessment complete: {result.get('findings_count', 0)} findings")
        self._require_tested(engagement, "ad", result)

    async def _run_cloud_assessment(self, engagement: dict[str, Any]) -> None:
        from agents.cloud.cloud_agent import CloudAgent

        registry = self._get_registry()
        agent = CloudAgent(registry, self.db, llm=self.llm, scope=self.scope)
        if self._recon_context:
            agent.set_context(self._recon_context)
        self._configure_agent(agent)
        result = await agent.run_assessment(engagement.get("cloud_provider", "aws"), engagement["target"], engagement_id=engagement["id"])
        logger.info(f"Cloud assessment complete: {result.get('findings_count', 0)} findings")
        self._require_tested(engagement, "cloud", result)

    async def _run_mobile_assessment(self, engagement: dict[str, Any]) -> None:
        from agents.mobile.mobile_agent import MobileAgent

        if not engagement.get("mobile_target"):
            raise RuntimeError(
                "a mobile scan needs an app file, which this command cannot be given, so nothing was tested; use the MCP tool test_mobile"
            )
        registry = self._get_registry()
        agent = MobileAgent(registry, self.db, llm=self.llm, scope=self.scope)
        self._configure_agent(agent)
        result = await agent.run_assessment(
            engagement["mobile_target"],
            platform=engagement.get("mobile_platform", "android"),
            engagement_id=engagement["id"],
        )
        logger.info(f"Mobile assessment complete: {result.get('findings_count', 0)} findings")
        self._require_tested(engagement, "mobile", result)

    async def _run_exploit_chaining(self, engagement: dict[str, Any]) -> None:
        from agents.exploit_chain.chain_agent import ExploitChainAgent

        agent = ExploitChainAgent(self.db, llm=self.llm, scope=self.scope)
        chains = await agent.discover_chains(engagement["id"])
        logger.info(f"Exploit chaining complete: {len(chains)} chains discovered")

    async def _verify_findings(self, engagement_id: str, intensity: str = "normal") -> None:
        """Run earned-verdict oracles over candidate findings (I3).

        Writes a verdict + receipt per finding it can soundly check. Findings
        with no oracle yet stay 'candidate' — honest about what we can prove.
        """

        from engine.oracles import build_oracle_from_finding
        from engine.verifier import Verifier

        findings = await self.db.get_findings(engagement_id=engagement_id)
        verifier = Verifier(event_bus=self._events)
        verified = 0
        verified_ids: set[str] = set()

        # Surface the engagement's opt-in safety flags to the oracle sessions,
        # exactly as the probe sweep does (agents/web/web_agent.py). Without this
        # the verifier re-proofs (reflection/redirect GETs) and the differential
        # oracle's account bootstrap ran with no scope or rate-limit guard (P1-B);
        # the differential oracle reads the same flags to skip account creation
        # under safe mode (P1-C).
        session_extras: dict[str, Any] = {}
        try:
            eng = await self.db.get_engagement(engagement_id)
        except Exception:  # noqa: BLE001
            eng = None
        if eng:
            if eng.get("respect_rate_limits"):
                session_extras["respect_rate_limits"] = True
            if eng.get("strict_scope"):
                session_extras["strict_scope"] = True
                session_extras["engagement_target"] = eng.get("target") or ""

        # No response cache here on purpose: the verify phase replays oracles
        # and has to see live responses, not bodies cached during the scan.
        # No cookie jar: a cookie from the site would replace the login a finding was made with.
        async with client_session(extras=session_extras, cookie_jar=aiohttp.DummyCookieJar()) as session:
            # Resilience: an aggressive sweep can knock a fragile target over
            # (e.g. a single Juice Shop container under load). Verifying against a
            # dead target fails every oracle, reporting 0 verified for what is
            # really a wobble. Wait for the target to answer again before the
            # verify loop so a recovered/restarted target still gets proven.
            target = (eng or {}).get("target") or ""
            if target and "://" not in target:
                # Its findings say which scheme it answered on.
                found = (split_target(f.get("target") or "")[0] for f in findings)
                target = next((u for u in found if "://" in u and host_allowed(u, target)), target)
            recovered = await _wait_for_target(session, target)
            if not recovered:
                logger.warning(
                    "target %s never recovered; skipping oracle replay (findings stay candidate)",
                    target,
                )
            else:
                for f in findings:
                    if f.get("verdict") == "verified":
                        continue  # earned earlier: in agent mode, or before a resume
                    oracle = build_oracle_from_finding(f, session, intensity)
                    if oracle is None:
                        continue
                    try:
                        receipt = await verifier.verify_candidate(
                            engagement_id=engagement_id,
                            finding_id=f["id"],
                            oracle=oracle,
                        )
                    except Exception as e:
                        logger.warning("verify finding %s failed: %s", f.get("id"), e)
                        continue
                    # Only PROMOTE on a proven verdict. A replay miss means this
                    # oracle could not confirm the finding, not that the vuln is
                    # disproven, so the finding honestly stays 'candidate'.
                    if receipt.verdict.value == "verified":
                        await self.db.update_finding_verdict(f["id"], "verified", receipt.model_dump_json())
                        verified += 1
                        verified_ids.add(f["id"])
        logger.info("Verifier: %d finding(s) earned a VERIFIED verdict", verified)

        # Prove-or-kill: third-party VULN-scanner output (nuclei, nikto,
        # skipfish, zap, sqlmap, or any unrecognized tool) is pattern matching,
        # not proof. Anything from a source that needs proof and that an oracle
        # did not confirm is marked 'unverified' so it is not surfaced as a
        # finding (get_findings hides it by default). The row is kept, not
        # deleted, so a real-but-unprovable hit is retrievable. Native ptai
        # probes/builtins (own evidence) and recon enumeration tools (factual
        # context) are exempt — see engine.tool_trust for the allowlist.
        killed = 0
        for f in findings:
            if needs_proof(f.get("tool_source")) and f["id"] not in verified_ids and f.get("verdict") != "verified":
                await self.db.update_finding_verdict(f["id"], "unverified")
                killed += 1
        if killed:
            logger.info("Prove-or-kill: %d unverified scanner finding(s) suppressed", killed)

    async def _run_poc_validation(self, engagement: dict[str, Any]) -> None:
        from agents.poc_validator.poc_agent import PoCAgent

        agent = PoCAgent(self.db, llm=self.llm, scope=self.scope)
        await agent.validate_all(engagement["id"])
        await self._verify_findings(engagement["id"], engagement.get("intensity", "normal"))
        chain_results = await agent.validate_chains(engagement["id"])
        confirmed = sum(1 for r in chain_results if r["status"] == "confirmed")
        logger.info(
            "PoC validation complete: %d/%d chains confirmed",
            confirmed,
            len(chain_results),
        )

    async def _run_detection_generation(self, engagement: dict[str, Any]) -> None:
        from agents.detection.detection_agent import DetectionAgent

        agent = DetectionAgent(self.db, llm=self.llm, scope=self.scope)
        rules = await agent.generate_rules(engagement["id"])
        logger.info(f"Detection rules generated: {len(rules)} rules")

    async def _generate_report(self, engagement: dict[str, Any]) -> None:
        from agents.report.report_agent import ReportAgent

        agent = ReportAgent(self.db, llm=self.llm, scope=self.scope)
        report = await agent.generate_report(engagement["id"])
        logger.info(f"Report generated: {report.get('output_path', 'unknown')}")

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def current_phase(self) -> str | None:
        return self._current_phase
