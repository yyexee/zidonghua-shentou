"""Web Agent — LLM-driven web application and API security testing.

Follows OWASP Testing Guide v4 methodology when LLM is available.
Falls back to deterministic tool loops otherwise.
"""

import asyncio
import logging
import os
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiohttp

from agents.base import BaseAgent, LLMUnavailableError
from engine.http_client import client_session, with_cache
from engine.llm.client import LLMClient
from engine.probe_budget import RequestMeter, plan_within_budget, spending
from engine.probes._safety import apply_engagement_safety, probe_timeout_s, probe_wave_concurrency, run_probe
from engine.probes.primitives import http_get, split_target, with_scheme


def partition_probe_specs(specs):
    """Split registry specs into the parallel batch vs an exclusive serial pass.

    Probes tagged ``concurrent`` fire a request burst that needs the target
    idle. Running them under the shared 8-wide semaphore next to other probes
    serializes the TOCTOU window (TaskFlow coupon race) and can crash fragile
    apps (Juice Shop SIGSEGV). Discovery already ran in pass 2.
    """
    parallel = []
    exclusive = []
    for spec in specs:
        if spec.name == "web.api_path_discovery":
            continue
        if "concurrent" in (spec.tags or ()):
            exclusive.append(spec)
        else:
            parallel.append(spec)
    return parallel, exclusive


# The probe classes each focus area stands for. Classes in none of them run
# only under "all".
AREA_BUG_CLASSES: dict[str, frozenset[str]] = {
    "sqli": frozenset({"sqli", "nosql_injection"}),
    "xss": frozenset({"xss_reflected", "xss_stored"}),
    "ssrf": frozenset({"ssrf"}),
    "idor": frozenset({"idor"}),
    "auth": frozenset({"auth_bypass", "jwt_alg_none"}),
    "api": frozenset({"exposed_dev", "business_logic", "idor"}),
}


def check_areas(focus_areas: list[str] | None) -> list[str]:
    """The requested areas, ["all"] for none. Raises ValueError on a name nobody
    knows: a run that tests nothing looks the same as a clean target."""
    areas = [a.strip().lower() for a in focus_areas or []] or ["all"]
    unknown = [a for a in areas if a != "all" and a not in AREA_BUG_CLASSES]
    if unknown:
        raise ValueError(f"unknown focus area {', '.join(map(repr, unknown))}. Valid areas: {', '.join([*AREA_BUG_CLASSES, 'all'])}")
    return areas


def _scope_filter(urls: list[str], target: str) -> list[str]:
    """Keep only URLs on the engagement target's host. The crawler scrapes every
    link in a page, including third-party embeds (soundcloud/steam in Juice Shop
    content); feeding those to active tools like sqlmap/dalfox would attack
    out-of-scope third parties. Relative URLs (no host) are kept as in-scope."""

    def host(url: str) -> tuple[str | None, int | None]:
        # Crawlers leave out the default port and the login of http://me:pw@h:80/.
        parts = urlsplit(url)
        return parts.hostname, None if parts.port == {"http": 80, "https": 443}.get(parts.scheme) else parts.port

    out = []
    for u in urls:
        try:
            if not urlsplit(u).netloc or host(u) == host(target):
                out.append(u)
        except ValueError:
            continue
    return out


logger = logging.getLogger("zidonghua-shentou.web")


def _tools_at_once(tool: Any) -> int:
    """How many runs of `tool` fit under the declared rate together, 0 when
    nothing limits them. The rest wait in execute()."""
    from tools.registry import _active_ceiling, _active_rps, held_share

    rps = _active_rps()
    if rps is None or tool.rate_flags is None or tool.rate_flags(rps) is None:
        return 0
    return max(1, int((_active_ceiling() - rps) / held_share(rps) + 1e-6))


def _captured_auth_from_dict(creds: dict[str, Any]) -> dict[str, Any] | None:
    """Best-effort bridge from a free-form auth_credentials dict to the
    captured_auth shape that registry probes consume. Used as a
    defense-in-depth fallback when callers pass auth_credentials but
    don't go through WebAgent.set_auth(AuthCredentials).
    """
    if not isinstance(creds, dict) or not creds:
        return None
    token = creds.get("token") or creds.get("bearer_token")
    if token:
        from engine.auth_session import bare_token

        token = bare_token(str(token))
        return {
            "token": token,
            "kind": "bearer",
            "auth_header": "Authorization",
            "auth_value": f"Bearer {token}",
            "source_endpoint": "run_assessment_arg",
            "role_hint": "",
        }
    cookie = creds.get("cookies") or creds.get("cookie")
    if cookie:
        entry: dict[str, Any] = {
            "token": cookie,
            "kind": "cookie",
            "source_endpoint": "run_assessment_arg",
            "role_hint": "",
        }
        raw = creds.get("set_cookie_raw")
        if raw:
            entry["set_cookie_raw"] = raw
        return entry
    return None


class WebAgent(BaseAgent):
    # False once the target gave no HTTP answer, so its probes were not run.
    target_answered = True

    agent_type = "web"

    def __init__(self, registry: Any, db: Any, llm: LLMClient | None = None, scope: Any = None):
        super().__init__(registry, db, llm, scope=scope)
        self._captured_auth: dict[str, Any] | None = None

    def set_auth(self, creds: Any) -> None:
        """Bridge orchestrator-supplied AuthCredentials onto a probe-friendly
        captured_auth dict so requires_auth=True probes can fire from the
        deterministic CLI path. Without this the cookie/header silently
        dropped at the WebAgent boundary and any auth-gated bug class
        (mass assignment, type confusion, race condition, JWT alg:none
        on gated endpoints) was unreachable.
        """
        if not creds:
            self._captured_auth = None
            return
        # AuthCredentials shape: cookies, bearer_token, headers dict.
        cookie = getattr(creds, "cookies", "") or ""
        bearer = getattr(creds, "bearer_token", "") or ""
        headers = dict(getattr(creds, "headers", {}) or {})
        set_cookie_raw = getattr(creds, "set_cookie_raw", "") or ""
        if cookie:
            entry = {
                "token": cookie,
                "kind": "cookie",
                "source_endpoint": "cli_arg",
                "role_hint": "",
            }
            if set_cookie_raw:
                entry["set_cookie_raw"] = set_cookie_raw
            self._captured_auth = entry
        elif bearer:
            self._captured_auth = {
                "token": bearer,
                "kind": "bearer",
                "source_endpoint": "cli_arg",
                "role_hint": "",
            }
        elif headers:
            name = "Authorization" if "Authorization" in headers else next(iter(headers))
            value = headers[name]
            self._captured_auth = {
                "auth_header": name,
                "auth_value": value,
                "token": value.split(" ", 1)[-1] if " " in value else value,
                "kind": "bearer",
                "source_endpoint": "cli_arg",
                "role_hint": "",
            }
        else:
            self._captured_auth = None

    async def run_assessment(
        self,
        target: str,
        auth_credentials: dict[str, str] | None = None,
        focus_areas: list[str] | None = None,
        engagement_id: str = "",
    ) -> dict[str, Any]:
        logger.info(f"Starting web assessment against {target}")
        areas = check_areas(focus_areas)
        self.target_answered = True
        if "://" not in target:
            async with client_session() as session:
                url, self.target_answered = await with_scheme(session, target)
            # Without an answer the tools below still pick a scheme themselves.
            target = url if self.target_answered else target

        if self.llm:
            if auth_credentials:
                cred_info = f"\nAuthentication credentials provided: {list(auth_credentials.keys())}"
            else:
                cred_info = "\nNo authentication credentials provided (testing unauthenticated)."
            prompt = (
                f"Run a web application security assessment against {target}.\n"
                f"Focus areas: {', '.join(areas)}\n"
                f"{cred_info}\n\n"
                f"Follow the OWASP Testing Guide methodology:\n"
                f"1. Content discovery and tech fingerprinting\n"
                f"2. Vulnerability scanning (nuclei, nikto)\n"
                f"3. Injection testing (SQLi, XSS, SSRF, command injection)\n"
                f"4. Authentication and session testing\n"
                f"5. API endpoint discovery and testing\n"
                f"6. Business logic testing (IDOR, race conditions)\n\n"
                f"Start with built-in scanners, then use external tools. Analyze results between phases."
            )
            try:
                return await self.run_tool_loop(prompt, engagement_id)
            except LLMUnavailableError:
                logger.warning("LLM unreachable; falling back to deterministic web assessment")

        # Defense-in-depth: if a caller passed auth_credentials but did
        # not call set_auth(), bridge them now so the deterministic
        # registry sweep doesn't silently skip every requires_auth probe.
        # The MCP server's test_web_app calls set_auth explicitly (since
        # 2026-05-11 launch hardening), so on that path this is a no-op.
        if auth_credentials and self._captured_auth is None:
            self._captured_auth = _captured_auth_from_dict(auth_credentials)

        # Opt-in: auto-acquire a test session so requires_auth probes (session-
        # cookie hardening, authenticated business logic like race conditions
        # and value tampering) can run on the deterministic path. OFF by default
        # and gated on PTAI_AUTO_AUTH because acquisition signs up / logs in,
        # which MUTATES the target (it creates a throwaway account). The CLI
        # --auto-auth flag and authorized benchmarks set it; it never fires by
        # default against an app the operator didn't explicitly opt in for.
        if self._captured_auth is None and await self._auto_auth_enabled(engagement_id):
            await self._auto_acquire_auth(target)

        if "://" in target:
            # Asked twice, since a cold start can eat the first request. Without this
            # the probes ran into a closed port until the breaker halted the scan, and
            # the reason given was a target that needs sparing.
            async with client_session() as session:
                self.target_answered = bool((await http_get(session, target))[0] or (await http_get(session, target))[0])

        return await self._run_deterministic(target, areas, engagement_id)

    async def _auto_auth_enabled(self, engagement_id: str) -> bool:
        """Whether this engagement opted into auto-auth.

        The engagement row is authoritative, so an MCP caller can opt in for
        one engagement without arming every later one that long-lived server
        handles. PTAI_AUTO_AUTH stays as the fallback because the CLI sets it
        on its own one-shot process, and authorized benchmarks rely on it.
        """
        # Either opt-in enables it. The row is the per-engagement switch an MCP
        # caller sets; the env var is the per-process switch the CLI sets.
        #
        # Treating the row as authoritative broke `--auto-auth`: the CLI sets
        # the env var but creates the engagement without the column, so the row
        # read 0, auto-auth never fired, and every authenticated probe was
        # skipped. Measured cost on the honeypot: findings 39 -> 34, critical
        # 14 -> 9, high 10 -> 4.
        if os.environ.get("PTAI_AUTO_AUTH") == "1":
            return True
        if engagement_id and self.db is not None:
            try:
                eng = await self.db.get_engagement(engagement_id)
            except Exception:  # noqa: BLE001 - never block a scan on a read
                eng = None
            if eng is not None:
                return bool(eng.get("auto_auth"))
        return False

    async def _blind_discovery_disabled(self, engagement_id: str) -> bool:
        """Whether this engagement declined blind path guessing.

        Set by bug bounty mode. Read from the engagement row so it cannot leak
        between engagements on a long-lived MCP server.
        """
        if not engagement_id or self.db is None:
            return False
        try:
            eng = await self.db.get_engagement(engagement_id)
        except Exception:  # noqa: BLE001 - never block a scan on a read
            return False
        return bool(eng and eng.get("blind_discovery_off"))

    async def _probe_budget(self, engagement_id: str) -> int:
        """How many requests this engagement's probes may send. 0 is no limit."""
        extras: dict[str, Any] = {}
        if engagement_id and self.db is not None:
            try:
                apply_engagement_safety(extras, await self.db.get_engagement(engagement_id))
            except Exception:  # noqa: BLE001 - never block a scan on a read
                logger.debug("could not read the probe budget of %s", engagement_id)
        return int(extras.get("probe_budget") or 0)

    async def _auto_acquire_auth(self, target: str) -> None:
        """Best-effort test-session acquisition for authenticated probe coverage.

        Signs up / logs in against ``target`` and seeds ``_captured_auth``. Never
        raises: on any failure the sweep proceeds unauthenticated. Logged loudly
        because it creates/uses an account on the target.
        """

        from engine.probes.auth.runner import acquire_test_auth

        try:
            async with client_session() as session:
                captured = await acquire_test_auth(session, split_target(target)[0])
        except Exception as e:  # noqa: BLE001 - acquisition is best-effort
            logger.warning("auto-auth: acquisition errored for %s: %s", target, e)
            return
        if captured:
            self._captured_auth = captured
            logger.warning(
                "auto-auth: acquired a test session against %s (kind=%s) — this created or used an account on the target.",
                target,
                captured.get("kind", "token"),
            )
        else:
            logger.info(
                "auto-auth: no test session obtainable at %s; staying unauthenticated",
                target,
            )

    async def _run_deterministic(self, target: str, focus_areas: list[str] | None, engagement_id: str) -> dict[str, Any]:  # type: ignore[override]
        areas = check_areas(focus_areas)

        # Run discovery, fingerprinting, vuln scan, crawl-for-params, and a
        # parameter-discovery step (arjun) in parallel. The crawl + arjun
        # outputs both feed the injection phase below: sqlmap and dalfox need
        # URLs with parameters to attack, and modern targets (SPAs, parameter-
        # less REST endpoints) frequently expose nothing through the crawler
        # alone. arjun bruteforces hidden GET params on the base target so
        # injection has something to chew on even in those cases.
        # Phase 1: fingerprinting + content discovery + BrowserAgent crawl
        # + SPA probes. These are light-weight and don't hammer the target.
        # BrowserAgent (Playwright) runs here so it completes before the heavy
        # scanners (nuclei, nikto) start: avoids OOM on memory-constrained hosts.
        # SPA probes run early too, because they're cheap (under 5 seconds total)
        # and they catch criticals that disappear if the heavy scanners crash
        # the target before we get to them. They go BEFORE injection / fuzzing.
        discovery_tasks = [
            self._run_tool_phase(["gobuster", "ffuf", "feroxbuster", "dirsearch"], target, engagement_id, "content_discovery"),
            self._run_tool_phase(["whatweb", "wafw00f", "httpx"], target, engagement_id, "tech_fingerprint"),
        ]
        (content_result, fp_result), param_urls, spa_findings_count = await asyncio.gather(
            asyncio.gather(*discovery_tasks, return_exceptions=True),
            self._discover_param_urls(target),
            self._run_spa_probes(target, engagement_id, [], areas),
        )

        # Phase 2: heavy vuln scanners + hidden param discovery.
        # Run after BrowserAgent so Playwright isn't competing for memory.
        vuln_tasks = [
            self._run_tool_phase(["nuclei", "nikto", "skipfish"], target, engagement_id, "vuln_scan"),
            self._discover_hidden_params(target, engagement_id),
        ]
        vuln_result, hidden_params = await asyncio.gather(*vuln_tasks, return_exceptions=True)
        hidden_params = [] if isinstance(hidden_params, BaseException) else list(hidden_params)
        discovery_results = [content_result, fp_result, vuln_result]

        injection_targets = list(param_urls)
        base, page = split_target(target)
        arjun_url = base + (page.split("?", 1)[0] or "/")
        # If the crawler found nothing useful but arjun discovered hidden
        # params, synthesize URLs from the base target + each discovered param.
        if not injection_targets and hidden_params:
            injection_targets = [f"{arjun_url}?{p}=1" for p in hidden_params[: self._MAX_INJECTION_TARGETS]]
        # Even if the crawler found URLs, mix in arjun-discovered param URLs
        # against the base target so injection covers both spaces.
        elif hidden_params:
            extra = [f"{arjun_url}?{p}=1" for p in hidden_params[:5]]
            injection_targets = (injection_targets + extra)[: self._MAX_INJECTION_TARGETS]

        # Scope guard: never feed an off-host URL to an active tool (sqlmap/dalfox).
        injection_targets = _scope_filter(injection_targets, target)
        if not injection_targets:
            injection_targets = [target]

        injection_tasks: list[Any] = []
        if "sqli" in areas or "all" in areas:
            injection_tasks.append(self._run_injection_phase("sqlmap", injection_targets, engagement_id, "sqli"))
        if "xss" in areas or "all" in areas:
            injection_tasks.append(self._run_injection_phase("dalfox", injection_targets, engagement_id, "xss"))
        if "api" in areas or "all" in areas:
            injection_tasks.append(self._run_tool_phase(["kiterunner", "paramspider"], target, engagement_id, "api"))

        injection_results = await asyncio.gather(*injection_tasks, return_exceptions=True)

        # SPA probes already ran in Phase 1 (above), so we don't re-run here.
        # The earlier-run guarantees we capture critical findings even if the
        # injection phase ends up crashing or rate-limiting the target.

        all_results = list(discovery_results) + list(injection_results)
        total_findings = sum(r.get("findings_count", 0) for r in all_results if isinstance(r, dict))
        total_findings += spa_findings_count

        return {
            "target": target,
            "focus_areas": areas,
            "param_urls_discovered": len(param_urls),
            "hidden_params_discovered": len(hidden_params),
            "spa_probe_findings": spa_findings_count,
            "findings_count": total_findings,
            "status": "complete",
        }

    async def _run_spa_probes(
        self, target: str, engagement_id: str, param_urls: list[str], areas: list[str] | None = None
    ) -> int:
        """Run BOTH the legacy 14 SPA probes AND every @probe in the registry.

        Before the autonomy roadmap, this only called agents/web/spa_probes
        run_all_probes (14 probes hand-wired in the gather list). The 30+
        new probes registered via @registry.probe in engine/probes/web/
        (cors_reflection, idor_*, ssti_*, mass_assignment, sqli_fuzz, xss_fuzz,
        etc) never ran on the legacy path. Now both run; results are
        deduped by (title, target) before persistence.

        The legacy probes run as one set, and each is in the registry too. So
        when `areas` narrows the scan, only the registry runs.
        """
        areas = check_areas(areas)
        if not self.target_answered:
            logger.warning("web probes skipped: %s did not answer over HTTP", target)
            return 0
        # Pass any .js URLs the crawler saw so source-map probe has candidates.
        js_urls = [u for u in param_urls if ".js" in u]
        # Non-JS param URLs are candidate data endpoints; hand them to the
        # data-exposure probe so a leaking endpoint recon already surfaced
        # gets tested, not just the ones on the static wordlist.
        endpoint_urls = [u for u in param_urls if ".js" not in u]
        base, page = split_target(target)
        if page:
            endpoint_urls.insert(0, page)

        legacy_findings: list[dict[str, Any]] = []
        registry_findings: list[dict[str, Any]] = []

        try:
            from agents.web.spa_probes import run_all_probes

            if "all" in areas:
                with spending(engagement_id, await self._probe_budget(engagement_id)):
                    legacy_findings = await run_all_probes(
                        base, js_urls=js_urls, discovered_endpoints=endpoint_urls, captured_auth=self._captured_auth
                    )
        except Exception as e:  # noqa: BLE001
            logger.warning("legacy spa_probes failed: %s", e)

        try:
            registry_findings = await self._run_registry_probes(target, engagement_id=engagement_id, js_urls=js_urls, areas=areas)
        except Exception as e:  # noqa: BLE001
            logger.warning("registry probes run failed: %s", e)

        # Dedup on (title, target) so we don't double-count when both paths
        # find the same bug (jwt_alg_none on /api/Users etc), or when the agent
        # loop or an interrupted run already saved it.
        seen: set[tuple[str, str]] = set()
        unproven: list[dict[str, Any]] = []
        if engagement_id:
            try:
                saved = await self.db.get_findings(engagement_id=engagement_id, include_unverified=True)
                seen = {(f.get("title", ""), f.get("target", "")) for f in saved}
                unproven = [f for f in saved if f.get("verdict") == "candidate"]
            except Exception as e:  # noqa: BLE001 - a duplicate is better than losing them all
                logger.warning("could not read the findings already saved: %s", e)
        all_findings: list[dict[str, Any]] = []
        for f in legacy_findings + registry_findings:
            key = (f.get("title", ""), f.get("target", ""))
            if key in seen:
                continue
            seen.add(key)
            all_findings.append(f)

        for f in all_findings:
            f["engagement_id"] = engagement_id
            try:
                f["id"] = await self.db.add_finding(f)
            except Exception as e:  # noqa: BLE001
                logger.warning("spa_probe finding persist failed: %s", e)

        if (all_findings or unproven) and engagement_id:
            # Stamp while the target is still up. Phase 2 (nuclei/nikto/sqlmap)
            # often knocks a fragile app over; the later orchestrator verify
            # then replays against connection-refused and reports 0 verified.
            try:
                from engine.verifier import stamp_oracle_verdicts

                intensity = "normal"
                try:
                    eng = await self.db.get_engagement(engagement_id)
                except Exception:  # noqa: BLE001
                    eng = None
                if eng and eng.get("intensity"):
                    intensity = str(eng["intensity"])
                n_stamped = await stamp_oracle_verdicts(self.db, all_findings + unproven, intensity)
                if n_stamped:
                    logger.info(
                        "spa_probes stamped %d VERIFIED verdict(s) while the target was up",
                        n_stamped,
                    )
            except Exception as e:  # noqa: BLE001
                logger.warning("spa_probe oracle stamp failed: %s", e)

        if all_findings:
            logger.info(
                "spa_probes added %d findings (legacy=%d, registry=%d, after dedup=%d)",
                len(all_findings),
                len(legacy_findings),
                len(registry_findings),
                len(all_findings),
            )
        return len(all_findings)

    async def _run_registry_probes(
        self,
        target: str,
        engagement_id: str | None = None,
        js_urls: list[str] | None = None,
        areas: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Run every @probe in engine.probes.registry and aggregate findings.

        `areas` keeps only the probes of those focus areas, plus the discovery
        probe that tells them where to look.

        Three-pass design:
          1. Reachability check: one GET on the target. If it fails, skip ALL
             registry probes (avoids 47 x 3s connection-refused on unresolvable
             targets in unit tests).
          2. Discovery pass: run web.api_path_discovery synchronously first
             to seed candidate_endpoints. Without this, downstream probes
             (sqli, xxe, ssrf, mass assignment) only see the base URL and
             miss every authenticated route the app doesn't link from its
             public pages.
          3. Parallel run: asyncio.gather across the remaining probes with
             a global cap, so one slow probe doesn't block the rest. Each
             probe gets a ProbeContext seeded with the discovered paths
             plus any captured_auth this agent was told about via set_auth.
        """
        # Importing engine.probes.web triggers @probe decorators across every
        # probe module so registry.all() returns the full set.
        import engine.probes.web  # noqa: F401
        from engine.probes import registry

        # Safe-mode opt-in: when the engagement was started with
        # intensity="safe", skip every probe tagged destructive-low so we
        # don't mutate state on the target.
        #
        # Widening this to everything but `aggressive` was tried and reverted:
        # measured on the honeypot it cost four crit/high findings (stored SSTI,
        # stored XSS, XXE /etc/passwd disclosure, XXE entity-expansion DoS)
        # because `destructive-low` tags 13 probes and conflates two unlike
        # risks. Writing a comment containing an XSS payload is not a service
        # disruption; exhausting the target's parser is. The tag is too coarse
        # to gate availability on, and the right instrument for the real hazard
        # is the degradation breaker (back off when the target slows down),
        # which keeps the finding instead of forfeiting it. See punch 39.
        exclude_tags: tuple[str, ...] = ()
        session_extras: dict[str, Any] = {}
        if engagement_id:
            try:
                eng = await self.db.get_engagement(engagement_id)
            except Exception:  # noqa: BLE001
                eng = None
            if eng:
                if (eng.get("intensity") or "").lower() == "safe":
                    exclude_tags = ("destructive-low",)
                # Single source of truth for flag propagation. This path used to
                # copy respect_rate_limits/strict_scope by hand and omit the
                # stealth jitter, so `--intensity stealth` did no pacing at all.
                apply_engagement_safety(session_extras, eng)
                if eng.get("strict_scope") and not session_extras.get("engagement_target"):
                    session_extras["engagement_target"] = target
        # Bug bounty mode's narrower refusals (availability, other people's
        # accounts, shared state, race bursts) sit beside the safe gate.
        exclude_tags += tuple(session_extras.get("exclude_probe_tags") or ())

        all_specs = [s for s in registry.all(exclude_tags=exclude_tags) if s.name.startswith("web.")]
        areas = check_areas(areas)
        if "all" not in areas:
            wanted = frozenset().union(*(AREA_BUG_CLASSES[a] for a in areas))
            if not any(s.bug_class in wanted for s in all_specs):
                logger.warning("no probe for %s may run on this engagement; nothing was tested", ", ".join(areas))
                return []
            all_specs = [s for s in all_specs if s.bug_class in wanted or s.name == "web.api_path_discovery"]
        if not all_specs:
            return []

        # Bug bounty mode spends a request budget on the cheapest probes first.
        # The scan is rate-bound (7.96 rps observed against a declared 10), so
        # time = requests / rate and a request budget is a hard wall-clock cap.
        # A timeout is not: it cuts a probe off mid-way and loses what it was
        # about to find, while a budget declines to start one and says so.
        budget = int(session_extras.get("probe_budget") or 0)
        with spending(engagement_id or "", budget) as meter:
            return await self._run_battery(target, all_specs, session_extras, js_urls or [], meter)

    async def _run_battery(
        self,
        target: str,
        all_specs: list[Any],
        session_extras: dict[str, Any],
        js_urls: list[str],
        meter: RequestMeter | None,
    ) -> list[dict[str, Any]]:
        """The three passes of `_run_registry_probes`, inside its request budget."""
        from engine.probes import ProbeContext
        from engine.probes.web._shared import admit_site_cookies, changes_state

        if meter is not None:
            budget = meter.limit - meter.spent
            if budget <= 0:
                logger.warning("the probe budget of %d requests is spent; no registry probe was started", meter.limit)
                return []
            bplan = plan_within_budget(all_specs, budget)
            if bplan.skipped:
                logger.info(
                    "probe budget %d: running %d probes, declined %d (%s)",
                    budget,
                    len(bplan.selected),
                    len(bplan.skipped),
                    ", ".join(n for n, _ in bplan.skipped),
                )
            all_specs = bplan.selected

        findings: list[dict[str, Any]] = []
        # The probe battery is where duplicate reads concentrate, so this is
        # the session that carries the response cache. with_cache also wires in
        # the shared pacing state, so every probe in the battery spends one rps
        # budget rather than one per session.
        # It keeps no cookies: one the site hands out replaces the operator's own
        # login in every later request, and a login one probe won would sign the
        # anonymous checks of the others in.
        async with client_session(extras=with_cache(session_extras), cookie_jar=aiohttp.DummyCookieJar()) as session:
            # Pass 1: reachability. One request tells us whether running the
            # full probe registry would just time out once per probe. It gets
            # the time every probe request gets: at 2 seconds a slow home page
            # counted as no answer, and nothing was tested.
            target, self.target_answered = await with_scheme(session, target)
            if not self.target_answered:
                logger.warning("registry probes skipped: target %s did not answer", target)
                return []
            base, page = split_target(target)
            await admit_site_cookies(session, target)

            # Pass 2: discovery. Run api_path_discovery first so its
            # discovered paths (admin/users, api/secrets, internal/whoami,
            # etc) become candidate_endpoints for every other probe. The
            # whole point of discovery probes is to feed downstream ones.
            discovery_ctx = ProbeContext(
                session=session,
                base=base,
                js_urls=tuple(js_urls),
                captured_auth=self._captured_auth,
            )
            page_path = page.split("?", 1)[0]
            discovered_paths: list[str] = [page_path] if page_path not in ("", "/") else []
            api_path_spec = next(
                (s for s in all_specs if s.name == "web.api_path_discovery"),
                None,
            )
            if api_path_spec is not None:
                try:
                    limit_s = probe_timeout_s(
                        api_path_spec.name, max(api_path_spec.runtime_budget_s * 2 + 10, 30), session_extras
                    )
                    api_findings, finished = await run_probe(api_path_spec.fn(discovery_ctx), limit_s)
                    if not finished:
                        logger.warning("probe %s hit its %.0fs time limit; not every path was tried", api_path_spec.name, limit_s)
                    findings.extend(api_findings)
                    for f in api_findings:
                        path = f.get("target", "")
                        if path.startswith(base):
                            path = path[len(base) :] or "/"
                        if path and path not in discovered_paths:
                            discovered_paths.append(path)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("api_path_discovery failed: %s", exc)

            # Paths the Wayback Machine saw on this target (bug bounty mode's
            # passive phase): real endpoints at zero target cost. Query dropped,
            # because fuzzers wrap a bare path with their own parameter names.
            for archived in self._recon_context.get("passive_paths", []):
                path = archived.split("?", 1)[0] or "/"
                if path not in discovered_paths and not changes_state(path):
                    discovered_paths.append(path)

            # Pass 3: parallel run with per-probe budget enforcement.
            # Discovered paths flow through ctx.candidate_endpoints so
            # SQLi / XXE / SSRF / mass-assignment probes test them.
            ctx = ProbeContext(
                session=session,
                base=base,
                js_urls=tuple(js_urls),
                captured_auth=self._captured_auth,
                candidate_endpoints=tuple(discovered_paths),
                extras={"page": page},
            )

            # Cap concurrent probes. Unpaced (aggressive / no extras) stays
            # at 8: more than that exhausts Juice Shop's handlers. Paced
            # intensities share one max_rps limiter, so the wave shrinks to
            # ScanProfile.max_concurrent_tools (3 at normal, 1 at stealth)
            # or wordlist probes starve at ~1 rps and miss SQLi/XSS.
            wave = probe_wave_concurrency(session_extras)
            sem = asyncio.Semaphore(wave)
            parallel_specs, exclusive_specs = partition_probe_specs(all_specs)
            cut_short: list[str] = []
            not_started: list[str] = []

            async def _run_one(spec):
                # api_path_discovery already ran in the discovery pass.
                if spec.name == "web.api_path_discovery":
                    return []
                # Skip auth-required probes only when we don't have a session.
                # When set_auth populated captured_auth, those probes can
                # actually run and surface the auth-gated bug classes
                # (mass assignment, type confusion, race condition, etc).
                if spec.requires_auth and self._captured_auth is None:
                    return []
                # Per-probe timeout must accommodate queueing behind the
                # semaphore on top of the declared runtime. 2x the budget
                # plus 10s gives slow probes (sqli_fuzz, xss_fuzz, ssti_fuzz)
                # the headroom they need on a busy target.
                budget = probe_timeout_s(
                    spec.name,
                    max(spec.runtime_budget_s * 2 + 10, 30),
                    session_extras,
                    wave_concurrency=wave,
                )
                async with sem:
                    if meter is not None and not meter.affords(spec.name):
                        not_started.append(spec.name)
                        return []
                    refused = meter.refused if meter is not None else 0
                    try:
                        found, finished = await run_probe(spec.fn(ctx), budget)
                        if not finished:
                            # Say so: silence here hid punch 55 for every low-rate scan.
                            logger.warning(
                                "probe %s hit its %.0fs time limit; kept the %d finding(s) it had, the rest was not tested",
                                spec.name, budget, len(found),
                            )
                        return found
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("registry probe %s failed: %s", spec.name, exc)
                        return []
                    finally:
                        if meter is not None and meter.refused > refused:
                            cut_short.append(spec.name)

            results = await asyncio.gather(*(_run_one(s) for s in parallel_specs), return_exceptions=False)
            for res in results:
                for f in res or []:
                    findings.append(f)
            # Exclusive pass: TOCTOU bursts after the target is idle.
            for spec in exclusive_specs:
                for f in (await _run_one(spec)) or []:
                    findings.append(f)
        if meter is not None and (cut_short or not_started):
            logger.warning(
                "the probe budget of %d requests ran out. Cut short: %s. Not started: %s.",
                meter.limit, ", ".join(cut_short) or "none", ", ".join(not_started) or "none",
            )
        return findings

    # Per-tool wall-clock cap inside deterministic mode. nuclei + nikto need
    # ~60-90s to land real findings on a typical web app; the previous 30s was
    # too aggressive and produced zero findings on intentionally-vulnerable
    # targets like Juice Shop (the canonical training app). Per-tool timeout
    # here is the ceiling, individual tools still finish faster on small apps.
    _DETERMINISTIC_TOOL_TIMEOUT = 120.0

    # Crawler step is a setup phase, not a find-vulns phase. Cap shorter so the
    # injection phase doesn't sit waiting on a slow archive query.
    _CRAWL_TIMEOUT = 60.0

    # Cap parameterized URLs sent to sqlmap/dalfox. Each injection run can take
    # 30-120s; without a cap a chatty crawler can stretch the injection phase
    # to hours.
    _MAX_INJECTION_TARGETS = 20
    # URL substrings that are never useful injection targets: dynamic transport
    # tokens (socket.io, SockJS), asset hashes, health-check paths, etc.
    _NOISE_URL_SUBSTRINGS: tuple[str, ...] = (
        "socket.io",
        "sockjs",
        "/ws",
        "transport=polling",
        "transport=websocket",
        "/__webpack",
        "/_next/",
        "/__vite",
        "/static/",
        "/assets/",
        "/fonts/",
        "/images/",
        "favicon",
        ".map?",
        ".js?",
        ".css?",
    )

    # arjun bruteforces param names; on a small target it usually finishes in
    # 30-60s. Cap so it can't dominate the wall-clock for a single phase.
    _ARJUN_TIMEOUT = 90.0

    # Tools whose whole job is guessing paths from a wordlist. In bug bounty
    # mode these are declined: measured 2026-10-13, blind discovery returned 28
    # useful responses from 12,209 requests, a 0.23% hit rate, and the scan is
    # rate-bound so those requests are pure wall-clock against someone else's
    # production estate.
    _BLIND_DISCOVERY_TOOLS = frozenset(
        {"gobuster", "ffuf", "feroxbuster", "dirsearch", "dirb", "kiterunner"}
    )

    async def _run_tool_phase(self, tool_names: list[str], target: str, engagement_id: str, phase: str) -> dict[str, Any]:
        """Run all installed tools in this phase in parallel with a per-tool timeout.

        Previously ran sequentially; nuclei + nikto + skipfish in series could push
        a single phase past 5 minutes even with everything mocked. Parallel + 30s
        cap keeps a full deterministic web assessment under a minute.
        """
        if await self._blind_discovery_disabled(engagement_id):
            dropped = [n for n in tool_names if n in self._BLIND_DISCOVERY_TOOLS]
            if dropped:
                logger.info(
                    "blind discovery off: declining %s in phase %s",
                    ", ".join(dropped),
                    phase,
                )
                tool_names = [n for n in tool_names if n not in self._BLIND_DISCOVERY_TOOLS]
                if not tool_names:
                    return {"findings": [], "tools_run": []}
        installed = []
        for name in tool_names:
            tool = self.registry.get_tool(name) if self.registry else None
            if tool and tool.is_installed():
                installed.append((name, tool))

        if not installed:
            return {"phase": phase, "findings_count": 0}

        async def _run_one(name: str, tool: Any) -> int:
            try:
                # Push the timeout into tool.execute() instead of wrapping in
                # wait_for here. tool.execute() kills the subprocess on timeout;
                # wait_for would only cancel the await and orphan the subprocess,
                # which previously caused ptai to hang on shutdown.
                result = await tool.execute(target, timeout=self._DETERMINISTIC_TOOL_TIMEOUT)
                if result.get("exit_code") == -1:
                    logger.warning(f"{name} timed out after {self._DETERMINISTIC_TOOL_TIMEOUT}s in phase {phase}")
                if result.get("skipped"):
                    logger.warning(f"{name} did not run in phase {phase}: {result.get('skip_reason')}")
                return await self._save_tool_findings(result, engagement_id)
            except Exception as e:
                logger.warning(f"{name} failed in phase {phase}: {e}")
                return 0

        counts = await asyncio.gather(*[_run_one(n, t) for n, t in installed])
        return {"phase": phase, "findings_count": sum(counts)}

    async def _save_tool_findings(self, result: dict[str, Any], engagement_id: str) -> int:
        """Save what one tool run found. Called as each run ends: tools wait their
        turn under the declared rate, and a scan stopped in the middle of a phase
        lost what the finished ones had found."""
        findings = result.get("findings") or []
        for f in findings:
            f["engagement_id"] = engagement_id
            await self.db.add_finding(f)
        return len(findings)

    async def _discover_param_urls(self, target: str) -> list[str]:
        """Run a crawler against the target and return URLs that have query params.

        Tries external crawlers in priority order (katana, hakrawler, gau).
        If they return nothing (typical for SPAs and hash-routed apps that
        external crawlers can't render), falls back to the BrowserAgent
        which uses Playwright to actually render the page and harvest:

        - XHR/fetch endpoints called during initial render
        - DOM links present after JS hydration
        - Hash-routed SPA URLs normalized to server-route form

        Returns an empty list if no crawler succeeds, in which case the caller
        falls back to the bare target.
        """
        for name in ("katana", "hakrawler", "gau"):
            tool = self.registry.get_tool(name) if self.registry else None
            if not tool or not tool.is_installed():
                continue
            try:
                result = await tool.execute(target, timeout=self._CRAWL_TIMEOUT)
            except Exception as e:
                logger.warning(f"crawler {name} failed: {e}")
                continue
            stdout = result.get("stdout", "") or ""
            seen: set[str] = set()
            urls: list[str] = []
            for raw in stdout.splitlines():
                line = raw.strip()
                if "?" not in line or not line.startswith(("http://", "https://")):
                    continue
                key = line.split("#", 1)[0]
                if key in seen:
                    continue
                seen.add(key)
                urls.append(line)
                if len(urls) >= self._MAX_INJECTION_TARGETS:
                    break
            if urls:
                logger.info(f"crawler {name} found {len(urls)} parameterized URLs to inject against")
                return urls
            logger.info(f"crawler {name} found no parameterized URLs, will try browser fallback")
            break

        # External crawler returned nothing useful (or none installed).
        # Run swagger spec parser and BrowserAgent in parallel for best coverage.
        swagger_urls, browser_urls = await asyncio.gather(
            self._discover_from_swagger(target),
            self._discover_param_urls_via_browser(target),
        )
        merged: list[str] = list(swagger_urls)
        seen_merged: set[str] = set(swagger_urls)
        for u in browser_urls:
            if u not in seen_merged:
                seen_merged.add(u)
                merged.append(u)
        if merged:
            if swagger_urls:
                logger.info(f"OpenAPI spec: {len(swagger_urls)} endpoints; BrowserAgent supplement: {len(browser_urls)} URLs")
            else:
                logger.info(f"BrowserAgent found {len(browser_urls)} parameterized URLs")
            return self._filter_injection_targets(merged)[: self._MAX_INJECTION_TARGETS]

        logger.info("no crawler produced parameterized URLs; injection phase will run against bare target")
        return []

    def _filter_injection_targets(self, urls: list[str]) -> list[str]:
        """Remove URLs that are useless for injection: dynamic transport tokens,
        asset URLs, and other noise that wastes injection budget.
        """
        clean: list[str] = []
        for url in urls:
            lower = url.lower()
            if any(noise in lower for noise in self._NOISE_URL_SUBSTRINGS):
                logger.debug(f"filtered noise URL from injection targets: {url[:80]}")
                continue
            clean.append(url)
        return clean

    async def _target_is_alive(self, target: str) -> bool:
        """Quick liveness check before running the injection phase.
        Returns True if the target responds to an HTTP request.
        """
        from engine.http_client import client_session
        from engine.probes.primitives import http_get

        async with client_session() as session:
            status, _, _ = await http_get(
                session, target, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=5)
            )
        return 0 < status < 500

    async def _discover_from_swagger(self, target: str) -> list[str]:
        """Fetch and parse OpenAPI / Swagger spec from well-known paths.
        Returns a list of parameterized URLs suitable for injection testing.
        Extracts GET endpoints that have query parameters defined in the spec.
        """
        import json
        import re

        from engine.http_client import client_session
        from engine.http_identity import discovery_headers
        from engine.probes.primitives import http_get

        base = split_target(target)[0]
        swagger_paths = [
            "/api-docs/swagger.yaml",
            "/api-docs",
            "/swagger.json",
            "/openapi.json",
            "/api/swagger.json",
            "/api/openapi.json",
            "/v1/swagger.json",
            "/api/v1/openapi.json",
            "/swagger/v1/swagger.json",
        ]
        spec: dict | None = None
        headers = {"Accept": "application/json,application/yaml,text/yaml,*/*", **discovery_headers()}
        # Through the primitives so the scan's rate and scope apply. This was
        # urllib, which neither paced nor scoped and blocked the event loop.
        async with client_session() as session:
            for path in swagger_paths:
                url = base + path
                status, _h, raw = await http_get(
                    session,
                    url,
                    headers=headers,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=8),
                    max_bytes=5_000_000,
                )
                if not (200 <= status < 300 and raw):
                    continue
                # Try JSON first
                try:
                    spec = json.loads(raw)
                except (ValueError, RecursionError):
                    # Try YAML
                    try:
                        import yaml  # type: ignore[import]

                        spec = yaml.safe_load(raw)
                    except Exception:
                        spec = None
                # Any other JSON, such as {"status": "ok"}, is not the spec: look on.
                if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                    logger.info(f"Found OpenAPI spec at {url}")
                    break
                spec = None

        if not spec:
            return []

        # The paths are relative to servers[0] in OpenAPI 3 and to basePath in
        # Swagger 2. The host stays the target's: a spec often names production.
        server_base = base
        servers = spec.get("servers") or [{"url": spec.get("basePath")}]
        server_url = servers[0].get("url") if isinstance(servers, list) and isinstance(servers[0], dict) else None
        if server_url:
            try:
                server_base = urljoin(url, urlsplit(urljoin(url, str(server_url))).path or "/").rstrip("/")
            except ValueError:
                logger.debug("server URL of the API spec is unusable: %r", server_url)

        found: list[str] = []
        for api_path, methods in spec["paths"].items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                if str(method).lower() not in ("get",):
                    continue
                if not isinstance(op, dict):
                    continue
                params = op.get("parameters")
                if not isinstance(params, list):
                    continue
                query_params = [p.get("name", "param") for p in params if isinstance(p, dict) and p.get("in") == "query"]
                if query_params:
                    qs = "&".join(f"{n}=1" for n in query_params[:3])
                    full_path = "/" + str(api_path).removeprefix("/")
                    # Replace path params with placeholder values
                    full_path = re.sub(r"\{[^}]+\}", "1", full_path)
                    url = server_base + full_path + "?" + qs
                    found.append(url)
                    if len(found) >= 30:
                        break
            if len(found) >= 30:
                break

        logger.info(f"Swagger parser extracted {len(found)} parameterized API endpoints")
        return found

    async def _discover_param_urls_via_browser(self, target: str) -> list[str]:
        """Use Playwright (via BrowserAgent) to render target and extract URLs.

        Optional: skipped silently if Playwright isn't installed (no
        ptai[browser] extra). Catches the SPA case where katana sees only
        the empty shell HTML and external crawlers find nothing.
        """
        try:
            from agents.browser.browser_agent import BrowserAgent
        except ImportError:
            return []
        try:
            agent = BrowserAgent(headless=True, timeout_ms=int(self._CRAWL_TIMEOUT * 1000))
            endpoints = await agent.crawl_for_endpoints(target, max_endpoints=50)
        except RuntimeError as e:
            # BrowserAgent raises RuntimeError when Playwright isn't installed.
            logger.info(f"browser-based crawler unavailable: {e}")
            return []
        except Exception as e:
            logger.warning(f"browser-based crawler failed: {e}")
            return []

        param_urls: list[str] = []
        seen: set[str] = set()
        for url in endpoints:
            if "?" not in url:
                continue
            key = url.split("#", 1)[0]
            if key in seen:
                continue
            seen.add(key)
            param_urls.append(url)
            if len(param_urls) >= self._MAX_INJECTION_TARGETS:
                break
        if param_urls:
            logger.info(f"browser crawler found {len(param_urls)} parameterized URLs from rendered DOM")
        return param_urls

    async def _discover_hidden_params(self, target: str, engagement_id: str) -> list[str]:
        """Run arjun against the target's base URL to find hidden GET params.

        arjun bruteforces a wordlist of common param names against the URL,
        looking for response-delta or reflection signals. The returned param
        names are then synthesized into URLs the injection phase can attack.

        Persists the discovery as a finding so the audit + chaining stages
        know which params were considered. Returns an empty list if arjun is
        not installed, fails, or produces no params.
        """
        arjun = self.registry.get_tool("arjun") if self.registry else None
        if not arjun or not arjun.is_installed():
            return []
        try:
            result = await arjun.execute(target, timeout=self._ARJUN_TIMEOUT)
        except Exception as e:
            logger.warning(f"arjun param discovery failed: {e}")
            return []
        if result.get("exit_code") == -1:
            logger.warning("arjun param discovery timed out")
        for f in result.get("findings", []) or []:
            f["engagement_id"] = engagement_id
            await self.db.add_finding(f)
        # Re-extract param names from stdout for the injection synthesis;
        # we don't want to depend on the parser's exact finding shape.
        from tools.registry import _extract_arjun_params

        params = _extract_arjun_params(result.get("stdout", "") or "")
        if params:
            logger.info(f"arjun discovered {len(params)} hidden params: {params[:10]}")
        return params

    async def _run_injection_phase(self, tool_name: str, urls: list[str], engagement_id: str, phase: str) -> dict[str, Any]:
        """Run an injection tool (sqlmap, dalfox) once per parameterized URL.

        Each URL gets the same per-tool timeout used elsewhere. All are started
        together, and a tool that shares the declared rate waits its turn in
        execute(): 20 URLs take up to 14 minutes at normal and 40 at stealth.
        There is no total limit, because it would leave URLs untested. The log
        says beforehand how long it can take, and afterwards what was left out.
        """
        tool = self.registry.get_tool(tool_name) if self.registry else None
        if not tool or not tool.is_installed():
            return {"phase": phase, "findings_count": 0}

        at_once = _tools_at_once(tool)
        if at_once and len(urls) > at_once:
            minutes = -(-len(urls) // at_once) * self._DETERMINISTIC_TOOL_TIMEOUT / 60
            logger.warning(
                f"{tool_name} has {len(urls)} URLs to test, {at_once} at a time to hold the declared rate. This can take {minutes:.0f} minutes"
            )
        ended = 0
        skipped: dict[str, int] = {}

        async def _run_one(url: str) -> int:
            nonlocal ended
            try:
                result = await tool.execute(url, timeout=self._DETERMINISTIC_TOOL_TIMEOUT)
                ended += 1
                if result.get("exit_code") == -1:
                    logger.warning(f"{tool_name} timed out on {url} ({ended} of {len(urls)} URLs done)")
                if result.get("skipped"):
                    reason = str(result.get("skip_reason"))
                    skipped[reason] = skipped.get(reason, 0) + 1
                return await self._save_tool_findings(result, engagement_id)
            except Exception as e:
                logger.warning(f"{tool_name} failed on {url}: {e}")
                return 0

        counts = await asyncio.gather(*[_run_one(u) for u in urls])
        for reason, n in skipped.items():
            logger.warning(f"{tool_name} did not test {n} of {len(urls)} URLs: {reason}")
        return {"phase": phase, "findings_count": sum(counts), "targets_tested": len(urls) - sum(skipped.values())}
