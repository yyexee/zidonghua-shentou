"""Spend a request budget on the cheapest probes first.

Why a budget rather than a timeout: the scan is rate-bound. Measured on the
honeypot, 7.96 rps observed against a declared 10, so wall time really is
``requests / rate``. That makes a request budget a hard time cap, which a
timeout is not: a timeout cuts a probe off mid-way and loses whatever it was
about to find, while a budget simply declines to start one.

At the 5 rps a typical program grants, 7,700 requests is 26 minutes. A 3,000
request budget is 10 minutes. The measured cost of the full battery is about
4,500 requests, so a budget only bites on the expensive tail.

Ordering is **ascending measured cost**, not yield. Yield is tempting and
wrong: the per-probe yield numbers come from one target, and a probe scoring
zero on the honeypot scores on a target that has that bug. `path_traversal`
and `ssrf_cloud_metadata` find nothing here and are two of the highest-value
bounty classes. Ordering by cost is target-independent and happens to maximise
how many distinct bug classes get covered per request spent, which is what you
want when the budget runs out.

Costs below are measured, 2026-10-15, each probe run alone against the local
honeypot with auth and crawl context absent. path_traversal and
sqli_login_bypass were measured again on 2026-12-24, after they changed. They
are a planning estimate, not a promise: with crawl context a probe tests more
endpoints and costs more. So `spending` also counts the requests as they are
sent, and refuses past the budget. It covers the probe battery only. The
oracles that verify findings the battery already made run outside it: a budget
must not turn a proven finding back into a candidate.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from engine.adaptive_pacing import ScanHalted

# Measured requests per probe, alone, against the honeypot.
# Probes absent from this table are treated as cheap, because every probe that
# cost anything measurable is listed.
MEASURED_COST: dict[str, int] = {
    "web.sqli_fuzz": 745,
    "web.ssrf_cloud_metadata": 660,
    "web.ssti_stored": 562,
    "web.api_path_discovery": 405,
    "web.nosql_fuzz": 252,
    "web.xss_fuzz": 220,
    "web.path_traversal": 216,
    "web.ssti_polyglot": 126,
    "web.open_redirect": 121,
    "web.sqli_login_bypass": 116,
    "web.hidden_discovery": 113,
    "web.ssti_fuzz": 108,
    "web.stored_xss": 100,
    "web.ssrf_echo": 60,
    "web.business_logic_fuzz": 58,
    "web.idor_sequential": 53,
    "web.race_condition": 50,
    "web.host_header_reset_poisoning": 49,
    "web.prototype_pollution": 48,
    "web.login_sqli_bypass": 36,
    "web.trusted_header_bypass": 30,
    "web.cors_reflection": 26,
    "web.reflected_xss": 24,
    "web.xxe_upload": 24,
    "web.asset_secrets_scan": 20,
    "web.unauth_rest_leak": 19,
    "web.jwt_alg_variants": 18,
    "web.jwt_alg_none": 17,
    "web.leaked_credentials": 14,
    "web.directory_listing": 12,
    "web.jwt_jku_x5u_ssrf": 12,
    "web.nosql_inject": 12,
    "web.user_enum": 12,
    "web.cve_poc_primitives": 10,
    "web.dev_interfaces": 10,
    "web.saml_xsw": 10,
    "web.ai_recon": 9,
    "web.password_reset_weak": 9,
    "web.deserialization": 7,
    "web.exif_metadata": 7,
    "web.forced_error": 7,
    "web.mass_assignment": 7,
    "web.dom_xss": 6,
    "web.search_sqli_get": 6,
    "web.captcha_replay": 5,
    "web.coupon_forging": 5,
    "web.graphql_introspection": 5,
    "web.ldap_injection": 5,
    "web.authenticated_pivot": 4,
    "web.spa_hash_routes": 4,
    "web.web3_probe": 3,
}

_UNKNOWN_COST = 5


def estimated_cost(name: str) -> int:
    return MEASURED_COST.get(name, _UNKNOWN_COST)


class BudgetSpent(ScanHalted):
    """Raised before a request once the probe budget is used up."""


@dataclass
class RequestMeter:
    """The requests one engagement's probes have sent, against its budget."""

    limit: int
    spent: int = 0
    refused: int = 0

    def charge(self) -> None:
        if self.spent >= self.limit:
            self.refused += 1
            raise BudgetSpent(f"the probe budget of {self.limit} requests is spent")
        self.spent += 1

    def affords(self, name: str) -> bool:
        return self.spent + estimated_cost(name) <= self.limit


# By engagement id: the agent loop and the MCP server run one probe per call,
# and the budget is for all of them together.
_meters: dict[str, RequestMeter] = {}
_current_meter: ContextVar[RequestMeter | None] = ContextVar("current_probe_meter", default=None)


def current_meter() -> RequestMeter | None:
    return _current_meter.get()


@contextmanager
def spending(engagement_id: str, budget: int) -> Iterator[RequestMeter | None]:
    """Count every request sent inside the block. Yields None without a budget."""
    if budget <= 0:
        yield None
        return
    meter = _meters.setdefault(engagement_id, RequestMeter(budget)) if engagement_id else RequestMeter(budget)
    meter.limit = budget
    token = _current_meter.set(meter)
    try:
        yield meter
    finally:
        _current_meter.reset(token)


def forget(engagement_id: str) -> None:
    _meters.pop(engagement_id, None)


@dataclass
class BudgetPlan:
    """Which probes fit the budget, and which were declined."""

    selected: list[Any] = field(default_factory=list)
    skipped: list[tuple[str, int]] = field(default_factory=list)
    budget: int = 0

    @property
    def estimated_requests(self) -> int:
        return sum(estimated_cost(getattr(s, "name", "")) for s in self.selected)

    def render(self) -> str:
        lines = [
            f"  probe budget   {self.budget:,} requests",
            f"  running        {len(self.selected)} probes, ~{self.estimated_requests:,} requests",
        ]
        if self.skipped:
            lines.append(f"  declined       {len(self.skipped)} probes over budget:")
            for name, cost in self.skipped:
                lines.append(f"                   {name} (~{cost:,} req)")
            lines.append("                 run a deeper pass to cover these")
        return "\n".join(lines)


def plan_within_budget(specs: list[Any], budget: int) -> BudgetPlan:
    """Pick probes cheapest-first until the budget is spent.

    A budget of 0 or less means no budget: everything runs, which is the
    behaviour outside bug bounty mode.
    """
    if budget <= 0:
        return BudgetPlan(selected=list(specs), skipped=[], budget=0)

    ordered = sorted(specs, key=lambda s: estimated_cost(getattr(s, "name", "")))
    plan = BudgetPlan(budget=budget)
    spent = 0
    for spec in ordered:
        cost = estimated_cost(getattr(spec, "name", ""))
        if spent + cost > budget:
            plan.skipped.append((getattr(spec, "name", "?"), cost))
            continue
        plan.selected.append(spec)
        spent += cost
    return plan
