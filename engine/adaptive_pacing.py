"""Adaptive pacing: wait when the target asks, slow when it struggles, stop if it keeps struggling.

Three signals, one shared state per host (in http_client's pacing dict):

- **The target asks.** A 429, or a quota at zero, in any of the header shapes
  seen in the wild: Retry-After (seconds or HTTP date), the legacy
  X-RateLimit-* trio, the RateLimit-Limit/-Remaining/-Reset trio, and the
  structured RateLimit / RateLimit-Policy fields of
  draft-ietf-httpapi-ratelimit-headers (draft 11, still a draft). The host is
  parked for as long as it asked and the request resumes, so the finding it
  carried is not lost. A park longer than MAX_PARK_S halts the scan with the
  reason recorded rather than hanging for a year on a Retry-After of 31536000.
- **AIMD with memory.** Each trip halves the host's rate and remembers where
  it tripped; recovery is slow and additive and stops short of that point.
  Without the memory a client climbs back to the configured rate and trips the
  same limit forever.
- **The breaker.** A target that answers slowly or with gateway errors is
  slowed, and if it stays degraded at the floor the scan halts. Plain 500s do
  not count: a vulnerable app answers injection payloads with 500, and that is
  the finding. Latency is judged by a median so deliberate time-based payloads
  (sleep 3, SQL delays) cannot trip it on their own.
"""

from __future__ import annotations

import asyncio
import math
import re
import statistics
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import aiohttp

from engine.exec_context import current_engagement_id

MAX_PARK_S = 900.0
DEFAULT_PARK_S = 2.0
MAX_PARKS_PER_REQUEST = 6

DECREASE = 0.5
FLOOR = 0.1
CEILING_MARGIN = 0.8
RECOVER_EVERY = 25
RECOVER_STEP = 0.05

BASELINE_SAMPLES = 20
WINDOW = 10
SLOW_FACTOR = 3.0
SLOW_ABS_S = 1.0
GATEWAY_STATUSES = frozenset({0, 502, 503, 504})
COOLDOWN = 3
HALT_AT_FLOOR = 5


class ScanHalted(aiohttp.ClientError):
    """Raised before a request once the scan has been halted.

    A ClientError so every primitive's existing transport-error branch turns it
    into status 0 without a request leaving the machine.
    """


async def _park_sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


@dataclass
class RateSignal:
    retry_after_s: float | None = None
    remaining: int | None = None
    reset_s: float | None = None

    def wait_s(self) -> float:
        """How long the target asked us to wait, 0 if it did not ask."""
        if self.retry_after_s is not None:
            return max(0.0, self.retry_after_s)
        if self.remaining is not None and self.remaining <= 0 and self.reset_s is not None:
            return max(0.0, self.reset_s)
        return 0.0


def _lower(headers: dict[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


def _num(value: str | None) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    seconds = _num(value)
    if seconds is not None:
        return seconds
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (when - datetime.now(timezone.utc)).total_seconds()


def _reset_delta(value: str | None) -> float | None:
    n = _num(value)
    if n is None:
        return None
    # Legacy X-RateLimit-Reset is an epoch timestamp on GitHub and many others,
    # a delta elsewhere. No delta is a billion seconds, and no epoch in seconds
    # is a hundred billion: that one is in milliseconds.
    if n > 1e11:
        n /= 1000.0
    return n - time.time() if n > 1e9 else n


_PARAM = re.compile(r"([a-z]+)\s*=\s*([0-9.]+)")


def _policies(value: str) -> list[tuple[float, float | None]]:
    """(remaining, seconds to reset) for each policy in a RateLimit field.

    `"burst";r=0;t=5, "daily";r=900;t=3600` holds one per list item, and the
    older `limit=100, remaining=0, reset=5` holds a single one.
    """
    text = value.lower()
    names = ("remaining", "reset") if "remaining" in text else ("r", "t")
    found = []
    for item in [text] if names[0] == "remaining" else text.split(","):
        params = dict(_PARAM.findall(item))
        remaining = _num(params.get(names[0]))
        if remaining is not None:
            found.append((remaining, _reset_delta(params.get(names[1]))))
    return found


def parse_rate_signal(headers: dict[str, str]) -> RateSignal:
    h = _lower(headers)
    sig = RateSignal(retry_after_s=_retry_after(h.get("retry-after")))
    policies = _policies(h.get("ratelimit") or "")
    if policies:
        # Every policy has to allow the next request, so of those used up the
        # one that takes longest to reset decides.
        used_up = [reset for remaining, reset in policies if remaining <= 0]
        sig.remaining = 0 if used_up else int(min(remaining for remaining, _ in policies))
        sig.reset_s = max((r for r in used_up if r is not None), default=None)
        return sig
    for prefix in ("ratelimit-", "x-ratelimit-"):
        remaining = _num(h.get(prefix + "remaining"))
        if remaining is not None:
            sig.remaining = int(remaining)
            sig.reset_s = _reset_delta(h.get(prefix + "reset"))
            return sig
    return sig


@dataclass
class _Host:
    factor: float = 1.0
    ceiling: float = 1.0
    ok_streak: int = 0
    since_decrease: int = COOLDOWN
    at_floor_degraded: int = 0
    parked_until: float = 0.0
    parked_at: float = 0.0
    parks: int = 0

    def __post_init__(self) -> None:
        self.engagements: set[str] = set()
        self.baseline: list[float] = []
        self.latencies: deque[float] = deque(maxlen=WINDOW)
        self.gateway: deque[bool] = deque(maxlen=WINDOW)


def _hosts(state: dict[str, Any]) -> dict[str, _Host]:
    return state.setdefault("_adaptive", {})


def _host(state: dict[str, Any], host: str, engagement: str | None = None) -> _Host:
    hs = _hosts(state).setdefault(host, _Host())
    engagement = _engagement(engagement)
    if engagement:
        hs.engagements.add(engagement)
    return hs


def _engagement(given: str | None) -> str:
    """Whose halt this is. The state is one per process, and the MCP server runs
    engagements side by side: a halt they shared ended every one of them, and
    the next engagement to start lifted it for the one that had to stop.
    `given` is for a task that has lost the engagement's context."""
    return current_engagement_id.get() or given or ""


def reset(state: dict[str, Any]) -> None:
    """Forget this engagement's halt and the rate of each host only it uses.
    Each engagement starts fresh."""
    engagement = current_engagement_id.get()
    halts = state.get("_halted") or {}
    for key in (engagement, ""):
        halts.pop(key, None)
    hosts = _hosts(state)
    for name, hs in list(hosts.items()):
        hs.engagements.discard(engagement)
        if not hs.engagements:
            del hosts[name]


def halted(state: dict[str, Any], engagement: str | None = None) -> str | None:
    return (state.get("_halted") or {}).get(_engagement(engagement))


def halt(state: dict[str, Any], reason: str, engagement: str | None = None) -> None:
    state.setdefault("_halted", {}).setdefault(_engagement(engagement), reason)


def rate_factor(state: dict[str, Any], host: str) -> float:
    hs = _hosts(state).get(host)
    return hs.factor if hs else 1.0


def parked_until(state: dict[str, Any], host: str) -> float:
    """The monotonic time this host may be asked again, 0 if it never parked."""
    hs = _hosts(state).get(host)
    return hs.parked_until if hs else 0.0


def parked_for(state: dict[str, Any], host: str) -> float:
    return max(0.0, parked_until(state, host) - time.monotonic())


def _decrease(hs: _Host) -> None:
    hs.ceiling = min(hs.ceiling, max(FLOOR, hs.factor * CEILING_MARGIN))
    hs.factor = max(FLOOR, hs.factor * DECREASE)
    hs.ok_streak = 0
    hs.since_decrease = 0


def _degraded(hs: _Host) -> bool:
    if len(hs.gateway) == WINDOW and sum(hs.gateway) >= WINDOW // 2:
        return True
    if len(hs.baseline) < BASELINE_SAMPLES or len(hs.latencies) < WINDOW:
        return False
    slow = statistics.median(hs.latencies)
    return slow > SLOW_ABS_S and slow > SLOW_FACTOR * statistics.median(hs.baseline)


def is_paced(extras: dict[str, Any]) -> bool:
    """Whether this session sends at a declared rate the breaker can scale down."""
    rps = extras.get("max_rps")
    return isinstance(rps, (int, float)) and rps > 0


def observe(
    state: dict[str, Any],
    host: str,
    status: int,
    headers: dict[str, str],
    elapsed: float | None,
    paced: bool = True,
    engagement: str | None = None,
) -> float:
    """Record one response. Returns how long the host must park, 0 for none.

    May halt the scan; callers check `halted(state)`. An unpaced session still
    parks when the target asks, but is never slowed or halted for distress:
    with no declared rate, halving it slows nothing.
    """
    hs = _host(state, host, engagement)
    now = time.monotonic()
    # Requests already on their way when the host was parked are answered from
    # the same refusal. Counted one by one, a wave of them used up the six
    # parks a request gets and halted the scan on its first 429.
    sent_before_park = elapsed is not None and now - elapsed < hs.parked_at
    hs.since_decrease += 1
    gateway = status in GATEWAY_STATUSES
    hs.gateway.append(gateway)
    if elapsed is not None and not gateway and status:
        if len(hs.baseline) < BASELINE_SAMPLES:
            hs.baseline.append(elapsed)
        hs.latencies.append(elapsed)

    signal = parse_rate_signal(headers)
    wait = signal.wait_s()
    if status == 429 or (wait and (status == 503 or (signal.remaining is not None and signal.remaining <= 0))):
        if status == 429 and not wait:
            wait = DEFAULT_PARK_S * (2 ** (max(hs.parks - 1, 0) if sent_before_park else hs.parks))
        if wait > MAX_PARK_S:
            asked = _lower(headers).get("retry-after") or "via rate-limit headers"
            reason = f"{host} asked to wait {wait:.0f}s (Retry-After {asked}), over the {MAX_PARK_S:.0f}s cap; stopped rather than hang"
            halt(state, reason, engagement)
            return 0.0
        if status not in (429, 503):
            hs.parks = 0  # a quota used up by a request that was answered is no refusal
        elif not sent_before_park:
            hs.parks += 1
            if hs.parks > MAX_PARKS_PER_REQUEST:
                halt(state, f"{host} kept refusing after {MAX_PARKS_PER_REQUEST} parks", engagement)
                return 0.0
            if status == 429 and hs.since_decrease >= 1:
                _decrease(hs)
            hs.parked_at = now
        hs.parked_until = max(hs.parked_until, now + wait)
        return wait

    if _degraded(hs):
        hs.ok_streak = 0
        if not paced:
            return 0.0
        if hs.factor <= FLOOR:
            hs.at_floor_degraded += 1
            if hs.at_floor_degraded >= HALT_AT_FLOOR:
                halt(state, f"{host} stayed degraded at {FLOOR:.0%} of the declared rate; stopped before it falls over", engagement)
        elif hs.since_decrease >= COOLDOWN:
            _decrease(hs)
        return 0.0

    hs.at_floor_degraded = 0
    if not gateway and status != 429:
        if not sent_before_park:
            hs.parks = 0
        hs.ok_streak += 1
        if hs.ok_streak >= RECOVER_EVERY and hs.factor < hs.ceiling:
            hs.factor = min(hs.ceiling, hs.factor + RECOVER_STEP)
            hs.ok_streak = 0
    return 0.0
