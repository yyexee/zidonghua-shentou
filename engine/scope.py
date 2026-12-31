"""Scope enforcement engine. Prevents any tool from hitting out-of-scope targets.

Enforcement happens at the SecurityTool.execute() chokepoint, not at the agent level.
Even a hallucinating LLM cannot bypass this layer.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import logging
import re
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("zidonghua-shentou.scope")

_IP = ipaddress.IPv4Address | ipaddress.IPv6Address
_NETWORK = ipaddress.IPv4Network | ipaddress.IPv6Network

# How long a resolved name is reused when deciding on exclusions.
_RESOLVE_TTL_S = 60.0


@dataclass(frozen=True)
class ScopeViolation:
    target: str
    tool: str
    reason: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ScopeEnforcer:
    def __init__(
        self,
        allowed_targets: list[str] | None = None,
        excluded_targets: list[str] | None = None,
        allowed_ports: list[int] | None = None,
        mode: str = "strict",
    ):
        self.mode = mode
        self._allowed_domains: list[str] = []
        self._allowed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._excluded_domains: list[str] = []
        self._excluded_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._allowed_ports = set(allowed_ports) if allowed_ports else None
        self._violations: list[ScopeViolation] = []
        self._logged: set[tuple[str, str]] = set()
        self._resolved: dict[str, tuple[float, list[_IP]]] = {}

        for t in (allowed_targets or []):
            self._parse_target(t, allow=True)
        for t in (excluded_targets or []):
            self._parse_target(t, allow=False)

    def _parse_target(self, target: str, allow: bool) -> None:
        """Add one entry. Raises ValueError for one that cannot be matched: an
        exclusion dropped in silence sends traffic to a host ruled out."""
        entry = target.strip()
        if not entry:
            return
        networks, host = _read_entry(entry, allow)
        if networks:
            (self._allowed_cidrs if allow else self._excluded_cidrs).extend(networks)
        else:
            (self._allowed_domains if allow else self._excluded_domains).append(host)

    def summary(self) -> dict[str, Any]:
        """Human-readable view of the active scope, for a pre-engagement
        confirmation. Lists allow/deny entries (domains + CIDRs) and the mode."""
        return {
            "mode": self.mode,
            "allowed": list(self._allowed_domains) + [str(c) for c in self._allowed_cidrs],
            "excluded": list(self._excluded_domains) + [str(c) for c in self._excluded_cidrs],
            "allowed_ports": sorted(self._allowed_ports) if self._allowed_ports else [],
        }

    def check(self, target: str, tool_name: str = "") -> tuple[bool, str]:
        if not self._allowed_domains and not self._allowed_cidrs:
            if self.mode == "permissive":
                return True, "No scope defined, permissive mode"
            return False, "No scope defined. Add targets to scope before scanning."

        allowed, reason = self._decide(target)
        if not allowed:
            self._record_violation(target, tool_name, reason)
        return allowed, reason

    def _decide(self, target: str) -> tuple[bool, str]:
        # A tool handed 10.0.0.5/8 or 10.0.0.1-50 scans the whole range, so the
        # range is what has to be in scope, not the address it starts with.
        networks = _entry_networks(target.strip())
        if sum(network.num_addresses for network in networks) > 1:
            if any(_overlaps(network, cidr) for network in networks for cidr in self._excluded_cidrs):
                return False, f"Range {target} contains a host that is excluded from scope"
            if all(any(_contains(cidr, network) for cidr in self._allowed_cidrs) for network in networks):
                return True, "Range is in scope"
            return False, f"Range {target} is not in scope"

        hostname = _extract_hostname(target)
        if not hostname:
            return False, f"Cannot extract hostname from target: {target}"
        if not _is_one_host(hostname):
            return False, f"Target {target} is not a single host"
        # 10.0.0.5/32 matches as well and is one plain address.
        if _RANGE_AROUND_NAME.fullmatch(target.strip()) and not _entry_networks(target.strip()):
            return False, f"Target {target} is a network range around a name; write http:// first if the number is a path"

        if self._is_excluded(hostname):
            return False, f"Target {hostname} is explicitly excluded from scope"

        by_name = self._is_allowed(hostname)
        if by_name and (not self._excluded_cidrs or _as_ip(hostname) is not None):
            return True, "Target is in scope"

        if not by_name and not self._allowed_cidrs:
            # No address could let it in. Asking anyway sent DNS queries about
            # every third party a page links to, and waited for each answer.
            return False, f"Target {hostname} is not in scope"

        # Every address counts: the tool may connect to any of them.
        ips = self._resolve(hostname)
        excluded = next((ip for ip in ips if self._is_ip_excluded(ip)), None)
        if excluded is not None:
            return False, f"Target {hostname} resolves to {excluded} which is excluded"
        if by_name:
            return True, "Target is in scope"
        if ips and all(self._is_ip_allowed(ip) for ip in ips):
            return True, f"Target {hostname} resolves to {ips[0]} which is in scope"
        return False, f"Target {hostname} is not in scope"

    def _resolve(self, hostname: str) -> list[_IP]:
        now = time.monotonic()
        cached = self._resolved.get(hostname)
        if cached is not None and now - cached[0] < _RESOLVE_TTL_S:
            return cached[1]
        ips = _resolve_all(hostname)
        self._resolved[hostname] = (now, ips)
        return ips

    def allows_name(self, hostname: str) -> bool:
        """Scope decision by name alone, without resolving it.

        `check` resolves a name it cannot match by pattern, which is a DNS
        query about a host the program may not have authorised. Passive recon
        decides on names before anything is resolved.
        """
        hostname = _extract_hostname(hostname)
        return _is_one_host(hostname) and not self._is_excluded(hostname) and self._is_allowed(hostname)

    def may_reach(self, target: str) -> bool:
        """Whether a tool given `target` could reach a host this scope names,
        as allowed or as excluded.

        `check` refuses what is unclear. A guard that protects these hosts
        needs the opposite answer for the same unclear target.
        """
        networks = _entry_networks(target.strip()) or _around_octets(target.strip())
        named = self._allowed_cidrs + self._excluded_cidrs
        if any(_overlaps(network, cidr) for network in networks for cidr in named):
            return True
        hostname = _extract_hostname(target)
        if hostname and (self._is_allowed(hostname) or self._is_excluded(hostname)):
            return True
        if hostname and not networks and _is_one_host(hostname) and not _RANGE_AROUND_NAME.fullmatch(target.strip()):
            return False
        if not hostname and not target.isascii():  # no telling which host a client makes of it
            return bool(named or self._allowed_domains or self._excluded_domains)
        parts = [p for p in re.split(r"[\\\s,;@]+", target) if p and p != target]
        return any(self.may_reach(p) for p in parts)

    def check_port(self, port: int) -> tuple[bool, str]:
        if self._allowed_ports is None:
            return True, "No port restrictions"
        if port in self._allowed_ports:
            return True, "Port is in scope"
        return False, f"Port {port} is not in allowed ports"

    def _is_allowed(self, hostname: str) -> bool:
        ip = _as_ip(hostname)
        if ip is not None:
            return self._is_ip_allowed(ip)
        return any(_pattern(p, greedy=False).fullmatch(hostname) for p in self._allowed_domains)

    def _is_excluded(self, hostname: str) -> bool:
        ip = _as_ip(hostname)
        if ip is not None:
            return self._is_ip_excluded(ip)
        return any(_pattern(p, greedy=True).fullmatch(hostname) for p in self._excluded_domains)

    def _is_ip_allowed(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(ip in cidr for cidr in self._allowed_cidrs)

    def _is_ip_excluded(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(ip in cidr for cidr in self._excluded_cidrs)

    def _record_violation(self, target: str, tool: str, reason: str) -> None:
        violation = ScopeViolation(target=target, tool=tool, reason=reason)
        self._violations.append(violation)
        # Once per host: a site behind a login page elsewhere refuses hundreds.
        level = logging.DEBUG if (tool, reason) in self._logged else logging.WARNING
        self._logged.add((tool, reason))
        logger.log(level, "SCOPE VIOLATION: %s tried to access %s: %s", tool, target, reason)

    @property
    def violations(self) -> list[ScopeViolation]:
        return list(self._violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_domains": self._allowed_domains,
            "allowed_cidrs": [str(c) for c in self._allowed_cidrs],
            "excluded_domains": self._excluded_domains,
            "excluded_cidrs": [str(c) for c in self._excluded_cidrs],
            "allowed_ports": sorted(self._allowed_ports) if self._allowed_ports else None,
            "mode": self.mode,
            "violation_count": len(self._violations),
        }


# ─── Contextvar plumbing for agent_loop handlers ─────────────────────────
#
# Handlers like meta.http_request need access to the engagement's scope so
# they can hard-block off-scope URLs even when an LLM proposes them. The
# agent_loop sets this for the duration of a run; handlers read it via
# get_current_scope().

from contextvars import ContextVar  # noqa: E402

_current_scope: ContextVar[ScopeEnforcer | None] = ContextVar(
    "current_scope", default=None
)


def get_current_scope() -> ScopeEnforcer | None:
    return _current_scope.get()


def set_current_scope(scope: ScopeEnforcer | None) -> Any:
    return _current_scope.set(scope)


def reset_current_scope(token: Any) -> None:
    _current_scope.reset(token)


def engagement_scope(engagement: dict[str, Any] | None) -> ScopeEnforcer:
    """The scope an engagement runs under.

    Its program's, else the scope confirmed when it was started (`scope_json`),
    else its own target plus ``config.scope``. Raises when the first two exist
    but cannot be read, rather than fall back to a looser one.
    """
    from engine.bugbounty import program_scope

    eng = engagement or {}
    program: ScopeEnforcer | None = program_scope(eng)
    if program is not None:
        return program
    if eng.get("scope_json"):
        try:
            d = json.loads(eng["scope_json"])
            return ScopeEnforcer(
                allowed_targets=d.get("allowed"),
                excluded_targets=d.get("excluded"),
                allowed_ports=d.get("allowed_ports"),
                mode=d.get("mode", "strict"),
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(
                f"the scope saved with engagement {eng.get('id', '')} cannot be used: {exc}. Start a new engagement with that entry corrected."
            ) from exc
    from config.settings import load_config

    try:
        config_scope = load_config().scope
    except Exception as exc:  # noqa: BLE001 - any broken config may hold an exclusion
        raise ValueError(f"config.scope cannot be read: {exc}") from exc
    return build_enforcer(eng.get("target", ""), config_scope=config_scope)


def entry_list(value: Any) -> list[str]:
    """A scope list from a config file. One string is one entry: read letter by
    letter, `excluded = "status.example.com"` excluded nothing."""
    if value is None:
        return []
    entries = [value] if isinstance(value, str) else value
    if not isinstance(entries, (list, tuple)) or not all(isinstance(e, str) for e in entries):
        raise ValueError(f"a scope list must be a list of strings, got {value!r}")
    return [e.strip() for e in entries if e.strip()]


def _seed_target(target: str) -> str | None:
    """Reduce an engagement target to a scope allow-list entry: CIDRs and bare
    IPs pass through unchanged (ScopeEnforcer parses them), URLs and host:port
    forms collapse to their hostname. None when it is unclear what it names, so
    that check() refuses it."""
    t = (target or "").strip()
    seed = t if _entry_networks(t) else _extract_hostname(t)
    try:
        _read_entry(seed, allow=True)
    except ValueError as exc:
        if t:
            logger.warning("target %r puts nothing in scope: %s", target, exc)
        return None
    return seed


def build_enforcer(
    targets: str | list[str] | None = None,
    *,
    allowed: list[str] | None = None,
    excluded: list[str] | None = None,
    allowed_ports: list[int] | None = None,
    config_scope: dict[str, Any] | None = None,
    mode: str = "strict",
) -> ScopeEnforcer:
    """Build a ScopeEnforcer for a CLI/MCP engagement.

    Seeds the allow-list with the host of each engagement target, then merges
    explicit allow/exclude entries (e.g. --scope-allow / --scope-exclude) and
    any ``config.scope`` allowed_targets/excluded_targets. Wildcard and CIDR
    patterns in the allow/exclude lists are passed through verbatim so the
    enforcer's own wildcard/CIDR handling applies.

    Fail-closed: if nothing resolves to an allow-list entry the returned
    enforcer denies by default (ScopeEnforcer semantics), so a default
    engagement is always scope-bounded to at least its own target.
    """
    tlist = [targets] if isinstance(targets, str) else list(targets or [])
    allow: list[str] = []
    for t in tlist:
        seed = _seed_target(t)
        if seed:
            allow.append(seed)
    cfg = config_scope or {}
    allow += entry_list(allowed) + entry_list(cfg.get("allowed_targets"))
    deny = entry_list(excluded) + entry_list(cfg.get("excluded_targets"))
    return ScopeEnforcer(
        allowed_targets=allow or None,
        excluded_targets=deny or None,
        allowed_ports=allowed_ports,
        mode=mode,
    )


def _extract_hostname(target: str) -> str:
    """Host a client would connect to, or "" when that is unclear."""
    target = target.strip()
    # A bare IPv6 address has no port to strip: 2001:db8::1, 2001:db8::1/path
    bare = target.split("/")[0]
    if bare.count(":") >= 2 and _as_ip(bare) is not None:
        return bare.lower()
    # Without the slashes urlparse reads host:port as a scheme and leaves
    # "evil.com?x.example.com" whole, which then matches *.example.com.
    url = target if _HAS_SCHEME.match(target) else f"//{target}"
    if "\\" in re.split(r"[/?#]", url.split("//", 1)[1], maxsplit=1)[0]:
        # Clients disagree on which side of the backslash is the host.
        return ""
    try:
        hostname = urlparse(url).hostname or ""  # strips userinfo, brackets, port
    except ValueError:
        return ""
    return _ascii_host(hostname.lower()).rstrip(".")


def _ascii_host(hostname: str) -> str:
    """A name as our HTTP client puts it on the wire, "" when it cannot. A
    full-width letter is the plain one there, and a name and its xn-- form are
    one host, so targets and scope entries both pass here."""
    if hostname.isascii():
        return hostname
    from yarl import URL  # what aiohttp parses with

    try:
        return URL.build(scheme="http", host=hostname).raw_host or ""
    except ValueError:
        return ""


def _read_entry(entry: str, allow: bool) -> tuple[list[_NETWORK], str]:
    """The networks a scope entry names, else its host pattern. The one reader
    for engagement targets, allowed and excluded entries. Raises ValueError for
    an entry that is neither."""
    networks = _entry_networks(entry)
    if networks:
        return networks, ""
    # Same normalization as the hostname check() tests (lowercase, no
    # scheme/path/port), so "API.example.com:8443" matches.
    host = "" if _LIST.search(entry) else _extract_hostname(entry)
    if _as_ip(host) is not None:
        return [_as_network(host)], ""
    problem = _entry_problem(host, allow)
    if problem:
        raise ValueError(f"{'allowed' if allow else 'excluded'} scope entry {entry!r} {problem}")
    return [], host


def _entry_networks(entry: str) -> list[_NETWORK]:
    """What an entry names by address: 10.0.0.0/24, 10.0.0.*, 10.0.0.1-9 or
    10.0.0.1-10.0.0.9. Empty when it is none of these."""
    try:
        return [_as_network(entry)]
    except ValueError:
        pass
    starred = _STAR_RANGE.fullmatch(entry)
    if starred:
        return _octet_prefix(starred[1])
    first, dash, last = (part.strip() for part in entry.partition("-"))
    start = _as_ip(first)
    if start is None or not dash:
        return []
    end = _as_ip(last) or _as_ip(f"{first.rpartition('.')[0]}.{last}")
    try:
        if isinstance(start, ipaddress.IPv4Address) and isinstance(end, ipaddress.IPv4Address):
            return list(ipaddress.summarize_address_range(start, end))
        if isinstance(start, ipaddress.IPv6Address) and isinstance(end, ipaddress.IPv6Address):
            return list(ipaddress.summarize_address_range(start, end))
    except ValueError:  # last before first
        pass
    return []


def _entry_problem(host: str, allow: bool) -> str:
    """Why a scope entry cannot be matched against hosts, "" when it can."""
    labels = host.removeprefix("*.").split(".")
    address_like = _NUMERIC.fullmatch(host) or _NUMERIC.fullmatch(labels[-1])
    if host.isdigit() and len(host) > 10:
        return ""  # over 2**32, so no address: the account id a cloud scan targets
    # Half a non-ASCII label has no xn-- form to compare with.
    half_encoded = any("*" in label and "xn--" in label for label in labels)
    if not host.strip("*.") or not all(labels) or address_like or half_encoded or not _is_one_host(host.replace("*", "x")):
        return "is not a host name, a wildcard, an IP address or a range. Write one entry per host, such as *.example.com or 10.0.0.0/24"
    # acme.* and acme*.com also match names other people can register.
    if allow and "*" in "".join(labels[-2:]):
        return "is too wide: spell out the domain itself, such as *.example.com, once for each domain"
    return ""


@functools.lru_cache(maxsize=1024)
def _pattern(entry: str, greedy: bool) -> re.Pattern[str]:
    """What an entry matches. A leading "*." is the domain and everything under
    it. Any other * stays inside one label for allowed entries; for exclusions
    it is `greedy` and crosses dots, so in doubt a host counts as excluded."""
    body = entry.removeprefix("*.")
    under = r"(?:.*\.)?" if body != entry else ""
    return re.compile(under + (".*" if greedy else "[^.]*").join(map(re.escape, body.split("*"))))


_HAS_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_RANGE_AROUND_NAME = re.compile(r"[^/:]+/\d{1,3}(?:[\s,;].*)?", re.DOTALL)
_NAME = re.compile(r"[^\W_-][\w.-]*|_[\w.-]*")
_STAR_RANGE = re.compile(r"((?:\d{1,3}\.){1,3})\*(?:\.\*)*")
_OCTET_RANGE = re.compile(r"((?:\d{1,3}\.){0,3})\d*[*,-][\d.*,-]*")
_LIST = re.compile(r"[\s,;]")
# No top-level domain is a number: 10.0.*.5, 167772169 and 0xa000009 are addresses in disguise.
_NUMERIC = re.compile(r"[\d.*-]*\d[\d.*-]*|0x[\da-f]*")


def _is_one_host(hostname: str) -> bool:
    """False for lists, option-like strings and anything else a tool could
    read as more than the host the scope decision is about."""
    return _as_ip(hostname) is not None or _NAME.fullmatch(hostname) is not None


def _as_ip(text: str) -> _IP | None:
    """The address a connection goes to: ::ffff:10.0.0.9 is 10.0.0.9."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return (ip.ipv4_mapped or ip) if isinstance(ip, ipaddress.IPv6Address) else ip


def _as_network(text: str) -> _NETWORK:
    """The network an address or CIDR names, ::ffff:10.0.0.0/120 as 10.0.0.0/24.
    Raises ValueError for anything else."""
    network = ipaddress.ip_network(text, strict=False)
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96 and network.network_address.ipv4_mapped:
        return ipaddress.IPv4Network((network.network_address.ipv4_mapped, network.prefixlen - 96))
    return network


def _around_octets(target: str) -> list[_NETWORK]:
    """A network wide enough for an nmap octet range (10.0-5.0.1, 10.0.0.1,5):
    the octets in front of the first unclear one."""
    match = _OCTET_RANGE.fullmatch(target)
    return _octet_prefix(match[1]) if match else []


def _octet_prefix(text: str) -> list[_NETWORK]:
    """10.0. is 10.0.0.0/16. Empty when an octet is over 255."""
    known = [o for o in text.split(".") if o]
    try:
        return [_as_network(".".join(known + ["0"] * (4 - len(known))) + f"/{8 * len(known)}")]
    except ValueError:
        return []


def _overlaps(a: _NETWORK, b: _NETWORK) -> bool:
    if a.version != b.version:  # ::/0 holds every IPv4 address too, as ::ffff:a.b.c.d
        a, b = _in_ipv6(a), _in_ipv6(b)
    return a.overlaps(b)


def _in_ipv6(network: _NETWORK) -> _NETWORK:
    if isinstance(network, ipaddress.IPv6Network):
        return network
    return ipaddress.IPv6Network(f"::ffff:{network.network_address}/{network.prefixlen + 96}")


def _contains(outer: _NETWORK, inner: _NETWORK) -> bool:
    if isinstance(outer, ipaddress.IPv4Network) and isinstance(inner, ipaddress.IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(outer, ipaddress.IPv6Network) and isinstance(inner, ipaddress.IPv6Network):
        return inner.subnet_of(outer)
    return False


def _resolve_all(hostname: str) -> list[_IP]:
    literal = _as_ip(hostname)
    if literal is not None:
        return [literal]
    try:
        answers = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return [ip for a in answers if (ip := _as_ip(str(a[4][0]))) is not None]
    except (OSError, ValueError):
        return []


def _resolve_to_ip(hostname: str) -> _IP | None:
    return next(iter(_resolve_all(hostname)), None)
