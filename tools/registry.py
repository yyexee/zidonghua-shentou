"""
Tool Registry — 203 security tool wrappers. 20 parse output into findings.

Each tool is defined with metadata, command templates, and output parsers
that convert raw tool output into structured findings.
"""

import asyncio
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar
from urllib.parse import urlsplit

logger = logging.getLogger("zidonghua-shentou.tools")

BLOCKED_ARG_KEYS = frozenset({
    "script", "script-args", "output", "oN", "oX", "oG", "oA",
    "exec", "eval", "command", "cmd", "shell", "system",
    "upload", "download", "write", "config", "update", "upgrade",
})

_TLS_PORTS = frozenset({"443", "8443", "9443"})


def _as_url(target: str) -> str:
    """Return ``target`` as a URL, adding a scheme only when one is missing.

    Web tools that take a URL (nikto -h, gobuster/dirsearch/ffuf -u) fall back to
    plaintext port 80 when handed a bare hostname. Against an HTTPS-only host that
    yields one "Unable to connect" line and zero findings, which reads as a clean
    target rather than a failed scan.

    The scheme is chosen from the port, because guessing wrong fails silently in
    BOTH directions: measured, ffuf against https://127.0.0.1:4000 (a plaintext
    server) returns zero results while http:// finds four paths. So a bare host
    with no port defaults to TLS (where public sites live), an explicit TLS port
    stays TLS, and any other explicit port stays plaintext (app and dev servers
    are overwhelmingly http). An explicit scheme always wins.
    """
    t = (target or "").strip()
    if not t or "://" in t:
        return t

    # Split off the port, taking care not to read an IPv6 literal's colons.
    rest = t.split("/", 1)[0]
    port = ""
    if rest.startswith("["):
        closing = rest.find("]")
        if closing != -1 and rest[closing + 1:closing + 2] == ":":
            port = rest[closing + 2:]
    elif rest.count(":") == 1:
        port = rest.split(":", 1)[1]

    scheme = "https" if (not port or port in _TLS_PORTS) else "http"
    return f"{scheme}://{t}"


def _host_and_port(target: str) -> tuple[str, str]:
    """Split a URL or host:port into its host and explicit port ("" when none).

    For tools that take a bare host: nmap, amass and the like reject a URL or
    look it up as a name, find nothing, and that reads as a clean target. The
    host comes from the scope check's own parser, so what is launched is what
    was approved. A range, a list or anything unclear is returned unchanged.
    """
    from engine.scope import _RANGE_AROUND_NAME, _extract_hostname, _is_one_host

    t = (target or "").strip()
    try:
        ipaddress.ip_network(t, strict=False)
        return t, ""
    except ValueError:
        pass
    host = _extract_hostname(t)
    if not host or not _is_one_host(host) or _RANGE_AROUND_NAME.fullmatch(t):
        return t, ""
    try:
        port = urlsplit(t if "://" in t else f"//{t}").port
    except ValueError:
        port = None
    return host, str(port) if port else ""


def _as_host(target: str) -> str:
    return _host_and_port(target)[0]


def _is_local_path(target: str) -> bool:
    """Whether `target` is a file or folder on this machine, for a tool that only reads those."""
    # On Windows a path that starts with two slashes, or with \??, is a network
    # share, and only asking whether it exists already contacts that host. A
    # leading dash would be read as an option.
    if "://" in target or re.match(r"-|[\\/]([\\/]|\?\?)", target):
        return False
    return os.path.exists(target)


def _port_flag(target: str) -> list[str]:
    port = _host_and_port(target)[1]
    return ["-p", port] if port else []


def _nmap_host(target: str) -> list[str]:
    host = _as_host(target)
    # Without -6 nmap scans nothing at an IPv6 address and still exits 0.
    return ["-6", host] if ":" in host else [host]


def _base_url(target: str) -> str:
    """The URL a path can be added to: without a query, where the path would end up instead."""
    return re.split(r"[?#]", _as_url(target), maxsplit=1)[0]


# --- Extra arguments that name another host ---------------------------------
#
# The scope check sees the target only. An extra argument such as
# {"host": "10.0.0.9"} or {"proxy": "http://elsewhere"} would point the tool at
# a host nobody approved. Those are dropped unless the active scope allows that
# host too. Abbreviations count: argparse accepts --targ for --target.

_HOST_KEY_PARTS = (
    "addr", "callback", "cidr", "domain", "endpoint", "gateway", "host", "input", "listen", "network",
    "proxy", "relay", "remote", "resolver", "scope", "server", "site", "subnet", "target", "upstream", "uri", "url",
)
_HOST_KEYS = frozenset({"file", "files", "il", "list", "lists", "d", "h", "i", "l", "r", "s", "t", "u"})


def _names_a_host(key: str) -> bool:
    k = key.lower()
    return (
        k in _HOST_KEYS
        or bool({"dc", "ip", "ips"} & set(re.split(r"[-_]", k)))
        or any(part in k or (len(k) > 1 and part.startswith(k)) for part in _HOST_KEY_PARTS)
    )


def _is_address(text: str) -> bool:
    if "://" in text:
        return True
    try:
        ipaddress.ip_network(_as_host(text), strict=False)
        return True
    except ValueError:
        return False


def _host_safe_args(tool: str, target: str, args: dict[str, Any] | None) -> dict[str, Any] | None:
    """`args` without the entries that could send `tool` to a host nobody approved."""
    if not args:
        return args
    from engine.scope import get_current_scope

    scope = get_current_scope()
    host = _as_host(target).lower()
    kept: dict[str, Any] = {}
    for key, value in args.items():
        text = str(value).strip()
        # A value that is itself an option ("--url=elsewhere") is an extra argument too.
        is_flag = isinstance(value, str) and text.startswith("-") and not text[1:].isdigit()
        # {"exclude-hosts": ...} only takes hosts away, and {"t": 10} is a count:
        # up to seven digits read as an address are in 0.0.0.0/8, where only 0 is a host.
        harmless = str(key).lower().startswith("exclude") or re.fullmatch(r"[1-9][0-9]{0,6}", text)
        elsewhere = not harmless and (_names_a_host(str(key)) or _is_address(text)) and _as_host(text).lower() != host
        if is_flag or (elsewhere and not (scope is not None and scope.check(text, tool)[0])):
            logger.warning(f"{tool}: dropped extra argument {key!r}, it could point the tool at another host")
            continue
        kept[key] = value
    return kept


# Bundled fallback wordlist ships with the package. Keeps gobuster/ffuf usable
# on systems that don't have /usr/share/wordlists (i.e., everything that isn't Kali).
_BUNDLED_WORDLIST = os.path.join(os.path.dirname(__file__), "wordlists", "common.txt")

_WORDLIST_CANDIDATES = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    _BUNDLED_WORDLIST,
)


def _find_wordlist() -> str:
    """Return the first wordlist that exists, falling back to the bundled one."""
    for path in _WORDLIST_CANDIDATES:
        if os.path.exists(path):
            return path
    return _BUNDLED_WORDLIST


# --- External-tool rate control -------------------------------------------
#
# engine.rate_limiter paces in-process asyncio HTTP. It cannot reach a
# subprocess, so a tool we spawn only respects the declared rate if we put the
# rate in that tool's own argv. Measured 2026-10-13: gobuster with no --delay
# and no thread cap sent 7,419 requests in 7 seconds (~1,060 rps) during an
# engagement whose declared ceiling was 10 rps.
#
# The vendored defaults are why these need a ceiling rather than a nudge:
# nuclei, katana and httpx default to 150 rps, ffuf to unlimited, gobuster to
# 10 concurrent threads with zero delay.
#
# Each translator takes an rps budget and returns argv to append. A wrapper
# that floods a target but has no translator is unpaceable: execute() skips it
# rather than spawning it unpaced.


def _active_ceiling() -> float:
    """The rps all tools and in-process HTTP share, 0 when unpaced.

    The engagement's published rate (a bug bounty program's own number) when
    there is one, else the intensity ladder's, capped by any per-host rate
    since a tool hits one host.
    """
    from engine.exec_context import active_scan_rps, current_scan_safety, live_rps
    from engine.rate_limiter import ScanProfile

    safety = current_scan_safety.get() or {}
    ceiling = active_scan_rps()
    if not ceiling and live_rps(None) is None:  # 0 set during the scan means unpaced from now on
        ceiling = ScanProfile.from_intensity(safety.get("intensity") or SecurityTool._cache_intensity).requests_per_second
    per_host = float(safety.get("per_host_rps") or 0.0)
    return min(ceiling, per_host) if ceiling > 0 and per_host > 0 else ceiling


def _active_rps() -> float | None:
    """One tool's share of the rps ceiling, or None when unpaced.

    `aggressive` declares requests_per_second=0.0, which means no pacing, so
    nothing is injected and tools keep their own defaults.

    The share is the declared rate divided by `max_concurrent_tools`, because a
    per-tool ceiling alone does not bound what the target sees. Measured
    2026-10-13: the burst that reached ~1,060 rps was the concurrent tool
    phase, dominated by nuclei running at its hardcoded `-rl 200` with `-c 50`,
    with nikto and gobuster alongside. Three tools each honouring a 10 rps
    ceiling still deliver 30 rps.

    A running tool reserves its burst allowance (`execute`), so in-process HTTP
    paces against what is left and the two add up to the declared rate instead
    of exceeding it. A tool there is no room for waits its turn (`_has_room`).
    """
    from engine.exec_context import current_scan_safety
    from engine.rate_limiter import ScanProfile

    ceiling = _active_ceiling()
    if ceiling <= 0:
        return None
    # A tool's own limiter is a fixed window, so one wall second can straddle two
    # windows and see twice its rate (measured: nuclei at -rl 2 sent 3). Each
    # tool therefore reserves two shares (`execute`), and one share stays with
    # in-process HTTP: 2n + 1.
    intensity = (current_scan_safety.get() or {}).get("intensity") or SecurityTool._cache_intensity
    tools = ScanProfile.from_intensity(intensity).max_concurrent_tools
    return ceiling / (2 * max(1, tools) + 1)


def _rate_gobuster(rps: float) -> list[str]:
    # --delay is per thread, so the ceiling is threads/delay. Pinning to one
    # thread makes the rate strictly serial: every concurrent thread fires its
    # first request at once, and 3 threads measured 3.46 rps against a 3.33
    # budget. Parallelism buys nothing once the rate is the binding constraint.
    return ["-t", "1", "--delay", f"{int(round(1000 / rps))}ms"]


def _rate_ffuf(rps: float) -> list[str]:
    # -rate is a true global ceiling, but `-rate 0` means UNLIMITED, so a
    # sub-1 budget has to go through -p (inter-request delay) instead.
    if rps >= 1:
        return ["-rate", str(int(rps)), "-t", str(max(1, min(40, int(rps))))]
    return ["-p", f"{1 / rps:.3f}", "-t", "1"]


_IDENTITY_CACHE: dict[tuple[str, str], bool] = {}


def _binary_identifies_as(path: str, marker: str) -> bool:
    key = (path, marker)
    if key not in _IDENTITY_CACHE:
        try:
            shown = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError):
            _IDENTITY_CACHE[key] = False
        else:
            _IDENTITY_CACHE[key] = marker in (shown.stdout + shown.stderr).lower()
    return _IDENTITY_CACHE[key]


def _rate_projectdiscovery(rps: float) -> list[str] | None:
    # katana / httpx: -rl is an int, so a sub-1 budget would floor to 1 and
    # overshoot, and -rlm hands out a minute's tokens at once (-rlm 42 can fire
    # 42 in one second). Neither has nuclei's -rld, so below 1 rps they cannot
    # hold their share and execute() skips them.
    if rps >= 1:
        return ["-rl", str(int(rps))]
    return None


def _rate_nuclei(rps: float) -> list[str] | None:
    # Below 1 rps nuclei cannot hold its share: -rlm is a minute's tokens at
    # once, and -rl 1 -rld 3s still sent 4 template requests inside 0.45s at
    # a 3 rps program, measured at arrival. execute() skips it there.
    if rps >= 1:
        return ["-rl", str(int(rps))]
    return None


def _rate_sqlmap(rps: float) -> list[str]:
    # --delay is per request and sqlmap is single-threaded by default; pinning
    # threads to 1 keeps delay and rate the same quantity.
    return ["--threads=1", f"--delay={1 / rps:.3f}"]


def held_share(rps: float) -> float:
    """How much of the shared rate a running tool holds.

    Two shares, for the burst a fixed-window limiter can release. Below 1 rps a
    tool still sends whole requests, at most one in any second, so it holds at
    least a whole request per second; two shares of 0.43 left room for the
    in-process limiter to fill every slot of that second (punch 57).
    """
    return max(2 * rps, 1.0)


def _has_room(rps: float) -> bool:
    """Whether one more tool fits under the ceiling, with a share left for in-process HTTP.

    The shares are sized for `max_concurrent_tools`, but a phase starts more:
    20 sqlmap at once, one per URL, add up to 28 rps at a declared 10.
    """
    from engine.http_client import shared_pacing_state

    held = float(shared_pacing_state().get("_reserved_rps") or 0.0)
    return held < 1e-6 or held + held_share(rps) <= _active_ceiling() - rps + 1e-6


def _rate_arjun(rps: float) -> list[str]:
    if rps >= 1:
        return ["-t", "1", "--rate-limit", str(int(rps))]
    return ["-t", "1", "-d", f"{1 / rps:.3f}"]


def _rate_dalfox(rps: float) -> list[str] | None:
    # --delay is the gap between two requests to one host, in milliseconds. The
    # default is 100 workers and no gap. Its headless check loads each page in a
    # browser, which neither flag holds back. Read from its source (2.9 and 2.12),
    # where the first three requests of a run do not wait: too many below 1 rps.
    if rps < 1:
        return None
    return ["--worker", "1", "--delay", str(math.ceil(1000 / rps)), "--skip-headless"]


def _rate_masscan(rps: float) -> list[str]:
    # Packets per second. The wrapper previously hardcoded 10000 at every
    # intensity, which is not a rate a bug bounty program would tolerate.
    return ["--rate", str(max(1, int(rps)))]


# --- External-tool researcher header ---------------------------------------
#
# engine.http_identity.bounty_headers() attributes in-process requests. Like the
# rate, it cannot reach a subprocess, so a tool only sends the program's
# researcher header if the header is in that tool's own argv. Each translator
# takes the header dict and returns argv to append; the syntax was read from
# each installed binary's own help and then checked on the wire.


def _header_dash_h(headers: dict[str, str]) -> list[str]:
    # nuclei, httpx, katana, ffuf, gobuster and sqlmap: a repeatable -H taking
    # one "Name: Value". sqlmap's --headers would also work, but it joins
    # several with a newline, where -H needs no escaping.
    argv: list[str] = []
    for name, value in headers.items():
        argv += ["-H", f"{name}: {value}"]
    return argv


def _header_arjun(headers: dict[str, str]) -> list[str]:
    # One --headers value, headers separated by a newline. Passing it replaces
    # arjun's built-in browser headers rather than adding to them.
    return ["--headers", "\n".join(f"{name}: {value}" for name, value in headers.items())]


def _sqlmap_args(target: str, args: dict[str, Any] | None) -> list[str]:
    from engine.exec_context import current_scan_safety

    # Risk 2 adds sqlmap's heavy time-based payloads, too much load to put on
    # a program's production hosts.
    risk = 1 if (current_scan_safety.get() or {}).get("program") else 2
    return ["sqlmap", "-u", target, "--batch", "--level=3", f"--risk={risk}"]


@dataclass
class SecurityTool:
    name: str
    category: str
    description: str
    command: str
    required_deps: list[str] = field(default_factory=list)
    build_args: Callable | None = None
    parse_output: Callable | None = None
    allowed_args: set[str] | None = None
    # Rate control. `floods_target` marks a wrapper whose request volume is not
    # inherently bounded; `rate_flags` turns an rps budget into that tool's own
    # flags. Flooding + no rate_flags means unpaceable, and execute() skips it
    # while a cap is in force rather than spawning it unpaced.
    floods_target: bool = False
    # Talks only to third parties (passive sources), never the target, so bug
    # bounty mode need not hold it to the program's rate.
    third_party_only: bool = False
    rate_flags: Callable | None = None
    # Researcher attribution. `header_flags` turns the bounty header dict into
    # that tool's own flags. `sends_no_http` marks a wrapper that sends the
    # target no HTTP at all (a raw port scanner), so there is nothing to put a
    # header on. Under a program a tool with neither is skipped by execute()
    # rather than spawned unattributed.
    header_flags: Callable | None = None
    sends_no_http: bool = False
    # Takes a bare host, never a URL. Its build_args reduce the target with
    # _as_host; execute() applies the scope check to that same host.
    host_only: bool = False
    # Its target is a file on this machine, never a URL, so there is no host to
    # check against the scope. execute() requires an existing local path instead.
    # semgrep and volatility3 download rules or symbols from their own vendor;
    # nothing reaches a scan target.
    local_files_only: bool = False
    # Text the binary's `-version` output must contain. Set where another
    # program ships a command of the same name: pip installs the `httpx` Python
    # client beside ptai, and in a venv its CLI comes first on PATH.
    identity_marker: str | None = None
    # Secondary categories the tool also belongs to. `category` is the canonical
    # bucket (used by everything that reads `.category`); `extra_categories`
    # extends `list_tools(category=...)` so a single tool can surface in
    # multiple agent surfaces (e.g. enum4linux is both `ad` and `network`).
    extra_categories: list[str] = field(default_factory=list)

    # Optional install metadata used by the smart-install flow
    # (engine.tool_installer.install_tool_by_name). When set, these override
    # the static TOOL_CATALOG entry for this tool name. Most wrappers leave
    # these as None and rely on TOOL_CATALOG; this is the escape hatch for
    # tools the catalog doesn't know about.
    #   install_method: "apt" | "go" | "pip" | "cargo" | "snap" | "manual"
    #   install_cmd: argv tuple, e.g. ("apt-get", "install", "-y", "wpscan")
    #   manual_url: when install_method == "manual", point the user here
    install_method: str | None = None
    install_cmd: tuple[str, ...] | None = None
    manual_url: str | None = None

    # Class-level cache + intensity injection. Set via configure_cache().
    _cache: ClassVar[Any] = None
    _cache_intensity: ClassVar[str] = "normal"
    _cache_disabled: ClassVar[bool] = False

    def is_installed(self) -> bool:
        """Whether the binary is on PATH.

        `PTAI_ASSUME_NO_TOOLS=1` forces False. The test suite sets it, for two
        reasons.

        Speed: pacing exists to protect someone else's production estate, and a
        localhost test fixture has nobody to protect. Running `nuclei -rl 3` or
        `arjun --rate-limit 3` against a server we own is pure dead time, and
        several e2e tests were each spending minutes on it.

        Reproducibility: without this, suite behaviour depends on which binaries
        happen to be on the developer's machine, so the same commit behaves
        differently on two laptops and benchmark numbers drift for reasons
        unrelated to the code.

        A test that genuinely needs a real binary unsets the variable or patches
        this method.
        """
        if os.environ.get("PTAI_ASSUME_NO_TOOLS") == "1":
            return False
        return self.resolve_binary() is not None

    def resolve_binary(self) -> str | None:
        """Path of the binary to run: the first one on PATH that is this tool.

        Also looks where go, cargo and pip install, as the installer does.
        """
        from engine.tool_installer import _EXTRA_BIN_DIRS, _which

        if self.identity_marker is None:
            return _which(self.command)
        for directory in [*os.get_exec_path(), *map(os.path.expanduser, _EXTRA_BIN_DIRS)]:
            candidate = shutil.which(self.command, path=directory)
            if candidate and _binary_identifies_as(candidate, self.identity_marker):
                return candidate
        return None

    def _rate_argv(self) -> list[str]:
        """Rate flags for the active intensity, empty when unpaced or unpaceable."""
        if self.rate_flags is None:
            return []
        rps = _active_rps()
        flags = None if rps is None else self.rate_flags(rps)
        # None means the tool cannot hold this rate; execute() skips it.
        return [] if flags is None else list(flags)

    def _header_argv(self) -> list[str]:
        """Researcher header flags, empty when no header is configured."""
        if self.header_flags is None:
            return []
        from engine.http_identity import bounty_headers

        headers = bounty_headers()
        return list(self.header_flags(headers)) if headers else []

    def _build_command(self, target: str, args: dict[str, Any] | None = None) -> list[str]:
        rate = self._rate_argv()
        header = self._header_argv()
        args = _host_safe_args(self.name, target, args)
        if self.build_args:
            # Trailing is safe for every wrapper that carries a translator; each
            # was checked against the installed binary's own --help.
            return self.build_args(target, args) + rate + header
        cmd_parts = [self.command]
        if args:
            for key, value in args.items():
                if key in BLOCKED_ARG_KEYS:
                    continue
                if self.allowed_args and key not in self.allowed_args:
                    continue
                if not re.match(r"^[a-zA-Z0-9_-]+$", key):
                    continue
                if isinstance(value, bool):
                    if value:
                        cmd_parts.append(f"--{key}")
                elif isinstance(value, (str, int)):
                    str_val = str(value)
                    if any(c in str_val for c in (";", "|", "&", "`", "$", "\n")):
                        continue
                    cmd_parts.extend([f"--{key}", str_val])
        cmd_parts.extend(rate)
        cmd_parts.extend(header)
        cmd_parts.append(self._launch_target(target))
        return cmd_parts

    def _launch_target(self, target: str) -> str:
        return _as_host(target) if self.host_only else target

    def _skipped(self, target: str, reason: str) -> dict[str, Any]:
        return {
            "tool": self.name,
            "target": target,
            "exit_code": 0,
            "stdout": "",
            "stderr": reason,
            "duration": 0.0,
            "findings": [],
            "cache_hit": False,
            "skipped": True,
            "skip_reason": reason,
        }

    def _halt_reason(self) -> str | None:
        """Why the scan must send its target nothing more, if it was halted."""
        if self.local_files_only or self.third_party_only:
            return None
        from engine import adaptive_pacing
        from engine.http_client import shared_pacing_state

        return adaptive_pacing.halted(shared_pacing_state())

    async def execute(self, target: str, args: dict[str, Any] | None = None, timeout: float = 600.0) -> dict[str, Any]:
        """Run the tool on `target` for at most `timeout` seconds, once the declared rate has room for it.

        A run that is cut short keeps, and parses, what was already printed and
        says so in `error`. Pass `timeout` here instead of wrapping this call in
        `asyncio.wait_for`, which throws that output away.
        """
        from engine.scope import get_current_scope

        scope = get_current_scope()
        if self.local_files_only:
            if not _is_local_path(target):
                return self._skipped(target, f"{self.name} reads local files only and {target!r} is not an existing local path; not started")
        elif scope is not None:
            allowed, why = scope.check(self._launch_target(target), self.name)
            if not allowed:
                return self._skipped(target, f"{why}; {self.name} was not started")

        cache = type(self)._cache
        intensity = type(self)._cache_intensity
        cache_disabled = type(self)._cache_disabled
        cache_key = None

        if cache is not None and not cache_disabled:
            from engine.cache import make_key
            cache_key = make_key(self.name, target, intensity, args)
            cached = await cache.get(cache_key)
            if cached is not None:
                cached["cache_hit"] = True
                # Even on a cache hit the engagement still "ran" this tool
                # (from the auditor's point of view). Persist a tool_results
                # row so the engagement audit reflects every tool that produced
                # findings, regardless of whether the data came from cache.
                await _persist_tool_result(cached, args)
                return cached

        rps = _active_rps()
        waiting = False
        while rps is not None and self.rate_flags is not None and self.rate_flags(rps) is not None and not _has_room(rps):
            if not waiting:
                logger.info(f"{self.name} waits until other tools leave room under the declared rate")
                waiting = True
            await asyncio.sleep(0.2)
            rps = _active_rps()  # the operator can change it meanwhile
        if halted := self._halt_reason():
            return self._skipped(target, f"the scan was halted: {halted}; {self.name} was not started")
        from engine.exec_context import current_scan_safety

        if (
            self.rate_flags is None
            and not self.third_party_only
            and (current_scan_safety.get() or {}).get("program")
        ):
            # Measured at arrival: wafw00f, with no rate flag and not marked as
            # flooding, added a 5-request burst on top of a full second; nmap and
            # ldapsearch send target traffic no HTTP limiter sees.
            reason = (
                f"{self.name} has no rate control, so bug bounty mode cannot hold it to "
                f"the program's rate; skipped"
            )
            return self._skipped(target, reason)
        if rps is not None and self.rate_flags is not None and self.rate_flags(rps) is None:
            reason = (
                f"{self.name} cannot be held to its {rps:.2f} rps share with the flags it "
                f"has; skipped rather than run over the declared rate"
            )
            return self._skipped(target, reason)
        if rps is not None and self.floods_target and self.rate_flags is None:
            # An asyncio limiter cannot pace a subprocess. Without a rate flag
            # of its own this tool would run at its vendored default, which for
            # a content-discovery tool is hundreds of requests per second.
            reason = (
                f"{self.name} has no verified rate-limit flag, so it cannot be "
                f"held to the declared {rps:g} rps; skipped rather than run unpaced"
            )
            return self._skipped(target, reason)
        if (
            self.header_flags is None
            and not self.sends_no_http
            and not self.third_party_only
            and (current_scan_safety.get() or {}).get("program")
        ):
            reason = (
                f"{self.name} has no researcher header flag, so bug bounty mode cannot "
                f"attribute its requests to you; skipped"
            )
            return self._skipped(target, reason)

        start = time.time()
        safe_args = _host_safe_args(self.name, target, args)
        cmd_parts = self._build_command(target, safe_args)
        if self.identity_marker is not None:
            cmd_parts[0] = self.resolve_binary() or cmd_parts[0]
        else:
            cmd_parts[0] = _startable(cmd_parts[0])

        result: dict[str, Any] = {
            "tool": self.name,
            "target": target,
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "duration": 0.0,
            "findings": [],
            "cache_hit": False,
        }
        if dropped := [key for key in args or {} if key not in (safe_args or {})]:
            # Or the caller takes the output for that of the run it asked for.
            result["dropped_args"] = dropped

        should_persist = True
        registered_pid: int | None = None
        proc: asyncio.subprocess.Process | None = None
        output: asyncio.Future[tuple[bytes, bytes]] | None = None
        held = held_share(rps) if (rps is not None and self.rate_flags is not None) else 0.0
        if held:
            from engine import http_client

            http_client.reserve_rate(held)
        try:
            _refuse_batch_injection(cmd_parts)
            if held:
                await http_client.claim_tool_start()
            proc = await asyncio.create_subprocess_exec(
                *cmd_parts,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                # Never let a child inherit our stdin. Under the MCP stdio
                # transport that descriptor is a live pipe carrying no data and
                # no EOF, and the ProjectDiscovery tools (httpx, naabu, dnsx)
                # read targets from stdin by default, so they block in read()
                # forever and stall the whole engagement at ~0% CPU.
                stdin=asyncio.subprocess.DEVNULL,
                # Its own process group (POSIX), so that killing the tool also
                # kills what it started.
                start_new_session=True,
            )
            # Register the live PID so `ptai ps` / list_processes can see it
            # and `ptai kill <pid>` can stop a runaway tool without aborting
            # the whole engagement.
            try:
                from engine.exec_context import current_engagement_id
                from engine.process_registry import ProcessRecord, get_default_registry

                eid = current_engagement_id.get()
                get_default_registry().register(
                    ProcessRecord(
                        pid=proc.pid,
                        tool=self.name,
                        target=target,
                        started_at=start,
                        engagement_id=eid,
                        cmd=self.command,
                    )
                )
                registered_pid = proc.pid
            except Exception as e:  # noqa: BLE001
                # Registry failures must never break tool execution.
                logger.debug(f"process registry register failed for {self.name}: {e}")
            # Not wait_for: that cancels communicate(), which discards all it has
            # read. An orphan left behind would also keep its pipes attached to
            # the loop, the root cause of ptai hanging for minutes after
            # "Engagement complete" was printed.
            output = asyncio.ensure_future(proc.communicate())
            deadline = time.monotonic() + timeout
            halted = None
            while not output.done() and not halted and (left := deadline - time.monotonic()) > 0:
                await asyncio.wait({output}, timeout=min(1.0, left))
                halted = self._halt_reason()
            if output.done():
                stdout, stderr = output.result()
                exit_code = proc.returncode
            else:
                stdout, stderr = await _stop(proc, output)
                exit_code = -1
                why = f"the scan was halted ({halted}), {self.name}" if halted else f"{self.name} timed out after {timeout:g}s and"
                result["error"] = f"{why} was stopped; its output is partial"
            _record_output(result, start, exit_code, stdout, stderr)

            if self.parse_output:
                try:
                    result["findings"] = self.parse_output(result)
                except Exception as e:
                    # Parser bug must not lose the audit row. Log and continue.
                    import logging
                    logging.getLogger("zidonghua-shentou.tools").warning(
                        f"parse_output failed for {self.name}: {e}"
                    )

            if cache is not None and not cache_disabled and cache_key and exit_code == 0:
                from engine.cache import ttl_for
                ttl = ttl_for(self.category)
                if ttl > 0:
                    try:
                        await cache.put(
                            cache_key,
                            result,
                            tool=self.name,
                            target=target,
                            intensity=intensity,
                            ttl=ttl,
                        )
                    except Exception as e:
                        # Cache write failure must not lose the audit row.
                        import logging
                        logging.getLogger("zidonghua-shentou.tools").warning(
                            f"cache.put failed for {self.name}: {e}"
                        )

            return result
        except FileNotFoundError:
            # Binary isn't installed. Skip the audit row: it would just be
            # noise about a missing tool, not a record of work done.
            should_persist = False
            return {"error": f"Tool '{self.command}' not found", "tool": self.name, "findings": []}
        except asyncio.CancelledError:
            result["error"] = f"{self.name} was cancelled; its output is partial"
            result["exit_code"] = -1
            if proc is not None and output is not None:
                stdout, stderr = await _stop(proc, output)
                _record_output(result, start, -1, stdout, stderr)
            raise
        except Exception as e:
            # Subprocess spawn or communicate failed for some other reason.
            # The engagement tried to run this tool, so persist the audit row
            # with the error captured.
            if proc is not None and output is not None and proc.returncode is None:
                await _stop(proc, output)
            result["error"] = str(e)
            result["exit_code"] = -2
            return result
        finally:
            if held:
                from engine.http_client import release_rate

                release_rate(held)
            # Unregister the PID once the subprocess has exited (or failed
            # to spawn). Safe to call with None or unknown PID.
            if registered_pid is not None:
                try:
                    from engine.process_registry import get_default_registry
                    get_default_registry().unregister(registered_pid)
                except Exception as e:  # noqa: BLE001
                    import logging
                    logging.getLogger("zidonghua-shentou.tools").debug(
                        f"process registry unregister failed for pid={registered_pid}: {e}"
                    )
            # Always persist the audit row when we attempted execution,
            # including timeouts, parser errors, and cache write failures.
            # Only the "binary missing" case skips this.
            if should_persist:
                await _persist_tool_result(result, args)


def _startable(command: str) -> str:
    """What to start `command` by: its bare name, or its path where that would fail.

    The name alone starts nothing that sits in an install folder missing from
    PATH, and Windows starts only .exe files by name, not .bat or .cmd.
    """
    from engine.tool_installer import _which

    path = _which(command)
    if path and (shutil.which(command) is None or _is_batch(path)):
        return path
    return command


def _is_batch(path: str) -> bool:
    return sys.platform == "win32" and path.lower().endswith((".bat", ".cmd"))


def _refuse_batch_injection(argv: list[str]) -> None:
    # A batch file is run by cmd.exe, which reads these as syntax however the
    # argument is quoted, so a target could run a command of its own.
    if _is_batch(argv[0]) and any(re.search(r'[&|<>^%!"\r\n]', arg) for arg in argv[1:]):
        raise ValueError(f"{os.path.basename(argv[0])} is a batch file and an argument has characters cmd.exe would act on; not started")


async def _stop(proc: asyncio.subprocess.Process, output: asyncio.Future[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
    """Kill the tool and everything it started; return what it had printed."""
    from engine.process_registry import kill_tree

    # Windows can hand an exited PID to another program. On POSIX the group
    # keeps the number, and may outlive the process we started.
    if proc.returncode is None or sys.platform != "win32":
        kill_tree(proc.pid)
    try:
        # Bounded, so a stuck kill does not replace one hang with another.
        await asyncio.wait({output}, timeout=5.0)
        if output.done() and not output.cancelled() and output.exception() is None:
            return output.result()
        return b"", b""
    finally:
        output.cancel()


def _record_output(result: dict[str, Any], start: float, exit_code: int | None, stdout: bytes, stderr: bytes) -> None:
    result.update({
        "exit_code": exit_code,
        "stdout": stdout.decode(errors="replace") if stdout else "",
        "stderr": stderr.decode(errors="replace") if stderr else "",
        "duration": round(time.time() - start, 2),
    })


def configure_cache(cache: Any | None, intensity: str = "normal", disabled: bool = False) -> None:
    """Wire a ToolResultCache (or None) into all SecurityTool instances."""
    SecurityTool._cache = cache
    SecurityTool._cache_intensity = intensity
    SecurityTool._cache_disabled = disabled


_SECRET_KEY = re.compile(r"pass|pwd|token|secret|cookie|session|auth|cred|api[-_]?key|hash|header|^h$", re.IGNORECASE)


def _without_secrets(args: dict[str, Any] | None) -> dict[str, Any]:
    return {k: "[REDACTED]" if _SECRET_KEY.search(str(k)) else v for k, v in (args or {}).items()}


async def _persist_tool_result(result: dict[str, Any], args: dict[str, Any] | None) -> None:
    """Write tool execution to findings_db.tool_results if an engagement context is active.

    No-op when exec_context hasn't been set (bare tool calls, unit tests, etc.).
    Swallows DB errors so a persistence hiccup can never break tool execution.
    """
    try:
        from engine.exec_context import get_exec_context
    except Exception:
        return
    engagement_id, db = get_exec_context()
    if not engagement_id or db is None:
        return
    try:
        output = (result.get("stdout", "") or "") + (result.get("stderr", "") or "")
        await db.add_tool_result({
            "engagement_id": engagement_id,
            "tool_name": result.get("tool", ""),
            "target": result.get("target", ""),
            "args": _without_secrets(args),
            "output": output,
            "exit_code": result.get("exit_code", 0),
            "duration": result.get("duration", 0.0),
        })
    except Exception as e:
        import logging
        logging.getLogger("zidonghua-shentou.tools").warning(f"tool_result persistence failed: {e}")


# ─── Output Parsers ──────────────────────────────────────────────────────


def parse_nmap(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        port_match = re.match(r"(\d+)/tcp\s+(open|filtered|closed)\s+(\S+)(?:\s+(.*))?", line.strip())
        if port_match:
            port, state, service, version = port_match.groups()
            if state == "open":
                severity = "info"
                # -sV prints ssl/http for a service inside TLS and "ms-sql-s?" for a guess.
                kind = service.removeprefix("ssl/").removesuffix("?")
                if kind in ("ssh", "ftp", "telnet", "rsh", "rlogin") or kind in (
                    "smb",
                    "microsoft-ds",
                    "netbios-ssn",
                ):
                    severity = "medium"
                elif kind in (
                    "mysql", "postgres", "postgresql", "mssql", "ms-sql-s", "oracle", "oracle-tns", "redis", "mongodb", "mongod",
                ):
                    severity = "high"
                elif kind in ("http", "https", "http-alt"):
                    severity = "low"
                findings.append(
                    {
                        "title": f"Open port {port}/tcp — {service}",
                        "description": f"Port {port}/tcp is open running {service}"
                        + (f" ({version})" if version else ""),
                        "severity": severity,
                        "category": "network",
                        "tool_source": "nmap",
                        "target": target,
                        "evidence": line.strip(),
                        "raw_output": line.strip(),
                    }
                )
    for title, state, block in _nse_vulnerabilities(stdout):
        findings.append(
            {
                "title": f"Nmap NSE vulnerability: {title} ({state})",
                "description": block,
                "severity": "medium" if state.startswith("LIKELY") else "high",
                "category": "vulnerability",
                "tool_source": "nmap",
                "target": target,
                "evidence": block,
            }
        )
    return findings


_NSE_STATE = re.compile(r"\|[_ ]\s+State: ((?:LIKELY )?VULNERABLE(?: \([^)]+\))?)\s*$")


def _nse_vulnerabilities(stdout: str) -> list[tuple[str, str, str]]:
    """(title, state, text) of each hit in the report format of Nmap's vulns library:

        |   VULNERABLE:
        |   Remote Code Execution vulnerability in ... (ms17-010)
        |     State: VULNERABLE
        |     IDs:  CVE:CVE-2017-0143

    One script can report several, so each runs up to the title of the next.
    """
    lines = stdout.splitlines()
    hits = [i for i, line in enumerate(lines) if i and _NSE_STATE.match(line)]
    found = []
    for n, i in enumerate(hits):
        end = hits[n + 1] - 1 if n + 1 < len(hits) else len(lines)
        block = [lines[i - 1]]
        for line in lines[i:end]:
            if not line.startswith("|"):
                break
            block.append(line)
            if line.startswith("|_"):
                break
        text = [line[2:].strip() for line in block]
        state = _NSE_STATE.match(lines[i])
        found.append((text[0], state.group(1) if state else "", "\n".join(text).strip()))
    return found


# Nuclei info-level templates that are pure tech-fingerprint noise — already
# covered by the dedicated tech_fingerprint phase (whatweb/httpx). Dropping
# them keeps the findings table focused on actionable signal.
_NUCLEI_NOISE_TEMPLATES = (
    "tech-detect",
    "fingerprint",
    "favicon-detect",
    "wappalyzer",
    "robots-txt",
    "options-method",
    "http-trace",
    "server-header",
    "powered-by",
    "x-powered-by",
)

# Nuclei info templates that are real security observations — bump from
# "info" to "low" so they actually surface in user reports (default reports
# filter info-level out).
_NUCLEI_BUMP_TO_LOW = (
    "missing-csp",
    "missing-hsts",
    "missing-x-frame-options",
    "missing-x-content-type",
    "missing-referrer-policy",
    "missing-permissions-policy",
    "cookies-without-secure",
    "cookies-without-httponly",
    "cookies-without-samesite",
    "directory-listing",
    "exposed-",
    "open-redirect",
)


def _calibrate_nuclei_severity(line: str, raw_severity: str) -> str | None:
    """Return the calibrated severity, or None to drop the finding entirely.

    Nuclei templates ship with their own severity but the info tier is
    swamped with tech-detect noise. This filter drops fingerprint-style
    noise (already covered elsewhere in the pipeline) and bumps real
    security misconfigs from info to low.
    """
    lower = line.lower()
    if raw_severity == "info":
        if any(noise in lower for noise in _NUCLEI_NOISE_TEMPLATES):
            return None
        if any(bump in lower for bump in _NUCLEI_BUMP_TO_LOW):
            return "low"
    return raw_severity


def parse_nuclei(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    severity_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
    for line in stdout.splitlines():
        if "[" in line and "]" in line and any(s in line for s in ["critical", "high", "medium", "low", "info"]):
            sev_match = re.search(r"\[(critical|high|medium|low|info)\]", line)
            if sev_match:
                raw_severity = sev_match.group(1)
                calibrated = _calibrate_nuclei_severity(line, raw_severity)
                if calibrated is None:
                    continue
                findings.append(
                    {
                        "title": f"Nuclei: {line.strip()}",
                        "description": line.strip(),
                        "severity": severity_map.get(calibrated, "info"),
                        "category": "vulnerability",
                        "tool_source": "nuclei",
                        "target": target,
                        "evidence": line.strip(),
                    }
                )
    return findings


def parse_sqlmap(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    # The result block, which a rerun prints as "resumed". Its Type lines say which
    # technique worked; the log above it names every technique that was tried.
    block = re.search(
        r"sqlmap (?:identified|resumed) the following injection point.*?^---\s*$(.+?)^---\s*$", stdout, re.DOTALL | re.MULTILINE
    )
    if block or "is vulnerable" in stdout.lower() or "injection found" in stdout.lower():
        kind = " ".join(re.findall(r"^\s*Type: (.+)$", block.group(1), re.MULTILINE)).lower() if block else stdout.lower()
        inj_type = "SQL injection"
        if "union" in kind:
            inj_type = "UNION-based SQL injection"
        elif "boolean" in kind:
            inj_type = "Boolean-based blind SQL injection"
        elif "time" in kind:
            inj_type = "Time-based blind SQL injection"
        elif "error" in kind:
            inj_type = "Error-based SQL injection"
        findings.append(
            {
                "title": f"SQL injection detected — {inj_type}",
                "description": f"sqlmap confirmed {inj_type} on {target}",
                "severity": "critical",
                "category": "injection",
                "tool_source": "sqlmap",
                "target": target,
                "evidence": (block.group(1).strip() if block else stdout)[:2000],
            }
        )
    return findings


_ZAP_RISK_TO_SEVERITY = {
    "Informational": "info",
    "Low": "low",
    "Medium": "medium",
    "High": "high",
}


def parse_zap(result: dict) -> list[dict]:
    """Normalise ZAP `core/alerts` JSON to ptai's Finding dict shape.

    `result` is the dict returned by the ZAP API call `core.alerts(baseurl=...)`,
    which is a JSON list of alert objects. Pass it as `{"alerts": [...], "target": "..."}`
    or as a raw list (handled below).
    """
    findings: list[dict] = []
    alerts = result.get("alerts") if isinstance(result, dict) else result
    if alerts is None:
        return findings
    target = result.get("target", "") if isinstance(result, dict) else ""
    for a in alerts:
        risk = a.get("risk", "Informational")
        sev = _ZAP_RISK_TO_SEVERITY.get(risk, "info")
        if a.get("confidence") == "False Positive":
            continue
        cwe = a.get("cweid", "")
        try:
            cwe_int = int(cwe) if cwe and cwe != "-1" else None
        except (TypeError, ValueError):
            cwe_int = None
        findings.append(
            {
                "title": a.get("name", "ZAP finding"),
                "description": a.get("description", ""),
                "severity": sev,
                "category": "vulnerability",
                "tool_source": "zap",
                "target": a.get("url", target),
                "evidence": a.get("evidence", "") or a.get("param", ""),
                "cwe_id": cwe_int,
                "remediation": a.get("solution", ""),
                "raw_output": json.dumps(
                    {k: a.get(k) for k in ("pluginId", "alertRef", "method", "param", "messageId")}
                ),
            }
        )
    return findings


def parse_gobuster(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        if "Status: " in line or "(Status: " in line:
            status_match = re.search(r"Status:\s*(\d+)", line)
            if status_match:
                status_code = int(status_match.group(1))
                path = line.split()[0] if line.split() else "/"
                severity = "info"
                if status_code == 200:
                    severity = "low"
                elif status_code in (301, 302):
                    severity = "info"
                elif status_code == 403:
                    severity = "medium"
                elif status_code == 500:
                    severity = "high"
                findings.append(
                    {
                        "title": f"Discovered path: {path} (HTTP {status_code})",
                        "description": f"Gobuster found {path} returning HTTP {status_code}",
                        "severity": severity,
                        "category": "discovery",
                        "tool_source": "gobuster",
                        "target": target,
                        "evidence": line.strip(),
                    }
                )
    return findings


# Nikto observations that look like security misconfigs — bumped to "low"
# so they surface in user-facing reports rather than getting dropped as
# info noise. Each pattern is matched case-insensitively against the line.
_NIKTO_BUMP_TO_LOW = (
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "strict-transport-security",
    "content-security-policy",
    "referrer-policy",
    "httponly",
    "secure flag",
    "samesite",
    "directory indexing",
    "directory listing",
)

# Nikto observations that duplicate other phases or are trivia. Drop them
# rather than spamming the findings table with low-signal info entries.
_NIKTO_NOISE = (
    "robots.txt",
    "favicon",
    "the anti-clickjacking",  # explained elsewhere via header check
    "retrieved x-powered-by",
    "server may leak inodes",
    "uncommon header",
    # Scan metadata / summary lines — not findings. Nikto prefixes these with
    # "+ " just like real results, so they slipped through and showed up as
    # bogus 'candidate' findings (and as the benchmark's false positives).
    "target ip:",
    "target hostname:",
    "target port:",
    "start time:",
    "end time:",
    "allowed http methods:",
    "server banner has changed",
    "host(s) tested",
    "nikto v",
    "items checked:",
    "no cgi directories found",
    "no banner retrieved",
)


def parse_nikto(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        if line.strip().startswith("+ ") and not line.startswith("+ "):
            continue
        if "+ " in line:
            content = line.split("+ ", 1)[-1].strip() if "+ " in line else ""
            if not content:
                continue
            lower = content.lower()
            if any(noise in lower for noise in _NIKTO_NOISE):
                continue
            # "xss" is in the header's own name, and a missing header is no XSS.
            is_high_signal = "x-xss-protection" not in lower and any(
                kw in lower
                for kw in ["vuln", "exploit", "backdoor", "injection", "xss", "sqli", "overflow", "disclosure"]
            )
            is_misconfig = any(pat in lower for pat in _NIKTO_BUMP_TO_LOW)
            if is_high_signal:
                severity = "high"
                category = "vulnerability"
            elif is_misconfig:
                severity = "low"
                category = "misconfiguration"
            else:
                severity = "info"
                category = "discovery"
            findings.append(
                {
                    "title": f"Nikto: {content[:120]}",
                    "description": content,
                    "severity": severity,
                    "category": category,
                    "tool_source": "nikto",
                    "target": target,
                    "evidence": line.strip(),
                }
            )
    return findings


def parse_wafw00f(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    waf_match = re.search(r"Detected WAF:\s*(\S+)", stdout)
    if waf_match:
        waf_name = waf_match.group(1)
        findings.append(
            {
                "title": f"WAF detected: {waf_name}",
                "description": f"A Web Application Firewall ({waf_name}) was detected on {target}",
                "severity": "info",
                "category": "discovery",
                "tool_source": "wafw00f",
                "target": target,
                "evidence": stdout.strip(),
            }
        )
    return findings


def parse_graphw00f(result: dict) -> list[dict]:
    """Fingerprint findings from graphw00f's stdout.

    Two separate signals. The engine fingerprint is intel, so it lands at info.
    An exposed introspection schema is a real disclosure and lands at medium:
    it hands an attacker the full type graph, including mutations and fields
    the UI never calls.
    """
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")

    engine = re.search(r"Discovered GraphQL Engine:\s*\(?([^)\n]+)\)?", stdout)
    if engine:
        name = engine.group(1).strip()
        findings.append(
            {
                "title": f"GraphQL engine fingerprinted: {name}",
                "description": (
                    f"The GraphQL endpoint on {target} was fingerprinted as {name}. "
                    f"Engine identity narrows which parser abuses, batching attacks, "
                    f"and known CVEs apply."
                ),
                "severity": "info",
                "category": "discovery",
                "tool_source": "graphw00f",
                "target": target,
                "evidence": stdout.strip()[:2000],
            }
        )

    if re.search(r"introspection\s+(is\s+)?enabled", stdout, re.IGNORECASE):
        findings.append(
            {
                "title": "GraphQL introspection enabled",
                "description": (
                    f"The GraphQL endpoint on {target} answers introspection queries, "
                    f"exposing the full schema including mutations and fields no client "
                    f"calls. Disable introspection in production."
                ),
                "severity": "medium",
                "category": "information_disclosure",
                "tool_source": "graphw00f",
                "target": target,
                "evidence": stdout.strip()[:2000],
            }
        )

    return findings


def parse_subfinder(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        subdomain = line.strip()
        if subdomain and "." in subdomain and subdomain != _as_host(target):
            findings.append(
                {
                    "title": f"Subdomain discovered: {subdomain}",
                    "description": f"Passive enumeration found subdomain {subdomain}",
                    "severity": "info",
                    "category": "recon",
                    "tool_source": "subfinder",
                    "target": subdomain,
                    "evidence": subdomain,
                }
            )
    return findings


def parse_amass(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    result.get("target", "")
    for line in stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            subdomain = parts[0]
            source = parts[-1] if len(parts) > 1 else "unknown"
            if "." in subdomain:
                findings.append(
                    {
                        "title": f"Subdomain discovered: {subdomain}",
                        "description": f"Amass found {subdomain} via {source}",
                        "severity": "info",
                        "category": "recon",
                        "tool_source": "amass",
                        "target": subdomain,
                        "evidence": line.strip(),
                    }
                )
    return findings


def parse_whatweb(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    tech_match = re.findall(r"\[(\d+[A-Z]*)\]\s+(\S+)\s+\[(.*?)\]", stdout)
    for _code, url, techs in tech_match:
        for tech in techs.split(","):
            tech = tech.strip()
            if tech:
                findings.append(
                    {
                        "title": f"Technology detected: {tech}",
                        "description": f"WhatWeb identified {tech} on {url}",
                        "severity": "info",
                        "category": "discovery",
                        "tool_source": "whatweb",
                        "target": target,
                        "evidence": tech,
                    }
                )
    return findings


def parse_hydra(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    if "host:" in stdout and "login:" in stdout and "password:" in stdout:
        for line in stdout.splitlines():
            if "login:" in line and "password:" in line:
                login_match = re.search(r"login:\s*(\S+)", line)
                pass_match = re.search(r"password:\s*(\S+)", line)
                if login_match and pass_match:
                    findings.append(
                        {
                            "title": f"Valid credentials found: {login_match.group(1)}:{pass_match.group(1)}",
                            "description": f"Hydra found valid credentials for {target}",
                            "severity": "critical",
                            "category": "authentication",
                            "tool_source": "hydra",
                            "target": target,
                            "evidence": line.strip(),
                        }
                    )
    return findings


# TruffleHog detector names mapped to the providers the leaked_credential
# oracle knows how to re-prove. A detector with no entry still produces a
# finding; it just stays a candidate because nothing can verify it.
_TRUFFLEHOG_PROVIDERS: dict[str, str] = {
    "github": "github",
    "gitlab": "gitlab",
    "openai": "openai",
    "stripe": "stripe",
    "aws": "aws",
    "azure": "azure",
    "gcp": "gcp",
    "google": "gcp",
    "googleoauth2": "gcp",
}


def _trufflehog_aws_access_key_id(row: dict) -> str:
    extra = row.get("ExtraData") or {}
    if not isinstance(extra, dict):
        extra = {}
    for key in ("id", "access_key_id", "AccessKeyID", "aws_access_key_id"):
        value = str(extra.get(key) or "")
        if value.startswith("AKIA"):
            return value
    for value in extra.values():
        if isinstance(value, str) and value.startswith("AKIA"):
            return value
    return ""


def parse_trufflehog(result: dict) -> list[dict]:
    """Parse TruffleHog's JSON lines into findings, attaching a verify recipe.

    This used to scan stdout for the substrings "Detector Type:" and "Secret:"
    and emit one finding per matching LINE, which meant the actual credential
    was never captured: the finding recorded that a secret existed and threw
    away the thing itself. Nothing downstream could re-prove it.

    With ``--json`` each result is one object carrying DetectorName and Raw, so
    a recognised provider now gets a ``verification_recipe`` and the
    leaked_credential oracle can log in with the secret to prove it is live.

    TruffleHog reports its own ``Verified`` boolean. It is recorded as evidence
    and deliberately NOT trusted as a verdict: third-party scanner output is
    held back until one of our oracles re-proves it, same as nuclei and nikto.
    """
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")

    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            continue

        secret = (row.get("Raw") or "").strip()
        detector = (row.get("DetectorName") or "").strip()
        if not secret:
            continue

        claims_verified = bool(row.get("Verified"))
        finding = {
            "title": f"Secret/credential exposed in repository ({detector or 'unknown detector'})",
            "description": (
                f"TruffleHog found a {detector or 'credential'} secret in {target}. "
                f"TruffleHog's own verification says "
                f"{'live' if claims_verified else 'unconfirmed'}; ptai does not "
                f"treat that as proof and re-tests it independently."
            ),
            "severity": "critical",
            "category": "secret",
            "tool_source": "trufflehog",
            "target": target,
            "evidence": (
                f"detector={detector} verified_by_trufflehog={claims_verified} "
                f"redacted={row.get('Redacted') or secret[:8] + '...'}"
            ),
        }

        provider = _TRUFFLEHOG_PROVIDERS.get(detector.lower())
        if provider == "aws":
            access_key_id = _trufflehog_aws_access_key_id(row)
            if access_key_id:
                finding["verification_recipe"] = {
                    "oracle": "leaked_credential",
                    "provider": "aws",
                    "secret": secret,
                    "access_key_id": access_key_id,
                }
        elif provider:
            finding["verification_recipe"] = {
                "oracle": "leaked_credential",
                "provider": provider,
                "secret": secret,
            }
        findings.append(finding)

    return findings


def parse_gitleaks(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        if "rule:" in line.lower() or "secret:" in line.lower() or "author:" in line.lower():
            findings.append(
                {
                    "title": "Git secret detected",
                    "description": f"Gitleaks found a secret in {target}",
                    "severity": "critical",
                    "category": "secret",
                    "tool_source": "gitleaks",
                    "target": target,
                    "evidence": line.strip()[:500],
                }
            )
    return findings


_SENTINEL_RE = re.compile(r"PTAI_[A-Z0-9_]*SENTINEL[A-Z0-9_]*")
_AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_ASSIGNED_SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|secret|token|hash|ntlm|aws_secret_access_key|secret_access_key)\s*[:=]\s*)(\S+)"
)
_SECRET_KEY_CELL = re.compile(r"(?i)(password|secret|token|credential|access.?key)")


def _redact_secrets(text: str) -> str:
    """Strip secret-shaped values from evidence so parsers cannot leak them.

    Wrapper stdout can carry env-var tables, hashes, and passwords. Findings
    stay candidates; the value itself is not proof and must not land in logs.
    """
    if not text:
        return text
    out = _SENTINEL_RE.sub("[REDACTED]", text)
    out = _AWS_KEY_RE.sub("AKIA[REDACTED]", out)
    out = _ASSIGNED_SECRET_RE.sub(r"\1[REDACTED]", out)
    lines = []
    for line in out.splitlines():
        if "│" in line and _SECRET_KEY_CELL.search(line):
            cells = line.split("│")
            for i in range(len(cells) - 1, -1, -1):
                if cells[i].strip():
                    cells[i] = re.sub(r"\S+", "[REDACTED]", cells[i], count=1)
                    break
            line = "│".join(cells)
        lines.append(line)
    return "\n".join(lines)


def _candidate(
    *,
    title: str,
    description: str,
    severity: str,
    category: str,
    tool_source: str,
    target: str,
    evidence: str,
) -> dict:
    return {
        "title": title,
        "description": description,
        "severity": severity,
        "category": category,
        "tool_source": tool_source,
        "target": target,
        "evidence": _redact_secrets(evidence)[:8000],
    }


_CLOUDFX_COUNTS = (
    (re.compile(r"\[secrets](?:\[[^\]]+\])?\s+(\d+)\s+secrets found", re.I), "CloudFox: {n} secrets found", "high", "secret"),
    (re.compile(r"\[env-vars](?:\[[^\]]+\])?\s+(\d+)\s+environment variables found", re.I), "CloudFox: {n} environment variables found", "medium", "secret"),
    (re.compile(r"\[access-keys](?:\[[^\]]+\])?\s+(\d+)\s+access keys found", re.I), "CloudFox: {n} access keys found", "medium", "secret"),
    (
        re.compile(r"(\d+)\s+principals who are admin or have a path to admin", re.I),
        "CloudFox: {n} principals with admin or a path to admin",
        "high",
        "iam",
    ),
)


def parse_cloudfox(result: dict) -> list[dict]:
    """Candidate findings from CloudFox stdout. Never a recipe, never VERIFIED.

    ``all-checks`` prints module summaries to stdout and writes tables to disk.
    Individual modules (``permissions -v2``, ``env-vars``) also print tables.
    Only high-signal lines become findings: secret/env-var/access-key counts,
    pmapper admin paths, and ``AdministratorAccess`` policy bindings.
    """
    findings: list[dict] = []
    stdout = result.get("stdout", "") or ""
    target = result.get("target", "")
    if not stdout.strip():
        return findings

    seen_titles: set[str] = set()
    for cre, title_tmpl, severity, category in _CLOUDFX_COUNTS:
        match = cre.search(stdout)
        if not match:
            continue
        n = int(match.group(1))
        if n <= 0:
            continue
        title = title_tmpl.format(n=n)
        if title in seen_titles:
            continue
        seen_titles.add(title)
        findings.append(
            _candidate(
                title=title,
                description=(
                    f"{title} on {target or 'aws'}. Candidate only; ptai does not treat CloudFox output as proof."
                ),
                severity=severity,
                category=category,
                tool_source="cloudfox",
                target=target,
                evidence=_redact_secrets(stdout)[:2000],
            )
        )

    admin_names: list[str] = []
    seen_admin: set[str] = set()
    for line in stdout.splitlines():
        if "AdministratorAccess" not in line or "│" not in line:
            continue
        if "Policy Name" in line:
            continue
        cells = [c.strip() for c in line.split("│") if c.strip()]
        policy = next((c for c in cells if c == "AdministratorAccess"), None)
        if policy is None:
            continue
        # CloudFox permissions table: Service, Principal Type, Name, Policy Type, Policy Name
        name = cells[2] if len(cells) >= 5 else ""
        if not name or name in seen_admin or name in {"Name", "Policy Name"}:
            continue
        seen_admin.add(name)
        admin_names.append(name)

    for name in admin_names:
        title = f"CloudFox: AdministratorAccess on {name}"
        findings.append(
            _candidate(
                title=title,
                description=(
                    f"CloudFox reported the managed policy AdministratorAccess on {name} "
                    f"in {target or 'aws'}. Candidate only; live STS proof is a later phase."
                ),
                severity="high",
                category="iam",
                tool_source="cloudfox",
                target=target,
                evidence=name,
            )
        )

    return findings


_ESC_LINE = re.compile(r"^\s*(ESC\d{1,2})\s+:\s+(.+?)\s*$")
_CERTIPY_NAME = re.compile(r"^\s*(CA Name|Template Name)\s+:\s+(.+?)\s*$")
_CERTIPY_HIGH = frozenset({"ESC1", "ESC4", "ESC6", "ESC7", "ESC8", "ESC9", "ESC11"})


def _certipy_finding(esc: str, name: str, detail: str, target: str, stdout: str) -> dict:
    label = name or "unknown object"
    return _candidate(
        title=f"Certipy: {esc} on {label}",
        description=(
            f"Certipy reported {esc} on {label} ({target}). {detail} "
            "Candidate only; ptai does not treat scanner output as a verdict."
        ),
        severity="high" if esc in _CERTIPY_HIGH else "medium",
        category="adcs",
        tool_source="certipy",
        target=target,
        evidence=_redact_secrets(f"{esc} {label}: {detail}\n{stdout}")[:2000],
    )


def _parse_certipy_json(data: dict, target: str, stdout: str) -> list[dict]:
    findings: list[dict] = []
    sections = (
        ("Certificate Authorities", "CA Name"),
        ("Certificate Templates", "Template Name"),
    )
    for section, name_key in sections:
        block = data.get(section) or {}
        items = block.values() if isinstance(block, dict) else block
        if not isinstance(items, (list, tuple)) and not hasattr(items, "__iter__"):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(
                item.get(name_key) or item.get("CA Name") or item.get("Template Name") or ""
            ).strip()
            vulns = item.get("Vulnerabilities") or {}
            if not isinstance(vulns, dict):
                continue
            for esc, detail in vulns.items():
                esc_id = str(esc).strip().upper()
                if not re.fullmatch(r"ESC\d{1,2}", esc_id):
                    continue
                findings.append(_certipy_finding(esc_id, name, str(detail).strip(), target, stdout))
    return findings


def parse_certipy(result: dict) -> list[dict]:
    """Candidate AD CS findings from ``certipy find`` stdout. Never VERIFIED.

    Accepts the text report (``-stdout``) and the JSON object (``-json -stdout``).
    Only ``ESC1``–``ESC16`` vulnerability rows become findings. Templates without
    a ``[!] Vulnerabilities`` block are ignored.
    """
    stdout = result.get("stdout", "") or ""
    target = result.get("target", "")
    if not stdout.strip():
        return []

    brace = stdout.find("{")
    if brace != -1:
        try:
            data = json.loads(stdout[brace:])
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict) and ("Certificate Templates" in data or "Certificate Authorities" in data):
            return _parse_certipy_json(data, target, stdout)

    findings: list[dict] = []
    current_name = ""
    in_vulns = False
    for line in stdout.splitlines():
        named = _CERTIPY_NAME.match(line)
        if named:
            current_name = named.group(2).strip()
            in_vulns = False
            continue
        if "[!] Vulnerabilities" in line:
            in_vulns = True
            continue
        if not in_vulns:
            continue
        esc = _ESC_LINE.match(line)
        if esc:
            findings.append(
                _certipy_finding(esc.group(1), current_name, esc.group(2).strip(), target, stdout)
            )
            continue
        if line.strip() and not line.startswith((" ", "\t")):
            in_vulns = False

    return findings


def parse_checksec(result: dict) -> list[dict]:
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    if "No RELRO" in stdout:
        findings.append(
            {
                "title": "No RELRO protection",
                "description": "Binary compiled without RELRO",
                "severity": "medium",
                "category": "binary",
                "tool_source": "checksec",
                "target": target,
                "evidence": stdout[:500],
            }
        )
    if "No canary found" in stdout:
        findings.append(
            {
                "title": "No stack canary",
                "description": "Binary compiled without stack canaries",
                "severity": "medium",
                "category": "binary",
                "tool_source": "checksec",
                "target": target,
                "evidence": stdout[:500],
            }
        )
    if "NX disabled" in stdout:
        findings.append(
            {
                "title": "NX bit disabled",
                "description": "Binary compiled without NX (DEP)",
                "severity": "high",
                "category": "binary",
                "tool_source": "checksec",
                "target": target,
                "evidence": stdout[:500],
            }
        )
    if "PIE disabled" in stdout:
        findings.append(
            {
                "title": "No PIE",
                "description": "Binary compiled without Position Independent Executable",
                "severity": "medium",
                "category": "binary",
                "tool_source": "checksec",
                "target": target,
                "evidence": stdout[:500],
            }
        )
    return findings


_FFUF_HIGH_SIGNAL_PATHS = frozenset({
    ".git", ".env", ".htaccess", ".htpasswd", ".svn",
    "admin", "administrator", "backup", "backup.zip", "backups",
    "config", "config.json", "config.php", "config.yml", "config.yaml",
    "phpinfo", "phpinfo.php", "phpmyadmin",
    "api", "api/v1", "api/v2", "graphql",
    "swagger", "swagger-ui", "swagger.json",
    "secrets", "secret", "passwords", "password",
    "private", "internal", "intranet",
    "console", "debug", "metrics", "server-status",
    ".well-known",
})


def parse_ffuf(result: dict) -> list[dict]:
    """ffuf in silent mode emits one matched path per line. Each line is a
    discovered endpoint (status already filtered server-side via -mc).
    Promotes high-signal paths (admin, .git, .env, backup, config, api) to
    medium severity so they surface in chains; everything else stays info."""
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    for line in stdout.splitlines():
        path = line.strip()
        if not path or path.startswith("#"):
            continue
        # ffuf -s prints just the matched word/path. Skip status banners or
        # non-path artefacts.
        if any(c in path for c in (" ", "\t")):
            continue
        is_high_signal = path.lower() in _FFUF_HIGH_SIGNAL_PATHS or any(
            path.lower().startswith(p) for p in (".git", ".env", "backup", "admin", "config")
        )
        severity = "medium" if is_high_signal else "info"
        category = "exposure" if is_high_signal else "discovery"
        findings.append({
            "title": f"Discovered path: /{path}",
            "description": f"ffuf surfaced /{path} as a reachable endpoint on {target}",
            "severity": severity,
            "category": category,
            "tool_source": "ffuf",
            "target": target,
            "evidence": f"GET {re.split('[?#]', target, maxsplit=1)[0].rstrip('/')}/{path}",
        })
    return findings


_ARJUN_PARAM_LINE = re.compile(
    r"(?:parameters?\s+found|discovered\s+parameters?|reflections?|heuristic\s+(?:scanner\s+)?found(?:\s+these\s+parameters)?)\s*:?\s*(.+)$",
    re.IGNORECASE,
)
_ARJUN_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
_ARJUN_STATUS_WORDS = frozenset({
    "with", "the", "and", "found", "parameters", "discovered", "reflections", "heuristic", "scanner",
    "stable", "response", "anomaly", "this", "url",
})


def _extract_arjun_params(stdout: str) -> list[str]:
    """Extract parameter names from arjun's stdout.

    arjun's output format varies by version; instead of locking in to one
    layout, scan every line for any of the known param-list intros and pull
    valid identifier names from the rest of the line. Dedupes preserving order.
    """
    seen: set[str] = set()
    params: list[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _ARJUN_PARAM_LINE.search(line)
        if not m:
            continue
        # After a colon the line is a plain list, and "url" or "response" is a
        # parameter like any other. Without one it may be a sentence.
        listed = ":" in m.group(0)
        for name in _ARJUN_NAME_RE.findall(m.group(0).rpartition(":")[2] if listed else m.group(1)):
            if name in seen or (not listed and name.lower() in _ARJUN_STATUS_WORDS):
                continue
            seen.add(name)
            params.append(name)
    return params


def parse_arjun(result: dict) -> list[dict]:
    """Parse arjun output into a single discovery finding listing the params.

    The actual injection happens later via sqlmap/dalfox using the param list;
    this finding records what was discovered so the audit + chaining stages
    have something to reason about.
    """
    stdout = result.get("stdout", "") or ""
    target = result.get("target", "")
    params = _extract_arjun_params(stdout)
    if not params:
        return []
    return [
        {
            "title": f"Discovered hidden parameters on {target}",
            "description": (
                f"arjun identified {len(params)} hidden GET parameter(s): "
                f"{', '.join(params[:20])}"
            ),
            "severity": "info",
            "category": "discovery",
            "tool_source": "arjun",
            "target": target,
            "evidence": f"params={','.join(params)}",
        }
    ]


def parse_default(result: dict) -> list[dict]:
    """Generic parser for tools without specialized parsers."""
    findings = []
    stdout = result.get("stdout", "")
    target = result.get("target", "")
    tool = result.get("tool", "unknown")
    if stdout.strip() and len(stdout.strip()) > 10:
        findings.append(
            {
                "title": f"{tool} output for {target}",
                "description": stdout.strip()[:500],
                "severity": "info",
                "category": "recon",
                "tool_source": tool,
                "target": target,
                "evidence": stdout.strip()[:1000],
            }
        )
    return findings


# ─── Tool Definitions ────────────────────────────────────────────────────

NETWORK_TOOLS = [
    SecurityTool(
        "nmap",
        "network",
        "Advanced port scanner with NSE scripts",
        "nmap",
        ["nmap"],
        # -O (OS detection) requires root; dropped so the default invocation works
        # under unprivileged users. Users who want OS detection can run nmap-os
        # explicitly with sudo.
        build_args=lambda t, a: ["nmap", "-sV", "-sC", "--script", "vuln", *_port_flag(t), *_nmap_host(t)],
        host_only=True,
        parse_output=parse_nmap,
    ),
    SecurityTool(
        "masscan",
        "network",
        "High-speed Internet-scale port scanner",
        "masscan",
        ["masscan"],
        build_args=lambda t, a: ["masscan", f"-p{_host_and_port(t)[1] or '1-65535'}", _as_host(t)],
        host_only=True,
        parse_output=parse_default,
        floods_target=True,
        rate_flags=_rate_masscan,
        sends_no_http=True,
    ),
    SecurityTool(
        "rustscan",
        "network",
        "Ultra-fast port scanner",
        "rustscan",
        ["rustscan"],
        build_args=lambda t, a: ["rustscan", "-a", _as_host(t), "--", "-sV", "-sC"],
        host_only=True,
        parse_output=parse_default,
    ),
    SecurityTool("autorecon", "network", "Comprehensive automated reconnaissance", "autorecon", ["autorecon"]),
    SecurityTool(
        "amass",
        "network",
        "Subdomain enumeration and OSINT",
        "amass",
        ["amass"],
        build_args=lambda t, a: ["amass", "enum", "-d", _as_host(t)],
        host_only=True,
        parse_output=parse_amass,
    ),
    SecurityTool(
        "subfinder",
        "network",
        "Fast passive subdomain discovery",
        "subfinder",
        ["subfinder"],
        build_args=lambda t, a: ["subfinder", "-d", _as_host(t)],
        host_only=True,
        third_party_only=True,
        parse_output=parse_subfinder,
    ),
    SecurityTool("fierce", "network", "DNS reconnaissance and zone transfer", "fierce", ["fierce"], host_only=True),
    SecurityTool("dnsenum", "network", "DNS information gathering", "dnsenum", ["dnsenum"], host_only=True),
    SecurityTool(
        "theharvester",
        "network",
        "Email and subdomain harvesting",
        "theHarvester",
        ["theHarvester"],
        build_args=lambda t, a: ["theHarvester", "-d", _as_host(t), "-b", "all"],
        host_only=True,
    ),
    SecurityTool("responder", "network", "LLMNR/NBT-NS/MDNS poisoner", "Responder", ["Responder"]),
    SecurityTool("enum4linux-ng", "network", "Advanced SMB enumeration", "enum4linux-ng", ["enum4linux-ng"], host_only=True),
    SecurityTool("smbmap", "network", "SMB share enumeration", "smbmap", ["smbmap"]),
    SecurityTool("arp-scan", "network", "Network discovery using ARP", "arp-scan", ["arp-scan"]),
    SecurityTool(
        "whatweb", "network", "Web technology identification", "whatweb", ["whatweb"], parse_output=parse_whatweb
    ),
    SecurityTool("httprobe", "network", "HTTP probing", "httprobe", ["httprobe"]),
    SecurityTool("naabu", "network", "Fast port scanner by ProjectDiscovery", "naabu", ["naabu"], host_only=True),
    SecurityTool("dnsx", "network", "DNS query toolkit", "dnsx", ["dnsx"]),
    # httpx reads targets from stdin or -u; a positional argument is ignored.
    # With stdin detached it would otherwise probe nothing at all.
    SecurityTool(
        "httpx", "network", "HTTP probing toolkit", "httpx", ["httpx"],
        build_args=lambda t, a: ["httpx", "-u", t, "-silent"],
        floods_target=True,
        rate_flags=_rate_projectdiscovery,
        header_flags=_header_dash_h,
        identity_marker="projectdiscovery",
    ),
    SecurityTool(
        "katana",
        "network",
        "Next-gen crawling and spidering",
        "katana",
        ["katana"],
        # -u target, -d depth, -silent suppresses banner, -jc enables JS crawl,
        # -nc disables ANSI codes so stdout is pure URLs (one per line).
        build_args=lambda t, a: ["katana", "-u", t, "-d", "2", "-silent", "-nc", "-jc"],
        floods_target=True,
        rate_flags=_rate_projectdiscovery,
        header_flags=_header_dash_h,
    ),
    SecurityTool("gau", "network", "Get All URLs from archives", "gau", ["gau"]),
    SecurityTool("waybackurls", "network", "Historical URL discovery", "waybackurls", ["waybackurls"]),
    SecurityTool(
        "nmap-vulners",
        "network",
        "Nmap vulners NSE script",
        "nmap",
        ["nmap"],
        build_args=lambda t, a: ["nmap", "--script", "vulners", "-sV", *_port_flag(t), *_nmap_host(t)],
        host_only=True,
    ),
    SecurityTool(
        "nmap-enum",
        "network",
        "Nmap enumeration scripts",
        "nmap",
        ["nmap"],
        # "enum" alone is no script category and nmap exits. This takes the
        # enumeration scripts that guess no logins and ask no third party.
        build_args=lambda t, a: ["nmap", "--script", "*enum* and discovery", "-sV", *_port_flag(t), *_nmap_host(t)],
        host_only=True,
    ),
]

WEB_TOOLS = [
    SecurityTool(
        "gobuster",
        "web",
        "Directory/file/DNS enumeration",
        "gobuster",
        ["gobuster"],
        # --no-error suppresses per-request connection errors. -s lists explicit
        # status codes to count as "found" — needed for SPAs (Juice Shop, Next.js)
        # that return 200 for every path. Without an explicit allowlist, gobuster
        # aborts with a wildcard error and finds nothing.
        build_args=lambda t, a: ["gobuster", "dir", "-u", _base_url(t), "-w", _find_wordlist(), "--no-error", "-s", "204,301,302,307,401,403", "-b", ""],
        parse_output=parse_gobuster,
        floods_target=True,
        rate_flags=_rate_gobuster,
        header_flags=_header_dash_h,
    ),
    SecurityTool(
        "dirsearch",
        "web",
        "Advanced directory discovery",
        "dirsearch",
        ["dirsearch"],
        build_args=lambda t, a: ["dirsearch", "-u", _base_url(t)],
        # No rate flag verified against a working install, so this is
        # unpaceable and gets skipped while a cap is in force.
        floods_target=True,
    ),
    SecurityTool(
        "feroxbuster", "web", "Recursive content discovery", "feroxbuster", ["feroxbuster"],
        floods_target=True,
    ),
    SecurityTool(
        "ffuf",
        "web",
        "Fast web fuzzer",
        "ffuf",
        ["ffuf"],
        # -ac (auto-calibration) sends a random non-existent path first, learns
        # the wildcard response (size + lines + words), and filters every match
        # that fits that fingerprint. Without this, SPAs like Juice Shop return
        # 200 for everything and ffuf reports the entire wordlist as findings.
        build_args=lambda t, a: ["ffuf", "-u", f"{_base_url(t).rstrip('/')}/FUZZ", "-w", _find_wordlist(), "-mc", "200,204,301,302,307,401,403", "-ac", "-s"],
        parse_output=parse_ffuf,
        floods_target=True,
        rate_flags=_rate_ffuf,
        header_flags=_header_dash_h,
    ),
    SecurityTool("dirb", "web", "Web content scanner", "dirb", ["dirb"], floods_target=True),
    SecurityTool(
        "nuclei",
        "web",
        "Vulnerability scanner with templates",
        "nuclei",
        ["nuclei"],
        # Default nuclei runs all 8000+ templates which is unusable in
        # deterministic mode (>5 minutes). Restrict to high-signal categories
        # that surface real vulnerabilities (exposure, misconfig, CVEs, takeover,
        # tech detection) and bump concurrency. Users who want full coverage can
        # call nuclei explicitly with their own template set.
        build_args=lambda t, a: [
            "nuclei", "-u", t,
            "-tags", "exposure,misconfig,cve,takeover,tech,default-logins,exposed-panels",
            "-c", "50",  # bounded by the -rl that rate_flags appends
              # concurrency
              # rate limit per second
            "-timeout", "10",
            "-silent",
            "-no-color",
            "-disable-update-check",
        ],
        parse_output=parse_nuclei,
        floods_target=True,
        rate_flags=_rate_nuclei,
        header_flags=_header_dash_h,
    ),
    SecurityTool(
        "nikto",
        "web",
        "Web server vulnerability scanner",
        "nikto",
        ["nikto"],
        build_args=lambda t, a: ["nikto", "-h", _as_url(t)],
        parse_output=parse_nikto,
        # Unpaceable. nikto's only throttle is -Pause, which waits between
        # *tests*, and one test issues many requests. Measured 2026-10-13
        # against the local honeypot: `nikto -Pause 0.300` sent 6,306 requests
        # in 30s = 210 rps against an intended 3.33, a 63x overrun. -maxtime
        # bounds duration, not rate. So it is skipped while a cap is in force.
        floods_target=True,
    ),
    SecurityTool(
        "sqlmap",
        "web",
        "SQL injection testing",
        "sqlmap",
        ["sqlmap"],
        build_args=_sqlmap_args,
        parse_output=parse_sqlmap,
        floods_target=True,
        rate_flags=_rate_sqlmap,
        header_flags=_header_dash_h,
    ),
    SecurityTool(
        "wpscan",
        "web",
        "WordPress security scanner",
        "wpscan",
        ["wpscan"],
        build_args=lambda t, a: ["wpscan", "--url", t, "--enumerate", "vp,vt,tt,cb,dbe"],
    ),
    SecurityTool(
        "arjun",
        "web",
        "HTTP parameter discovery",
        "arjun",
        ["arjun"],
        # arjun requires -u to take a URL. --stable reduces false positives
        # by re-checking parameters that look reflected; -t 10 keeps the
        # request rate sane on small targets.
        # Thread count is left to rate_flags; a literal -t here would give the
        # argv two of them and hide which one is in force.
        build_args=lambda t, a: ["arjun", "-u", t, "--stable"],
        parse_output=parse_arjun,
        floods_target=True,
        rate_flags=_rate_arjun,
        header_flags=_header_arjun,
    ),
    SecurityTool("paramspider", "web", "Parameter mining from archives", "paramspider", ["paramspider"]),
    SecurityTool(
        "dalfox",
        "web",
        "XSS vulnerability scanning",
        "dalfox",
        ["dalfox"],
        # dalfox requires the `url` subcommand for single-URL scans.
        build_args=lambda t, a: ["dalfox", "url", t],
        floods_target=True,
        # No header_flags: its -H was never checked on the wire, so it does not run under a program.
        rate_flags=_rate_dalfox,
    ),
    SecurityTool("wafw00f", "web", "WAF fingerprinting", "wafw00f", ["wafw00f"], parse_output=parse_wafw00f),
    SecurityTool(
        "graphw00f",
        "web",
        "GraphQL engine fingerprinting and introspection check",
        "graphw00f",
        ["graphw00f"],
        # -d detects the endpoint, -f fingerprints the engine behind it.
        build_args=lambda t, a: ["graphw00f", "-d", "-f", "-t", t],
        parse_output=parse_graphw00f,
    ),
    SecurityTool(
        "testssl",
        "web",
        "SSL/TLS configuration testing",
        "testssl.sh",
        ["testssl.sh"],
        build_args=lambda t, a: ["testssl.sh", t],
    ),
    SecurityTool("sslscan", "web", "SSL/TLS cipher enumeration", "sslscan", ["sslscan"]),
    SecurityTool("sslyze", "web", "SSL/TLS configuration analyzer", "sslyze", ["sslyze"]),
    SecurityTool("jwt_tool", "web", "JWT testing", "jwt_tool", ["jwt_tool"]),
    SecurityTool("commix", "web", "Command injection exploitation", "commix", ["commix"]),
    SecurityTool("nosqlmap", "web", "NoSQL injection testing", "nosqlmap", ["nosqlmap"]),
    SecurityTool("tplmap", "web", "Template injection exploitation", "tplmap", ["tplmap"]),
    SecurityTool("wfuzz", "web", "Web application fuzzer", "wfuzz", ["wfuzz"]),
    SecurityTool("xsstrike", "web", "Advanced XSS detection", "xsstrike", ["xsstrike"]),
    SecurityTool("x8", "web", "Hidden parameter discovery", "x8", ["x8"]),
    SecurityTool("jaeles", "web", "Advanced vulnerability scanning", "jaeles", ["jaeles"]),
    SecurityTool("hakrawler", "web", "Fast web endpoint discovery", "hakrawler", ["hakrawler"]),
    SecurityTool("uro", "web", "URL filtering and deduplication", "uro", ["uro"]),
    SecurityTool("qsreplace", "web", "Query string replacement", "qsreplace", ["qsreplace"]),
    SecurityTool("anew", "web", "Append new lines efficiently", "anew", ["anew"]),
    SecurityTool("subjack", "web", "Subdomain takeover checker", "subjack", ["subjack"]),
    SecurityTool("kiterunner", "web", "API endpoint discovery", "kr", ["kr"], floods_target=True),
    SecurityTool("dirhunt", "web", "Web crawler without brute force", "dirhunt", ["dirhunt"]),
    SecurityTool("joomscan", "web", "Joomla vulnerability scanner", "joomscan", ["joomscan"]),
    SecurityTool("droopescan", "web", "CMS scanner", "droopescan", ["droopescan"]),
    SecurityTool("cmsmap", "web", "Multi-CMS scanner", "cmsmap", ["cmsmap"]),
    SecurityTool(
        "skipfish", "web", "Web application security scanner", "skipfish", ["skipfish"],
        floods_target=True,
    ),
    SecurityTool("graphql-voyager", "web", "GraphQL schema exploration", "graphql-voyager", ["graphql-voyager"]),
    SecurityTool("zaproxy", "web", "OWASP ZAP scanning", "zaproxy", ["zaproxy"]),
    SecurityTool("burp", "web", "Burp Suite integration", "burpsuite", ["burpsuite"]),
    SecurityTool("postman", "web", "API testing", "postman", ["postman"]),
    SecurityTool(
        "nmap-http",
        "web",
        "HTTP NSE script scanning",
        "nmap",
        ["nmap"],
        build_args=lambda t, a: ["nmap", *(_port_flag(t) or ["-p", "80,443,8080,8443"]), "--script", "http-enum,http-vuln-*", *_nmap_host(t)],
        host_only=True,
    ),
    SecurityTool(
        "eyewitness-web",
        "web",
        "Web screenshot and analysis",
        "EyeWitness",
        ["EyeWitness"],
        build_args=lambda t, a: ["EyeWitness", "--web", "-d", t, "--no-prompt"],
    ),
]

PASSWORD_TOOLS = [
    SecurityTool(
        "hydra",
        "password",
        "Network login cracker",
        "hydra",
        ["hydra"],
        build_args=lambda t, a: ["hydra", "-L", "users.txt", "-P", "passwords.txt", _as_host(t), "ssh"],
        host_only=True,
        parse_output=parse_hydra,
    ),
    SecurityTool("medusa", "password", "Parallel login brute-forcer", "medusa", ["medusa"]),
    SecurityTool("patator", "password", "Multi-purpose brute-forcer", "patator", ["patator"]),
    SecurityTool("crackmapexec", "password", "Network pentesting swiss army knife", "crackmapexec", ["crackmapexec"]),
    SecurityTool("evil-winrm", "password", "Windows Remote Management shell", "evil-winrm", ["evil-winrm"]),
    SecurityTool("hash-identifier", "password", "Hash type identification", "hash-identifier", ["hash-identifier"]),
    SecurityTool("hashid", "password", "Advanced hash identifier", "hashid", ["hashid"]),
    SecurityTool("cewl", "password", "Custom wordlist generator", "cewl", ["cewl"]),
    SecurityTool("crunch", "password", "Wordlist generator", "crunch", ["crunch"]),
    SecurityTool("cupp", "password", "Common User Password Profiler", "cupp", ["cupp"]),
    SecurityTool("rsmangler", "password", "Rule-based wordlist mangler", "rsmangler", ["rsmangler"]),
]

BINARY_TOOLS = [
    SecurityTool("gdb", "binary", "GNU Debugger", "gdb", ["gdb"]),
    SecurityTool("radare2", "binary", "Reverse engineering framework", "r2", ["r2"]),
    SecurityTool("ghidra", "binary", "NSA reverse engineering suite", "analyzeHeadless", ["analyzeHeadless"]),
    SecurityTool(
        "checksec", "binary", "Binary security property checker", "checksec", ["checksec"], parse_output=parse_checksec, local_files_only=True
    ),
    SecurityTool("strings", "binary", "Extract printable strings", "strings", ["strings"], local_files_only=True),
    SecurityTool("objdump", "binary", "Object file information", "objdump", ["objdump"], local_files_only=True),
    SecurityTool("volatility3", "binary", "Memory forensics", "vol", ["vol"], local_files_only=True),
    SecurityTool("foremost", "binary", "File carving", "foremost", ["foremost"], local_files_only=True),
    SecurityTool("steghide", "binary", "Steganography detection", "steghide", ["steghide"], local_files_only=True),
    SecurityTool("exiftool", "binary", "Metadata reader/writer", "exiftool", ["exiftool"], local_files_only=True),
    SecurityTool("ropgadget", "binary", "ROP/JOP gadget finder", "ROPgadget", ["ROPgadget"], local_files_only=True),
    SecurityTool("ropper", "binary", "ROP gadget finder", "ropper", ["ropper"], local_files_only=True),
    SecurityTool("one-gadget", "binary", "One-shot RCE gadget finder", "one_gadget", ["one_gadget"]),
    SecurityTool("pwntools", "binary", "CTF framework", "python3", ["python3"]),
    SecurityTool("angr", "binary", "Binary analysis platform", "python3", ["python3"]),
    SecurityTool("libc-database", "binary", "Libc identification", "python3", ["python3"]),
    SecurityTool("pwninit", "binary", "Binary exploitation setup", "pwninit", ["pwninit"]),
    SecurityTool("msfvenom", "binary", "Payload generator", "msfvenom", ["msfvenom"]),
    SecurityTool("upx", "binary", "Executable packer/unpacker", "upx", ["upx"]),
    SecurityTool("xxd", "binary", "Hex dump utility", "xxd", ["xxd"], local_files_only=True),
    SecurityTool("hexdump", "binary", "Hex viewer", "hexdump", ["hexdump"], local_files_only=True),
    SecurityTool("readelf", "binary", "ELF file analyzer", "readelf", ["readelf"], local_files_only=True),
    SecurityTool("ltrace", "binary", "Library call tracer", "ltrace", ["ltrace"]),
    SecurityTool("strace", "binary", "System call tracer", "strace", ["strace"]),
    SecurityTool("file", "binary", "File type identification", "file", ["file"], local_files_only=True),
    SecurityTool("nm", "binary", "List symbols from object files", "nm", ["nm"], local_files_only=True),
]

CLOUD_TOOLS = [
    SecurityTool("prowler", "cloud", "AWS/Azure/GCP security assessment", "prowler", ["prowler"]),
    SecurityTool("scout-suite", "cloud", "Multi-cloud security auditing", "scout", ["scout"]),
    SecurityTool("trivy", "cloud", "Container vulnerability scanner", "trivy", ["trivy"]),
    SecurityTool("kube-hunter", "cloud", "Kubernetes pentesting", "kube-hunter", ["kube-hunter"]),
    SecurityTool("kube-bench", "cloud", "CIS Kubernetes benchmark", "kube-bench", ["kube-bench"]),
    SecurityTool(
        "docker-bench-security",
        "cloud",
        "Docker security assessment",
        "docker-bench-security",
        ["docker-bench-security"],
    ),
    SecurityTool("checkov", "cloud", "IaC security scanning", "checkov", ["checkov"]),
    SecurityTool("terrascan", "cloud", "Infrastructure security scanner", "terrascan", ["terrascan"]),
    SecurityTool("cloudsploit", "cloud", "Cloud security scanning", "cloudsploit", ["cloudsploit"]),
    SecurityTool("pacu", "cloud", "AWS exploitation framework", "pacu", ["pacu"]),
    SecurityTool("cloudmapper", "cloud", "AWS network visualization", "cloudmapper", ["cloudmapper"]),
    SecurityTool("aws-cli", "cloud", "AWS command line", "aws", ["aws"]),
    SecurityTool("azure-cli", "cloud", "Azure command line", "az", ["az"]),
    SecurityTool("gcloud", "cloud", "GCP command line", "gcloud", ["gcloud"]),
    SecurityTool("kubectl", "cloud", "Kubernetes CLI", "kubectl", ["kubectl"]),
    SecurityTool("helm", "cloud", "Kubernetes package manager", "helm", ["helm"]),
    SecurityTool("falco", "cloud", "Runtime security monitoring", "falco", ["falco"]),
    SecurityTool("clair", "cloud", "Container vulnerability analysis", "clair", ["clair"]),
    SecurityTool("istioctl", "cloud", "Istio service mesh", "istioctl", ["istioctl"]),
    SecurityTool("opa", "cloud", "Policy engine", "opa", ["opa"]),
    SecurityTool("steampipe", "cloud", "Cloud resource querying", "steampipe", ["steampipe"]),
    SecurityTool("cloudsplaining", "cloud", "AWS IAM policy analysis", "cloudsplaining", ["cloudsplaining"]),
]

OSINT_TOOLS = [
    SecurityTool("sherlock", "osint", "Username investigation", "sherlock", ["sherlock"]),
    SecurityTool("social-analyzer", "osint", "Social media analysis", "social-analyzer", ["social-analyzer"]),
    SecurityTool("recon-ng", "osint", "Web reconnaissance framework", "recon-ng", ["recon-ng"]),
    SecurityTool("spiderfoot", "osint", "OSINT automation", "spiderfoot", ["spiderfoot"]),
    SecurityTool("maltego", "osint", "Link analysis", "maltego", ["maltego"]),
    SecurityTool("shodan", "osint", "Internet device search", "shodan", ["shodan"]),
    SecurityTool("censys", "osint", "Internet asset discovery", "censys", ["censys"]),
    SecurityTool("haveibeenpwned", "osint", "Breach data analysis", "haveibeenpwned", ["haveibeenpwned"]),
    SecurityTool(
        "trufflehog", "osint", "Git secret scanning", "trufflehog", ["trufflehog"],
        # --json is what makes the output parseable; without it the credential
        # itself is never captured and nothing can re-prove the finding.
        # `git` for a remote URL, `filesystem` for a local path — TruffleHog
        # requires the source subcommand and the bare `trufflehog <target>`
        # this used to run is not valid syntax.
        build_args=lambda t, a: [
            "trufflehog",
            "git" if str(t).startswith(("http://", "https://", "git@")) else "filesystem",
            str(t),
            "--json",
            "--no-update",
        ],
        parse_output=parse_trufflehog,
    ),
    SecurityTool("gitrob", "osint", "GitHub reconnaissance", "gitrob", ["gitrob"]),
    SecurityTool("gitleaks", "osint", "Git secret detection", "gitleaks", ["gitleaks"], parse_output=parse_gitleaks, local_files_only=True),
    SecurityTool("aquatone", "osint", "Visual website inspection", "aquatone", ["aquatone"]),
    SecurityTool("eyeWitness", "osint", "Screenshot and credential capture", "EyeWitness", ["EyeWitness"]),
    SecurityTool("theHarvester", "osint", "Email/subdomain harvesting", "theHarvester", ["theHarvester"], host_only=True),
    SecurityTool("google-dorks", "osint", "Google dorking", "google", ["google"]),
    SecurityTool("wayback-machine", "osint", "Historical web content", "waybackurls", ["waybackurls"]),
    SecurityTool("github-search", "osint", "GitHub code search", "gh", ["gh"]),
    SecurityTool("dnsrecon", "osint", "DNS reconnaissance", "dnsrecon", ["dnsrecon"], extra_categories=["network"], host_only=True),
    SecurityTool("knockpy", "osint", "Subdomain enumeration", "knockpy", ["knockpy"], extra_categories=["network"], host_only=True),
    SecurityTool("assetfinder", "osint", "Domain asset finder", "assetfinder", ["assetfinder"], extra_categories=["network"], host_only=True),
    SecurityTool("urlcrazy", "osint", "Typosquatting detection", "urlcrazy", ["urlcrazy"]),
    SecurityTool("datasploit", "osint", "OSINT framework", "datasploit", ["datasploit"]),
    SecurityTool(
        "theHarvester-email",
        "osint",
        "Email harvesting",
        "theHarvester",
        ["theHarvester"],
        build_args=lambda t, a: ["theHarvester", "-d", _as_host(t), "-b", "all", "-e"],
        host_only=True,
    ),
    SecurityTool("metagoofil", "osint", "Metadata extraction from documents", "metagoofil", ["metagoofil"]),
    SecurityTool(
        "whois", "osint", "Domain WHOIS lookup (registrar, registrant, nameservers, expiry)",
        "whois", ["whois"],
        build_args=lambda t, a: ["whois", _as_host(t)],
        host_only=True,
    ),
    SecurityTool(
        "ipgeolocation", "osint", "IP geolocation, ASN, ISP, and city lookup",
        "ipgeolocation", ["ipgeolocation"],
        build_args=lambda t, a: ["ipgeolocation", "-t", t],
    ),
    SecurityTool(
        "evilurl", "osint", "Homograph (IDN/Punycode) lookalike domain generator for phishing-defense",
        "evilurl", ["evilurl"],
        build_args=lambda t, a: ["evilurl", t],
    ),
]

MOBILE_TOOLS = [
    SecurityTool("jadx", "mobile", "Android APK decompiler", "jadx", ["jadx"], local_files_only=True),
    SecurityTool(
        "apktool", "mobile", "Android APK reverse engineering", "apktool", ["apktool"],
        build_args=lambda t, a: ["apktool", "d", t, "-o", f"{t}.decoded"],
        local_files_only=True,
    ),
    SecurityTool("drozer", "mobile", "Android security testing framework", "drozer", ["drozer"]),
    SecurityTool("frida", "mobile", "Dynamic instrumentation toolkit", "frida", ["frida-tools"]),
    SecurityTool("objection", "mobile", "Runtime mobile exploration", "objection", ["objection"]),
    SecurityTool("class-dump", "mobile", "iOS Objective-C header dump", "class-dump", ["class-dump"], local_files_only=True),
    SecurityTool("otool", "mobile", "iOS Mach-O binary analysis", "otool", [], local_files_only=True),
    SecurityTool("binwalk", "mobile", "Firmware and binary analysis", "binwalk", ["binwalk"], extra_categories=["binary"], local_files_only=True),
    SecurityTool("mob-sf", "mobile", "Mobile Security Framework", "mobsf", ["mobsf"]),
    SecurityTool("qark", "mobile", "Android static analysis", "qark", ["qark"]),
]

WIRELESS_TOOLS = [
    SecurityTool(
        "airodump-ng", "wireless", "WiFi network scanner", "airodump-ng", ["aircrack-ng"],
        build_args=lambda t, a: ["airodump-ng", t],
    ),
    SecurityTool(
        "aireplay-ng", "wireless", "WiFi deauthentication and injection", "aireplay-ng", ["aircrack-ng"],
    ),
    SecurityTool("kismet", "wireless", "Wireless network detector and sniffer", "kismet", ["kismet"]),
    SecurityTool("wash", "wireless", "WPS-enabled AP scanner", "wash", ["reaver"]),
    SecurityTool("hashcat", "wireless", "Advanced password recovery", "hashcat", ["hashcat"], extra_categories=["password"]),
    SecurityTool("john", "wireless", "John the Ripper password cracker", "john", ["john"], extra_categories=["password"]),
    SecurityTool("bluelog", "wireless", "Bluetooth device scanner", "bluelog", ["bluelog"]),
    SecurityTool("btscanner", "wireless", "Bluetooth device discovery", "btscanner", ["btscanner"]),
]

SOCIAL_TOOLS = [
    SecurityTool("gophish", "social", "Phishing campaign framework", "gophish", ["gophish"]),
    SecurityTool("setoolkit", "social", "Social Engineering Toolkit", "setoolkit", ["setoolkit"]),
    SecurityTool("evilginx2", "social", "MitM attack framework for credentials", "evilginx2", ["evilginx2"]),
    SecurityTool("spoofcheck", "social", "Email spoofing verification", "spoofcheck", ["spoofcheck"]),
    SecurityTool(
        "dmarc-report", "social", "DMARC/SPF/DKIM analysis", "checkdmarc", ["checkdmarc"],
        build_args=lambda t, a: ["checkdmarc", t],
    ),
]

AD_TOOLS = [
    SecurityTool("enum4linux", "ad", "SMB/NetBIOS enumeration", "enum4linux", ["enum4linux"], extra_categories=["network"], host_only=True),
    SecurityTool("ldapsearch", "ad", "LDAP directory queries", "ldapsearch", []),
    SecurityTool("rpcclient", "ad", "Windows RPC enumeration", "rpcclient", ["rpcclient"], extra_categories=["network"]),
    SecurityTool("smbclient", "ad", "SMB share enumeration", "smbclient", []),
    SecurityTool("nbtscan", "ad", "NetBIOS name scanner", "nbtscan", ["nbtscan"], extra_categories=["network"], host_only=True),
    SecurityTool("netexec", "ad", "Network execution and Kerberos attacks", "netexec", ["netexec"], extra_categories=["network"]),
    SecurityTool("kerbrute", "ad", "Kerberos brute force and enumeration", "kerbrute", ["kerbrute"], extra_categories=["password"]),
    SecurityTool("bloodhound-python", "ad", "BloodHound data collector", "bloodhound-python", ["bloodhound"]),
    SecurityTool(
        "impacket-secretsdump", "ad", "Credential dumping", "secretsdump.py", ["impacket"],
        build_args=lambda t, a: ["secretsdump.py", t],
    ),
    SecurityTool(
        "impacket-getTGT", "ad", "Kerberos TGT request", "getTGT.py", ["impacket"],
        build_args=lambda t, a: ["getTGT.py", t],
    ),
    # ─── Added 2026-04-28: AD attack-surface tools ──────────────────────
    SecurityTool(
        "coercer", "ad", "Coerce SMB/HTTP authentication via MS-RPRN, MS-EFSR, MS-DFSNM", "coercer",
        ["coercer"],
        build_args=lambda t, a: ["coercer", "coerce", "-l", t] + ([str(a.get("listener"))] if a and a.get("listener") else []),
    ),
    SecurityTool(
        "krbrelayx", "ad", "Kerberos relay and abuse (S4U2Self, RBCD)", "krbrelayx.py",
        ["krbrelayx"],
        build_args=lambda t, a: ["krbrelayx.py", "-t", t],
    ),
    SecurityTool(
        "certipy", "ad", "AD CS enumeration and abuse (ESC1-ESC15)", "certipy",
        ["certipy"],
        build_args=lambda t, a: ["certipy", "find", "-target", t, "-stdout"],
        parse_output=parse_certipy,
    ),
    SecurityTool(
        "responder-multirelay", "ad", "MultiRelay forced authentication", "MultiRelay.py",
        ["Responder"],
        build_args=lambda t, a: ["MultiRelay.py", "-t", t, "-u", "ALL"],
    ),
]


# ─── Added 2026-04-28: extra coverage from the deferred wishlist ────────
# Forensics and DFIR adjacent tools, web parameter discovery, cloud asset
# mapping. Each is a thin SecurityTool entry; the engine handles execution
# and dedup automatically.

FORENSICS_EXTRA_TOOLS = [
    SecurityTool(
        "bulk-extractor", "binary", "Recover artifacts from disk images at scale",
        "bulk_extractor", ["bulk_extractor"],
        build_args=lambda t, a: ["bulk_extractor", "-o", (a or {}).get("out", "/tmp/be-out"), t],
        local_files_only=True,
    ),
    SecurityTool(
        "stegseek", "binary", "Brute-force steghide passphrases against image carriers",
        "stegseek", ["stegseek"],
        build_args=lambda t, a: ["stegseek", t, (a or {}).get("wordlist", "/usr/share/wordlists/rockyou.txt")],
        local_files_only=True,
    ),
    SecurityTool(
        "zsteg", "binary", "PNG/BMP LSB steganography analysis", "zsteg", ["zsteg"],
        build_args=lambda t, a: ["zsteg", "-a", t],
        local_files_only=True,
    ),
    SecurityTool(
        "pngcheck", "binary", "PNG chunk validation, often surfaces hidden data after IEND",
        "pngcheck", ["pngcheck"],
        build_args=lambda t, a: ["pngcheck", "-v", t],
        local_files_only=True,
    ),
]

WEB_EXTRA_TOOLS = [
    SecurityTool(
        "paramminer", "web", "Discover hidden HTTP parameters via differential analysis",
        "param-miner", ["param-miner"],
        build_args=lambda t, a: ["param-miner", "-u", t],
    ),
    SecurityTool(
        "jwt-tool", "web", "JWT inspection, manipulation, and signature attacks",
        "jwt_tool", ["jwt_tool"],
        build_args=lambda t, a: ["jwt_tool", t],
    ),
    SecurityTool(
        "semgrep", "web", "Static analysis for source code (SAST) including security rules",
        "semgrep", ["semgrep"],
        build_args=lambda t, a: ["semgrep", "--config", (a or {}).get("config", "auto"), t],
        local_files_only=True,
    ),
]

CLOUD_EXTRA_TOOLS = [
    SecurityTool(
        "cartography", "cloud", "Asset and identity graph across AWS, GCP, Azure, K8s",
        "cartography", ["cartography"],
        build_args=lambda t, a: ["cartography", "--neo4j-uri", (a or {}).get("neo4j", "bolt://localhost:7687")],
    ),
    SecurityTool(
        "principalmapper", "cloud", "AWS IAM privilege escalation graph",
        "pmapper", ["pmapper"],
        build_args=lambda t, a: ["pmapper", "graph", "create", "--profile", t],
    ),
    SecurityTool(
        "cloudfox", "cloud", "AWS multi-account post-foothold inventory and attack surface",
        "cloudfox", ["cloudfox"],
        build_args=lambda t, a: ["cloudfox", "aws", "all-checks", "--profile", t],
        parse_output=parse_cloudfox,
    ),
]

RECON_EXTRA_TOOLS = [
    SecurityTool(
        "mitmproxy", "web", "Interactive HTTP/HTTPS proxy for traffic inspection and modification",
        "mitmproxy", ["mitmproxy"],
        build_args=lambda t, a: ["mitmdump", "--mode", "regular", "--listen-port", str((a or {}).get("port", 8080))],
    ),
    SecurityTool(
        "tlsx", "network", "Fast TLS/SSL scanner and cert info collector (ProjectDiscovery)",
        "tlsx", ["tlsx"],
        build_args=lambda t, a: ["tlsx", "-u", t, "-silent", "-json"],
    ),
    SecurityTool(
        "unfurl", "osint", "URL deconstruction and component extraction for OSINT analysis",
        "unfurl", ["unfurl"],
        extra_categories=["network"],
        build_args=lambda t, a: ["unfurl", (a or {}).get("mode", "domains"), t],
    ),
    SecurityTool(
        "gowitness", "web", "Headless-Chromium-based visual reconnaissance for web targets",
        "gowitness", ["gowitness"],
        build_args=lambda t, a: ["gowitness", "single", "--url", t],
    ),
    SecurityTool(
        "gospider", "web", "Fast, JavaScript-aware web spider for endpoint discovery",
        "gospider", ["gospider"],
        build_args=lambda t, a: ["gospider", "-s", t, "-c", "10", "-d", "2", "--no-redirect"],
    ),
]


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, SecurityTool] = {}
        self._register_all_tools()
        # PTAI_SKIP_TOOLS=nikto,skipfish lets ops opt out of tools that flood
        # a target with requests (nikto's 6544 probes can OOM SPA backends like
        # Juice Shop even at 8GB heap). Skipped tools simply look "not
        # installed" to the rest of the engine, so phases gracefully no-op.
        import os
        skip_env = os.getenv("PTAI_SKIP_TOOLS", "").strip()
        self._skip: set[str] = {
            n.strip().lower() for n in skip_env.split(",") if n.strip()
        }

    def _register(self, tool: SecurityTool):
        self._tools[tool.name] = tool

    def get_tool(self, name: str) -> SecurityTool | None:
        if name.lower() in self._skip:
            return None
        return self._tools.get(name)

    def list_tools(self, category: str | None = None) -> list[SecurityTool]:
        tools = list(self._tools.values())
        if category:
            tools = [t for t in tools if t.category == category or category in t.extra_categories]
        return tools

    def _register_all_tools(self):
        for tool in NETWORK_TOOLS:
            self._register(tool)
        for tool in WEB_TOOLS:
            self._register(tool)
        for tool in PASSWORD_TOOLS:
            self._register(tool)
        for tool in BINARY_TOOLS:
            self._register(tool)
        for tool in CLOUD_TOOLS:
            self._register(tool)
        for tool in OSINT_TOOLS:
            self._register(tool)
        for tool in MOBILE_TOOLS:
            self._register(tool)
        for tool in WIRELESS_TOOLS:
            self._register(tool)
        for tool in SOCIAL_TOOLS:
            self._register(tool)
        for tool in AD_TOOLS:
            self._register(tool)
        for tool in FORENSICS_EXTRA_TOOLS:
            self._register(tool)
        for tool in WEB_EXTRA_TOOLS:
            self._register(tool)
        for tool in CLOUD_EXTRA_TOOLS:
            self._register(tool)
        for tool in RECON_EXTRA_TOOLS:
            self._register(tool)
