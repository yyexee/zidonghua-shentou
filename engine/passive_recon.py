"""Passive-first recon: hosts and URLs that cost the target nothing.

A bug bounty scan is rate-bound, so time = requests / rate and every host or
path learned from a third party is free. crt.sh and the Wayback CDX API are
called directly; `waybackurls` is not used because sources disagree on whether
it is passive. subfinder runs when installed. amass is left out: its wrapper
runs `amass enum` without `-passive`, which does active DNS work.

Two rules carry the safety. Names are filtered against the program's scope by
name before anything is resolved, because resolving an out-of-scope name is the
first packet toward a host the program did not authorise. And nothing is sent
to a target until every passive source has answered.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from engine.http_client import client_session
from engine.probes.primitives import http_get
from engine.scope import _entry_networks, _is_one_host, reset_current_scope, set_current_scope

logger = logging.getLogger("zidonghua-shentou.passive_recon")

_CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"
_CDX = (
    "https://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain"
    "&output=json&fl=original&collapse=urlkey&limit={limit}"
)
_CDX_LIMIT = 2000
_SOURCE_TIMEOUT = aiohttp.ClientTimeout(total=45)
# Measured 2026-10-22: a 5-row domain query took 50s, and `url=x/*` with
# matchType=domain returned 502 after 41s.
_CDX_TIMEOUT = aiohttp.ClientTimeout(total=120)
_LIVE_TIMEOUT = aiohttp.ClientTimeout(total=8)
_SOURCE_BODY_CAP = 20_000_000


@dataclass
class PassiveResult:
    hosts: list[str]
    urls: list[str]
    sources: dict[str, str] = field(default_factory=dict)


def scope_roots(patterns: list[str]) -> list[str]:
    """Domains worth asking passive sources about. IPs and CIDRs have none."""
    roots: list[str] = []
    for raw in patterns:
        name = raw.strip().lower()
        # What is left of the last wildcard is no domain to ask about:
        # *.example.com and api-*.example.com are both example.com.
        name = name.rpartition("*")[2].partition(".")[2] if "*" in name else name
        if not name or "/" in name or _entry_networks(raw.strip()):
            continue
        if name not in roots:
            roots.append(name)
    return roots


def parse_crtsh(records: list[dict[str, Any]]) -> set[str]:
    names: set[str] = set()
    for record in records:
        for line in str(record.get("name_value") or "").splitlines():
            name = line.strip().lower().lstrip("*.")
            if name:
                names.add(name)
    return names


def parse_cdx(rows: list[list[str]]) -> list[str]:
    body = rows[1:] if rows and rows[0] == ["original"] else rows
    return list(dict.fromkeys(row[0] for row in body if row))


def _host_of(url: str) -> str:
    """The host of an archived URL, "" for one no client could request. The
    archive holds some (a port of 99999), and one ended the whole phase."""
    try:
        parts = urlsplit(url)
        return (parts.hostname or "") if parts.port != 0 else ""
    except ValueError:
        return ""


async def _fetch_json(
    session: aiohttp.ClientSession, url: str, timeout: aiohttp.ClientTimeout = _SOURCE_TIMEOUT
) -> Any:
    status, _, body = await http_get(session, url, timeout=timeout, max_bytes=_SOURCE_BODY_CAP)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    return json.loads(body) if body.strip() else []


async def _crtsh(session: aiohttp.ClientSession, domain: str) -> set[str]:
    return parse_crtsh(await _fetch_json(session, _CRTSH.format(domain=domain)))


async def _cdx(session: aiohttp.ClientSession, domain: str) -> list[str]:
    return parse_cdx(await _fetch_json(session, _CDX.format(domain=domain, limit=_CDX_LIMIT), _CDX_TIMEOUT))


async def _subfinder(domain: str) -> set[str]:
    from tools.registry import ToolRegistry

    tool = ToolRegistry().get_tool("subfinder")
    if tool is None or not tool.is_installed():
        raise RuntimeError("not installed")
    # The scope check would refuse the root of api-*.example.com, which is not
    # in scope itself. It is only asked about here, and never contacted:
    # subfinder asks third parties, and gather() keeps the in-scope answers.
    token = set_current_scope(None)
    try:
        result = await tool.execute(domain, timeout=120)
    finally:
        reset_current_scope(token)
    names = {line.strip().lower() for line in (result.get("stdout") or "").splitlines() if line.strip()}
    if not names and (result.get("skipped") or result.get("exit_code") != 0):
        raise RuntimeError(result.get("skip_reason") or result.get("error") or f"exit code {result.get('exit_code')}")
    return names


async def gather(roots: list[str], enforcer: Any) -> PassiveResult:
    """Ask the passive sources about each root and keep only in-scope answers.

    Sends nothing to a target and resolves nothing. A source that fails is
    recorded and skipped; crt.sh in particular is often slow or down.
    """
    names: set[str] = set()
    urls: list[str] = []
    sources: dict[str, str] = {}

    async def run(label: str, coro: Any) -> Any:
        try:
            value = await coro
        except Exception as exc:  # noqa: BLE001 - a dead source must not stop the scan
            sources[label] = f"failed: {type(exc).__name__}: {exc}"
            logger.warning("passive source %s failed: %s", label, exc)
            return None
        sources[label] = "ok"
        return value

    # Third-party hosts: outside the program's scope by definition, so the
    # engagement's strict scope must not refuse them, and being asked by one of
    # them to slow down must not halt a scan of the target.
    async with client_session(extras={"strict_scope": False, "respect_rate_limits": False}) as session:
        for root in roots:
            crt, wayback, sub = await asyncio.gather(
                run(f"crt.sh {root}", _crtsh(session, root)),
                run(f"wayback {root}", _cdx(session, root)),
                run(f"subfinder {root}", _subfinder(root)),
            )
            names |= (crt or set()) | (sub or set())
            urls.extend(wayback or [])

    # Certificates also name mail addresses, and admin@example.com is no host.
    hosts = sorted(n for n in names if _is_one_host(n) and enforcer.allows_name(n))
    kept = [u for u in dict.fromkeys(urls) if enforcer.allows_name(_host_of(u))]
    return PassiveResult(hosts=hosts, urls=kept, sources=sources)


async def live_hosts(
    hosts: list[str], schemes: tuple[tuple[str, int], ...] = (("https", 443), ("http", 80))
) -> list[str]:
    """Base URLs of the hosts that answer, checked one at a time at the scan's rate.

    Callers pass only in-scope names, so this is the first and only place a
    passive name is resolved.
    """
    live: list[str] = []
    async with client_session() as session:
        for host in hosts:
            for scheme, port in schemes:
                default = (scheme, port) in (("https", 443), ("http", 80))
                base = f"{scheme}://{host}" + ("" if default else f":{port}")
                status, _, _ = await http_get(session, base + "/", timeout=_LIVE_TIMEOUT)
                if status:
                    live.append(base)
                    break
    return live
