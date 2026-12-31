"""Expand target arguments into concrete target lists.

Supports:
- Single target: "example.com" or "10.0.0.1"
- Comma-separated: "10.0.0.1,10.0.0.2,example.com"
- CIDR notation: "10.0.0.0/24" → 254 hosts (excludes network + broadcast)
- File input: one target per line, "#" comments allowed
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

MAX_EXPANDED_TARGETS = 4096


def expand_target(raw: str) -> list[str]:
    """Expand a single target string. Returns list (always non-empty on success)."""
    raw = raw.strip()
    if not raw:
        return []

    parts = _split_list(raw)
    if len(parts) > 1:
        return [t for part in parts for t in expand_target(part)]
    raw = parts[0]

    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return [raw]
        # Before listing the hosts: a /8 is 16 million strings.
        if net.num_addresses - 2 > MAX_EXPANDED_TARGETS:
            raise ValueError(_over_cap(net.num_addresses))
        hosts = [str(h) for h in net.hosts()]
        if not hosts and net.num_addresses == 1:
            hosts = [str(net.network_address)]
        return hosts

    return [raw]


def _split_list(raw: str) -> list[str]:
    """Split a comma-separated list, keeping commas that belong to a URL.

    Splitting http://t/item?ids=1,2 at the comma added a second target, "2".
    """
    parts: list[str] = []
    for part in raw.split(","):
        if parts and _is_rest_of_url(parts[-1], part):
            parts[-1] += f",{part}"
        else:
            parts.append(part)
    return parts


def _is_rest_of_url(before: str, part: str) -> bool:
    if "://" not in before or "://" in part or part != part.lstrip():
        return False
    url = urlparse(before)
    if url.query or url.fragment:
        return True
    looks_like_host = re.match(r"localhost\b|\[|[\w-]+(\.[\w-]+)+", part)
    return url.path not in ("", "/") and bool(part) and not looks_like_host


def _over_cap(count: int) -> str:
    return (
        f"target expansion exceeds cap ({count} > {MAX_EXPANDED_TARGETS}); "
        "narrow the CIDR or split the targets file"
    )


def strip_comment(line: str) -> str:
    # Behind a URL only " #" starts a comment, "#/login" is part of it.
    comment = r"\s#" if "://" in line.split("#", 1)[0] else "#"
    return re.split(comment, line, maxsplit=1)[0].strip()


def load_targets_file(path: str | Path) -> list[str]:
    """Read targets from a file. One per line. '#' starts a comment, except
    inside a URL, where it starts a route: http://t/#/login"""
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"targets file not found: {p}")

    targets: list[str] = []
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = strip_comment(line)
        if not line:
            continue
        targets.extend(expand_target(line))
    return targets


def resolve_targets(
    target_arg: str | None,
    targets_file: str | None,
) -> list[str]:
    """Resolve user input into a deduplicated, bounded target list."""
    raw: list[str] = []
    if targets_file:
        raw.extend(load_targets_file(targets_file))
    if target_arg:
        raw.extend(expand_target(target_arg))

    seen: set[str] = set()
    result: list[str] = []
    for t in raw:
        if t and t not in seen:
            seen.add(t)
            result.append(t)

    if len(result) > MAX_EXPANDED_TARGETS:
        raise ValueError(_over_cap(len(result)))
    return result
