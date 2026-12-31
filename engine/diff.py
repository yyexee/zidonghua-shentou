"""Diff/retest support for zidonghua-shentou engagements.

Given two engagements (typically a previous run and a re-test), compute
which findings are *new* (only in curr), *resolved* (only in prev), and
*unchanged* (present in both). Matching uses the same fingerprint that
the dedup engine uses, so the contract is consistent: target host,
port, path and query parameter names + category + sorted title tokens.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.dedup import FindingDeduplicator


@dataclass
class EngagementDiff:
    prev_engagement_id: str
    curr_engagement_id: str
    new: list[dict[str, Any]] = field(default_factory=list)
    resolved: list[dict[str, Any]] = field(default_factory=list)
    unchanged: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_new(self) -> int:
        return len(self.new)

    @property
    def total_resolved(self) -> int:
        return len(self.resolved)

    @property
    def total_unchanged(self) -> int:
        return len(self.unchanged)

    def severity_counts(self, bucket: str) -> dict[str, int]:
        items = getattr(self, bucket)
        out: dict[str, int] = {}
        for f in items:
            sev = (f.get("severity") or "info").lower()
            out[sev] = out.get(sev, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "prev_engagement_id": self.prev_engagement_id,
            "curr_engagement_id": self.curr_engagement_id,
            "summary": {
                "new": self.total_new,
                "resolved": self.total_resolved,
                "unchanged": self.total_unchanged,
            },
            "by_severity": {
                "new": self.severity_counts("new"),
                "resolved": self.severity_counts("resolved"),
                "unchanged": self.severity_counts("unchanged"),
            },
            "new": self.new,
            "resolved": self.resolved,
            "unchanged": self.unchanged,
        }


def compute_diff(
    prev_engagement_id: str,
    curr_engagement_id: str,
    prev_findings: list[dict[str, Any]],
    curr_findings: list[dict[str, Any]],
) -> EngagementDiff:
    """Bucket findings into new / resolved / unchanged via dedup fingerprint."""
    dedup = FindingDeduplicator()

    def index(items: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for f in items:
            # Computed here, never read from the row: a stored fingerprint may come
            # from an older version with other rules, and would match nothing.
            out.setdefault(dedup.fingerprint(f), []).append(f)
        return out

    prev_idx = index(prev_findings)
    curr_idx = index(curr_findings)

    new: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    for fp, group in curr_idx.items():
        (unchanged if fp in prev_idx else new).extend(group)

    resolved = [f for fp, group in prev_idx.items() if fp not in curr_idx for f in group]

    return EngagementDiff(
        prev_engagement_id=prev_engagement_id,
        curr_engagement_id=curr_engagement_id,
        new=new,
        resolved=resolved,
        unchanged=unchanged,
    )
