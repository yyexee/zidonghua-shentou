"""Portable Proof Capsule — the "run the proof yourself" artifact (I21 / G2).

A capsule is a self-contained, tamper-evident bundle for one VERIFIED finding:
the finding, its verification recipe (how to re-prove it), and the receipt the
verifier issued. Anyone can ``replay`` a capsule against the live target and
watch the oracle re-confirm the verdict, WITHOUT trusting ptai — the replay is
the trust mechanism, not a signature you have to believe.

This converts the verifier's verdict from something locked inside ptai into a
portable object a skeptic can independently check. It is the share-unit of the
"no proof, no finding" pitch.

Integrity vs authenticity: ``capsule_integrity`` is DRIFT-DETECTION, not an
adversarial authenticity check. The SHA proves a capsule was not edited after it
was built, but anyone can recompute it for a forged capsule, so it does not
attest who produced the proof. Authenticity comes from re-running the proof: a
skeptic replays the recipe against the live target and watches the oracle
re-confirm. We deliberately do not sign capsules.

Because replay re-runs an oracle against a target taken from (possibly hostile)
capsule JSON, ``replay_capsule`` is scope-gated: it fails closed unless the
capsule's target host is on a caller-supplied allowlist (see its docstring).
"""
from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from engine.exec_context import active_scan_rps, current_scan_safety
from engine.http_client import build_extras
from engine.probe_budget import spending
from engine.probes._safety import apply_engagement_safety
from engine.scope import ScopeEnforcer, _extract_hostname, get_current_scope, reset_current_scope, set_current_scope

logger = logging.getLogger("zidonghua-shentou")

CAPSULE_SCHEMA_VERSION = 1

# More than a whole scan sends. No honest proof comes near it; a list of a
# million ids in a hostile one does.
_MAX_REPLAY_REQUESTS = 5000


class CapsuleScopeError(Exception):
    """Raised when a capsule replay targets a host outside the allowlist.

    Fail-closed: replaying a recipe drives live requests at a target read from
    attacker-supplied capsule JSON, so an unscoped replay is an SSRF / request-
    cannon vector. The replay refuses unless the target host is explicitly
    allowed.
    """


def _as_recipe(finding: dict[str, Any]) -> dict[str, Any] | None:
    raw = finding.get("verification_recipe")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, TypeError):
            return None
    return None


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def capsule_integrity(capsule: dict[str, Any]) -> str:
    """sha256 over the canonical capsule with its own integrity field removed.

    Drift-detection, not adversarial authenticity: any change to the finding,
    recipe, or receipt changes the digest, so a capsule cannot be edited and
    still match. But anyone can recompute this for a forged capsule, so the SHA
    does not attest authorship. Authenticity comes from re-running the proof, not
    from this digest, and we deliberately do not sign capsules.
    """
    body = {k: v for k, v in capsule.items() if k != "integrity_sha256"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def verify_capsule_integrity(capsule: Any) -> bool:
    return isinstance(capsule, dict) and capsule.get("integrity_sha256") == capsule_integrity(capsule)


def build_capsule(
    finding: dict[str, Any],
    receipt: Any,
    *,
    ptai_version: str = "",
    created_at: str | None = None,
) -> dict[str, Any]:
    """Assemble a portable proof capsule for one verified finding.

    ``receipt`` is an engine.receipt.Receipt (or a dict). ``created_at`` is
    passed in so the caller stamps the time (the engine stays deterministic).
    """
    receipt_data = (
        receipt.model_dump(mode="json") if hasattr(receipt, "model_dump") else receipt
    )
    capsule: dict[str, Any] = {
        "capsule_schema_version": CAPSULE_SCHEMA_VERSION,
        "ptai_version": ptai_version,
        "created_at": created_at,
        "finding": {
            "id": finding.get("id"),
            "title": finding.get("title"),
            "target": finding.get("target"),
            "severity": finding.get("severity"),
            "bug_class": finding.get("bug_class") or finding.get("category"),
            "evidence": (finding.get("evidence") or "")[:2000],
            "verification_recipe": _as_recipe(finding),
        },
        "receipt": receipt_data,
    }
    capsule["integrity_sha256"] = capsule_integrity(capsule)
    return capsule


def is_replayable(capsule: Any) -> bool:
    """A capsule can be re-proven only if it carries a recipe and an http target."""
    finding = capsule.get("finding") if isinstance(capsule, dict) else None
    if not isinstance(finding, dict):
        return False
    return bool(finding.get("verification_recipe")) and str(finding.get("target") or "").startswith("http")


def oast_replay_note(capsule: dict[str, Any]) -> str | None:
    """For an OAST-verified capsule, the reason it is not live-replayable.

    The original out-of-band callback cannot be re-triggered on demand, so an
    OAST finding is verified historically rather than re-attacked. Re-proof
    requires standing up a fresh collaborator and re-running the probe. Returns
    None for non-OAST capsules (which replay normally).
    """
    receipt = capsule.get("receipt") or {}
    if receipt.get("oracle_kind") != "oast":
        return None
    return (
        "Historically verified by an out-of-band callback. The original "
        "collaborator is gone, so this finding cannot be re-proven on demand; "
        "stand up a fresh OAST collaborator and re-run the probe to re-confirm."
    )


# Recipe fields an oracle builder derives its live request URL from. The scope
# gate must read every one, not just finding['target'], because most builders
# fire requests at the recipe's own URLs and only fall back to finding['target'].
# This check refuses before anything is built or sent, and names the host. A new
# field missing here is still caught by `_only_these_hosts`, on every request.
_RECIPE_URL_FIELDS = (
    "url", "victim_url", "url_template", "store_url", "read_url", "user_template", "collection_url", "verify_url",
)
# Fields only this oracle connects to. Elsewhere control_url is a value the target
# is given: an SSRF recipe has http://127.0.0.1:1/ there.
_ORACLE_URL_FIELDS = {"dom_xss": ("control_url",), "asrep": ("dc",)}


def _capsule_request_hosts(finding: dict[str, Any]) -> list[str]:
    """Every host an oracle for this finding could send a live request to.

    Returns finding['target']'s host plus the host of each recipe URL field a
    builder reads. The gate requires ALL of these to be allowlisted, so a recipe
    URL on an off-allowlist host is refused even when finding['target'] is allowed.
    A URL whose host is unclear comes back whole, which no allowlist holds.
    """
    recipe = _as_recipe(finding) or {}
    kind = recipe.get("oracle")
    fields = _RECIPE_URL_FIELDS + (_ORACLE_URL_FIELDS.get(kind, ()) if isinstance(kind, str) else ())
    hosts: list[str] = []
    for value in (finding.get("target"), *(recipe.get(field) for field in fields)):
        if not isinstance(value, str):
            continue  # no builder can use it
        host = _extract_hostname(value) or (value if "://" in value else "")
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _allowed_hosts(allowed_hosts: list[str] | None) -> set[str]:
    return {host for h in allowed_hosts or [] if h and (host := _extract_hostname(h))}


class _ReplayScope(ScopeEnforcer):
    """The hosts of one replay by exact name, inside whatever scope the caller already runs under."""

    def __init__(self, hosts: set[str], outer: ScopeEnforcer | None) -> None:
        super().__init__()
        self._hosts = hosts
        self._outer = outer

    def check(self, target: str, tool_name: str = "") -> tuple[bool, str]:
        host = _extract_hostname(target)
        if host not in self._hosts:
            reason = f"{host or target} is not one of the hosts this replay may contact"
            self._record_violation(target, tool_name or "the capsule", reason)
            return False, reason
        return self._outer.check(target, tool_name) if self._outer else (True, "Target is in scope")


@contextmanager
def _only_these_hosts(session: Any, allowed: set[str], intensity: str) -> Iterator[None]:
    """Hold every request inside the block to ``allowed``, and to the pace of ``intensity``.

    The gate reads the recipe. This reads each request as it leaves, so it also
    stops what a recipe field does not show: a redirect, an id that rewrites the
    URL, a page asset in the DOM-XSS browser. Sessions the oracles open for
    themselves inherit it. The caller's session gets its own settings back.
    """
    guard = {**(current_scan_safety.get() or {})}
    before = getattr(session, "_ptai_extras", None)
    own = before if isinstance(before, dict) else {}
    if not (own.get("max_rps") or active_scan_rps()):
        apply_engagement_safety(guard, {"intensity": intensity})
    if not guard.get("strict_scope"):
        guard["engagement_target"] = ""  # the scope below decides, and it may hold several hosts
    guard["strict_scope"] = True
    safety_token = current_scan_safety.set(guard)
    scope_token = set_current_scope(_ReplayScope(allowed, get_current_scope()))
    extras = {**own, "strict_scope": True}
    if not own.get("strict_scope"):
        extras["engagement_target"] = guard["engagement_target"]
    try:
        session._ptai_extras = build_extras(extras)
        attached = True
    except AttributeError:  # not a session that carries settings
        attached = False
    try:
        with spending("", _MAX_REPLAY_REQUESTS) as meter:
            yield
        if meter and meter.refused:
            logger.warning("capsule replay stopped sending after %d requests: no proof needs that many", _MAX_REPLAY_REQUESTS)
    finally:
        if attached:
            session._ptai_extras = before
        reset_current_scope(scope_token)
        current_scan_safety.reset(safety_token)


async def replay_capsule(
    capsule: dict[str, Any],
    session: Any,
    intensity: str = "normal",
    allowed_hosts: list[str] | None = None,
):
    """Re-run the capsule's oracle against the live target; return a fresh Receipt.

    This is the trust mechanism: a third party runs it and watches the verdict
    re-confirm. Returns None when the capsule carries no replayable oracle (e.g.
    an OAST finding, which is historically verified and cannot be re-attacked).

    Scope contract (fail-closed): replay drives live requests at hosts read from
    possibly-hostile capsule JSON, so it is an SSRF / request-cannon vector unless
    gated. Before building or running any oracle, EVERY host the recipe names for a
    request must appear in ``allowed_hosts`` or this raises ``CapsuleScopeError``.
    That is finding['target'] AND each recipe URL field a builder fires at, because
    a hostile capsule could set an allowed target while pointing the recipe
    elsewhere (including account-signup writes for the differential / blind-SQLi
    oracles). If ``allowed_hosts`` is None it refuses outright: there is no implicit
    "replay anywhere" mode. The caller passes the host(s) it intends to replay
    against (typically the capsule's own target, confirmed by a human running it).

    The same list then holds for each request as it is sent (`_only_these_hosts`):
    a redirect to another host is not followed, and the DOM-XSS browser loads no
    asset from one. An app that needs scripts from a CDN to show the flaw is
    re-proven only when that host is allowed too. Ports are not part of the check.
    Unless the caller set a rate, requests are paced like a scan at ``intensity``.

    Residual risk: the allowlist matches hostnames, so it does not defend against
    DNS rebinding (an allowlisted hostname that resolves to an internal IP at
    request time). Acceptable under the human-in-the-loop replay model, but stated
    explicitly rather than implied.
    """
    from engine.oracles import build_oracle_from_finding
    from engine.verifier import Verifier

    finding = dict(capsule.get("finding") or {})

    # OAST and other non-replayable capsules carry no live oracle; they never
    # touch the network (verified: pure dict reads), so they short-circuit
    # before the scope gate without reaching it.
    if oast_replay_note(capsule) is not None:
        return None

    allowed = _allowed_hosts(allowed_hosts)
    request_hosts = _capsule_request_hosts(finding)
    off_allowlist = [h for h in request_hosts if h not in allowed]
    if not request_hosts or off_allowlist:
        reason = (
            f"refused capsule replay: request host(s) {off_allowlist or ['<none>']!r} "
            f"not in allowed_hosts {sorted(allowed)!r}"
        )
        logger.warning(reason)
        raise CapsuleScopeError(reason)

    with _only_these_hosts(session, allowed, intensity):
        oracle = build_oracle_from_finding(finding, session, intensity)
        if oracle is None:
            return None
        return await Verifier().verify_candidate(
            engagement_id="replay",
            finding_id=str(finding.get("id") or "replay"),
            oracle=oracle,
        )
