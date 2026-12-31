"""CL.TE request-smuggling discovery probe tests.

The probe detects desync where the smuggled request effect is OBSERVABLE in-band:
it drives the in-process DesyncLab over a raw asyncio socket exactly like the
http_desync oracle does, and the verdict is a unique smuggled token round-tripping
in the response (never timing). Against the vulnerable lab it emits exactly one
finding whose verification_recipe round-trips to a non-None http_desync oracle;
against the safe control it emits nothing.
"""
from __future__ import annotations

import pytest

from engine import adaptive_pacing, scope
from engine.http_client import client_session, reset_shared_pacing_state
from engine.oob.desync_lab import DesyncLab
from engine.oracles import build_oracle_from_finding
from engine.probes import ProbeContext, primitives, registry
from engine.probes.web import http_request_smuggling  # noqa: F401 - registers the probe
from engine.probes.web.http_request_smuggling import _SMUGGLED_PATH, _clte_payload
from engine.working_memory import BUG_CLASSES

_PROBE = "web.http_request_smuggling"


@pytest.mark.asyncio
async def test_smuggling_probe_detects_vulnerable_lab():
    lab = DesyncLab(port=0)
    await lab.start()
    try:
        base = f"http://{lab.host}:{lab.port}"
        # The desync path uses a raw asyncio socket, never ctx.session, so the
        # session is intentionally a throwaway sentinel here (documented contract).
        ctx = ProbeContext(session=object(), base=base)
        findings = await registry.get(_PROBE).fn(ctx)
        assert len(findings) == 1
        finding = findings[0]
        assert finding["category"] == "request_smuggling"
        recipe = finding["verification_recipe"]
        assert recipe["oracle"] == "http_desync"
        # The per-run token is the oracle round-trip channel; it must NOT leak
        # into any human-facing field (evidence/title), only recipe.token.
        token = recipe["token"]
        assert token not in finding["evidence"]
        assert token not in finding["title"]
        oracle = build_oracle_from_finding(finding, object(), "normal")
        assert oracle is not None
        # End-to-end: the rebuilt oracle independently re-proves the desync
        # against the still-running lab, not just that it constructs.
        res = await oracle.verify()
        assert res.passed
    finally:
        await lab.stop()


def _oracle_clte_payload(host: str, token: str, smuggled_path: str = "/smuggled") -> bytes:
    # Byte-for-byte copy of the wire shape engine/oracles.py
    # _build_http_desync_oracle constructs at verify time. Kept here (not imported
    # from the closure, which does not expose it) so this test fails loudly if
    # EITHER the probe or the oracle changes the CL.TE wire shape and they drift.
    smuggled = (
        f"GET {smuggled_path}?token={token} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "\r\n"
    )
    body = "0\r\n\r\n" + smuggled
    body_bytes = body.encode()
    head = (
        "POST / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
    )
    return head.encode() + body_bytes


def test_smuggling_probe_wire_shape_matches_desync_oracle_byte_for_byte():
    host, token = "example.test", "PTAISMUGdeadbeef"
    assert _clte_payload(host, token) == _oracle_clte_payload(host, token)


def test_smuggling_probe_smuggled_path_matches_oracle_default():
    assert _SMUGGLED_PATH == "/smuggled"


def test_smuggling_probe_token_is_per_run_unique():
    host = "example.test"
    import secrets

    t1 = "PTAISMUG" + secrets.token_hex(8)
    t2 = "PTAISMUG" + secrets.token_hex(8)
    assert t1 != t2
    assert _clte_payload(host, t1) != _clte_payload(host, t2)


@pytest.mark.asyncio
async def test_smuggling_probe_abstains_on_https_base():
    ctx = ProbeContext(session=object(), base="https://127.0.0.1:1")
    findings = await registry.get(_PROBE).fn(ctx)
    assert findings == []


@pytest.mark.asyncio
async def test_smuggling_probe_safe_control_returns_nothing():
    lab = DesyncLab(port=0, vulnerable=False)
    await lab.start()
    try:
        base = f"http://{lab.host}:{lab.port}"
        ctx = ProbeContext(session=object(), base=base)
        findings = await registry.get(_PROBE).fn(ctx)
        assert findings == []
    finally:
        await lab.stop()


@pytest.mark.asyncio
async def test_smuggling_probe_abstains_on_connection_error():
    ctx = ProbeContext(session=object(), base="http://127.0.0.1:1")
    findings = await registry.get(_PROBE).fn(ctx)
    assert findings == []


def test_smuggling_probe_registered_and_bug_class_conformant():
    spec = registry.get(_PROBE)
    assert spec is not None
    assert spec.bug_class in BUG_CLASSES


def test_smuggling_probe_tier_is_experimental():
    spec = registry.get(_PROBE)
    assert spec is not None
    assert spec.tier == "experimental"


@pytest.mark.parametrize("refused_by", ["", "scope", "halt", "budget"])
async def test_smuggling_probe_opens_no_socket_the_scan_may_not_open(refused_by):
    """The probe talks past the guarded primitives, so it has to ask for itself."""
    token = scope.set_current_scope(scope.ScopeEnforcer(allowed_targets=["127.0.0.1"], excluded_targets=["127.0.0.1"] if refused_by == "scope" else []))
    lab = DesyncLab(port=0)
    await lab.start()
    try:
        async with client_session(extras={"respect_rate_limits": True}) as session:
            extras = primitives._session_extras(session)
            if refused_by == "halt":
                adaptive_pacing.halt(primitives._pacing_state(extras), "the target blocks us")
            if refused_by == "budget":
                from engine.probe_budget import RequestMeter

                extras["_probe_meter"] = RequestMeter(limit=0)
            findings = await registry.get(_PROBE).fn(ProbeContext(session=session, base=f"http://{lab.host}:{lab.port}"))
    finally:
        scope.reset_current_scope(token)
        reset_shared_pacing_state()  # the halt would stop every later test in this process
        await lab.stop()

    assert len(findings) == (0 if refused_by else 1)
