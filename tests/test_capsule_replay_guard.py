"""A capsule may come from a stranger, so a replay talks to the allowed hosts and to nothing else.

``test_capsule_replay_scope.py`` covers the check of the recipe before anything
is built. This file covers the requests themselves, on two names of one local
server: 127.0.0.1 is allowed, ``localhost`` stands for every other host.
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager

import aiohttp
import pytest
from aiohttp import web

import engine.capsule as capsule_mod
from engine.capsule import CapsuleScopeError, build_capsule, is_replayable, replay_capsule, verify_capsule_integrity
from engine.chain_capsule import build_chain_capsule, replay_chain_capsule
from engine.http_client import client_session
from engine.oracles import _RECIPE_BUILDERS
from engine.receipt import OracleKind, Receipt, Replay, Verdict
from engine.scope import ScopeEnforcer, get_current_scope, reset_current_scope, set_current_scope

ALLOWED = ["127.0.0.1"]


@asynccontextmanager
async def _server():
    """(port, hits): every request as (host asked for, path)."""
    hits: list[tuple[str, str]] = []

    async def handle(request: web.Request) -> web.StreamResponse:
        hits.append((request.host.split(":")[0], request.path))
        if request.path == "/away":
            raise web.HTTPTemporaryRedirect(f"http://localhost:{port}/landed")
        if request.path == "/fetch":  # fetches any URL it is given
            return web.Response(text="internal page 9f3" if request.query.get("u") == "http://127.0.0.1:1/internal" else "nothing")
        return web.Response(text=f"<html>{request.query.get('q', '')}</html>", content_type="text/html")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    try:
        yield port, hits
    finally:
        await runner.cleanup()


def _finding(target: str, recipe: dict) -> dict:
    return {"id": "f1", "title": "t", "target": target, "severity": "high", "verification_recipe": recipe}


def _capsule(target: str, recipe: dict) -> dict:
    receipt = Receipt(
        finding_id="f1", verdict=Verdict.verified, oracle_kind=OracleKind.idempotent_replay, replay=Replay(successes=3, attempts=3),
    )
    return build_capsule(_finding(target, recipe), receipt)


def _recipe_naming(base: str, kind: str) -> dict:
    """A recipe any builder accepts, with ``base`` in every field that one of them sends to."""
    recipe = {
        "oracle": kind,
        "url": f"{base}/x", "victim_url": f"{base}/x/1", "url_template": f"{base}/x/{{id}}?q={{payload}}",
        "store_url": f"{base}/store", "read_url": f"{base}/read", "control_url": f"{base}/control",
        "user_template": f"{base}/users/{{id}}", "collection_url": f"{base}/users", "verify_url": f"{base}/me",
        "param": "q", "payload": {"a": "1"} if kind == "race_condition" else "{{137*97}}", "polyglot": "{{137*97}}", "marker": "13289",
        "expect_id": "1", "ids": [1, 2], "field": "role", "value": "admin", "bad_value": -5, "token": "abc123", "canary": "c4n4ry",
        "header_name": "X-Test", "header_value": "1", "forged_token": "a.b.c", "poison_host": "poison.invalid", "probe_url": "http://127.0.0.1:1/internal",
        "xml_payload": "<a/>", "username_field": "email", "true_payload": "1 or 1", "false_payload": "1 or 2", "control_payload": "zz",
        "attack_body": {"a": "while(true){}"}, "control_body": {"a": "1"}, "provider": "example", "secret": "s3cr3t-s3cr3t-s3cr3t",
    }
    return recipe


# asrep opens no HTTP connection and has its own test below.
@pytest.mark.parametrize("kind", sorted(set(_RECIPE_BUILDERS) - {"asrep", "dom_xss"}))
async def test_every_oracle_is_held_to_the_allowed_hosts_when_it_sends(kind, monkeypatch):
    """The recipe check is switched off here: a field it does not know yet must change nothing."""
    monkeypatch.setattr(capsule_mod, "_capsule_request_hosts", lambda finding: ALLOWED)
    async with _server() as (port, hits), client_session(extras={"verify_credentials": True}) as session:
        other = f"http://localhost:{port}"
        receipt = await replay_capsule(_capsule(f"{other}/x?q=1", _recipe_naming(other, kind)), session, "safe", allowed_hosts=ALLOWED)
    assert receipt is not None, "give the recipe above what this oracle needs, or nothing is tested"
    assert receipt.verdict == Verdict.candidate
    assert hits == []


async def test_the_browser_of_the_dom_xss_oracle_is_held_to_them_too(monkeypatch):
    from engine.playwright_chromium import govern_context
    from engine.probes.web import dom_xss

    went: dict[str, bool] = {}

    class Route:
        def __init__(self, url: str) -> None:
            self.request = type("Request", (), {"url": url, "headers": {}})()

        async def abort(self) -> None:
            went[self.request.url] = False

        async def continue_(self, **_: object) -> None:
            went[self.request.url] = True

    class Context:
        async def route(self, _pattern: str, handler) -> None:
            self.handler = handler

    async def browse(url: str) -> list[str]:
        context = Context()
        await govern_context(context)
        for request in (url, "http://localhost:9/asset.js"):
            await context.handler(Route(request))
        return []

    monkeypatch.setattr(dom_xss, "collect_dialog_messages", browse)
    page = "http://127.0.0.1:9/#/search?q=x"
    recipe = {"oracle": "dom_xss", "url": page, "control_url": page + "y", "canary": "c4n4ry"}
    async with client_session() as session:
        await replay_capsule(_capsule(page, recipe), session, "safe", allowed_hosts=ALLOWED)
    assert went == {page: True, page + "y": True, "http://localhost:9/asset.js": False}


@pytest.mark.parametrize("allowed", [ALLOWED, [*ALLOWED, "10.9.9.9"]], ids=["one host", "two hosts"])
@pytest.mark.parametrize("chain", [False, True], ids=["capsule", "chain"])
async def test_a_redirect_to_another_host_is_not_followed(allowed, chain):
    async with _server() as (port, hits), client_session() as session:
        away = f"http://127.0.0.1:{port}/away"
        recipe = {"oracle": "error_signature", "url": away, "marker": "Traceback", "payload": {"a": 1}}
        if chain:
            await replay_chain_capsule(build_chain_capsule({"id": "c"}, [{"finding": _finding(away, recipe)}]), session, "safe", allowed)
        else:
            await replay_capsule(_capsule(away, recipe), session, "safe", allowed_hosts=allowed)
    assert hits == [("127.0.0.1", "/away")] * 2


async def test_an_id_cannot_rewrite_the_host():
    async with _server() as (port, hits), client_session() as session:
        recipe = {"oracle": "sequential_idor", "url_template": "http://127.0.0.1:{id}", "ids": [f"1@localhost:{port}/a", f"1@localhost:{port}/b"]}
        await replay_capsule(_capsule(f"http://127.0.0.1:{port}/", recipe), session, "safe", allowed_hosts=ALLOWED)
    assert hits == []


OFF_HOST = [
    ("stored_xss", "store_url", "http://evil.example/s"),
    ("stored_ssti", "read_url", "http://evil.example/r"),
    ("mass_assignment", "user_template", "http://evil.example/u/{id}"),
    ("mass_assignment", "collection_url", "http://evil.example/u"),
    ("leaked_credential", "verify_url", "http://evil.example/me"),
    ("dom_xss", "control_url", "http://evil.example/"),
    ("asrep", "dc", "evil.example"),
    ("data_exposure", "url", "http://t.invalid@evil.example/"),
    ("data_exposure", "url", "http://t.invalid\\@evil.example/"),
    ("data_exposure", "url", "http://t.invalid.evil.example/"),
    ("data_exposure", "url", "http://[::1]/"),
    ("data_exposure", "url", "http://2130706433/"),
    ("data_exposure", "url", "http://[::1"),
]


@pytest.mark.parametrize("kind,field,url", OFF_HOST)
async def test_a_recipe_naming_another_host_is_refused_before_anything_is_built(kind, field, url, monkeypatch):
    import engine.oracles as oracles

    def build(*_: object) -> None:
        raise AssertionError("built an oracle")

    monkeypatch.setattr(oracles, "build_oracle_from_finding", build)
    capsule = _capsule("http://t.invalid/x", {**_recipe_naming("http://t.invalid", kind), "dc": "t.invalid", field: url})
    with pytest.raises(CapsuleScopeError):
        await replay_capsule(capsule, object(), allowed_hosts=["t.invalid"])


@pytest.mark.parametrize("control", ["http://127.0.0.1:1/", "http://ptai-ssrf-control.invalid/", "http://localhost:1/"])
async def test_an_ssrf_capsule_still_replays(control):
    """Its probe_url and control_url are values the target is given. ptai never connects to them."""
    async with _server() as (port, hits), client_session() as session:
        fetch = f"http://127.0.0.1:{port}/fetch"
        recipe = {"oracle": "ssrf", "url": fetch, "param": "u", "probe_url": "http://127.0.0.1:1/internal", "control_url": control, "marker": "9f3"}
        receipt = await replay_capsule(_capsule(fetch, recipe), session, "safe", allowed_hosts=ALLOWED)
    assert receipt is not None and receipt.verdict == Verdict.verified
    assert len(hits) == 4


async def test_one_plain_session_replays_capsules_of_two_hosts():
    """The settings of the first replay blocked the second, and on a plain aiohttp session the first one too."""
    async with _server() as (port, hits), aiohttp.ClientSession() as session:
        for host in ("127.0.0.1", "localhost"):
            capsule = _capsule(f"http://{host}:{port}/search?q=1", {"oracle": "http_reflect", "param": "q"})
            receipt = await replay_capsule(capsule, session, "safe", allowed_hosts=[host])
            assert receipt is not None and receipt.verdict == Verdict.verified, host
            assert getattr(session, "_ptai_extras", None) is None
    assert get_current_scope() is None


async def test_the_scope_of_the_caller_still_counts():
    outer = set_current_scope(ScopeEnforcer(allowed_targets=["127.0.0.0/8"], excluded_targets=ALLOWED))
    try:
        async with _server() as (port, hits), client_session() as session:
            capsule = _capsule(f"http://127.0.0.1:{port}/search?q=1", {"oracle": "http_reflect", "param": "q"})
            await replay_capsule(capsule, session, "safe", allowed_hosts=ALLOWED)
    finally:
        reset_current_scope(outer)
    assert hits == []


@pytest.mark.parametrize("extras,expected", [({}, 2.0), ({"max_rps": 1.0}, 1.0)], ids=["from the intensity", "set by the caller"])
async def test_a_replay_is_paced(extras, expected, monkeypatch):
    monkeypatch.delenv("PTAI_TEST_UNPACED")
    seen = []

    async def get(session, url, **_):
        seen.append(session._ptai_extras.get("max_rps"))
        return 0, {}, ""

    monkeypatch.setattr("engine.probes.primitives.http_get", get)
    async with client_session(extras=extras) as session:
        await replay_capsule(_capsule("http://t.invalid/?q=1", {"oracle": "http_reflect"}), session, "safe", allowed_hosts=["t.invalid"])
    assert seen == [expected] * 2


async def test_a_capsule_cannot_make_it_flood_the_target(monkeypatch, caplog):
    monkeypatch.setattr(capsule_mod, "_MAX_REPLAY_REQUESTS", 10, raising=False)
    async with _server() as (port, hits), client_session() as session:
        base = f"http://127.0.0.1:{port}"
        recipe = {"oracle": "sequential_idor", "url_template": base + "/u/{id}", "ids": list(range(40))}
        await replay_capsule(_capsule(base, recipe), session, "safe", allowed_hosts=ALLOWED)
    assert len(hits) == 10
    assert "stopped sending after 10 requests" in caplog.text


@pytest.mark.parametrize("content", [[], "text", {"finding": "text"}, {"finding": {"target": 5, "verification_recipe": {"oracle": "ssti"}}}])
def test_a_json_file_that_is_no_capsule_is_said_to_be_none(content, tmp_path):
    from typer.testing import CliRunner

    from cli.main import app

    assert not verify_capsule_integrity(content)
    assert not is_replayable(content)
    path = tmp_path / "other.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    result = CliRunner().invoke(app, ["replay", str(path)])
    assert result.exit_code == 2, result.output
    assert "no replayable oracle" in result.output
