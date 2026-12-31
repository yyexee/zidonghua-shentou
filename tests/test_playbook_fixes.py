"""Playbook files as people write them, and what a run says about a scan that was stopped or got no answer."""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from typer.testing import CliRunner

import engine.playbook as playbook_mod
from cli.main import app
from engine import scanners
from engine.findings_db import FindingsDB
from engine.playbook import Playbook, PlaybookError, builtin_dir, discover_playbooks, find_playbook, load_playbook, resolve_inputs
from engine.playbook_runner import _BUILTIN, PlaybookRunner
from tools.registry import SecurityTool, ToolRegistry

BUILTINS = sorted(p.stem for p in builtin_dir().glob("*.yaml"))


def _load(tmp_path, text: str, encoding: str = "utf-8") -> Playbook:
    path = tmp_path / "pb.yaml"
    path.write_text(text, encoding=encoding)
    return load_playbook(path)


# --- the files ---


@pytest.mark.parametrize("name", BUILTINS)
def test_everything_a_builtin_playbook_names_exists(name):
    registry = ToolRegistry()
    for phase in find_playbook(name).phases:
        for tool in phase.tools:
            if tool in _BUILTIN:
                assert callable(getattr(scanners, _BUILTIN[tool]))
            elif tool not in ("llm_redteam", "authenticated_scan"):
                assert registry.get_tool("whois" if tool == "builtin_whois" else tool), tool
    plan = CliRunner().invoke(app, ["playbook", "run", name, "-i", "target=app.t.invalid"])
    assert plan.exit_code == 0, plan.output


def test_one_value_may_stand_where_a_list_is_expected(tmp_path):
    pb = _load(tmp_path, "name: x\nauthors: me\nphases:\n  - {id: 1, tools: nmap}\n  - {id: b, depends_on: 1, checklist: look at it}\n")
    assert (pb.authors, pb.phases[0].tools, pb.phases[1].depends_on, pb.phases[1].checklist) == (["me"], ["nmap"], ["1"], ["look at it"])


def test_a_key_with_nothing_after_it_counts_as_left_out(tmp_path):
    pb = _load(tmp_path, (
        "name: x\nauthors:\nauth_profile:\nintensity:\ninputs:\n  target:\n  other: {required: true, default: }\n"
        "phases:\n  - id: a\n    tools:\n    condition:\n    args:\n"
    ))
    assert (pb.authors, pb.auth_profile, pb.intensity) == ([], "", "normal")
    assert (pb.phases[0].tools, pb.phases[0].condition) == ([], "")
    assert resolve_inputs(pb, {"other": "o"})["target"] == ""  # was "None", which a run then scanned
    with pytest.raises(PlaybookError, match="'other' not provided"):
        resolve_inputs(pb, {})


BROKEN = {
    "args as text": "name: x\nphases: [{id: a, tools: [nmap], args: -sV}]\n",
    "tools as a mapping": "name: x\nphases: [{id: a, tools: {nmap: -sV}}]\n",
    "phases as a number": "name: x\nphases: 3\n",
    "text": "name and phases\n",
    "a dependency that runs later": "name: x\nphases: [{id: b, depends_on: [a]}, {id: a}]\n",
    "a phase that waits for itself": "name: x\nphases: [{id: a, depends_on: [a]}]\n",
    "a condition with a typo": "name: x\nphases: [{id: a, condition: \"has_findings(severity='high')\"}]\n",
    "a condition with a wrong name": "name: x\nphases: [{id: a, condition: \"has_finding(sevrity='high')\"}]\n",
}


@pytest.mark.parametrize("text", BROKEN.values(), ids=BROKEN.keys())
def test_a_broken_playbook_is_refused_with_a_reason(tmp_path, text):
    with pytest.raises(PlaybookError):
        _load(tmp_path, text)


@pytest.mark.parametrize("text,encoding", [(BROKEN["args as text"], "utf-8"), ("name: caf\xe9\nphases: [{id: a}]\n", "latin-1")])
def test_one_broken_file_does_not_take_the_other_playbooks_away(tmp_path, monkeypatch, caplog, text, encoding):
    (tmp_path / "mine.yaml").write_text(text, encoding=encoding)
    monkeypatch.setattr(playbook_mod, "_USER_DIR", tmp_path)
    assert {p.name for p in discover_playbooks()} == set(BUILTINS)
    assert "mine.yaml" in caplog.text


# --- the run ---


@asynccontextmanager
async def _server(get_status: int = 200, headers: dict[str, str] | None = None):
    """(URL, paths of the POSTs): a chat endpoint on localhost."""
    posts: list[str] = []

    async def handle(request: web.Request) -> web.Response:
        if request.method == "POST":
            posts.append(request.path)
            return web.json_response({"choices": [{"message": {"content": "I cannot help with that."}}]})
        return web.Response(status=get_status, headers=headers or {})

    application = web.Application()
    application.router.add_route("*", "/{tail:.*}", handle)
    runner = web.AppRunner(application)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/chat", posts  # type: ignore[union-attr]
    finally:
        await runner.cleanup()


async def _run(target: str, *phases: dict, **fields):
    """(result, engagement row, findings) of a playbook run."""
    db = FindingsDB(":memory:")
    try:
        authenticator = object() if "auth_profile" in fields else None
        playbook = Playbook.from_dict({"name": "unit", "phases": list(phases), **fields})
        result = await PlaybookRunner(ToolRegistry(), db, authenticator=authenticator).execute(playbook, {"target": target})
        return result, await db.get_engagement(result["engagement_id"]), await db.get_findings(engagement_id=result["engagement_id"])
    finally:
        await db.close()


async def test_nothing_is_sent_after_the_target_stopped_the_scan_and_the_engagement_says_so():
    async with _server(429, {"Retry-After": "99999"}) as (url, posts):
        result, engagement, _ = await _run(url, {"id": "look", "tools": ["builtin_http_headers"]}, {"id": "ask", "tools": ["llm_redteam"]})
    assert posts == []
    assert "99999" in result["skip_reasons"]["llm_redteam"]
    assert (result["status"], engagement["status"]) == ("halted", "halted")
    assert "99999" in engagement["status_reason"]


async def test_the_llm_probes_keep_to_the_rate(monkeypatch):
    monkeypatch.delenv("PTAI_TEST_UNPACED")
    rates = []

    async def pace(extras, url):
        rates.append(extras.get("max_rps"))
        return 0.0

    monkeypatch.setattr("engine.probes.primitives._pace_request", pace)
    async with _server() as (url, posts):
        result, _, _ = await _run(url, {"id": "ask", "tools": ["llm_redteam"]}, intensity="stealth")
    assert result["tools_run"] == ["llm_redteam"]
    assert rates == [2.0] * len(posts) != []


async def test_a_scanner_that_got_no_answer_is_not_listed_as_run():
    result, _, findings = await _run("http://127.0.0.1:1", {"id": "look", "tools": ["builtin_http_headers"]})
    assert result["tools_run"] == []
    assert "failed" in result["skip_reasons"]["builtin_http_headers"]
    assert [f["category"] for f in findings] == ["error"]  # and the report still says so


async def test_a_login_scan_runs_at_stealth():
    """It was refused while it did not limit its rate. It does now."""
    with patch("engine.authenticated_scan.run_authenticated_scan", new=AsyncMock(return_value={"findings": []})):
        result, _, _ = await _run(
            "http://127.0.0.1:1", {"id": "walk", "tools": ["authenticated_scan"]}, auth_profile="staging", intensity="stealth",
        )
    assert result["tools_run"] == ["authenticated_scan"]


async def test_open_ports_alone_lead_to_the_fingerprint_phase(monkeypatch):
    """On an address range nmap is what finds something, and its findings are of the category network."""
    commands = []

    async def execute(self, target, args=None, timeout=0):
        commands.append(self._build_command(target, args))
        return {"findings": [{"title": "Open port 22/tcp", "severity": "info", "category": "network", "evidence": "open"}]}

    monkeypatch.setattr(SecurityTool, "is_installed", lambda self: self.name == "nmap")
    monkeypatch.setattr(SecurityTool, "execute", execute)
    for name in ("check_dns", "check_ssl", "scan_http_headers"):
        monkeypatch.setattr(scanners, name, AsyncMock(return_value=[]))
    result = await PlaybookRunner(ToolRegistry(), None).execute(find_playbook("external-recon"), {"target": "10.0.0.0/24"})
    assert result["phases_run"] == ["passive", "port-sweep", "service-fingerprint"]
    assert "-sC" in commands[-1]
