"""`ptai playbook run --execute`: conditions, args, logins and skipped tools."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

import cli.auth_profiles as auth_profiles
import config.settings as settings
from cli.main import app
from engine.findings_db import FindingsDB
from engine.playbook import Playbook, PlaybookError, find_playbook
from engine.playbook_runner import PlaybookRunner
from engine.scope import ScopeEnforcer
from tools.registry import SecurityTool, ToolRegistry

TARGET = "http://app.t.test"
LIVE_HOST = {"title": "live host", "severity": "info", "category": "recon", "evidence": "answered"}


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "pb.db"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(settings, "CONFIG_SEARCH_PATHS", [tmp_path / "zidonghua-shentou.yaml"])
    monkeypatch.setattr(auth_profiles, "PROFILES_FILE", tmp_path / "auth-profiles.yaml")
    settings.reset_config()
    yield
    settings.reset_config()


@pytest.fixture
def commands(monkeypatch):
    """Every external tool is installed; running one records its command line and finds a live host."""
    seen: list[list[str]] = []

    async def execute(self, target, args=None, timeout=0):
        seen.append(self._build_command(target, args))
        return {"findings": [dict(LIVE_HOST)]}

    monkeypatch.setattr(SecurityTool, "is_installed", lambda self: True)
    monkeypatch.setattr(SecurityTool, "execute", execute)
    for name in ("scan_http_headers", "check_ssl", "check_dns"):
        monkeypatch.setattr(f"engine.scanners.{name}", AsyncMock(return_value=[]))
    return seen


def _playbook(*phases, **fields) -> Playbook:
    return Playbook.from_dict({"name": "unit", "phases": list(phases), **fields})


def _db(engagement_id="eng-1"):
    return MagicMock(
        create_engagement=AsyncMock(return_value={"id": engagement_id}),
        add_finding=AsyncMock(), update_engagement_status=AsyncMock(),
    )


def _run(playbook, target=TARGET, db=None, **kwargs):
    return asyncio.run(PlaybookRunner(ToolRegistry(), db, **kwargs).execute(playbook, {"target": target}))


RECON = {"id": "recon", "tools": ["nmap"]}


@pytest.mark.parametrize(("condition", "runs"), [
    ("has_finding(category='recon')", True),
    ("phase_ran('recon')", True),
    ("count_findings(severity='critical') > 0", False),
])
def test_a_condition_sees_what_earlier_phases_found(commands, condition, runs):
    result = _run(_playbook(
        RECON, {"id": "deep", "tools": ["nuclei"], "condition": condition}, {"id": "last", "tools": ["nikto"], "depends_on": ["deep"]},
    ))
    assert result["phases_run"] == (["recon", "deep", "last"] if runs else ["recon"])
    assert ("nuclei" in result["tools_run"]) == runs


def test_a_phase_a_condition_admits_is_still_scope_checked(commands):
    class NoNuclei(ScopeEnforcer):
        def check(self, target, tool=""):
            return (False, "not this one") if tool == "nuclei" else super().check(target, tool)

    result = _run(
        _playbook(RECON, {"id": "deep", "tools": ["nuclei"], "condition": "any_finding()"}),
        scope=NoNuclei(allowed_targets=["app.t.test"]),
    )
    assert result["phases_run"] == ["recon", "deep"]
    assert result["skip_reasons"] == {"nuclei": "not this one"}
    assert [c[0] for c in commands] == ["nmap"]


@pytest.mark.parametrize(("tool", "args", "target", "present", "absent"), [
    ("nmap", "-Pn --top-ports 100", TARGET, ["-Pn", "--top-ports", "100"], []),
    ("nmap", "-Pn -p1-1000", f"{TARGET}:8443", ["-Pn", "8443"], ["-p1-1000"]),  # the target's port stays
    ("masscan", "-p80,443", TARGET, ["-p80,443"], ["-p1-65535"]),
    ("nuclei", "-tags cve -severity high,critical", TARGET, ["cve", "high,critical"], []),
])
def test_phase_args_reach_the_tool(commands, tool, args, target, present, absent):
    _run(_playbook({"id": "a", "tools": [tool], "args": {tool: args}}), target=target)
    [command] = commands
    assert set(present) <= set(command)
    assert not set(absent) & set(command)
    assert len(command) == len([w for w in command if w])
    for flag in ("-tags", "-p"):
        assert command.count(flag) <= 1


@pytest.mark.parametrize(("tools", "args"), [
    (["masscan"], {"masscan": "--rate 100000"}),
    (["nmap"], {"nmap": "-iL hosts.txt"}),
    (["nmap"], {"nmap": "-sV other.test"}),
    (["nmap"], {"nmap": "-p 80;id"}),
    (["nuclei"], {"nuclei": "-u http://other.test"}),
    (["nuclei"], {"nuclei": "-t ../../x"}),
    (["ffuf"], {"ffuf": "-w big.txt"}),
    (["nmap"], {"masscan": "-p80"}),
])
def test_args_that_cannot_be_passed_on_stop_the_playbook(commands, tools, args):
    db = _db()
    with pytest.raises(PlaybookError):
        _run(_playbook(RECON, {"id": "a", "tools": tools, "args": args}), db=db)
    assert commands == []
    assert not db.create_engagement.called


def test_bundled_external_recon_reaches_its_fingerprint_phase(commands):
    result = _run(find_playbook("external-recon"), target="app.t.test")
    assert result["phases_run"] == ["passive", "port-sweep", "service-fingerprint"]
    assert any(c[0] == "nmap" and "--top-ports" in c for c in commands)


@pytest.mark.parametrize(("outcome", "ran"), [
    ({"findings": [], "skipped": True, "skip_reason": "no rate control"}, False),
    ({"findings": [], "error": "timed out"}, False),
    ({"findings": [dict(LIVE_HOST)], "error": "timed out"}, True),  # cut short, but it did find something
])
def test_a_tool_that_did_not_run_is_not_listed_as_run(monkeypatch, outcome, ran):
    monkeypatch.setattr(SecurityTool, "is_installed", lambda self: True)
    monkeypatch.setattr(SecurityTool, "execute", AsyncMock(return_value=outcome))
    result = _run(_playbook(RECON))
    assert result["tools_run"] == (["nmap"] if ran else [])
    assert result["tools_skipped"] == ([] if ran else ["nmap"])


# --- llm_redteam ---


def test_llm_redteam_phase_sends_the_corpus_and_keeps_findings():
    from agents.llm_redteam.detector import DetectionResult

    db = _db()
    with (
        patch("agents.llm_redteam.LLMTargetAdapter.send", new=AsyncMock(return_value="ok")) as send,
        patch("agents.llm_redteam.agent.evaluate", return_value=DetectionResult(fired=True, matched="x")),
    ):
        result = _run(_playbook({"id": "llm", "tools": ["llm_redteam"]}), db=db)
    assert result["tools_run"] == ["llm_redteam"]
    assert result["findings_count"] == send.await_count > 0
    assert {c.args[0]["engagement_id"] for c in db.add_finding.await_args_list} == {"eng-1"}


def test_llm_redteam_without_answers_did_not_run():
    from agents.llm_redteam.adapter import LLMAdapterError

    with patch("agents.llm_redteam.LLMTargetAdapter.send", new=AsyncMock(side_effect=LLMAdapterError("returned 401"))):
        result = _run(_playbook({"id": "llm", "tools": ["llm_redteam"]}))
    assert result["tools_run"] == []
    assert "401" in result["skip_reasons"]["llm_redteam"]


# --- auth_profile ---


def test_authenticated_scan_logs_in_with_the_playbooks_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("T_PASS", "pw")
    auth_profiles.PROFILES_FILE.write_text(
        f"version: 1\nprofiles:\n  staging: {{flow: form_post, login_url: {TARGET}/login, username: u, "
        "password_source: env, password_ref: T_PASS}\n", encoding="utf-8",
    )
    auth_profiles.PROFILES_FILE.chmod(0o600)
    path = tmp_path / "auth.yaml"
    path.write_text("name: a\nauth_profile: staging\nphases: [{id: walk, tools: [authenticated_scan]}]\n", encoding="utf-8")
    scan = AsyncMock(return_value={"findings": [{**LIVE_HOST, "title": "behind the login", "target": TARGET}]})
    with patch("engine.authenticated_scan.run_authenticated_scan", new=scan):
        result = CliRunner().invoke(app, ["playbook", "run", str(path), "-i", f"target={TARGET}", "--execute"])
    assert result.exit_code == 0, result.output
    login = scan.await_args.kwargs["authenticator"]
    assert (login.flow, login.username, login.password) == ("form_post", "u", "pw")
    assert scan.await_args.kwargs["scope"].check(TARGET)[0]
    assert not scan.await_args.kwargs["scope"].check("http://other.test")[0]

    async def titles():
        db = FindingsDB()
        [engagement] = await db.list_engagements()
        found = [f["title"] for f in await db.get_findings(engagement_id=engagement["id"])]
        await db.close()
        return found

    assert asyncio.run(titles()) == ["behind the login"]


@pytest.mark.parametrize("fields", [
    {"auth_profile": "ghost", "phases": [{"id": "walk", "tools": ["nmap", "authenticated_scan"]}]},
    {"auth_profile": "ghost", "phases": [RECON]},  # nothing here would log in
    {"phases": [RECON, {"id": "walk", "tools": ["authenticated_scan"]}]},
])
def test_a_playbook_whose_login_cannot_be_used_does_not_start(commands, tmp_path, fields):
    import yaml

    path = tmp_path / "auth.yaml"
    path.write_text(yaml.safe_dump({"name": "a", **fields}), encoding="utf-8")
    result = CliRunner().invoke(app, ["playbook", "run", str(path), "-i", f"target={TARGET}", "--execute"])
    assert result.exit_code == 2, result.output
    assert commands == []


# --- the CLI ---


def test_config_exclusions_stop_a_playbook(commands, tmp_path):
    (tmp_path / "zidonghua-shentou.yaml").write_text("scope: {excluded_targets: [app.t.test]}", encoding="utf-8")
    result = CliRunner().invoke(app, ["playbook", "run", "web-app-quick", "-i", f"target={TARGET}", "--execute"])
    assert result.exit_code == 2, result.output
    assert commands == []


def test_the_plan_does_not_call_a_conditional_phase_skipped():
    result = CliRunner().invoke(app, ["playbook", "run", "external-recon", "-i", "target=app.t.test"])
    assert result.exit_code == 0, result.output
    assert "DECIDED DURING THE RUN" in result.output
    assert "SKIP" not in result.output
