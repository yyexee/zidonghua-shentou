"""An agent that tested nothing must not look like an agent that found nothing."""

from __future__ import annotations

import threading
from unittest.mock import AsyncMock, MagicMock

import pytest

from agents.ad.ad_agent import ADAgent
from agents.api_security.api_security_agent import APISecurityAgent
from agents.cloud.cloud_agent import CloudAgent
from agents.credential_tester.credential_tester_agent import CredentialTesterAgent
from agents.mobile.mobile_agent import MobileAgent
from agents.recon.recon_agent import ReconAgent
from agents.social_engineer.social_engineer_agent import SocialEngineerAgent
from agents.vuln_scanner.vuln_scanner_agent import VulnScannerAgent
from agents.wireless.wireless_agent import WirelessAgent
from cli.main import _saved_gap
from engine.findings_db import FindingsDB
from engine.orchestrator import AgentOrchestrator
from engine.probes import ProbeContext
from engine.probes.ad.asrep import probe_asrep_roast

from .conftest import make_tool_registry_mock

RUNS = {
    "recon": (ReconAgent, ("t.test",)),
    "ad": (ADAgent, ("dc.test", "corp.test")),
    "api": (APISecurityAgent, ("http://t.test",)),
    "cloud": (CloudAgent, ("aws", "account")),
    "mobile": (MobileAgent, ("app.apk",)),
    "social": (SocialEngineerAgent, ("corp.test",)),
    "vuln": (VulnScannerAgent, ("http://t.test",)),
    "wireless": (WirelessAgent, ("ap",)),
}


async def _run(name: str, registry) -> dict:
    cls, args = RUNS[name]
    agent = cls(registry, MagicMock(add_finding=AsyncMock()))
    run = agent.run_recon if name == "recon" else agent.run_assessment
    return await run(*args, engagement_id="e1")


@pytest.mark.parametrize("name", RUNS)
async def test_no_tool_installed_is_not_a_clean_result(name):
    registry, _ = make_tool_registry_mock(installed=False)
    result = await _run(name, registry)
    assert (result["status"], result["findings_count"]) == ("unsupported", 0)
    assert "nothing was tested" in result["reason"] and "not installed" in result["reason"]


@pytest.mark.parametrize(
    "answer, why",
    [
        ({"exit_code": 0, "stdout": "", "findings": [], "skipped": True, "skip_reason": "out of scope"}, "out of scope"),
        ({"exit_code": -2, "stdout": "", "findings": [], "error": "cannot start"}, "cannot start"),
        ({"exit_code": 2, "stdout": "", "stderr": "flag provided but not defined", "findings": []}, "flag provided"),
        ({"error": "Tool 'x' not found", "findings": []}, "not found"),
    ],
)
async def test_tools_that_all_fail_are_not_a_clean_result(answer, why):
    registry, tool = make_tool_registry_mock()
    tool.execute = AsyncMock(return_value=answer)
    result = await _run("vuln", registry)
    assert result["status"] == "unsupported"
    assert why in result["reason"]


@pytest.mark.parametrize(
    "answers",
    [
        [{"exit_code": 0, "stdout": "", "findings": []}] * 2,
        [{"exit_code": 0, "skipped": True, "skip_reason": "no", "findings": []}, {"exit_code": 0, "findings": []}],
        # Cut short after two minutes: part of it was tested.
        [{"exit_code": -1, "stdout": "", "error": "timed out", "findings": []}] * 2,
        # Tools such as nikto may end non-zero after a full scan.
        [{"exit_code": 1, "stdout": "scanned 6000 paths", "findings": []}] * 2,
    ],
)
async def test_one_tool_that_ran_completes_the_assessment(answers):
    registry, tool = make_tool_registry_mock()
    tool.execute = AsyncMock(side_effect=answers)
    result = await _run("vuln", registry)
    assert result["status"] == "complete"


async def test_credentials_that_were_never_tried_are_not_a_clean_result():
    registry, _ = make_tool_registry_mock()
    agent = CredentialTesterAgent(registry, MagicMock(add_finding=AsyncMock()))
    result = await agent.run_assessment("t.test", userlist="users.txt", wordlist="words.txt")
    assert result["status"] == "unsupported"
    assert "no login was tried" in result["reason"]


async def test_a_platform_name_in_capitals_gets_its_static_tools():
    registry, _ = make_tool_registry_mock(installed=False)
    result = await MobileAgent(registry, MagicMock()).run_assessment("app.apk", platform="Android")
    assert "jadx" in result.get("reason", "")


@pytest.mark.parametrize("status, expected", [("error", "error"), ("unknown", "complete"), ("preauth_required", "complete")])
async def test_a_domain_controller_that_never_answered_is_not_a_clean_result(monkeypatch, status, expected):
    monkeypatch.setattr("engine.probes.ad.asrep.asrep_status", lambda *a: status)
    agent = ADAgent(MagicMock(), MagicMock(add_finding=AsyncMock()))
    result = await agent.run_assessment("10.0.0.1", "corp.test", "e1", credentials={"username": "alice", "password": "x"})
    assert (result["status"], result["findings_count"]) == (expected, 0)
    assert "nothing was tested" in result.get("error", "nothing was tested")


async def test_a_roast_without_a_user_says_so():
    with pytest.raises(RuntimeError, match="user@domain"):
        await probe_asrep_roast(ProbeContext(session=None, base="10.0.0.1"))


async def test_the_kerberos_request_leaves_the_event_loop_free(monkeypatch):
    threads = []
    monkeypatch.setattr("engine.probes.ad.asrep.asrep_status", lambda *a: threads.append(threading.current_thread()) or "asrep")
    found = await probe_asrep_roast(ProbeContext(session=None, base="10.0.0.1", candidate_endpoints=("alice@corp.test",)))
    assert len(found) == 1
    assert threads and threading.main_thread() not in threads


@pytest.mark.parametrize("scope", ["recon", "ad", "cloud", "mobile", "full"])
async def test_a_scan_whose_one_phase_tested_nothing_does_not_complete(monkeypatch, tmp_path, scope):
    """`ptai start --scope ad --fail-on high` without any AD tool exited 0 as complete."""
    registry, _ = make_tool_registry_mock(installed=False)
    monkeypatch.setattr(AgentOrchestrator, "_get_registry", lambda self: registry)
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        orchestrator = AgentOrchestrator(db)
        engagement = await db.create_engagement(target="dc.invalid", scope=scope)
        await orchestrator.start_engagement(engagement)
        # The CLI ends with exit code 5 for a failed phase, and resume runs it again.
        assert set(orchestrator.phase_errors) == ({scope} if scope != "full" else set())
        # An MCP client sees only the engagement, and would take "completed" without findings for a clean target.
        row = await db.get_engagement(engagement["id"])
        assert (row["status"], row["status_reason"]) == ("completed", f"failed phases: {scope}" if scope != "full" else "")
        assert bool(_saved_gap(row)) is (scope != "full"), "ptai ci, diff and resume read this reason"
    finally:
        await db.close()
