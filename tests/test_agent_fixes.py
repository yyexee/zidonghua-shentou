"""What the agents store, send and report around their tools."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import yaml

from agents.ad.ad_agent import ADAgent
from agents.api_security.api_security_agent import APISecurityAgent
from agents.base import BaseAgent
from agents.detection.detection_agent import DetectionAgent
from agents.llm_redteam import LLMRedTeamAgent, LLMTargetAdapter
from agents.recon.recon_agent import ReconAgent
from agents.wireless.wireless_agent import WirelessAgent
from engine.auth_handler import AuthCredentials
from engine.findings_db import FindingsDB
from engine.llm.client import ToolCall
from engine.orchestrator import AgentOrchestrator
from engine.tool_trust import is_trusted_source

from .conftest import make_tool_registry_mock


def _db() -> MagicMock:
    return MagicMock(add_finding=AsyncMock(), add_detection_rule=AsyncMock())


def _stored(db) -> list[dict]:
    return [call.args[0] for call in db.add_finding.await_args_list]


def _base_agent(registry=None) -> BaseAgent:
    return BaseAgent(registry or MagicMock(), _db())


async def test_a_severity_is_stored_whatever_its_case():
    agent = _base_agent()
    for given in ("CRITICAL", " High ", None, "severe"):
        call = ToolCall(id="1", name="store_finding", arguments={"title": f"t {given}", "target": f"{given}.test", "severity": given})
        await agent._execute_tool_call(call, "eng1")
    assert [f["severity"] for f in _stored(agent.db)] == ["critical", "high", "info", "info"]


@pytest.mark.parametrize("extra", [{}, None])
async def test_a_login_never_enters_the_conversation(extra):
    registry, tool = make_tool_registry_mock()
    agent = _base_agent(registry)
    agent.set_auth(AuthCredentials(auth_type="bearer", bearer_token="S3CRET"))
    call = ToolCall(id="1", name="run_nuclei", arguments={"target": "http://t.test", "extra_args": extra})
    await agent._run_security_tool(call)
    tool.execute.assert_awaited_once()
    assert "S3CRET" not in json.dumps(call.arguments)


@pytest.mark.parametrize(
    "run",
    [
        lambda reg, db: ReconAgent(reg, db)._run_port_scan("t.test", "eng1"),
        lambda reg, db: ADAgent(reg, db)._run_deterministic_ad("t.test", "corp", "eng1"),
        lambda reg, db: APISecurityAgent(reg, db)._run_deterministic_api("t.test", "eng1"),
        lambda reg, db: WirelessAgent(reg, db)._run_deterministic_wireless("t.test", "wlan0", "eng1"),
        lambda reg, db: _run_base(reg, db),
    ],
    ids=["recon", "ad", "api", "wireless", "base"],
)
async def test_a_tool_that_runs_out_of_time_is_stopped_by_execute_and_keeps_its_findings(run):
    async def execute(target, args=None, timeout=None):
        # What execute() does on its own timeout. Without one it never returns.
        assert timeout, "the caller has to pass its timeout to execute()"
        return {"exit_code": -1, "error": "timed out", "stdout": "", "findings": [{"title": "found in time"}]}

    registry, tool = make_tool_registry_mock()
    tool.execute = execute
    db = _db()
    outcome = await run(registry, db)
    assert "found in time" in str(outcome) + str(_stored(db))


async def _run_base(registry, db) -> str:
    agent = BaseAgent(registry, db)
    return await agent._run_security_tool(ToolCall(id="1", name="run_nmap", arguments={"target": "t.test"}))


async def test_every_recon_phase_files_its_findings_under_the_engagement():
    registry, tool = make_tool_registry_mock()
    tool.execute = AsyncMock(side_effect=lambda *a, **k: {"findings": [{"title": "x"}]})
    db = _db()
    await ReconAgent(registry, db)._run_deterministic_recon("t.test", "deep", "eng1")
    assert {f["engagement_id"] for f in _stored(db)} == {"eng1"}


async def test_the_notice_that_results_were_cut_off_is_shown():
    registry, _ = make_tool_registry_mock([{"title": str(n)} for n in range(4)])
    agent = ReconAgent(registry, _db())
    agent.PHASE_FINDING_CAPS = {"port_scan": 3}
    await agent._run_port_scan("t.test", "eng1")
    (notice,) = [f for f in _stored(agent.db) if "result cap reached" in f["title"]]
    assert is_trusted_source(notice["tool_source"])


@pytest.mark.parametrize("status", [302, 401, 404, 429])
async def test_a_model_that_never_answered_is_not_reported_clean(status):
    transport = httpx.MockTransport(lambda request: httpx.Response(status, json={"error": "no"}))
    async with httpx.AsyncClient(transport=transport) as client:
        report = await LLMRedTeamAgent(LLMTargetAdapter(url="http://llm.test/v1")).run(client=client)
    assert report.results and all(str(status) in r.error for r in report.results)
    assert (report.fired, report.to_dict()["errors"]) == (0, report.total)


async def test_red_team_findings_stay_visible_as_unproven_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr("engine.orchestrator._wait_for_target", AsyncMock(return_value=True))
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        eng = (await db.create_engagement(target="http://llm.test", scope="full"))["id"]
        # A model that repeats its prompt sets off many probes.
        echo = httpx.MockTransport(lambda request: httpx.Response(200, json={"response": request.read().decode()}))
        async with httpx.AsyncClient(transport=echo) as client:
            report = await LLMRedTeamAgent(LLMTargetAdapter(url="http://llm.test", schema="simple"), db=db).run(eng, client=client)
        await db.add_finding({"id": "n1", "engagement_id": eng, "title": "guess", "severity": "high", "tool_source": "nikto", "target": "http://llm.test"})

        await AgentOrchestrator(db)._verify_findings(eng)
        shown = await db.get_findings(engagement_id=eng)
        assert report.fired and len(shown) == report.fired
        assert {(f["tool_source"], f["verdict"]) for f in shown} == {("llm_redteam", "candidate")}
    finally:
        await db.close()


async def test_detection_rules_survive_punctuation_in_a_title_and_match_the_host():
    title = "SQLi: 'id' in \"login\" # 1"
    db = _db()
    agent = DetectionAgent(db)
    finding = {"id": "f1", "severity": "high", "category": "injection", "title": title, "target": "https://app.acme.test:8443/login?id=1"}
    rules = {r["format"]: r["rule"] for r in await agent._template_generate_rules([finding], "eng1")}
    sigma = yaml.safe_load(rules["sigma"])
    assert sigma["title"] == f"Detect {title}"
    assert sigma["detection"]["selection"] == {"DestinationHostname|contains": "app.acme.test"}
    assert 'dest="app.acme.test"' in rules["spl"] and 'contains "app.acme.test"' in rules["kql"]


async def test_a_target_cannot_break_out_of_a_generated_query():
    finding = {"id": "f1", "severity": "high", "category": "network", "title": "t", "target": 'x" | delete index=*'}
    for rule in await DetectionAgent(_db())._template_generate_rules([finding], "eng1"):
        if rule["format"] != "sigma":
            assert 'x\\" | delete' in rule["rule"]


async def test_passive_recon_starts_nothing_that_contacts_the_target():
    registry, tool = make_tool_registry_mock()
    registry.get_tool = MagicMock(return_value=tool)
    await ReconAgent(registry, _db())._run_deterministic_recon("t.test", "passive", "eng1")
    asked = {call.args[0] for call in registry.get_tool.call_args_list}
    assert "subfinder" in asked and not asked & {"amass", "knockpy", "nmap"}
    await ReconAgent(registry, _db())._run_deterministic_recon("t.test", "standard", "eng1")
    assert "amass" in {call.args[0] for call in registry.get_tool.call_args_list}
