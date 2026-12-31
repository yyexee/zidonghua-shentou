"""CLI commands against awkward but ordinary input: target text, files, databases."""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from cli.main import _resolve_scope_inputs, app
from engine.findings_db import FindingsDB

runner = CliRunner()

# A server banner, a check mark and Cyrillic: a MarkupError in Rich, and a
# UnicodeEncodeError in files opened with a Windows default encoding.
TITLE = "Server: nginx [/prod] \u2705 \u041f\u0440\u0438\u0432\u0435\u0442"


@pytest.fixture
def engagement(monkeypatch, tmp_path):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.chdir(tmp_path)

    async def create():
        db = FindingsDB()
        eng = await db.create_engagement(target="http://t.test", scope="web")
        await db.add_finding({
            "engagement_id": eng["id"], "title": TITLE, "severity": "high", "category": "xss",
            "target": "http://t.test/[a]", "evidence": TITLE, "description": TITLE, "verdict": "verified",
        })
        await db.close()
        return eng["id"]

    return asyncio.run(create())


def _engagements():
    async def read():
        db = FindingsDB()
        rows = await db.list_engagements()
        await db.close()
        return rows

    return asyncio.run(read())


def test_findings_with_brackets_in_the_title_are_listed(engagement):
    result = runner.invoke(app, ["findings", engagement])
    assert result.exit_code == 0, result.output
    assert "[/prod]" in result.output


def test_junit_export_keeps_every_character(engagement, tmp_path):
    out = tmp_path / "out.xml"
    result = runner.invoke(app, ["report", engagement, "--format", "junit", "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert TITLE in ET.fromstring(out.read_bytes()).find("testcase").get("name")


@pytest.mark.parametrize("fmt", ["pdf", "htm"])
def test_a_report_that_was_not_written_is_an_error(engagement, fmt):
    with patch("agents.report.renderer.render_pdf", side_effect=RuntimeError("WeasyPrint is required")):
        result = runner.invoke(app, ["report", engagement, "--format", fmt])
    assert result.exit_code == 1, result.output
    assert "Saved to" not in result.output


@pytest.mark.parametrize("text", ["\ufeff!admin.t.test\n", "!admin.t.test  # payroll\n", "# note\n! admin.t.test\n"])
def test_scope_file_exclusions_are_never_lost(tmp_path, text):
    path = tmp_path / "scope.txt"
    path.write_text(text, encoding="utf-8")
    allow, exclude, _ = _resolve_scope_inputs(None, None, str(path))
    assert (allow, exclude) == ([], ["admin.t.test"])


def test_start_refuses_a_target_its_program_excludes(engagement, tmp_path):
    from engine.bugbounty import ProgramProfile

    profile = ProgramProfile(name="acme", handle="acme", researcher="me", scope=["*.t.test"], excluded=["admin.t.test"])
    with (
        patch("engine.bugbounty.load_profile", return_value=profile),
        patch("engine.orchestrator.AgentOrchestrator") as orchestrator,
    ):
        result = runner.invoke(app, ["start", "http://admin.t.test", "--program", "acme", "--no-llm", "--ci"])
    assert result.exit_code == 2, result.output
    assert "excluded" in result.output
    orchestrator.assert_not_called()
    assert len(_engagements()) == 1


def test_playbook_execute_needs_the_acceptable_use_policy(engagement):
    with (
        patch("engine.aup_consent.ensure_consent", return_value=False),
        patch("engine.playbook_runner.PlaybookRunner.execute", new=AsyncMock()) as execute,
    ):
        result = runner.invoke(app, ["playbook", "run", "web-app-quick", "-i", "target=http://t.test", "--execute"])
    assert result.exit_code == 2, result.output
    execute.assert_not_awaited()


@pytest.mark.parametrize(("error", "status"), [(None, "completed"), ("wrong password", "failed")])
def test_chain_records_its_engagement_where_the_cli_looks(engagement, error, status):
    from cli.chain import ChainStep, _run_one_step
    from engine.auth_session import AuthError

    scan = AsyncMock(return_value={"findings": []}, side_effect=AuthError(error) if error else None)
    with (
        patch("cli.chain.get_profile", return_value=MagicMock(flow="form_post")),
        patch("cli.chain.resolve_profile", return_value=MagicMock()),
        patch("engine.auth_session.WebAuthenticator"),
        patch("engine.authenticated_scan.run_authenticated_scan", new=scan),
    ):
        step = asyncio.run(_run_one_step(ChainStep("staging", "http://staging.test")))
    row = next(e for e in _engagements() if e["id"] == step["engagement_id"])
    assert row["status"] == status
    scope = scan.await_args.kwargs["scope"]
    assert scope.check("http://staging.test/a")[0] and not scope.check("http://elsewhere.test")[0]
