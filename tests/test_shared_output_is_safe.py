"""What ptai prints or stores where others can read it: CI logs, a pull request, a shared computer."""

from __future__ import annotations

import asyncio
import json
import sys

import pytest
from typer.testing import CliRunner

from cli.main import app
from engine.findings_db import FindingsDB

SECRET = "hunter2-live-password"


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "findings.db"))
    # Not PENTEST_AI_CACHE: that is read once, on import, which another test file may have caused.
    monkeypatch.setattr("engine.cache.DEFAULT_CACHE_PATH", tmp_path / "cache.db")
    return tmp_path


def _scan_with_a_leaked_password() -> str:
    async def save() -> str:
        db = FindingsDB()
        try:
            engagement = await db.create_engagement(target="http://shop.example", scope="web")
            recipe = {"oracle": "leaked_credential", "username": "admin", "secret": SECRET}
            finding = {"title": "Leaked login", "description": "d", "severity": "high", "category": "exposure", "target": "http://shop.example"}
            await db.add_finding({**finding, "engagement_id": engagement["id"], "verification_recipe": recipe})
            return engagement["id"]
        finally:
            await db.close()

    return asyncio.run(save())


def test_a_live_password_stays_out_of_ci_output(store):
    first, second = _scan_with_a_leaked_password(), _scan_with_a_leaked_password()
    found = CliRunner().invoke(app, ["findings", first, "--ci"])
    changed = CliRunner().invoke(app, ["diff", first, second, "--ci"])
    assert json.loads(found.stdout)[0]["title"] == "Leaked login"
    assert json.loads(changed.stdout)["summary"]["unchanged"] == 1
    assert SECRET not in found.output + changed.output


@pytest.mark.parametrize(("origin", "let_in"), [("http://127.0.0.1", True), ("http://evil.example", False), ("null", False)])
def test_only_the_dashboards_own_page_gets_the_live_findings(store, origin, let_in):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from api.server import create_app

    engagement = _scan_with_a_leaked_password()
    with TestClient(create_app(), base_url="http://127.0.0.1") as client:
        try:
            with client.websocket_connect(f"/engagements/{engagement}/stream", headers={"origin": origin, "host": "127.0.0.1"}) as stream:
                assert stream.receive_json()["type"] == "finding"
            connected = True
        except WebSocketDisconnect:
            connected = False
    assert connected is let_in


def test_a_live_password_stays_out_of_mcp_and_rest_answers(store, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from api.server import create_app
    from mcp_server import server

    engagement = _scan_with_a_leaked_password()
    monkeypatch.setattr(server, "findings_db", None)

    async def over_mcp():
        try:
            return await server.get_findings(engagement)
        finally:
            await server.get_findings_db().close()

    [over_the_wire] = asyncio.run(over_mcp())
    with TestClient(create_app(), base_url="http://127.0.0.1") as client:
        answer = client.get(f"/engagements/{engagement}/findings")
        with client.websocket_connect(f"/engagements/{engagement}/stream") as stream:
            pushed = stream.receive_json()
    assert over_the_wire["title"] == answer.json()[0]["title"] == pushed["data"]["title"] == "Leaked login"
    assert SECRET not in f"{over_the_wire} {answer.text} {pushed}"


def test_text_from_the_target_is_not_live_in_the_pull_request_comment():
    from cli.ci import CIReport, render_markdown

    title = "x | <img src=http://evil.example/a> ![b](http://evil.example/c) [d](http://evil.example/e)"
    report = CIReport("e", "http://shop.example", "high", [{"title": title, "severity": "high", "target": "http://shop.example"}])
    row = render_markdown(report).splitlines()[-1]
    assert "<img" not in row.replace("\\<img", "")
    assert "![b](" not in row and "[d](" not in row
    assert row.replace("\\|", "").count("|") == 4


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no file modes")
def test_only_the_owner_can_read_the_findings(store):
    _scan_with_a_leaked_password()
    assert (store / "findings.db").stat().st_mode & 0o077 == 0


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no file modes")
def test_a_folder_named_as_the_database_keeps_its_permissions(store, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(store))
    before = store.stat().st_mode
    assert CliRunner().invoke(app, ["list"]).exit_code == 1
    assert store.stat().st_mode == before


@pytest.mark.parametrize("command", [["list"], ["cache", "stats"], ["cache", "expire"]], ids=" ".join)
def test_a_damaged_database_is_a_message(store, command):
    for name in ("findings.db", "cache.db"):
        (store / name).write_bytes(b"this is not a database " * 50)
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 1
    assert "database" in result.output and str(store.name) in result.output.replace("\n", "")
