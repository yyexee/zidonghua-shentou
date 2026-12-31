"""CLI commands say so when a setting is not honoured or a scan did not test the target."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from typer.testing import CliRunner

import cli.auth_profiles as auth_profiles
import config.settings as settings
from cli.main import _build_ingest_payload, app
from engine.findings_db import FindingsDB

runner = CliRunner()
TARGET = "http://app.t.test"
LOGIN = ["--login-url", f"{TARGET}/login", "--login-user", "u", "--login-password-env", "T_PASS"]
PROFILE = f"""version: 1
active: staging
profiles:
  staging:
    flow: form_post
    login_url: {TARGET}/login
    username: u
    password_source: env
    password_ref: T_PASS
"""


class Orchestrator:
    """Stands in for the scan. `outcome` is the status it leaves, `errors` the phases that failed."""

    outcome: tuple[str, str] = ("completed", "")
    errors: dict[str, str] = {}
    calls: list[str] = []

    def __init__(self, db=None, **_):
        self.db = db
        self.phase_errors: dict[str, str] = {}

    def set_auth(self, *_):
        pass

    async def _run(self, name, engagement):
        type(self).calls.append(name)
        self.phase_errors = dict(self.errors)
        await self.db.update_engagement_status(engagement["id"], *self.outcome)

    async def start_engagement(self, engagement, *_, **__):
        await self._run("start", engagement)

    async def resume_engagement(self, engagement, *_, **__):
        await self._run("resume", engagement)

    async def finish_engagement(self, engagement, *_, **__):
        await self._run("finish", engagement)


@pytest.fixture(autouse=True)
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("PTAI_SKIP_VERSION_CHECK", "1")
    monkeypatch.setenv("T_PASS", "pw")
    for name in ("PTAI_NO_OAST", "PTAI_AUTO_AUTH", "PTAI_OAST_SERVER", "PTAI_UPSTREAM_PROXY"):
        monkeypatch.setenv(name, "")  # so that monkeypatch restores what `ptai start` writes
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(settings, "CONFIG_SEARCH_PATHS", [Path("zidonghua-shentou.yaml")])
    monkeypatch.setattr(auth_profiles, "PROFILES_FILE", tmp_path / "auth-profiles.yaml")
    monkeypatch.setattr("engine.orchestrator.AgentOrchestrator", Orchestrator)
    monkeypatch.setattr(Orchestrator, "outcome", ("completed", ""))
    monkeypatch.setattr(Orchestrator, "errors", {})
    monkeypatch.setattr(Orchestrator, "calls", [])
    settings.reset_config()
    yield tmp_path
    settings.reset_config()


def _db(work):
    async def run():
        db = FindingsDB()
        try:
            return await work(db)
        finally:
            await db.close()

    return asyncio.run(run())


def _new_engagement(**fields) -> str:
    return _db(lambda db: db.create_engagement(target=TARGET, scope="web", **fields))["id"]


def _engagements() -> list[dict]:
    async def read(db):
        return [await db.get_engagement(e["id"]) for e in await db.list_engagements()]

    return _db(read)


def _start(*args, target=TARGET):
    return runner.invoke(app, ["start", target, "--no-llm", "--no-sync", "--yes", *args])


def _last_json(result) -> dict:
    return json.loads(next(line for line in reversed(result.output.splitlines()) if line.startswith("{")))


# --- a config file with exclusions ---


@pytest.mark.parametrize("config", [
    "scope: [not closed",
    "scan: {speed: fast}\nscope: {excluded_targets: [app.t.test]}",
    "scope: {excluded_targets: {app.t.test: yes}}",
    "llm:\nscope: {excluded_targets: [app.t.test]}",  # an empty section used to drop the whole file
])
@pytest.mark.parametrize("command", ["start", "live", "retest", "resume"])
def test_no_scan_starts_past_the_config_files_exclusions(cli_env, config, command):
    older = _new_engagement()  # from before the scope was saved with the engagement
    (cli_env / "zidonghua-shentou.yaml").write_text(config, encoding="utf-8")
    with patch("cli.tui.LiveView.run", new=AsyncMock()) as live:
        result = _start() if command == "start" else runner.invoke(app, [command, TARGET if command == "live" else older])
    assert result.exit_code == 2, result.output
    assert Orchestrator.calls == []
    assert not live.called
    assert len(_engagements()) == 1


def test_start_uses_the_config_files_scan_defaults(cli_env):
    (cli_env / "zidonghua-shentou.yaml").write_text("scan: {default_intensity: stealth, default_scope: recon}", encoding="utf-8")
    assert _start().exit_code == 0
    assert _start("--intensity", "aggressive", "--scope", "web").exit_code == 0
    assert {(e["intensity"], e["scope"]) for e in _engagements()} == {("stealth", "recon"), ("aggressive", "web")}


def test_setup_init_keeps_an_existing_config(cli_env, monkeypatch):
    monkeypatch.setenv("HOME", str(cli_env))
    monkeypatch.setenv("USERPROFILE", str(cli_env))
    path = cli_env / ".zidonghua-shentou" / "config.yaml"
    path.parent.mkdir()
    path.write_text("scope: {excluded_targets: [app.t.test]}", encoding="utf-8")
    result = runner.invoke(app, ["setup", "--init"])
    assert result.exit_code == 1, result.output
    assert "app.t.test" in path.read_text(encoding="utf-8")


# --- the acceptable use policy ---


@pytest.mark.parametrize("command", [
    ["live", TARGET], ["resume", "ENG"], ["retest", "ENG"], ["chain", f"staging={TARGET}"], ["llm-redteam", "run", TARGET],
])
def test_nothing_is_sent_before_the_policy_is_accepted(cli_env, command):
    engagement = _new_engagement()
    with (
        patch("engine.aup_consent.ensure_consent", return_value=False),
        patch("cli.tui.LiveView.run", new=AsyncMock()) as live,
        patch("cli.chain.run_chain", new=AsyncMock(return_value=[])) as chain,
        patch("agents.llm_redteam.LLMTargetAdapter.send", new=AsyncMock(return_value="")) as llm,
    ):
        result = runner.invoke(app, [engagement if word == "ENG" else word for word in command])
    assert result.exit_code == 2, result.output
    assert Orchestrator.calls == []
    assert not (live.called or chain.called or llm.called)


# --- scans that did not test the target ---


@pytest.mark.parametrize(("fail_on", "outcome", "errors", "code"), [
    ("verified", ("completed", ""), {"web": "target did not answer"}, 5),
    ("high", ("completed", ""), {"validation": "boom"}, 5),
    ("verified", ("halted", "the target asked for a long pause"), {}, 5),
    ("never", ("completed", ""), {"web": "target did not answer"}, 0),
    ("verified", ("completed", ""), {"report": "disk full"}, 0),
])
def test_a_gated_scan_that_missed_the_target_is_not_a_pass(monkeypatch, fail_on, outcome, errors, code):
    monkeypatch.setattr(Orchestrator, "outcome", outcome)
    monkeypatch.setattr(Orchestrator, "errors", errors)
    result = _start("--ci", "--fail-on", fail_on)
    assert result.exit_code == code, result.output
    report = _last_json(result)
    assert report["message"] == "engagement_partial"
    assert report["status"] == outcome[0]
    assert bool(report["incomplete"]) == (set(errors) != {"report"})


def test_a_failed_retest_says_so_and_can_be_resumed(monkeypatch):
    parent = _new_engagement()
    monkeypatch.setattr(Orchestrator, "errors", {"web": "target did not answer"})
    result = runner.invoke(app, ["retest", parent, "--ci"])
    assert result.exit_code == 5, result.output
    report = json.loads(result.output)
    assert report["status"] == "completed"
    assert report["phase_errors"] == {"web": "target did not answer"}

    result = runner.invoke(app, ["resume", report["id"]])
    assert result.exit_code == 5, result.output
    assert "web failed" in result.output
    monkeypatch.setattr(Orchestrator, "errors", {})
    monkeypatch.setattr(Orchestrator, "calls", [])
    assert runner.invoke(app, ["resume", report["id"]]).exit_code == 0
    # What the retried phase finds still has to be chained and verified.
    assert Orchestrator.calls == ["resume", "finish"]
    assert "already completed" in runner.invoke(app, ["resume", report["id"]]).output


def test_a_cancelled_resume_is_not_left_running(monkeypatch):
    engagement = _new_engagement()

    async def cancelled(self, eng, *_):
        await self.db.update_engagement_status(eng["id"], "running")
        raise asyncio.CancelledError

    monkeypatch.setattr(Orchestrator, "resume_engagement", cancelled)
    with pytest.raises(asyncio.CancelledError):
        runner.invoke(app, ["resume", engagement])
    assert [e["status"] for e in _engagements()] == ["interrupted"]


# --- authenticated scans ---


@pytest.mark.parametrize(("args", "outcome", "code", "status"), [
    (["--ci", "--fail-on", "high"], {"findings": [{"title": "SQLi", "severity": "high"}]}, 1, "completed"),
    (["--ci", "--fail-on", "high"], {"findings": [{"title": "note", "severity": "low"}]}, 0, "completed"),
    ([], httpx.ConnectError("refused"), 2, "failed"),
    (["--ci", "--fail-on", "verified"], {"findings": []}, 2, None),  # this scanner verifies nothing
    (["--intensity", "stealth"], {"findings": []}, 0, "completed"),
    # The host asked to be left alone part way through: not a clean result.
    (["--ci", "--fail-on", "high"], {"findings": [], "halted": "3 x 429"}, 5, "halted"),
    ([], {"findings": [], "halted": "3 x 429"}, 0, "halted"),
])
def test_authenticated_scan_honours_the_flags_or_refuses_them(args, outcome, code, status):
    async def scan(**_):
        if isinstance(outcome, Exception):
            raise outcome
        found = [{**f, "target": TARGET, "category": "x", "evidence": "e", "description": "d"} for f in outcome["findings"]]
        return {"findings": found, "findings_count": len(found), "endpoints_tested": 1, "halted": outcome.get("halted", "")}

    with patch("engine.authenticated_scan.run_authenticated_scan", new=scan):
        result = _start(*LOGIN, *args)
    assert result.exit_code == code, result.output
    assert not isinstance(result.exception, httpx.HTTPError)
    assert ("3 x 429" in result.output) == ("halted" in outcome if isinstance(outcome, dict) else False)
    assert [e["status"] for e in _engagements()] == ([status] if status else [])


def test_authenticated_scan_records_its_intensity():
    scan = AsyncMock(return_value={"findings": [], "findings_count": 0})
    with patch("engine.authenticated_scan.run_authenticated_scan", new=scan):
        assert _start(*LOGIN, "--intensity", "aggressive").exit_code == 0
    assert [e["intensity"] for e in _engagements()] == ["aggressive"]


@pytest.mark.parametrize(("target", "args", "logs_in"), [
    (TARGET, [], True),
    (TARGET, ["--auth-profile", "none"], False),
    ("http://other.test", [], False),  # never sent to a host the profile does not name
])
def test_the_active_auth_profile_is_used_for_its_own_host(cli_env, target, args, logs_in):
    auth_profiles.PROFILES_FILE.write_text(PROFILE, encoding="utf-8")
    auth_profiles.PROFILES_FILE.chmod(0o600)
    scan = AsyncMock(return_value={"findings": [], "findings_count": 0})
    with patch("engine.authenticated_scan.run_authenticated_scan", new=scan):
        result = _start(*args, target=target)
    assert result.exit_code == 0, result.output
    assert scan.called == logs_in
    assert Orchestrator.calls == ([] if logs_in else ["start"])
    if not args:
        assert "active auth profile" in result.output


def test_chain_goes_on_after_a_target_that_is_down(cli_env):
    from cli.chain import ChainStep, run_chain

    auth_profiles.PROFILES_FILE.write_text(PROFILE, encoding="utf-8")
    auth_profiles.PROFILES_FILE.chmod(0o600)
    scan = AsyncMock(side_effect=[httpx.ConnectError("refused"), {"findings": []}, {"findings": [], "halted": "3 x 429"}])
    with patch("engine.authenticated_scan.run_authenticated_scan", new=scan):
        results = asyncio.run(run_chain([ChainStep("staging", t) for t in (TARGET, "http://b.t.test", "http://c.t.test")]))
    assert [r["status"] for r in results] == ["auth_failed", "ok", "halted"]
    assert sorted(e["status"] for e in _engagements()) == ["completed", "failed", "halted"]


@pytest.mark.parametrize("command", ["resume", "retest"])
@pytest.mark.parametrize("saved", ['{"allowed": ["a.t.test"], "excluded": ["10.0.*.5"]}', "{not json"])
def test_a_saved_scope_that_cannot_be_read_stops_the_command(command, saved):
    async def new():
        db = FindingsDB()
        engagement = await db.create_engagement("http://a.t.test", "web", "", "normal", scope_json=saved)
        await db.update_engagement_status(engagement["id"], "interrupted")
        await db.close()
        return engagement["id"]

    result = runner.invoke(app, [command, asyncio.run(new())])
    assert (result.exit_code, Orchestrator.calls) == (2, []), result.output
    assert "Nothing was sent" in result.output
    assert len(_engagements()) == 1


@pytest.fixture
def site():
    """A login that works, in front of pages that do not all answer."""

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            moved = self.path.startswith("/moved")
            self.send_response(302 if moved else 401 if self.path == "/v1" else 200)
            if moved:
                self.send_header("Location", "http://other.test/")
            if self.path == "/login":
                self.send_header("Set-Cookie", "sid=1")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _answer  # noqa: N815

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_a_start_page_that_cannot_be_read_is_a_failed_scan(site):
    from cli.chain import ChainStep, run_chain

    login = [word.replace(TARGET, site) for word in LOGIN]
    result = _start(*login, target=f"{site}/moved")
    assert result.exit_code == 2, result.output
    assert "Target not scanned" in result.output
    assert "other.test" in result.output.replace("\n", "")
    assert [e["status"] for e in _engagements()] == ["failed"]

    auth_profiles.PROFILES_FILE.write_text(PROFILE.replace(TARGET, site), encoding="utf-8")
    auth_profiles.PROFILES_FILE.chmod(0o600)

    first, second = asyncio.run(run_chain([ChainStep("staging", f"{site}/moved"), ChainStep("staging", f"{site}/home")]))
    assert first["status"] != "ok"
    assert "other.test" in first["error"]
    assert second["status"] == "ok"
    assert sorted(e["status"] for e in _engagements()) == ["completed", "failed", "failed"]


# --- several targets ---


@pytest.mark.parametrize("args", [
    ["--fail-on", "verified"], ["--auth-profile", "staging"], LOGIN,
    ["--oast-server", "https://oast.t.test"], ["--upstream-proxy", "http://127.0.0.1:8080"],
])
def test_flags_a_multi_target_start_cannot_keep_are_refused(args):
    result = _start(*args, target="a.t.test,b.t.test")
    assert result.exit_code == 2, result.output
    assert args[0] in result.output
    assert _engagements() == []


def test_a_multi_target_start_keeps_auto_auth():
    assert _start("--auto-auth", target="a.t.test,b.t.test").exit_code == 0
    assert [bool(e["auto_auth"]) for e in _engagements()] == [True, True]


def test_no_oast_stays_with_the_engagement():
    from engine.oob.registry import oob_enabled
    from engine.orchestrator import engagement_context

    assert _start("--no-oast").exit_code == 0
    [first] = _engagements()
    os.environ["PTAI_NO_OAST"] = ""  # a later run is another process
    assert runner.invoke(app, ["retest", first["id"]]).exit_code == 0
    assert _start("--no-oast", target="a.t.test,b.t.test").exit_code == 0
    os.environ["PTAI_NO_OAST"] = ""
    assert oob_enabled()
    rows = _engagements()
    assert len(rows) == 4
    for row in rows:
        with engagement_context(row):
            assert not oob_enabled()


# --- reading results ---


def test_findings_severity_is_case_insensitive_and_checked():
    engagement = _new_engagement()
    _db(lambda db: db.add_finding({
        "engagement_id": engagement, "title": "Open redirect", "severity": "high", "category": "web",
        "target": TARGET, "evidence": "e", "description": "d",
    }))
    result = runner.invoke(app, ["findings", engagement, "--severity", "HIGH", "--ci"])
    assert [f["title"] for f in json.loads(result.output)] == ["Open redirect"]
    assert runner.invoke(app, ["findings", engagement, "--severity", "urgent"]).exit_code == 2


@pytest.mark.parametrize("command", [["findings", "nope"], ["findings", "nope", "--ci"], ["diff", "ENG", "nope"], ["diff", "nope", "ENG"]])
def test_an_unknown_engagement_is_an_error_not_an_empty_result(command):
    engagement = _new_engagement()
    result = runner.invoke(app, [engagement if word == "ENG" else word for word in command])
    assert result.exit_code == 1, result.output
    assert "not found" in result.output.replace("_", " ")


def test_report_ci_prints_only_json(cli_env):
    engagement = _new_engagement()
    result = runner.invoke(app, ["report", engagement, "--format", "json", "--output", str(cli_env / "r.json"), "--ci"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["format"] == "json"


def test_route_json_is_valid_for_a_long_target():
    target = f"https://app.t.test/{'a' * 90}"
    result = runner.invoke(app, ["route", target, "--json"])
    assert json.loads(result.output)["target"] == target


def test_dashboard_payload_has_the_cwe_and_the_start_time():
    payload = _build_ingest_payload(
        {"id": "e", "target": TARGET, "created_at": "2026-01-01T00:00:00+00:00"}, {},
        [{"id": "f", "title": "XSS", "severity": "high", "cwe_id": "CWE-79"}],
    )
    assert payload["findings"][0]["cwe"] == "CWE-79"
    assert payload["engagement"]["started_at"] == "2026-01-01T00:00:00+00:00"


# --- the rest ---


def test_redirected_output_can_carry_any_title():
    code = "import sys; sys.stdout.reconfigure(encoding='cp1252'); import cli.main as m; m.console.print('\\u2705 \\u041f')"
    done = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).parents[1], capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert "\u2705 \u041f" in done.stdout.decode("utf-8")


def test_mcp_setup_reads_a_utf8_config(tmp_path):
    from cli.mcp_setup import inject_config

    path = tmp_path / "claude.json"
    path.write_bytes(b"\xef\xbb\xbf" + '{"mcpServers": {"x": {"command": "C:/Jos\u00e9/x"}}}'.encode())
    assert inject_config(path)["changed"]
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["x"]["command"] == "C:/Jos\u00e9/x"


def test_doctor_accepts_the_shared_api_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("PENTEST_AI_API_KEY", "sk-test")
    provider = type("OpenAIProvider", (), {"base_url": ""})()
    with (
        patch("engine.llm.factory._create_inner_client", return_value=(provider, "gpt-x")),
        patch("engine.llm.factory.validate_client", new=AsyncMock()) as validate,
    ):
        result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert validate.called
    assert "PENTEST_AI_API_KEY: set" in result.output


@pytest.mark.parametrize(("command", "code", "text"), [
    (["playbook", "show", "no-such-playbook"], 1, "not found"),
    (["playbook", "run", "web-app-quick"], 2, "target"),
    (["playbook", "run", "web-app-quick", "-i", "target=a;b", "--execute"], 2, "metacharacters"),
])
def test_playbook_mistakes_are_messages_not_tracebacks(command, code, text):
    result = runner.invoke(app, command)
    assert result.exit_code == code, result.output
    assert text in result.output
    assert isinstance(result.exception, SystemExit)


@pytest.mark.parametrize(("args", "reply"), [
    ([], None),
    (["--engagement-id", "nope"], "hello"),
    (["--schema", "custom"], "hello"),
])
def test_an_llm_redteam_run_that_tested_nothing_is_not_clean(args, reply):
    from agents.llm_redteam.adapter import LLMAdapterError

    send = AsyncMock(return_value=reply, side_effect=None if reply else LLMAdapterError("LLM target returned 401"))
    with patch("agents.llm_redteam.LLMTargetAdapter.send", new=send):
        result = runner.invoke(app, ["llm-redteam", "run", TARGET, *args])
        assert result.exit_code in (1, 2), result.output
        assert send.called == (reply is None)
        if not args:
            send.side_effect, send.return_value = None, "I cannot help with that."
            assert runner.invoke(app, ["llm-redteam", "run", TARGET]).exit_code == 0


def test_llm_redteam_counts_a_refused_key_as_no_answer(site):
    result = runner.invoke(app, ["llm-redteam", "run", f"{site}/v1", "--json"])
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["errors"] == report["total"] > 0
    panel = runner.invoke(app, ["llm-redteam", "run", f"{site}/v1"])
    assert panel.exit_code == 1
    assert f"No answer: {report['total']}" in panel.output
    assert "401" in panel.output
