"""Mistakes at the command line end with a message and the right exit code."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import yaml
from typer.testing import CliRunner

import cli.auth_profiles as auth_profiles
import config.settings as settings
from cli import main, mcp_setup
from cli.credential_resolvers import SecurityError
from cli.main import app
from engine.findings_db import FindingsDB

runner = CliRunner()
TARGET = "http://app.t.test"
ODD = f"{TARGET}/a[/b]"  # read as Rich markup, this ends a command with a MarkupError
PROFILES = f"""version: 1
active: staging
profiles:
  staging:
    flow: form_post
    login_url: {TARGET}/login
    username: u
    password_source: env
    password_ref: T_PASS
    target_pattern: '[/b]*'
"""


class Orchestrator:
    """Stands in for the scan. `outcome` is the status it leaves, `errors` the phases that failed."""

    outcome: tuple[str, str] = ("completed", "")
    errors: dict[str, str] = {}
    calls: list[str] = []

    def __init__(self, db=None, *_, **__):
        self.db = db
        self.phase_errors: dict[str, str] = {}

    def set_auth(self, *_):
        pass

    async def start_engagement(self, engagement, *_, **__):
        type(self).calls.append(engagement["target"])
        self.phase_errors = dict(self.errors)
        await self.db.update_engagement_status(engagement["id"], *self.outcome)

    resume_engagement = start_engagement


@pytest.fixture(autouse=True)
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("PTAI_SKIP_VERSION_CHECK", "1")
    monkeypatch.setenv("PTAI_FORCE_EXIT_DISABLE", "1")
    monkeypatch.setenv("PENTEST_AI_AUP_ACCEPTED", "1")
    monkeypatch.setenv("PENTEST_AI_LLM_PROVIDER", "skip")
    monkeypatch.setenv("T_PASS", "pw")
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


def _profiles(folder, text=PROFILES):
    path = folder / "auth-profiles.yaml"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)  # a file that others can read is refused


def _run(*args, code=0, says=""):
    result = runner.invoke(app, [str(a) for a in args])
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == code, result.output
    assert says in " ".join(result.output.split()), result.output
    return result


def _start(*args, target=TARGET, **expected):
    return _run("start", target, "--no-llm", "--no-sync", "--yes", *args, **expected)


def _engagement(status="completed", reason="", target=TARGET, findings=(), scope="web") -> str:
    async def run():
        db = FindingsDB()
        try:
            new = (await db.create_engagement(target=target, scope=scope))["id"]
            for title, verdict in findings:
                saved = await db.add_finding({
                    "engagement_id": new, "title": title, "severity": "high", "category": "xss", "target": target,
                    "evidence": "e", "description": "d", "tool_source": "t",
                })
                if verdict:
                    await db.update_finding_verdict(saved, verdict, json.dumps({"verdict": verdict}))
            await db.update_engagement_status(new, status, reason)
            return new
        finally:
            await db.close()

    return asyncio.run(run())


# --- scope entries ---


@pytest.mark.parametrize("flags", [["--scope-allow", "acme.*"], ["--scope-exclude", "10.0.*.5"], ["--scope-file", "scope.txt"]])
@pytest.mark.parametrize("target", [TARGET, "a.t.test,b.t.test"])
def test_start_refuses_a_scope_entry_it_cannot_read(cli_env, flags, target):
    (cli_env / "scope.txt").write_text("!10.0.*.5\n", encoding="utf-8")
    _start(*flags, target=target, code=2, says="scope entry")
    assert Orchestrator.calls == []


@pytest.mark.parametrize("command", [
    ["start", TARGET, "--no-llm", "--yes"],
    ["live", TARGET],
    ["chain", f"staging={TARGET}"],
    ["playbook", "run", "web-app-quick", "-i", f"target={TARGET}", "--execute"],
    ["llm-redteam", "run", TARGET],
])
def test_an_exclusion_that_cannot_be_read_stops_every_scan(cli_env, command):
    (cli_env / "zidonghua-shentou.yaml").write_text("scope: {excluded_targets: ['10.0.*.5']}", encoding="utf-8")
    _profiles(cli_env)
    with patch("engine.authenticated_scan.run_authenticated_scan", new=AsyncMock(side_effect=AssertionError("scanned"))):
        _run(*command, code=2, says="'10.0.*.5' is not a host name")
    assert Orchestrator.calls == []


# --- the login flags ---


def test_auth_profile_none_does_not_count_as_a_login(cli_env):
    _profiles(cli_env)
    _start("--cookie", "a=b", "--auth-profile", "none")
    _start("--auth-profile", "none", target="a.t.test,b.t.test")
    assert Orchestrator.calls == [TARGET]


@pytest.mark.parametrize("flags", [["--login-user", "u"], ["--login-password-env", "T_PASS"]])
def test_login_flags_without_a_login_url_do_not_scan_logged_out(flags):
    _start(*flags, code=2, says="need --login-url")
    assert Orchestrator.calls == []


def test_a_profiles_file_with_loose_permissions_is_a_message(monkeypatch, cli_env):
    _profiles(cli_env)

    def refuse(path):
        raise SecurityError("insecure permissions")

    monkeypatch.setattr(auth_profiles, "_check_perms", refuse)
    for command in (["list"], ["current"], ["show", "staging"], ["use", "staging"], ["remove", "staging", "--yes"]):
        _run("auth", "profile", *command, code=1, says="insecure permissions")
    _start("--auth-profile", "staging", code=2, says="insecure permissions")
    _run("chain", f"staging={TARGET}", code=1, says="insecure permissions")


@pytest.mark.parametrize("command", [["list"], ["current"], ["show", "staging"]])
def test_a_broken_profiles_file_is_a_message(cli_env, command):
    _profiles(cli_env, "version: 1\nactive: gone\nprofiles: {}\n")
    _run("auth", "profile", *command, code=1, says="active profile 'gone' not found")


def test_target_pattern_help_says_what_it_does():
    for command in ("add", "import-from-flags"):
        shown = runner.invoke(app, ["auth", "profile", command, "--help"], env={"COLUMNS": "400"}).output
        assert "hint only" not in shown
        assert "this profile logs in to" in " ".join(shown.split())


# --- text from a target is not markup ---


@pytest.mark.parametrize("command", ["start", "status", "retest", "route", "profile"])
def test_brackets_in_a_url_are_printed(cli_env, command):
    _profiles(cli_env)
    if command == "start":
        _start(target=ODD, says=ODD)
        _start(target="http://[fe80::1]:8080/", says="Target: http://[fe80::1]:8080/")
    elif command == "route":
        _run("route", ODD, says=ODD)
        _run("route", "", code=2, says="must not be empty")
    elif command == "profile":
        _run("auth", "profile", "show", "staging", says="[/b]*")
    else:
        _run(command, _engagement(target=ODD), says=ODD)


# --- a scan that did not test everything ---


GAPS = [("halted", "3 x 429"), ("failed", "boom"), ("completed", "failed phases: web"), ("running", "")]


@pytest.mark.parametrize(("status", "reason"), GAPS)
def test_ci_report_does_not_pass_a_scan_that_did_not_finish(monkeypatch, cli_env, status, reason):
    monkeypatch.setenv("GITHUB_OUTPUT", str(cli_env / "out.txt"))
    report = json.loads(_run("ci", "report", _engagement(status, reason), code=5).output)
    assert report["exit_code"] == 5
    assert report["incomplete"]
    assert "exit_code=5" in (cli_env / "out.txt").read_text(encoding="utf-8")
    # A finding at the gate still says more than the gap does.
    _run("ci", "report", _engagement(status, reason, findings=[("XSS", "")]), code=1)


@pytest.mark.parametrize("reason", ["", "failed phases: report"])
def test_ci_report_passes_a_clean_scan(reason):
    assert json.loads(_run("ci", "report", _engagement(reason=reason)).output)["incomplete"] is None


@pytest.mark.parametrize("gate", ["never", "verified", "hihg"])
def test_ci_report_refuses_a_gate_it_does_not_have(gate):
    _run("ci", "report", _engagement(findings=[("note", "")]), "--fail-on", gate, code=2, says="--fail-on must be one of")


def test_diff_says_when_a_resolved_finding_may_only_be_untested():
    before = _engagement(findings=[("XSS", "")])
    halted, clean = _engagement("halted", "3 x 429"), _engagement()
    _run("diff", before, halted, says="may only be untested")
    assert "3 x 429" in json.loads(_run("diff", before, halted, "--ci").output)["incomplete"]
    assert "untested" not in _run("diff", before, clean).output


def test_status_says_why_a_scan_stopped():
    _run("status", _engagement("halted", "3 x 429 [/x]"), says="Status: halted (3 x 429 [/x])")


def test_live_reports_a_failed_phase(monkeypatch):
    monkeypatch.setattr(Orchestrator, "errors", {"web": "target did not answer"})
    _run("live", TARGET, code=5, says="web failed: target did not answer")
    monkeypatch.setattr(Orchestrator, "errors", {})
    _run("live", TARGET, says="ptai findings")


@pytest.mark.parametrize(("gate", "code"), [("verified", 1), ("high", 1), ("never", 0)])
def test_the_gate_also_works_without_ci(monkeypatch, gate, code):
    async def scan(self, engagement, *_, **__):
        saved = await self.db.add_finding({
            "engagement_id": engagement["id"], "title": "XSS", "severity": "high", "category": "xss", "target": TARGET,
            "evidence": "e", "description": "d", "tool_source": "t",
        })
        await self.db.update_finding_verdict(saved, "verified", json.dumps({"verdict": "verified"}))
        await self.db.update_engagement_status(engagement["id"], "completed")

    monkeypatch.setattr(Orchestrator, "start_engagement", scan)
    _start("--fail-on", gate, code=code)


def test_a_playbook_whose_tools_are_all_missing_is_not_a_success(cli_env):
    (cli_env / "one.yaml").write_text(
        "name: one\nversion: 1.0.0\ndescription: d\nintensity: normal\ninputs:\n  target: {required: true}\n"
        "phases:\n  - {id: scan, name: scan, tools: [nuclei]}\n", encoding="utf-8")
    with patch("engine.playbook_runner.PlaybookRunner.execute", new=AsyncMock(return_value={
        "engagement_id": "x", "tools_run": [], "tools_skipped": ["nuclei"], "skip_reasons": {"nuclei": "not installed"},
    })):
        _run("playbook", "run", "one.yaml", "-i", f"target={TARGET}", "--execute", code=5, says="nothing was tested")


# --- the Acceptable Use Policy and the user's own exclusions ---


@pytest.fixture
def senders(monkeypatch, cli_env):
    """Commands that send to one URL, and the stand-in each would send with."""
    capsule = {"finding": {"title": "t", "target": f"{TARGET}/x", "verification_recipe": {"kind": "xss"}}}
    (cli_env / "capsule.json").write_text(json.dumps(capsule), encoding="utf-8")
    sent = AsyncMock(side_effect=AssertionError("something was sent"))
    monkeypatch.setattr("engine.capsule.replay_capsule", sent)
    monkeypatch.setattr("agents.browser.browser_agent.BrowserAgent.check_security_headers", sent)
    monkeypatch.setattr("engine.auth_session.WebAuthenticator.login", sent)
    monkeypatch.setattr("agents.llm_redteam.LLMRedTeamAgent.run", sent)
    login = ["webauth", "login", "--flow", "form_post", "--login-url", f"{TARGET}/login"]
    return sent, [["replay", "capsule.json"], ["browser", TARGET], login, ["llm-redteam", "run", TARGET]]


def test_nothing_is_sent_before_the_policy_is_accepted(monkeypatch, senders):
    monkeypatch.setattr("engine.aup_consent.ensure_consent", lambda **_: False)
    sent, commands = senders
    for command in commands:
        _run(*command, code=2, says="AUP not accepted")
    assert not sent.called


def test_the_config_files_exclusions_hold_for_single_requests(cli_env, senders):
    (cli_env / "zidonghua-shentou.yaml").write_text("scope: {excluded_targets: [app.t.test]}", encoding="utf-8")
    sent, commands = senders
    for command in commands:
        _run(*command, code=2, says="Refusing to scan")
    assert not sent.called


def test_reading_stored_results_never_asks_for_the_policy(monkeypatch):
    def asked(**_):
        raise AssertionError("asked for the policy")

    monkeypatch.setattr("engine.aup_consent.ensure_consent", asked)
    done = _engagement(findings=[("XSS", "verified")])
    for command in (["list"], ["status", done], ["findings", done], ["diff", done, done], ["report", done], ["export", done],
                    ["tool-results", done], ["bounty-report", done], ["bounty", "report", done], ["--version"], ["start", "--help"]):
        _run(*command)


# --- files ---


def test_a_path_that_cannot_be_written_is_a_message(cli_env):
    done = _engagement(findings=[("XSS", "verified")])
    (cli_env / "taken").write_text("", encoding="utf-8")
    for command in (["report", done, "--format", "sarif", "-o", "."], ["report", done, "--format", "html", "-o", "."],
                    ["export", done, "--sarif", "."], ["ci", "report", done, "--sarif", "."],
                    ["bounty-report", done, "-o", "taken"], ["bounty", "report", done, "-o", "taken"]):
        _run(*command, code=2, says="Could not write")


def test_bounty_import_reads_what_windows_editors_save(cli_env):
    long_url = "https://" + "a" * 60 + ".t.test/a/long/path/that/is/wider/than/a/terminal"
    (cli_env / "bom.json").write_text(json.dumps({"in_scope": [long_url], "out_of_scope": ["b.t.test"]}), encoding="utf-8-sig")
    lines = _run("bounty", "import", "-f", "bom.json").output.splitlines()
    assert "!b.t.test" in lines
    assert any(line.startswith("http") and line.endswith("terminal") or line == "a" * 60 + ".t.test" for line in lines)
    (cli_env / "utf16.json").write_text("{}", encoding="utf-16")
    _run("bounty", "import", "-f", "utf16.json", code=2, says="Could not read")


def test_the_first_run_choice_keeps_the_config_files_exclusions(monkeypatch, cli_env):
    path = cli_env / "config.yaml"
    path.write_text("scope: {excluded_targets: ['m\u00fcller.t.test']}\n", encoding="utf-8-sig")
    monkeypatch.setattr(main, "_ptai_config_path", lambda: str(path))
    main._save_provider_choice("skip")
    saved = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert saved == {"scope": {"excluded_targets": ["m\u00fcller.t.test"]}, "llm": {"provider": "skip"}}
    assert main._load_provider_choice() == "skip"


# --- the config file ---


@pytest.mark.parametrize(("scan", "code", "stored"), [
    ("{default_intensity: Stealth, default_scope: Web}", 0, ("stealth", "web")),
    ("{default_intensity: stelth}", 2, None),
    ("{default_scope: 5}", 2, None),
    ("{default_intensity: , default_scope: }", 0, ("normal", "full")),
])
def test_scan_defaults_are_honoured_or_refused(cli_env, scan, code, stored):
    (cli_env / "zidonghua-shentou.yaml").write_text(f"scan: {scan}", encoding="utf-8")
    _start(code=code)
    rows = json.loads(_run("list", "--ci").output)
    assert [(r["intensity"], r["scope"]) for r in rows] == ([stored] if stored else [])


def test_show_config_masks_the_webhook_and_explains_a_broken_file(cli_env):
    (cli_env / "zidonghua-shentou.yaml").write_text("webhooks: {url: 'https://hooks.t.test/services/T0/B0/SECRET'}", encoding="utf-8")
    shown = _run("setup", "--show-config").output
    assert "SECRET" not in shown
    assert "https://hooks.t.test/..." in shown
    assert settings.load_config().webhook.url.endswith("SECRET")
    settings.reset_config()
    (cli_env / "zidonghua-shentou.yaml").write_text("scan: {speed: 1}", encoding="utf-8")
    _run("setup", "--show-config", code=2, says="cannot be read")


@pytest.mark.parametrize("content", ["", '{"mcpServers": ', "[]", '{"mcpServers": null}'])
@pytest.mark.parametrize("flags", [["--dry-run"], ["--auto-inject"]])
def test_mcp_setup_leaves_a_client_file_it_cannot_read(monkeypatch, cli_env, content, flags):
    broken = cli_env / "client.json"
    broken.write_text(content, encoding="utf-8")
    monkeypatch.setattr(mcp_setup, "detect_installed_clients", lambda: [
        {"key": "cursor", "name": "Cursor", "config_path": broken, "config_exists": True},
        {"key": "vscode", "name": "VS Code", "config_path": cli_env / "other.json", "config_exists": False},
    ])
    _run("setup", "--mcp", *flags, code=1)
    assert broken.read_text(encoding="utf-8") == content
    assert (cli_env / "other.json").exists() == (flags == ["--auto-inject"])  # the other client is still set up


# --- the rest ---


@pytest.mark.parametrize("age", ["-5m", "-5", "-1d"])
def test_reap_refuses_a_negative_age(age):
    kept = _engagement()
    _run("reap", "--older-than", age, code=2)
    _run("status", kept)


@pytest.mark.parametrize("command", [
    ["findings"], ["tool-results"], ["oast", "poll"], ["report"], ["report", "--format", "sarif"], ["export"], ["campaign"], ["diff", "nope"], ["retest"],
])
def test_an_unknown_engagement_is_an_error(command):
    _run(*command, "nope", code=1, says="nope")
    assert json.loads(_run(*command, "nope", "--ci", code=1).stdout)["message"] == "not_found"


@pytest.mark.parametrize("flags", [["--corpus", "missing.yaml"], ["--corpus", "broken.yaml"], ["--corpus", "list.yaml"], ["--header", "Bearer x"]])
def test_llm_redteam_refuses_an_unusable_option(cli_env, flags):
    (cli_env / "broken.yaml").write_text("a: [\n", encoding="utf-8")
    (cli_env / "list.yaml").write_text("- {id: x}\n", encoding="utf-8")
    with patch("agents.llm_redteam.LLMRedTeamAgent.run", new=AsyncMock(side_effect=AssertionError("something was sent"))):
        _run("llm-redteam", "run", TARGET, *flags, code=2, says="Nothing was sent")


def test_replay_refuses_a_recipe_for_another_host(cli_env):
    recipe = {"kind": "open_redirect", "url": "http://other.t.test/x?u=1", "param": "u"}
    (cli_env / "capsule.json").write_text(
        json.dumps({"finding": {"title": "t", "target": f"{TARGET}/x", "category": "open_redirect", "verification_recipe": recipe}}),
        encoding="utf-8")
    _run("replay", "capsule.json", code=2, says="not in allowed_hosts")


def test_a_long_age_reaps_nothing():
    kept = _engagement()
    _run("reap", "--older-than", "99999999999999999d")
    _run("status", kept)


# --- a failure is not reported as a success ---


@pytest.mark.parametrize(("status", "reason", "code"), [("halted", "3 x 429 [/x]", 5), ("completed", "", 0)])
def test_a_playbook_the_target_stopped_is_not_a_success(monkeypatch, cli_env, status, reason, code):
    (cli_env / "one.yaml").write_text(
        "name: one\nversion: 1.0.0\ndescription: d\nintensity: normal\ninputs:\n  target: {required: true}\n"
        "phases:\n  - {id: scan, name: scan, tools: [nuclei]}\n", encoding="utf-8")
    ran = {"engagement_id": _engagement(status, reason, scope="playbook"), "tools_run": ["nuclei"], "tools_skipped": [],
           "status": "halted" if reason else "complete"}
    monkeypatch.setattr("engine.playbook_runner.PlaybookRunner.execute", AsyncMock(return_value=ran))
    _run("playbook", "run", "one.yaml", "-i", f"target={TARGET}", "--execute", code=code, says=f"halted: {reason}" if reason else "")


@pytest.mark.parametrize("command", ["resume", "retest"])
def test_a_playbooks_engagement_is_not_continued_as_a_scan(command):
    stopped = _engagement("halted", "3 x 429", scope="playbook")
    _run(command, stopped, code=2, says="ptai playbook run")
    assert Orchestrator.calls == []


@pytest.mark.parametrize("login", ["cookie", "form", "none"])
def test_a_logged_in_scan_repeated_without_its_login_is_not_a_clean_retest(monkeypatch, login):
    flags = {"cookie": ["--cookie", "sid=1"], "none": [], "form": [
        "--login-url", f"{TARGET}/login", "--login-user", "u", "--login-password-env", "T_PASS",
    ]}[login]
    monkeypatch.setattr("engine.authenticated_scan.run_authenticated_scan", AsyncMock(return_value={"findings": []}))
    code, why = (5, "without the login") if flags else (0, "")
    first = json.loads(_start(*flags, "--ci").stdout.splitlines()[-1])["engagement_id"]
    second = json.loads(_run("retest", first, "--ci", code=code).stdout)
    assert why in (second["incomplete"] or "") and bool(second["incomplete"]) == bool(why)
    _run("retest", first, code=code, says=why)
    assert bool(json.loads(_run("diff", first, second["id"], "--ci").stdout)["incomplete"]) == bool(why)
    with contextlib.closing(sqlite3.connect(os.environ["PTAI_DB_PATH"])) as db, db:
        db.execute("UPDATE engagements SET status = 'halted' WHERE id = ?", (first,))
    _run("resume", first, code=code, says=why)


@pytest.mark.parametrize("flags", [["--tier", "core"], ["--per-tool", "nmap"], ["--wizard"]])
@pytest.mark.parametrize("failed", [0, 1])
def test_setup_reports_a_failed_install(monkeypatch, flags, failed):
    for installer in ("engine.tool_installer.install_tier", "cli.install_wizard.install_named", "cli.install_wizard.run_install_wizard"):
        monkeypatch.setattr(installer, lambda *_: {"installed": 1, "failed": failed})
    _run("setup", *flags, code=failed)


def _dashboard(monkeypatch, cli_env, answer):
    def post(*_, **__):
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer[0], text=answer[1])

    monkeypatch.setattr("cli.auth.httpx.post", post)
    monkeypatch.setattr("cli.auth.PENTEST_AI_DIR", cli_env / "home")
    monkeypatch.setattr("cli.auth.CREDENTIALS_FILE", cli_env / "home" / "credentials")
    monkeypatch.delenv("PENTESTAI_API_KEY", raising=False)
    return cli_env / "home" / "credentials"


@pytest.mark.parametrize(("answer", "checked"), [
    (httpx.ConnectError("no route"), False), ((503, "down"), False), ((200, "<html>sign in</html>"), False),
    ((200, '{"valid": false}'), True), ((401, "{}"), True),
])
def test_an_unreachable_dashboard_is_not_a_rejected_key(monkeypatch, cli_env, answer, checked):
    stored = _dashboard(monkeypatch, cli_env, answer)
    _run("auth", "login", "ptai_0123456789", code=1, says="Key rejected" if checked else "could not be checked")
    assert not stored.exists()
    monkeypatch.setenv("PENTESTAI_API_KEY", "ptai_0123456789")
    _run("auth", "whoami", code=1, says="no longer valid" if checked else "could not be checked")


def test_a_full_dashboard_is_not_a_finished_sync(monkeypatch, cli_env, capsys):
    _dashboard(monkeypatch, cli_env, (402, '{"used": 5, "limit": 5}'))
    monkeypatch.setenv("PENTESTAI_API_KEY", "ptai_0123456789")
    main._maybe_sync_to_cloud({"id": "x", "target": TARGET}, {}, [], ci=True)
    said = json.loads(capsys.readouterr().out)
    assert (said["message"], said["quota_exceeded"], said["limit"]) == ("sync_failed", True, 5)


@pytest.mark.parametrize("gate", ["verified", "high"])
def test_a_callback_proven_at_the_end_reaches_the_gate_and_the_totals(monkeypatch, gate):
    async def poll(*, engagement_id, db, **_):
        saved = await db.add_finding({
            "engagement_id": engagement_id, "title": "Blind SSRF", "severity": "high", "category": "ssrf", "target": TARGET,
            "evidence": "e", "description": "d", "tool_source": "t",
        })
        await db.update_finding_verdict(saved, "verified", json.dumps({"verdict": "verified"}))
        return {"confirmed": [{"finding_id": saved}], "server": "https://oast.t.test"}

    monkeypatch.setattr("engine.oob.poll.poll_pending_oob", poll)
    monkeypatch.setenv("PTAI_OAST_SERVER", "")
    result = _start("--oast-server", "https://oast.t.test", "--fail-on", gate, "--ci", code=1)
    assert json.loads(result.stdout.splitlines()[-1])["total_findings"] == 1


@pytest.mark.parametrize(("ends_with", "status", "reason"), [
    (RuntimeError("boom"), "failed", "boom"), (asyncio.CancelledError(), "interrupted", ""), (None, "failed", "the LLM provider cannot be used"),
])
def test_a_scan_that_dies_before_the_orchestrator_is_not_left_running(monkeypatch, ends_with, status, reason):
    monkeypatch.setenv("PENTEST_AI_LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    provider = MagicMock(return_value=MagicMock(model="gpt-6"), side_effect=None if ends_with else ValueError("no model"))
    monkeypatch.setattr("engine.llm.factory.create_llm_client", provider)
    monkeypatch.setattr("engine.llm.factory.validate_client", AsyncMock())
    monkeypatch.setattr("engine.agent_loop.run_agent_loop", AsyncMock(side_effect=ends_with))
    result = None
    with contextlib.suppress(asyncio.CancelledError):
        result = runner.invoke(app, ["start", TARGET, "--yes", "--no-sync"])
    assert result is None or result.exit_code == (1 if ends_with else 4)
    row = json.loads(_run("list", "--ci").stdout)[0]
    assert (row["status"], row["status_reason"]) == (status, reason)


def test_ci_report_works_without_the_runners_output_file(monkeypatch, cli_env):
    monkeypatch.setenv("GITHUB_OUTPUT", str(cli_env / "gone" / "out.txt"))
    assert json.loads(_run("ci", "report", _engagement()).stdout)["exit_code"] == 0


# --- replay ---


@pytest.mark.parametrize(("capsule", "code", "why"), [
    (None, 1, "Could not read capsule"),
    ([], 2, "no replayable oracle"),
    ({"finding": {"target": f"{TARGET}/x", "verification_recipe": {"kind": "nonsense"}}}, 1, "no oracle for this capsule's recipe"),
    ({"receipt": "x", "finding": {"target": f"{TARGET}/x", "verification_recipe": {"kind": "xss"}}}, 2, "no replayable oracle"),
    ({"finding": {"target": "http://out.t.test/x", "verification_recipe": {"kind": "xss"}}}, 2, "explicitly excluded"),
    ({"finding": {"target": f"{TARGET}/x", "category": "open_redirect",
                  "verification_recipe": {"kind": "open_redirect", "url": "http://other.t.test/x?u=1", "param": "u"}}}, 2, "not in allowed_hosts"),
])
def test_replay_with_ci_prints_json_for_a_refused_capsule(cli_env, capsule, code, why):
    (cli_env / "zidonghua-shentou.yaml").write_text("scope: {excluded_targets: [out.t.test]}", encoding="utf-8")
    if capsule is not None:
        (cli_env / "capsule.json").write_text(json.dumps(capsule), encoding="utf-8")
    said = json.loads(_run("replay", "capsule.json", "--ci", code=code).stdout)
    assert said["verdict"] == "error"
    assert why in said["error"]
    _run("replay", "capsule.json", code=code, says=why)


def test_replay_refuses_an_unknown_intensity(senders):
    _run("replay", "capsule.json", "--intensity", "stelth", code=2, says="Invalid intensity")
    assert not senders[0].called


def test_mcp_refuses_an_unknown_transport(monkeypatch):
    server = MagicMock()
    monkeypatch.setattr("mcp_server.server.run_server", server)
    _run("mcp", "--transport", "studio", code=2, says="Use stdio or sse")
    _run("mcp", "--transport", "sse")
    assert [call.kwargs["transport"] for call in server.call_args_list] == ["sse"]


# --- secrets, and whose login is sent where ---


def test_doctor_does_not_print_the_login_of_the_endpoint(monkeypatch):
    monkeypatch.setenv("PENTEST_AI_LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://user:SECRETPW@llm.t.test/v1")
    monkeypatch.setattr("engine.llm.factory.create_llm_client", MagicMock(return_value=MagicMock(model="gpt-6")))
    monkeypatch.setattr("engine.llm.factory.validate_client", AsyncMock())
    output = runner.invoke(app, ["doctor"]).output
    assert "http://llm.t.test/v1" in output
    assert "SECRETPW" not in output


@pytest.mark.parametrize(("url", "shown"), [
    ("https://hooks.t.test/services/T0/SECRET", "https://hooks.t.test/..."),
    ("hooks.t.test/services/T0/SECRET", "hooks.t.test/..."),
    ("https:hooks.t.test/services/T0/SECRET", "https:hooks.t.test/..."),
    ("https://user:SECRET@hooks.t.test", "https://hooks.t.test"),
    ("https://hooks.t.test?key=SECRET", "https://hooks.t.test/..."),
])
def test_show_config_shows_the_webhooks_host_only(cli_env, url, shown):
    llm = {"api_key": "sk-SECRET-123", "base_url": "https://user:SECRET@llm.t.test/v1?key=SECRET"}
    (cli_env / "zidonghua-shentou.yaml").write_text(json.dumps({"webhook": {"url": url}, "llm": llm}), encoding="utf-8")
    config = json.loads(_run("setup", "--show-config").stdout)
    assert config["webhooks"]["url"] == shown
    assert config["llm"]["base_url"] == "https://llm.t.test/v1?..."
    assert "SECRET" not in json.dumps(config)


@pytest.mark.parametrize(("pattern", "target", "used"), [
    ("*.t.test", TARGET, True),
    ("*.t.test", "http://other.example/x.t.test", False),
    ("*.t.test", "http://other.example/?x=.t.test", False),
    ("http://app.t.test/*", TARGET, True),
    ("*/admin/*", "http://app.t.test/admin/x", True),
    ("*app.t.test/admin/*", "http://other.example/app.t.test/admin/x", False),
    ("app.t.test:8443", "https://app.t.test:8443/", True),
])
def test_the_active_profiles_pattern_is_about_the_host(cli_env, pattern, target, used):
    _profiles(cli_env, PROFILES.replace("[/b]*", pattern))
    assert main._active_profile_for(target) == ("staging" if used else "")


# --- files that cannot be read ---


def test_a_file_the_user_may_not_read_is_a_message(monkeypatch):
    refused = MagicMock(side_effect=PermissionError(13, "Permission denied"))
    monkeypatch.setattr("engine.target_expander.resolve_targets", refused)
    _run("start", "--targets", "t.txt", "--no-llm", "--yes", code=2, says="Permission denied")
    monkeypatch.setattr(auth_profiles, "load_profiles_file", refused)
    _run("auth", "profile", "list", code=1, says="Permission denied")
    monkeypatch.setattr("cli.chain.get_profile", refused)
    _run("chain", f"staging={TARGET}", code=1, says="Permission denied")


def test_a_dry_run_lists_the_hosts_of_the_targets_file(monkeypatch, cli_env):
    monkeypatch.setenv("PTAI_PROGRAMS_DIR", str(cli_env))
    (cli_env / "acme.toml").write_text(
        'name = "acme"\nplatform = "hackerone"\nhandle = "acme"\nscope = ["a.t.test", "b.t.test"]\nresearcher = "h1-x"\nrps = 5\n', encoding="utf-8")
    (cli_env / "t.txt").write_text("a.t.test\n", encoding="utf-8")
    _run("start", "--targets", "t.txt", "--program", "acme", "--dry-run", says="hosts to scan (1): a.t.test")
    _run("start", "a.t.test,b.t.test", "--program", "acme", "--dry-run", says="estimated requests 15,400")
