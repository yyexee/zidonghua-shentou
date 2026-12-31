"""Setup, credential and cache code: what a broken answer or an odd machine must not do."""

from __future__ import annotations

import asyncio
import http.server
import os
import select
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from rich.console import Console

import tools.registry as registry
from cli import _version_check, auth, ci, menu
from cli.credential_resolvers import SecurityError
from cli.credential_resolvers.aws_sm import AwsSmResolver
from cli.credential_resolvers.op import OpResolver
from cli.credential_resolvers.vault import VaultResolver
from engine import aup_consent, http_identity, tool_installer
from engine.async_prompt import prompt_with_timeout
from engine.cache import ToolResultCache, make_key, ttl_for
from engine.install_planner import predict_tools_for_engagement
from engine.install_preferences import load as load_preferences
from engine.tool_installer import InstallMethod, InstallTier, ToolSpec
from tools.plugin_loader import load_plugins

posix_only = pytest.mark.skipif(os.name == "nt", reason="file modes and pseudo-terminals are POSIX")


@pytest.fixture
def server():
    """A loopback server that gives every request the same answer."""
    seen: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(dict(self.headers))
            status, body = httpd.answer
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET  # noqa: N815

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.answer = (200, b"{}")
    httpd.seen = seen
    httpd.url = f"http://127.0.0.1:{httpd.server_port}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


# --- vault, aws ---------------------------------------------------------------


def test_vault_token_from_a_file_with_a_newline_works(server, monkeypatch):
    server.answer = (200, b'{"data": {"password": "pw"}}')
    monkeypatch.setenv("VAULT_TOKEN", "example-token\n")
    assert VaultResolver().resolve("secret/x", vault_addr=server.url).reveal() == "pw"
    assert server.seen[0]["X-Vault-Token"] == "example-token"


def test_vault_error_does_not_show_the_token(server, monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "example\ntoken")
    with pytest.raises(SecurityError) as e:
        VaultResolver().resolve("secret/x", vault_addr=server.url)
    assert "example" not in str(e.value)
    assert e.value.__suppress_context__, "a traceback would show the library's message"


@pytest.mark.parametrize("body", [b"[]", b'{"data": "text"}'])
def test_vault_answer_of_another_shape_is_a_security_error(server, monkeypatch, body):
    server.answer = (200, body)
    monkeypatch.setenv("VAULT_TOKEN", "example-token")
    with pytest.raises(SecurityError):
        VaultResolver().resolve("secret/x", vault_addr=server.url)


def test_vault_address_that_is_no_url_is_a_security_error(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "example-token")
    with pytest.raises(SecurityError):
        VaultResolver().resolve("secret/x", vault_addr="http://127.0.0.1:port")


def test_aws_without_a_region_is_a_security_error(monkeypatch):
    def client(_name):
        raise RuntimeError("You must specify a region.")

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=client))
    with pytest.raises(SecurityError, match="region"):
        AwsSmResolver().resolve("name")


def _fake_op(tmp_path, monkeypatch, value: bytes) -> None:
    (tmp_path / "op").write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write({value!r})\n")
    (tmp_path / "op").chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])


@posix_only
def test_a_1password_value_is_read_as_utf8_whatever_the_system_uses(tmp_path, monkeypatch):
    _fake_op(tmp_path, monkeypatch, "Sch\u00e4rf\u20ac".encode())
    code = "from cli.credential_resolvers.op import OpResolver; print(ascii(OpResolver().resolve('op://a/b/c').reveal()))"
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}  # a system that is not UTF-8
    child = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=Path(__file__).parents[1])
    assert child.stdout.strip() == ascii("Sch\u00e4rf\u20ac"), child.stderr


@posix_only
def test_a_1password_value_in_the_systems_encoding_is_still_read(tmp_path, monkeypatch):
    _fake_op(tmp_path, monkeypatch, "Sch\u00e4rf\u20ac".encode("cp1252"))
    monkeypatch.setattr("locale.getpreferredencoding", lambda do_setlocale=True: "cp1252")
    assert OpResolver().resolve("op://a/b/c").reveal() == "Sch\u00e4rf\u20ac"
    monkeypatch.setattr("locale.getpreferredencoding", lambda do_setlocale=True: "utf-8")
    with pytest.raises(SecurityError):
        OpResolver().resolve("op://a/b/c")


# --- dashboard key and sync, CI comment ----------------------------------------


@posix_only
@pytest.mark.parametrize("older", [None, "older key"])
def test_the_dashboard_key_is_never_readable_by_others(tmp_path, monkeypatch, older):
    path = tmp_path / "credentials"
    monkeypatch.setattr(auth, "PENTEST_AI_DIR", tmp_path)
    monkeypatch.setattr(auth, "CREDENTIALS_FILE", path)
    if older:
        path.write_text(older)
        path.chmod(0o644)
    open_to_others = []
    chmod = Path.chmod

    def spy(self, mode, **kwargs):
        if self.stat().st_mode & 0o077:
            open_to_others.append(self.read_text())
        chmod(self, mode, **kwargs)

    monkeypatch.setattr(Path, "chmod", spy)
    umask = os.umask(0o022)
    try:
        auth.store_api_key("ptai_new\n")
    finally:
        os.umask(umask)
    assert "ptai_new" not in "".join(open_to_others)
    assert path.stat().st_mode & 0o777 == 0o600
    assert auth.CREDENTIALS_FILE.read_text() == "ptai_new"


@pytest.mark.parametrize("answer", [(200, b"<html>sign in</html>"), (200, b"[1]"), (402, b"[1]")])
def test_a_strange_dashboard_answer_does_not_end_the_scan(server, monkeypatch, answer):
    server.answer = answer
    monkeypatch.setenv("PENTESTAI_API_BASE", server.url)
    assert auth.validate_key_remote("k") is None
    assert auth.ingest_engagement({}, api_key="k") == ({"quota_exceeded": True} if answer[0] == 402 else None)


def test_a_wrong_dashboard_address_or_key_does_not_end_the_scan(server, monkeypatch):
    monkeypatch.setenv("PENTESTAI_API_BASE", server.url)
    assert auth.ingest_engagement({}, api_key="masked…key") is None
    monkeypatch.setenv("PENTESTAI_API_BASE", "http://127.0.0.1:port")
    assert auth.validate_key_remote("k") is None
    assert auth.ingest_engagement({}, api_key="k") is None


async def test_an_unreachable_github_only_costs_the_comment():
    import httpx

    def refuse(request):
        raise httpx.ConnectTimeout("timed out", request=request)

    report = ci.build_report({"id": "e1", "target": "t"}, [], threshold="high")
    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as client:
        assert await ci.post_pr_comment(report, repo="o/r", pr_number=1, token="t", client=client) is False


async def test_a_token_that_no_header_can_carry_only_costs_the_comment():
    report = ci.build_report({"id": "e1", "target": "t"}, [], threshold="high")
    assert await ci.post_pr_comment(report, repo="o/r", pr_number=1, token="ghs_\u2026") is False


async def test_the_token_of_a_github_enterprise_server_goes_to_that_server(monkeypatch):
    import httpx

    asked = []

    def answer(request):
        asked.append(str(request.url))
        return httpx.Response(201, json={})

    monkeypatch.setenv("GITHUB_API_URL", "https://git.example.com/api/v3")
    report = ci.build_report({"id": "e1", "target": "t"}, [], threshold="high")
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        assert await ci.post_pr_comment(report, repo="o/r", pr_number=1, token="t", client=client)
    assert asked == ["https://git.example.com/api/v3/repos/o/r/issues/1/comments"]


# --- tool result cache --------------------------------------------------------


def test_a_changed_file_is_not_answered_from_the_cache(tmp_path):
    app = tmp_path / "app.apk"
    app.write_text("version 1")
    first = make_key("t", str(app), "normal", {})
    assert make_key("t", str(app), "normal", {}) == first
    app.write_text("version 2, fixed")
    assert make_key("t", str(app), "normal", {}) != first


def test_the_same_relative_path_in_another_project_is_not_answered_from_the_cache(tmp_path, monkeypatch):
    keys = []
    for project in ("a", "b"):
        (tmp_path / project).mkdir()
        (tmp_path / project / "app.py").write_text("x")
        os.utime(tmp_path / project / "app.py", (1, 1))
        monkeypatch.chdir(tmp_path / project)
        keys.append(make_key("t", "app.py", "normal", {}))
    assert keys[0] != keys[1]


async def test_a_run_on_a_folder_is_not_cached(tmp_path):
    cache = ToolResultCache(tmp_path / "c.db")
    try:
        key = make_key("t", str(tmp_path), "normal", {})
        await cache.put(key, {"stdout": "old"}, tool="t", target=str(tmp_path), intensity="normal", ttl=60)
        assert await cache.get(key) is None
    finally:
        await cache.close()


def test_cloud_results_are_not_cached():
    assert ttl_for("cloud") == 0


@pytest.mark.parametrize("broken", ["garbage", "no folder"])
async def test_a_broken_cache_does_not_stop_a_tool(tmp_path, monkeypatch, broken):
    monkeypatch.delenv("PTAI_ASSUME_NO_TOOLS", raising=False)
    path = tmp_path / "c.db"
    if broken == "garbage":
        path.write_text("not a database " * 100)
    else:
        path.write_text("a file")
        path = path / "sub" / "c.db"
    tool = registry.SecurityTool("stub", "network", "", sys.executable, [], build_args=lambda t, a: [sys.executable, "-c", "print('ran')"])
    cache = ToolResultCache(path)
    registry.configure_cache(cache)
    try:
        assert "ran" in (await tool.execute("127.0.0.1"))["stdout"]
    finally:
        registry.configure_cache(None)
        await cache.close()


@posix_only
@pytest.mark.parametrize("older", [False, True])
async def test_the_cache_is_not_readable_by_others(tmp_path, older):
    path = tmp_path / "c.db"
    if older:
        path.touch()
        path.chmod(0o644)
    cache = ToolResultCache(path)
    umask = os.umask(0o022)
    try:
        await cache.put("k", {"stdout": "password: example"}, tool="t", target="x", intensity="normal", ttl=60)
        assert [p.name for p in tmp_path.iterdir() if p.stat().st_mode & 0o077] == []
    finally:
        os.umask(umask)
        await cache.close()


async def test_a_damaged_cache_can_be_cleared(tmp_path):
    path = tmp_path / "c.db"
    path.write_text("not a database " * 100)
    cache = ToolResultCache(path)
    try:
        assert await cache.clear() == 0
        await cache.put("k", {"stdout": "new"}, tool="t", target="x", intensity="normal", ttl=60)
        assert (await cache.get("k"))["stdout"] == "new"
    finally:
        await cache.close()
    assert "not a database" in (tmp_path / "c.db.damaged").read_text(), "it may have been another file of the user"


# --- installer ----------------------------------------------------------------


def _spec(name="ptai-no-such-tool", method=InstallMethod.MANUAL, cmd=("ptai-no-such-installer",)):
    return ToolSpec(name, name, InstallTier.FULL, method, tuple(cmd), "web")


def test_a_missing_installer_is_a_failed_install():
    ok, message = tool_installer.install_tool(_spec())
    assert not ok
    assert "ptai-no-such-installer" in message


def test_a_slow_installer_is_a_failed_install(monkeypatch):
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(tool_installer.subprocess, "run", run)
    ok, message = tool_installer.install_tool(_spec())
    assert not ok
    assert "stopped after" in message


def test_the_reason_at_the_end_of_the_output_is_shown():
    code = "import sys; sys.stderr.write('downloading\\n' * 100 + 'needs go 1.99'); sys.exit(1)"
    ok, message = tool_installer.install_tool(_spec(cmd=(sys.executable, "-c", code)))
    assert not ok
    assert "needs go 1.99" in message


def test_the_error_is_shown_when_advice_follows_it():
    code = "import sys; sys.stderr.write('warning: x\\nerror: externally-managed-environment\\n' + 'advice ' * 100); sys.exit(1)"
    ok, message = tool_installer.install_tool(_spec(cmd=(sys.executable, "-c", code)))
    assert not ok
    assert "externally-managed-environment" in message


def test_an_installer_does_not_read_the_input_of_the_mcp_server():
    code = (
        "import sys; from engine.tool_installer import *\n"
        "reads = (sys.executable, '-c', 'import sys; sys.stdin.read()')\n"
        "install_tool(ToolSpec('ptai-none', 'ptai-none', InstallTier.FULL, InstallMethod.MANUAL, reads, 'web'))\n"
        "print(sys.stdin.read())"
    )
    child = subprocess.run([sys.executable, "-c", code], input="the next request", capture_output=True, text=True, cwd=Path(__file__).parents[1])
    assert child.stdout.strip() == "the next request", child.stderr


def test_a_tier_goes_on_after_a_tool_that_cannot_be_installed(monkeypatch):
    apt = ["apt-get", "install", "-y", "x"]
    monkeypatch.setattr(tool_installer, "TOOL_CATALOG", [
        _spec("ptai-none-1", InstallMethod.APT, apt), _spec("ptai-none-2", InstallMethod.APT, apt), _spec("ptai-none-3"),
    ])
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        raise FileNotFoundError(2, "No such file", argv[0])

    monkeypatch.setattr(tool_installer.subprocess, "run", run)
    monkeypatch.setattr(tool_installer.shutil, "which", lambda *a, **k: None)
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    result = tool_installer.install_tier(InstallTier.FULL)
    assert result["failed"] == 3
    assert "package manager" in result["details"][0]["message"]
    assert [c[0] for c in calls] == ["sudo", "ptai-no-such-installer"], "no sudo call per tool without apt-get"


def test_root_without_sudo_can_install(monkeypatch):
    def run(argv, **kwargs):
        if argv[0] == "sudo":
            raise FileNotFoundError(2, "No such file", "sudo")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(tool_installer.subprocess, "run", run)
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    assert tool_installer.install_tool(_spec(method=InstallMethod.APT, cmd=("apt-get", "install", "x")))[0]


def test_the_python_httpx_client_is_not_the_scanner(tmp_path, monkeypatch):
    monkeypatch.delenv("PTAI_ASSUME_NO_TOOLS", raising=False)
    if os.name == "nt":
        (tmp_path / "httpx.bat").write_text("@echo Usage: httpx [OPTIONS] URL\n")
    else:
        (tmp_path / "httpx").write_text("#!/bin/sh\necho 'Usage: httpx [OPTIONS] URL'\n")
        (tmp_path / "httpx").chmod(0o755)
    monkeypatch.setattr(tool_installer, "_EXTRA_BIN_DIRS", ())
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.path.dirname(os.environ.get("COMSPEC", "/bin/sh")))
    assert tool_installer._which("httpx"), "the stub is on PATH"
    assert tool_installer.audit_named(["httpx"])["missing"] == ["httpx"]


@pytest.mark.parametrize("method", [InstallMethod.GO, InstallMethod.CARGO])
def test_the_path_for_an_installer_keeps_its_last_folder(monkeypatch, method):
    seen = {}
    monkeypatch.setattr(os, "pathsep", ";")  # as on Windows
    monkeypatch.setenv("PATH", "first;last")
    monkeypatch.setattr(tool_installer.subprocess, "run", lambda argv, **kw: seen.update(kw) or subprocess.CompletedProcess(argv, 0, "", ""))
    monkeypatch.setattr(tool_installer, "has_go", lambda: True)
    monkeypatch.setattr(tool_installer, "has_cargo", lambda: True)
    tool_installer.install_tool(_spec(method=method))
    folders = seen["env"]["PATH"].split(";")
    assert folders[:2] == ["first", "last"]
    assert folders[-1].endswith("bin")


async def test_the_plan_for_active_directory_has_ldapsearch(monkeypatch):
    names = [t.name for t in registry.ToolRegistry().list_tools()]
    assert "ldapsearch" in await predict_tools_for_engagement(agent=None, scope="ad", available_names=names)
    monkeypatch.setattr(tool_installer, "_which", lambda command: None)
    monkeypatch.setattr(tool_installer, "install_tool", lambda spec, sudo_password=None: (True, spec.name))
    assert tool_installer.install_tool_by_name("ldapsearch") == (True, "ldap-utils")


# --- prompts, identity, small files -------------------------------------------


def test_a_prompt_that_timed_out_does_not_hold_the_program(monkeypatch):
    answered = threading.Event()
    monkeypatch.setattr("engine.async_prompt.is_non_interactive", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt="": answered.wait(12) and "")
    started = time.monotonic()
    try:
        assert asyncio.run(prompt_with_timeout("? ", timeout_s=0.2, default="n")) == "n"
        assert time.monotonic() - started < 6
    finally:
        answered.set()


@posix_only
@pytest.mark.parametrize("output", ["terminal", "pipe"])
def test_an_unanswered_question_on_a_terminal_leaves_nothing_behind(output):
    import pty

    code = (
        "import asyncio; from engine.async_prompt import prompt_with_timeout\n"
        "def ask(seconds): return asyncio.run(prompt_with_timeout('?', default='none', timeout_s=seconds))\n"
        "print('first', ask(0.2), flush=True)\n"
        "print('typed', input(), flush=True)\n"
        "print('second', ask(60), flush=True)\n"
        "print('third', ask(0.2), flush=True)\n"
    )
    replies = {"first none": b"hello\n", "typed hello": b"y\n"}
    env = {k: v for k, v in os.environ.items() if k != "PTAI_NON_INTERACTIVE"}
    keyboard, terminal = pty.openpty()
    stdout = terminal if output == "terminal" else subprocess.PIPE
    child = subprocess.Popen(
        [sys.executable, "-c", code], stdin=terminal, stdout=stdout, stderr=subprocess.STDOUT, env=env, cwd=Path(__file__).parents[1]
    )
    screen = keyboard if output == "terminal" else child.stdout.fileno()
    shown = ""
    try:
        deadline = time.monotonic() + 30
        while "third none" not in shown and time.monotonic() < deadline and child.poll() is None:
            if select.select([screen], [], [], 0.2)[0]:
                shown += os.read(screen, 4096).decode()
            for said in [s for s in replies if s in shown]:
                os.write(keyboard, replies.pop(said))
        assert "second y" in shown
        assert "third none" in shown
        assert child.wait(timeout=15) == 0
    finally:
        child.kill()
        child.wait()
        os.close(keyboard)
        os.close(terminal)
        if child.stdout:
            child.stdout.close()


async def test_a_prompt_shows_what_can_be_answered(monkeypatch, capsys):
    monkeypatch.setattr("engine.async_prompt.is_non_interactive", lambda: False)
    monkeypatch.setattr("engine.async_prompt._console", Console(width=80))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert await prompt_with_timeout("Install? [y/N]", default="n", title="setup") == "y"
    assert "[y/N]" in capsys.readouterr().out


def test_the_install_id_stays_the_same_when_it_cannot_be_saved(tmp_path, monkeypatch):
    (tmp_path / "file").write_text("")
    monkeypatch.delenv("PTAI_INSTALL_ID", raising=False)
    monkeypatch.setenv("PENTEST_AI_CONFIG_DIR", str(tmp_path / "file" / "sub"))
    assert http_identity.user_agent() == http_identity.user_agent()
    assert http_identity.redirect_canary_mark() in http_identity.redirect_canary_url()


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig"])
def test_a_researcher_name_saved_by_a_windows_program_is_sent_as_written(tmp_path, monkeypatch, encoding):
    monkeypatch.delenv("PTAI_BOUNTY_HEADER", raising=False)
    monkeypatch.setenv("PENTEST_AI_CONFIG_DIR", str(tmp_path))
    (tmp_path / "bounty_header").write_text("h1-name\r\n", encoding=encoding)
    assert list(http_identity.bounty_headers().values()) == ["h1-name"]
    (tmp_path / "bounty_header").write_text("h1-n\u00e4me", encoding="latin-1")
    assert list(http_identity.bounty_headers().values()) == ["h1-n\u00e4me"]


def test_accepting_the_terms_works_when_it_cannot_be_saved(tmp_path, monkeypatch):
    (tmp_path / "file").write_text("")
    monkeypatch.delenv("PENTEST_AI_AUP_ACCEPTED", raising=False)
    monkeypatch.setattr(aup_consent, "CONFIG_DIR", tmp_path / "file" / "sub")
    monkeypatch.setattr(aup_consent, "CONSENT_PATH", tmp_path / "file" / "sub" / "consent")
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert aup_consent.ensure_consent() is True


@pytest.mark.parametrize("content", [b"[1]", b"\x81{", b'\xef\xbb\xbf{"auto_install": true}'])
def test_damaged_install_preferences_do_not_stop_the_scan(tmp_path, content):
    path = tmp_path / "preferences.json"
    path.write_bytes(content)
    assert load_preferences(path).auto_install is content.endswith(b"true}")


def test_denied_tools_written_as_text_are_denied(tmp_path):
    path = tmp_path / "preferences.json"
    path.write_text('{"auto_install": true, "denied_tools": "wpscan, dalfox"}')
    assert load_preferences(path).is_denied("wpscan")
    assert load_preferences(path).is_denied("dalfox")


@pytest.mark.parametrize("checked_at", ["null", '"today"'])
def test_a_damaged_version_cache_does_not_stop_the_program(tmp_path, monkeypatch, checked_at):
    cache = tmp_path / "version.json"
    cache.write_text('{"latest": "9.9.9", "checked_at": ' + checked_at + "}")
    monkeypatch.delenv("PTAI_SKIP_VERSION_CHECK", raising=False)
    monkeypatch.setattr(_version_check, "CACHE_FILE", cache)
    monkeypatch.setattr(_version_check, "_fetch_latest_from_pypi", lambda: None)
    _version_check.maybe_nag("1.0.0", console=None)


# --- menu ---------------------------------------------------------------------


@pytest.mark.parametrize(("task", "wrong"), [("test the file upload", ("Active Directory", "Stress")), ("find a subdomain", ("Active Directory",))])
def test_the_recommendation_is_not_made_from_the_middle_of_a_word(capsys, task, wrong):
    menu._recommend(task)
    assert not [w for w in wrong if w in capsys.readouterr().out]


@pytest.mark.parametrize("task", ["active directory", "ADCS abuse", "attack the AD"])
def test_active_directory_is_recommended_by_name(capsys, task):
    menu._recommend(task)
    assert "Active Directory" in capsys.readouterr().out


def test_the_menu_finds_a_tool_by_the_program_it_starts(capsys, monkeypatch):
    monkeypatch.setattr(tool_installer, "_which", lambda command: "/x/scout" if command == "scout" else None)
    menu._render_category(next(c for c in menu.MENU_CATEGORIES if any(t[0] == "scoutsuite" for t in c["tools"])))
    lines = [line for line in capsys.readouterr().out.splitlines() if "✔" in line]
    assert len(lines) == 1
    assert "scoutsuite" in lines[0]


def test_a_superscript_digit_is_no_menu_choice(monkeypatch):
    answers = iter(["²", "q"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert menu.run() == 0


def test_a_doctor_script_that_cannot_start_is_no_crash(tmp_path, monkeypatch, capsys):
    script = tmp_path / ".zidonghua-shentou" / "bin" / "doctor.sh"
    script.parent.mkdir(parents=True)
    script.write_text("exit 0\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    menu._doctor()
    assert "tools detected" in capsys.readouterr().out


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_a_plugin_file_is_read_in_its_own_encoding(tmp_path, encoding):
    (tmp_path / "p.yaml").write_text("{name: p, category: web, command: p, description: Prüfung}", encoding=encoding)
    assert load_plugins(tmp_path)[0]["description"] == "Prüfung"
