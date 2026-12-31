"""SecurityTool.execute, the wrappers' command lines and their output parsers."""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from engine import adaptive_pacing, process_registry
from engine.exec_context import exec_context, scan_rate_context
from engine.http_client import shared_pacing_state
from engine.process_registry import ProcessRecord, ProcessRegistry
from engine.scope import ScopeEnforcer, build_enforcer, reset_current_scope, set_current_scope
from tools.registry import (
    SecurityTool,
    ToolRegistry,
    configure_cache,
    parse_arjun,
    parse_ffuf,
    parse_nikto,
    parse_nmap,
    parse_sqlmap,
    parse_subfinder,
)

URL = "https://App.acme.test:8443/login?next=/a"

# Prints one line, starts a child that keeps writing to a file, then hangs: the
# shape of a launcher script around a real scanner. The child ends by itself, so
# a failing run leaves nothing behind for long.
CHILD = """
import sys, time
for _ in range(120):
    open(sys.argv[1], "a").write("x")
    time.sleep(0.1)
"""
LAUNCHER = f"""
import subprocess, sys, time
print("found /admin", flush=True)
subprocess.Popen([sys.executable, "-c", {CHILD!r}, sys.argv[1]])
time.sleep(60)
"""


def _python_tool(code: str, *argv: str, **fields) -> SecurityTool:
    return SecurityTool("stand-in", "web", "test", "stand-in", build_args=lambda t, a: [sys.executable, "-c", code, *argv], **fields)


def _tool(name: str) -> SecurityTool:
    tool = ToolRegistry().get_tool(name)
    assert tool is not None
    return tool


def _path_finding(result: dict) -> list[dict]:
    return [{"title": line} for line in result["stdout"].splitlines() if line.startswith("found")]


async def _wait_for(path) -> None:
    for _ in range(200):
        if path.exists():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the stand-in tool never started its child")


async def _still_growing(path) -> bool:
    await asyncio.sleep(0.5)
    size = path.stat().st_size
    await asyncio.sleep(0.6)
    return path.stat().st_size > size


@pytest.fixture
def scope(monkeypatch):
    monkeypatch.setattr("engine.scope.socket.getaddrinfo", MagicMock(side_effect=OSError("no DNS in tests")))
    token = set_current_scope(ScopeEnforcer(allowed_targets=["*.acme.test", "10.0.0.0/24"], excluded_targets=["status.acme.test"]))
    yield
    reset_current_scope(token)


@pytest.fixture
def spawned(monkeypatch):
    """Record what would be started, and start nothing."""
    started: list[tuple] = []

    async def fake(*argv, **kwargs):
        started.append(argv)
        proc = MagicMock(returncode=0, pid=0)
        proc.communicate = AsyncMock(return_value=(b"", b""))
        return proc

    monkeypatch.setattr("tools.registry.asyncio.create_subprocess_exec", fake)
    return started


# --- stopping a tool -------------------------------------------------------


async def test_a_timeout_keeps_the_output_and_stops_the_whole_tree(tmp_path):
    beat = tmp_path / "beat"
    cache = MagicMock(get=AsyncMock(return_value=None), put=AsyncMock())
    configure_cache(cache)
    db = MagicMock(add_tool_result=AsyncMock())
    with exec_context("eng1", db):
        result = await _python_tool(LAUNCHER, str(beat), parse_output=_path_finding).execute("t.test", timeout=4)

    assert result["findings"] == [{"title": "found /admin"}]
    assert result["exit_code"] == -1
    assert "timed out after 4s" in result["error"]
    cache.put.assert_not_awaited()
    assert "found /admin" in db.add_tool_result.await_args.args[0]["output"]
    assert not await _still_growing(beat)


async def test_a_cancelled_tool_leaves_nothing_running_and_is_recorded_as_cut_short(tmp_path):
    beat = tmp_path / "beat"
    db = MagicMock(add_tool_result=AsyncMock())
    with exec_context("eng1", db):
        run = asyncio.create_task(_python_tool(LAUNCHER, str(beat)).execute("t.test", timeout=60))
        await _wait_for(beat)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run

    row = db.add_tool_result.await_args.args[0]
    assert (row["exit_code"], "found /admin" in row["output"]) == (-1, True)
    assert not await _still_growing(beat)


@pytest.mark.skipif(sys.platform != "win32", reason="taskkill is Windows only")
@pytest.mark.parametrize("failure", [subprocess.TimeoutExpired("taskkill", 10), PermissionError("blocked")])
async def test_a_tool_is_stopped_also_when_taskkill_does_not_work(tmp_path, monkeypatch, failure):
    beat = tmp_path / "beat"
    run = asyncio.create_task(_python_tool(CHILD, str(beat)).execute("t.test", timeout=60))
    await _wait_for(beat)
    monkeypatch.setattr(process_registry.subprocess, "run", MagicMock(side_effect=failure))
    run.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run
    assert not await _still_growing(beat)


async def test_killing_a_listed_process_takes_its_children_and_reports_success(tmp_path):
    beat = tmp_path / "beat"
    proc = await asyncio.create_subprocess_exec(sys.executable, "-c", LAUNCHER, str(beat), stdout=asyncio.subprocess.DEVNULL, start_new_session=True)
    registry = ProcessRegistry()
    registry.register(ProcessRecord(pid=proc.pid, tool="stand-in", target="t.test", started_at=time.time()))
    await _wait_for(beat)

    assert await registry.kill(proc.pid) is True
    await asyncio.wait_for(proc.wait(), timeout=5)
    assert not await _still_growing(beat)
    registry.register(ProcessRecord(pid=proc.pid, tool="stand-in", target="t.test", started_at=time.time()))
    assert await registry.kill(proc.pid) is False


async def test_a_kill_also_ends_what_ignored_sigterm_and_outlived_the_tool(monkeypatch):
    # POSIX with stand-ins: the tool ends on SIGTERM, what it started may not.
    sent: list[int] = []
    monkeypatch.setattr(process_registry, "sys", MagicMock(platform="linux"))
    monkeypatch.setattr(process_registry, "_SIGKILL", 9)
    monkeypatch.setattr(process_registry, "_signal_group", lambda pid, sig: sent.append(int(sig)))
    monkeypatch.setattr(process_registry, "_pid_alive", lambda pid: not sent)
    registry = ProcessRegistry()
    registry.register(ProcessRecord(pid=4242, tool="stand-in", target="t.test", started_at=time.time()))
    assert await registry.kill(4242) is True
    assert sent == [signal.SIGTERM, 9]


# --- the declared rate and a halted scan -------------------------------------


@pytest.mark.parametrize(("declared", "at_once"), [(10.0, 3), (3.0, 2), (1.0, 1)])
async def test_paced_tools_wait_their_turn_instead_of_adding_up_past_the_rate(monkeypatch, declared, at_once):
    running: list[int] = []
    peaks: list[int] = []

    async def fake(*argv, **kwargs):
        async def communicate():
            running.append(1)
            peaks.append(len(running))
            await asyncio.sleep(0.05)
            running.pop()
            return b"", b""

        return MagicMock(returncode=0, pid=0, communicate=communicate)

    monkeypatch.setattr("tools.registry.asyncio.create_subprocess_exec", fake)
    monkeypatch.setattr("engine.http_client.claim_tool_start", AsyncMock())
    with scan_rate_context(declared):
        await asyncio.gather(*[_tool("sqlmap").execute(f"http://t.test/{i}?id=1") for i in range(6)])
    assert (len(peaks), max(peaks)) == (6, at_once)


@pytest.fixture
def engagement():
    with exec_context("halted-engagement", None):
        yield
        adaptive_pacing.reset(shared_pacing_state())


async def test_a_halted_scan_starts_no_tool_at_its_target(engagement, spawned, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    adaptive_pacing.halt(shared_pacing_state(), "t.test asked to wait 3600s")
    result = await _tool("nmap").execute("t.test")
    assert (result["skipped"], spawned) == (True, [])
    assert "asked to wait 3600s" in result["skip_reason"]
    # Neither of these sends the target anything.
    await _tool("subfinder").execute("t.test")
    await _tool("jadx").execute(str(apk))
    assert len(spawned) == 2
    with exec_context("another-engagement", None):
        await _tool("nmap").execute("t.test")
        assert len(spawned) == 3


async def test_a_halt_stops_the_tools_that_are_running(engagement, tmp_path):
    beat = tmp_path / "beat"
    run = asyncio.create_task(_python_tool(LAUNCHER, str(beat), parse_output=_path_finding).execute("t.test", timeout=30))
    await _wait_for(beat)
    adaptive_pacing.halt(shared_pacing_state(), "t.test asked to wait 3600s")
    result = await run
    assert (result["exit_code"], result["findings"]) == (-1, [{"title": "found /admin"}])
    assert "asked to wait 3600s" in result["error"]
    assert not await _still_growing(beat)


# ptai in small: one tool runs, a signal arrives, and the scan ignores being
# cancelled and starts another tool.
ENDING = f"""
import asyncio, os, signal, sys
from engine import process_registry
from engine.exec_context import exec_context
from tools.registry import SecurityTool

class Db:
    async def add_tool_result(self, row):
        print("recorded", row["exit_code"], flush=True)

def run(beat):
    argv = [sys.executable, "-c", {LAUNCHER!r}, beat]
    return SecurityTool("stand-in", "web", "test", "stand-in", build_args=lambda t, a: argv).execute("t.test", timeout=60)

async def send(signum):
    while not os.path.exists(sys.argv[1]):
        await asyncio.sleep(0.05)
    signal.raise_signal(signum)

async def main(signum):
    sender = asyncio.ensure_future(send(signum))
    with exec_context("eng1", Db()):
        try:
            await run(sys.argv[1])
        except asyncio.CancelledError:
            print("cancelled", flush=True)
            await run(sys.argv[2])

signum = getattr(signal, sys.argv[3])
signal.signal(signum, signal.SIG_DFL)  # the test run itself may be under nohup
process_registry.stop_tools_with_ptai()
if sys.platform == "win32":  # where it installs nothing
    signal.signal(signum, process_registry._end_like_ctrl_c)
asyncio.run(main(signum))
"""


def _run_python(code: str, *argv: str) -> list[str]:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run([sys.executable, "-c", code, *argv], env=env, capture_output=True, text=True, timeout=100, check=False).stdout.split("\n")


@pytest.mark.parametrize("name", [s for s in ("SIGTERM", "SIGHUP", "SIGQUIT") if hasattr(signal, s)])
async def test_no_tool_outlives_a_ptai_that_is_told_to_end(tmp_path, name):
    first, second = tmp_path / "first", tmp_path / "second"
    said = await asyncio.to_thread(_run_python, ENDING, str(first), str(second), name)
    assert said[:2] == ["recorded -1", "cancelled"]
    assert not await _still_growing(first)
    # The second tool is killed as it starts, most often before its child exists.
    assert not second.exists() or not await _still_growing(second)


def test_ctrl_c_and_nohup_keep_working():
    said = _run_python("""
import signal
hup = getattr(signal, "SIGHUP", None)
if hup:
    signal.signal(hup, signal.SIG_IGN)
ctrl_c = signal.getsignal(signal.SIGINT)
from engine.process_registry import stop_tools_with_ptai
stop_tools_with_ptai()
print(signal.getsignal(signal.SIGINT) is ctrl_c)
print(hup is None or signal.getsignal(hup) == signal.SIG_IGN)
print(signal.getsignal(signal.SIGTERM) == signal.SIG_DFL)
""")
    assert said[:3] == ["True", "True", str(sys.platform == "win32")]


# --- scope -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "target"),
    [("whatweb", "status.acme.test"), ("nmap", "https://status.acme.test/x"), ("sqlmap", "http://other.test"), ("nmap", "10.0.0.0/8")],
)
async def test_nothing_is_started_or_served_from_cache_for_a_target_out_of_scope(scope, spawned, tool, target):
    configure_cache(MagicMock(get=AsyncMock(return_value={"tool": tool, "findings": [{"title": "old"}]})))
    result = await _tool(tool).execute(target)
    assert (result["skipped"], result["findings"], spawned) == (True, [], [])
    assert "scope" in result["skip_reason"].lower()


async def test_a_tool_that_reads_local_files_runs_on_those_and_on_nothing_else(spawned, tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    exists = os.path.exists

    def local_only(path):
        assert not re.match(r"[\\/]{2}", str(path)), "asking about a network share contacts its host"
        return exists(path)

    monkeypatch.setattr("tools.registry.os.path.exists", local_only)
    elsewhere = ["http://app.acme.test/app.apk", "app.acme.test", str(tmp_path / "missing.apk"), "//10.0.0.5/s/app.apk", r"\\10.0.0.5\s\app.apk", "-x"]
    # An engagement on a file has no host to put in scope.
    for scope in (build_enforcer(str(apk)), ScopeEnforcer(allowed_targets=["*.acme.test", "10.0.0.0/24"]), None):
        set_current_scope(scope)
        for name in ("apktool", "jadx", "binwalk", "checksec", "strings", "gitleaks", "semgrep", "volatility3"):
            await _tool(name).execute(str(apk))
            assert str(apk) in spawned.pop(), name
            for target in elsewhere:
                result = await _tool(name).execute(target)
                assert (result.get("skipped"), spawned) == (True, []), (name, target)
        # These can be given a URL or contact a host, so a file does not get them past the scope.
        for name in ("trufflehog", "radare2", "drozer", "frida") if scope else ():
            assert (await _tool(name).execute(str(apk))).get("skipped"), name


# --- the target a tool is given --------------------------------------------


@pytest.mark.parametrize(
    ("name", "argv"),
    [
        ("nmap", ["nmap", "-sV", "-sC", "--script", "vuln", "-p", "8443", "app.acme.test"]),
        ("nmap-http", ["nmap", "-p", "8443", "--script", "http-enum,http-vuln-*", "app.acme.test"]),
        ("masscan", ["masscan", "-p8443", "app.acme.test"]),
        ("rustscan", ["rustscan", "-a", "app.acme.test", "--", "-sV", "-sC"]),
        ("subfinder", ["subfinder", "-d", "app.acme.test"]),
        ("dnsrecon", ["dnsrecon", "app.acme.test"]),
    ],
)
def test_host_tools_get_the_host_and_the_port_a_url_names(name, argv):
    configure_cache(None, intensity="aggressive")  # no rate flags in the way
    assert _tool(name)._build_command(URL) == argv


async def test_every_host_tool_is_launched_at_the_host_the_scope_approved(scope, spawned):
    tools = [t for t in ToolRegistry().list_tools() if t.host_only]
    assert len(tools) > 15
    for tool in tools:
        await tool.execute(URL)
        assert "app.acme.test" in spawned[-1] and not any("://" in part for part in spawned[-1]), tool.name
        # Ranges and addresses are already what these tools take.
        for target in ("10.0.0.0/28", "10.0.0.7"):
            await tool.execute(target)
            assert target in spawned[-1], tool.name


@pytest.mark.parametrize(
    "args",
    [
        {"host": "10.9.9.9"},
        {"targ": "evil.test"},
        {"proxy": "http://evil.test:3128"},
        {"dc-ip": "10.9.9.9"},
        {"retries": "10.9.9.9"},
        {"wordlist": "--url=evil.test"},
        {"verbose": False},
    ],
)
def test_an_extra_argument_cannot_name_another_host(args):
    tool = SecurityTool("generic", "web", "test", "generic")
    wanted = {"host": "app.acme.test", "depth": 2, "quiet": True}
    assert tool._build_command(URL, args) == ["generic", URL]
    assert tool._build_command(URL, wanted) == ["generic", "--host", "app.acme.test", "--depth", "2", "--quiet", URL]


@pytest.mark.parametrize(
    "args",
    [{"exclude-hosts": "10.0.0.5,10.0.0.6"}, {"exclude": "status.acme.test"}, {"t": 10}, {"d": "2"}],
)
def test_exclusions_and_plain_numbers_are_no_other_host(scope, args):
    ((key, value),) = args.items()
    argv = SecurityTool("generic", "network", "test", "generic")._build_command("10.0.0.0/24", args)
    assert argv == ["generic", f"--{key}", str(value), "10.0.0.0/24"]


async def test_the_result_names_the_arguments_the_tool_did_not_get(spawned):
    tool = SecurityTool("generic", "ad", "test", "generic")
    assert (await tool.execute("t.test", {"domain": "corp.local", "depth": 2}))["dropped_args"] == ["domain"]
    assert "dropped_args" not in await tool.execute("t.test", {"depth": 2})


def test_an_extra_argument_may_name_a_host_the_scope_allows(scope):
    tool = SecurityTool("generic", "ad", "test", "generic")
    assert tool._build_command("dc.acme.test", {"dc-ip": "10.0.0.5", "ip": "10.9.9.9"}) == ["generic", "--dc-ip", "10.0.0.5", "dc.acme.test"]


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("coercer", {"listener": "evil.test"}),
        ("cartography", {"neo4j": "bolt://evil.test:7687"}),
        ("semgrep", {"config": "https://evil.test/r.yml"}),
        ("semgrep", {"config": [" HTTPS://evil.test/r.yml"]}),
    ],
)
def test_wrappers_with_their_own_arguments_cannot_name_another_host(name, args):
    assert "evil.test" not in str(_tool(name)._build_command("app.acme.test", args))


def test_nmap_enum_selects_scripts_by_a_category_nmap_has():
    # The categories in Nmap's script.db. Any other word makes nmap exit.
    known = {"auth", "broadcast", "brute", "default", "discovery", "dos", "exploit", "external", "fuzzer", "intrusive", "malware", "safe", "version", "vuln"}
    argv = _tool("nmap-enum")._build_command("app.acme.test")
    words = set(re.findall(r"[^\s()]+", argv[argv.index("--script") + 1])) - {"and", "or", "not"}
    assert {w for w in words if "*" not in w} <= known
    assert "*enum*" in words


@pytest.mark.parametrize("name", ["nmap", "nmap-vulners", "nmap-enum", "nmap-http"])
def test_nmap_is_told_when_the_address_is_ipv6(name):
    for target in ("http://[2001:db8::1]:8080/", "2001:db8::1"):
        assert _tool(name)._build_command(target)[-2:] == ["-6", "2001:db8::1"]
    assert "-6" not in _tool(name)._build_command("10.0.0.0/24")


def test_ffuf_joins_the_path_with_one_slash():
    argv = _tool("ffuf")._build_command("https://app.acme.test/")
    assert argv[argv.index("-u") + 1] == "https://app.acme.test/FUZZ"


def test_paths_are_guessed_below_the_page_and_not_inside_its_query():
    configure_cache(None, intensity="aggressive")  # no rate flags in the way
    for name, url in (("ffuf", "https://app.acme.test/shop/FUZZ"), ("gobuster", "https://app.acme.test/shop"), ("dirsearch", "https://app.acme.test/shop")):
        argv = _tool(name)._build_command("https://app.acme.test/shop?next=/a#top")
        assert argv[argv.index("-u") + 1] == url, name
    (found,) = parse_ffuf({"stdout": "admin\n", "target": "https://app.acme.test/shop?next=/a"})
    assert found["evidence"] == "GET https://app.acme.test/shop/admin"


# --- finding and starting the binary ----------------------------------------


@pytest.fixture
def go_bin(tmp_path, monkeypatch):
    """~/go/bin, where `go install` puts tools, not on PATH. One tool that prints its argument."""
    folder = tmp_path / "go" / "bin"
    folder.mkdir(parents=True)
    if sys.platform == "win32":
        (folder / "standin.bat").write_text("@echo got %1\n")
    else:
        (folder / "standin").write_text('#!/bin/sh\necho "got $1"\n')
        (folder / "standin").chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("PTAI_ASSUME_NO_TOOLS")
    return folder


async def test_a_tool_the_installer_put_outside_path_is_found_and_started(go_bin):
    tool = SecurityTool("standin", "web", "test", "standin")
    assert tool.is_installed()
    assert "got t.test" in (await tool.execute("t.test"))["stdout"]


@pytest.mark.skipif(sys.platform != "win32", reason="only cmd.exe reads arguments as syntax")
async def test_a_batch_file_tool_starts_but_never_with_arguments_cmd_would_run(go_bin, monkeypatch):
    monkeypatch.setenv("PATH", str(go_bin) + os.pathsep + os.environ["PATH"])
    tool = SecurityTool("standin", "web", "test", "standin")
    assert "got t.test" in (await tool.execute("t.test"))["stdout"]
    refused = await tool.execute('http://t.test/?a=1"&echo pwned')
    assert "not started" in refused["error"] and not refused["stdout"]


# --- the audit row -----------------------------------------------------------


async def test_credentials_in_arguments_are_not_stored(spawned):
    db = MagicMock(add_tool_result=AsyncMock())
    args = {"_auth_args": ["-H", "Authorization: Bearer S3CRET"], "password": "S3CRET", "api-key": "S3CRET", "depth": 2}
    with exec_context("eng1", db):
        await SecurityTool("generic", "web", "test", "generic").execute("t.test", args)
    stored = db.add_tool_result.await_args.args[0]["args"]
    assert "S3CRET" not in json.dumps(stored)
    assert (stored["depth"], set(stored)) == (2, set(args))


# --- parsers -----------------------------------------------------------------

# The report layout of Nmap's vulns library, two results from one script.
NSE = """\
PORT     STATE SERVICE
5432/tcp open  postgresql
1433/tcp open  ms-sql-s?
443/tcp  open  ssl/http   nginx
| ssl-example:
|   VULNERABLE:
|   First weakness
|     State: VULNERABLE (Exploitable)
|     IDs:  CVE:CVE-2000-0001
|       What it means.
|
|   Second weakness
|     State: LIKELY VULNERABLE
|     References:
|_      https://example.test/ref
| other-example:
|   NOT VULNERABLE:
|   Third weakness
|     State: NOT VULNERABLE
|_    IDs:  CVE:CVE-2000-0003
"""


def test_nmap_reports_script_results_and_databases():
    findings = {f["title"]: f for f in parse_nmap({"stdout": NSE, "target": "t.test"})}
    assert {title: f["severity"] for title, f in findings.items()} == {
        "Open port 5432/tcp \u2014 postgresql": "high",
        "Open port 1433/tcp \u2014 ms-sql-s?": "high",
        "Open port 443/tcp \u2014 ssl/http": "low",
        "Nmap NSE vulnerability: First weakness (VULNERABLE (Exploitable))": "high",
        "Nmap NSE vulnerability: Second weakness (LIKELY VULNERABLE)": "medium",
    }
    first = findings["Nmap NSE vulnerability: First weakness (VULNERABLE (Exploitable))"]["evidence"]
    assert "CVE-2000-0001" in first and "Second" not in first


# Cut from benchmarks/results/2026-05-12/juice-shop/hexstrike/authed.
SQLMAP = """\
[20:55:21] [INFO] testing 'Generic UNION query (NULL) - 1 to 20 columns'
sqlmap {verb} the following injection point(s){rest}:
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=test%' AND 5692=5692 AND 'ErvS%'='ErvS
---
[20:55:22] [INFO] testing SQLite
"""


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    ("verb", "rest"), [("identified", " with a total of 165 HTTP(s) requests"), ("resumed", " from stored session")]
)
def test_sqlmap_names_the_technique_that_worked_also_on_a_rerun(verb, rest, newline):
    stdout = SQLMAP.format(verb=verb, rest=rest).replace("\n", newline)
    (finding,) = parse_sqlmap({"stdout": stdout, "target": "http://t.test/?q=1"})
    assert "Boolean-based blind" in finding["title"]
    assert finding["evidence"].startswith("Parameter: q (GET)")


# Lines from benchmarks/results/2026-05-12, plus one real result.
NIKTO = """\
+ Server: No banner retrieved
+ No CGI Directories found (use '-C all' to force check all possible dirs)
+ 6544 items checked: 5338 error(s) and 9 item(s) reported on remote host
+ The X-XSS-Protection header is not defined.
+ /admin/: possible SQL injection point.
"""


def test_nikto_drops_its_summary_and_does_not_call_a_missing_header_xss():
    findings = parse_nikto({"stdout": NIKTO, "target": "http://t.test"})
    assert [f["severity"] for f in findings] == ["low", "high"]


def test_arjun_keeps_parameters_named_like_its_own_words():
    findings = parse_arjun({"stdout": "[+] Parameters found: id, url, response", "target": "http://t.test"})
    assert findings[0]["evidence"] == "params=id,url,response"


def test_subfinder_does_not_report_the_target_as_its_own_subdomain():
    findings = parse_subfinder({"stdout": "acme.test\nwww.acme.test\n", "target": "https://acme.test/"})
    assert [f["target"] for f in findings] == ["www.acme.test"]
