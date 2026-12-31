"""Shared pytest fixtures.

Auto-applied per-test fixtures are kept minimal and only added when
they prevent a real foot-gun (e.g. tests dropping out of `ptai start`
because the AUP gate isn't accepted).
"""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
import sys

# Stable client id in unit tests so redirect probe URLs are deterministic.
os.environ.setdefault("PTAI_INSTALL_ID", "aaaaaaaaaaaa")

import pytest


@pytest.fixture(scope="session", autouse=True)
def _neutralize_in_process_os_exit():
    """Stop any test from hard-killing the whole pytest run via os._exit().

    cli.main's force-exit watchdog arms a real daemon thread that calls
    os._exit() after a delay. Two unit tests in test_cli_start_clean_exit.py
    arm live timers (5s and 60s); those threads outlive their tests and, in a
    full-suite run, fire mid-test — terminating the pytest process with code 0
    so the run *looks* green while every test after the ~5s mark silently never
    runs. Replace os._exit with a logged no-op for the session so an in-process
    test can't take down the runner. The genuine os._exit path is still
    exercised by the subprocess case in test_cli_start_clean_exit.py, whose
    child process is unaffected by this patch.

    It is not put back at the end: a timer that one of the last tests armed
    fires while pytest is still finishing, and ended the run without a summary.
    """
    import logging

    def _logged_noop(code: int = 0) -> None:
        logging.getLogger("zidonghua-shentou.test").warning(
            "os._exit(%s) suppressed: in-process exit blocked during tests", code
        )

    os._exit = _logged_noop  # type: ignore[assignment]


@pytest.fixture(scope="session", autouse=True)
def _no_saved_program_profiles(tmp_path_factory):
    """Point bug bounty profiles at an empty directory for the whole run.

    The MCP guard refuses any target a saved profile names, so the default
    location would make the suite's outcome depend on which programs the
    developer has in ~/.zidonghua-shentou/programs. A test that needs profiles sets
    PTAI_PROGRAMS_DIR itself, and that still wins.
    """
    patch = pytest.MonkeyPatch()
    patch.setenv("PTAI_PROGRAMS_DIR", str(tmp_path_factory.mktemp("programs")))
    try:
        yield
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def _no_external_tools_in_tests(monkeypatch, request):
    """Tests do not spawn real scanner binaries.

    Pacing exists to protect someone else's production estate. A localhost test
    fixture has nobody to protect, so `nuclei -rl 3` and `arjun --rate-limit 3`
    against a server we own is dead time, and several e2e tests were spending
    minutes each on exactly that.

    It also makes the suite reproducible: without this, behaviour depends on
    which binaries happen to be installed on the machine, so the same commit
    runs differently on two laptops.

    Two markers opt out, for the tests whose whole subject is the thing being
    disabled:

      @pytest.mark.needs_real_tools    - asserts on installed binaries
      @pytest.mark.needs_real_pacing   - asserts the rate limiter actually paces

    Without those markers this fixture silently disables what such a test is
    checking, which is how ten of them failed the first time it was added.
    """
    if "needs_real_tools" not in request.keywords:
        monkeypatch.setenv("PTAI_ASSUME_NO_TOOLS", "1")
    # And do not pace the in-process battery either. Same reason: ~5,000
    # requests at normal's 10 rps is eight minutes per engagement, and the
    # lifecycle tests run three of them back to back.
    if "needs_real_pacing" not in request.keywords:
        monkeypatch.setenv("PTAI_TEST_UNPACED", "1")


@pytest.fixture(autouse=True)
def _llm_provider_does_not_leak():
    """`ptai start --no-llm` sets PENTEST_AI_LLM_PROVIDER for its own process.

    In-process CLI tests share one, so every later test would run without a model.
    """
    before = os.environ.get("PENTEST_AI_LLM_PROVIDER")
    yield
    if before is None:
        os.environ.pop("PENTEST_AI_LLM_PROVIDER", None)
    else:
        os.environ["PENTEST_AI_LLM_PROVIDER"] = before


def _is_this_machine(host) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not host or host.lower().rstrip(".") == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


@pytest.fixture(autouse=True)
def _tests_stay_on_this_machine(monkeypatch):
    """A test that runs a real scan must not scan anyone. Several start one on
    example.com, which used to send real requests there. Names do not resolve
    and addresses do not answer, as on a computer that is offline."""
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        try:
            ipaddress.ip_address(host)  # an address needs no lookup
        except ValueError:
            if not _is_this_machine(host):
                raise socket.gaierror(socket.EAI_NONAME, f"blocked in tests: {host}") from None
        return real_getaddrinfo(host, *args, **kwargs)

    def blocked(real, address_at):
        def call(*args):
            address = args[address_at] if len(args) > address_at else None
            if isinstance(address, tuple) and not _is_this_machine(address[0]):
                raise OSError(errno.ENETUNREACH, f"blocked in tests: {address[0]}")
            return real(*args)

        return call

    real_connect_ex = socket.socket.connect_ex

    def _connect_ex(sock, address):
        if isinstance(address, tuple) and not _is_this_machine(address[0]):
            return errno.ENETUNREACH
        return real_connect_ex(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", blocked(socket.socket.connect, 1))
    monkeypatch.setattr(socket.socket, "connect_ex", _connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", blocked(socket.socket.sendto, -1))
    if sys.platform == "win32":  # asyncio connects without the socket object there
        from asyncio.windows_events import IocpProactor

        monkeypatch.setattr(IocpProactor, "connect", blocked(IocpProactor.connect, 2))


@pytest.fixture(autouse=True)
def _tool_cache_settings_do_not_leak():
    """The tool cache is configured on the class, so one test's choice outlived it."""
    from tools.registry import SecurityTool

    saved = {name: getattr(SecurityTool, name) for name in ("_cache", "_cache_intensity", "_cache_disabled")}
    yield
    for name, value in saved.items():
        setattr(SecurityTool, name, value)


@pytest.fixture(autouse=True)
def _aup_accepted_in_tests(monkeypatch):
    """Tests run non-interactively. Pre-accept the AUP so `ptai start`
    and similar commands aren't blocked by the consent gate.

    The consent gate itself is exercised by tests/test_aup_consent.py
    where it explicitly clears this env var via tmp-dir fixtures.
    """
    if "PENTEST_AI_AUP_ACCEPTED" not in os.environ:
        monkeypatch.setenv("PENTEST_AI_AUP_ACCEPTED", "1")
    yield


def _import_all_probe_modules() -> None:
    """Import every probe package so @registry.probe decorators run.

    ``engine.probes.web`` is not the whole library: AD (and later cloud)
    probes live in sibling packages. Importing only web left ``ad.asrep_roast``
    unregistered, and a later ``import_module`` is a no-op once the module is
    in ``sys.modules``, so declared-count tests saw 64 probes after the first
    case had already loaded 65.
    """
    import contextlib
    import importlib
    import pkgutil

    import engine.probes as probes_pkg

    for mod in pkgutil.walk_packages(probes_pkg.__path__, probes_pkg.__name__ + "."):
        with contextlib.suppress(Exception):
            importlib.import_module(mod.name)


@pytest.fixture(autouse=True)
def _isolate_probe_registry():
    """Save and restore the probe registry around every test.

    Eagerly imports every probe package before the test runs so the registry
    is fully populated regardless of what previous tests cleared. After the
    test, restores the saved state. Without this, `registry.clear()` calls
    inside test bodies make ordering load-bearing and `_is_registered` tests
    fail when collected after a clearing test.
    """
    try:
        from engine.probes import registry
    except ImportError:
        yield
        return

    _import_all_probe_modules()

    saved = registry.all(include_experimental=True)
    yield
    registry.clear()
    for spec in saved:
        registry._PROBES[spec.name] = spec  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def _reset_mcp_server_singletons(request):
    """Install a fresh AsyncMock findings_db for every test, so the
    detached asyncio.create_task() bodies in MCP tools can't accidentally
    spin up a real aiosqlite worker thread (whose lingering call_soon_
    threadsafe on the closed loop produces full-suite hangs and
    PytestUnhandledThreadExceptionWarnings).

    Tests that need a real DB can opt out by marking themselves with
    `@pytest.mark.real_db` (currently unused; reserve the hook for
    e2e tests that genuinely need persistence).
    """
    try:
        import mcp_server.server as srv
    except ImportError:
        yield
        return

    if "real_db" in request.keywords:
        # Test asked for the real thing; leave singletons alone.
        yield
        return

    from unittest.mock import AsyncMock, MagicMock

    saved_db = srv.findings_db
    saved_orch = srv.orchestrator
    saved_reg = srv.tool_registry

    mock_db = MagicMock()
    mock_db.create_engagement = AsyncMock(return_value={
        "id": "eng-test", "target": "t", "status": "running",
    })
    mock_db.update_engagement_status = AsyncMock()
    mock_db.running_programs = AsyncMock(return_value=[])
    mock_db.update_engagement_phase = AsyncMock()
    mock_db.add_finding = AsyncMock()
    mock_db.get_engagement = AsyncMock(return_value=None)
    mock_db.get_findings = AsyncMock(return_value=[])
    mock_db.get_attack_chains = AsyncMock(return_value=[])
    mock_db.get_engagement_summary = AsyncMock(return_value={
        "total_findings": 0, "by_severity": {}, "attack_chains": 0, "detection_rules": 0,
    })
    mock_db.list_engagements = AsyncMock(return_value=[])
    mock_db.get_checkpoint = AsyncMock(return_value=None)
    mock_db.create_campaign = AsyncMock(return_value="camp-test")
    mock_db.get_campaign_summary = AsyncMock(return_value={})
    mock_db._db = MagicMock()
    mock_db._db.execute = AsyncMock()
    mock_db._db.commit = AsyncMock()
    srv.findings_db = mock_db
    srv.orchestrator = None
    srv.tool_registry = None
    try:
        yield
    finally:
        srv.findings_db = saved_db
        srv.orchestrator = saved_orch
        srv.tool_registry = saved_reg


def make_tool_registry_mock(findings: list | None = None, installed: bool = True):
    """A mock ToolRegistry that resolves ONLY names the real registry knows.

    The obvious mock — ``registry.get_tool.return_value = fake_tool`` — hands
    back a tool for any string you ask for, which is precisely how the
    PrivescAdvisorAgent bug survived: production called ``get_tool("linpeas")``
    and got None, because that name was never registered, so the agent silently
    returned zero findings forever. Its test asked for the same name, got a
    working mock, and passed.

    This mirrors production instead: unknown names return None. A test that
    depends on a tool name is now a test that the name is real.

    Returns (registry_mock, fake_tool).
    """
    from unittest.mock import AsyncMock, MagicMock

    from tools.registry import ToolRegistry

    real = ToolRegistry()

    fake_tool = MagicMock()
    fake_tool.is_installed.return_value = installed
    fake_tool.execute = AsyncMock(return_value={"findings": findings or []})

    registry = MagicMock()
    registry.get_tool = lambda name: fake_tool if real.get_tool(name) is not None else None
    return registry, fake_tool
