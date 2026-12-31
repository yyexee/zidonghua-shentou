"""Verifies the crawl-then-inject pipeline in WebAgent deterministic mode.

Without this pipeline sqlmap and dalfox were given the bare target URL with
no query parameters and produced zero findings. The crawler now runs first,
extracts parameterized URLs, and feeds each URL to the injection tools in
parallel.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from agents.web.web_agent import WebAgent


def _make_crawler(urls_stdout: str):
    tool = MagicMock()
    tool.is_installed = MagicMock(return_value=True)

    async def _execute(target, args=None, timeout=600.0):
        return {"stdout": urls_stdout, "exit_code": 0, "findings": []}

    tool.execute = _execute
    return tool


def _make_injection_tool(name: str, finding_per_url: bool = True):
    tool = MagicMock()
    tool.is_installed = MagicMock(return_value=True)
    tool.calls = []

    async def _execute(target, args=None, timeout=600.0):
        tool.calls.append(target)
        if not finding_per_url:
            return {"findings": [], "exit_code": 0}
        return {
            "findings": [
                {
                    "title": f"{name}-found-on-{target}",
                    "severity": "high",
                    "category": "injection",
                    "tool_source": name,
                    "target": target,
                }
            ],
            "exit_code": 0,
        }

    tool.execute = _execute
    return tool


@pytest.mark.asyncio
async def test_discover_param_urls_extracts_parameterized_urls():
    """Crawler stdout with a mix of plain and parameterized URLs returns only the parameterized ones."""
    crawler_stdout = "\n".join(
        [
            "http://test.invalid/",
            "http://test.invalid/about",
            "http://test.invalid/search?q=test",
            "http://test.invalid/product?id=1",
            "http://test.invalid/product?id=1",  # duplicate, dedup
            "garbage line not a url",
            "https://test.invalid/api/users?limit=10",
        ]
    )
    registry = MagicMock()
    registry.get_tool = lambda name: _make_crawler(crawler_stdout) if name == "katana" else None
    db = MagicMock()
    db.add_finding = AsyncMock()

    agent = WebAgent(registry=registry, db=db, llm=None)
    urls = await agent._discover_param_urls("http://test.invalid")

    assert urls == [
        "http://test.invalid/search?q=test",
        "http://test.invalid/product?id=1",
        "https://test.invalid/api/users?limit=10",
    ]


@pytest.mark.asyncio
async def test_discover_param_urls_returns_empty_when_no_crawler_installed():
    registry = MagicMock()
    registry.get_tool = lambda name: None
    db = MagicMock()
    db.add_finding = AsyncMock()

    agent = WebAgent(registry=registry, db=db, llm=None)
    urls = await agent._discover_param_urls("http://test.invalid")
    assert urls == []


@pytest.mark.asyncio
async def test_discover_param_urls_caps_at_max_targets():
    """A chatty crawler that emits 100 parameterized URLs is capped to _MAX_INJECTION_TARGETS."""
    stdout = "\n".join(f"http://test.invalid/p{i}?id={i}" for i in range(100))
    registry = MagicMock()
    registry.get_tool = lambda name: _make_crawler(stdout) if name == "katana" else None
    db = MagicMock()
    db.add_finding = AsyncMock()

    agent = WebAgent(registry=registry, db=db, llm=None)
    urls = await agent._discover_param_urls("http://test.invalid")
    assert len(urls) == agent._MAX_INJECTION_TARGETS


@pytest.mark.asyncio
async def test_injection_phase_runs_tool_once_per_url():
    """sqlmap should be invoked once per parameterized URL with that URL as target."""
    sqlmap = _make_injection_tool("sqlmap")
    registry = MagicMock()
    registry.get_tool = lambda name: sqlmap if name == "sqlmap" else None
    db = MagicMock()
    db.add_finding = AsyncMock()

    agent = WebAgent(registry=registry, db=db, llm=None)
    urls = [
        "http://test.invalid/search?q=x",
        "http://test.invalid/product?id=1",
        "http://test.invalid/api?u=admin",
    ]
    result = await agent._run_injection_phase("sqlmap", urls, "eng-test", "sqli")

    assert sorted(sqlmap.calls) == sorted(urls)
    assert result["findings_count"] == 3
    assert result["targets_tested"] == 3
    assert db.add_finding.await_count == 3


@pytest.mark.asyncio
async def test_injection_phase_no_op_when_tool_not_installed():
    registry = MagicMock()
    registry.get_tool = lambda name: None
    db = MagicMock()
    db.add_finding = AsyncMock()

    agent = WebAgent(registry=registry, db=db, llm=None)
    result = await agent._run_injection_phase("sqlmap", ["http://x?id=1"], "eng-test", "sqli")
    assert result == {"phase": "sqli", "findings_count": 0}


@pytest.mark.asyncio
async def test_a_stopped_injection_phase_keeps_what_its_finished_runs_found():
    saved = asyncio.Event()

    async def execute(target, args=None, timeout=600.0):
        if target != "http://test.invalid/a?id=1":
            await asyncio.Event().wait()  # still waiting its turn when the scan is stopped
        return {"findings": [{"title": "SQL injection", "target": target}], "exit_code": 0}

    async def add_finding(_finding):
        saved.set()

    tool = MagicMock(is_installed=lambda: True, execute=execute)
    db = MagicMock(add_finding=AsyncMock(side_effect=add_finding))
    agent = WebAgent(registry=MagicMock(get_tool=lambda _name: tool), db=db, llm=None)
    phase = asyncio.ensure_future(agent._run_injection_phase("sqlmap", [f"http://test.invalid/{p}?id=1" for p in "ab"], "e", "sqli"))
    try:
        await asyncio.wait_for(saved.wait(), 5)
    finally:
        phase.cancel()
        await asyncio.gather(phase, return_exceptions=True)
    assert db.add_finding.await_count == 1


@pytest.mark.asyncio
async def test_the_log_says_how_long_injection_takes_and_what_was_left_out(caplog):
    async def execute(target, args=None, timeout=600.0):
        if "p1" in target:
            return {"findings": [], "exit_code": -1}
        return {"findings": [], "exit_code": 0, "skipped": True, "skip_reason": "the scan was halted"}

    tool = MagicMock(is_installed=lambda: True, execute=execute, rate_flags=lambda _rps: ["--delay=1"])
    agent = WebAgent(registry=MagicMock(get_tool=lambda _name: tool), db=MagicMock(), llm=None)
    urls = [f"http://test.invalid/p{i}?id=1" for i in range(20)]
    result = await agent._run_injection_phase("sqlmap", urls, "e", "sqli")
    await agent._run_tool_phase(["nikto"], "http://test.invalid", "e", "vuln_scan")
    assert result["targets_tested"] == 11  # p1 and p10 to p19 ran, to their time limit
    for line in (
        "sqlmap has 20 URLs to test, 3 at a time to hold the declared rate. This can take 14 minutes",
        "sqlmap did not test 9 of 20 URLs: the scan was halted",
        "nikto did not run in phase vuln_scan: the scan was halted",
    ):
        assert caplog.text.count(line) == 1, line
