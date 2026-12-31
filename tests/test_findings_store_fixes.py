"""Findings must be stored, counted and compared one for one: nothing merged, lost or invented."""

from __future__ import annotations

import asyncio
import json

import pytest

from engine import cve_db
from engine.dedup import FindingDeduplicator
from engine.diff import compute_diff
from engine.findings_db import FindingsDB, _default_db_path


def _f(target: str, title: str = "Reflected XSS", **extra) -> dict:
    return {"title": title, "description": "d", "severity": "high", "category": "xss", "target": target, "evidence": "e", **extra}


def test_same_flaw_elsewhere_is_kept_and_same_place_is_one_finding():
    dedup = FindingDeduplicator()
    elsewhere = ["https://a.test/search?q=1", "https://a.test/search?lang=en", "https://a.test/profile?q=1", "https://a.test:8443/search?q=1", "https://b.test/search?q=1"]
    same_place = ["https://a.test/search?q=", "https://a.test/search/?q=2#top", "http://A.test/search?q=1", "a.test/search?Q[]=1", "https://a.test:443/search?q=1"]
    assert [dedup.is_duplicate(_f(t))[0] for t in elsewhere] == [False] * 5
    assert [dedup.is_duplicate(_f(t))[0] for t in same_place] == [True] * 5


@pytest.mark.parametrize("title", ["Predictable login token", "Mass assignment in catalog API", "Server version detected"])
def test_logging_category_needs_the_word_not_the_letters(title):
    dedup = FindingDeduplicator()
    assert "owasp_category" not in dedup.enrich(_f("a.test", title, category="web"))
    for real in ("Insufficient logging", "Missing audit log", "insufficient_logging_and_monitoring"):
        assert dedup.enrich(_f("a.test", real, category="web"))["owasp_category"].startswith("A09")


def test_diff_reports_a_fixed_path_and_a_new_path():
    prev = [_f("https://a.test/search"), _f("https://a.test/find")]
    curr = [_f("https://a.test/find"), _f("https://a.test/new?a=1"), _f("https://a.test/new?b=1")]
    d = compute_diff("p", "c", prev, curr)
    assert [f["target"] for f in d.resolved] == ["https://a.test/search"]
    assert [f["target"] for f in d.unchanged] == ["https://a.test/find"]
    assert [f["target"] for f in d.new] == ["https://a.test/new?a=1", "https://a.test/new?b=1"]


def test_diff_against_an_engagement_with_fingerprints_from_an_older_version():
    prev = [_f("https://a.test/search", fingerprint="0123456789abcdef")]
    curr = [FindingDeduplicator().enrich(_f("https://a.test/search"))]
    d = compute_diff("p", "c", prev, curr)
    assert (d.total_new, d.total_resolved, d.total_unchanged) == (0, 0, 1)


def test_first_use_by_several_tasks_and_from_several_event_loops(tmp_path):
    """Sync on purpose: the CLI uses one FindingsDB from more than one event loop."""
    db = FindingsDB(str(tmp_path / "f.db"))

    async def burst(n: int) -> int:
        await asyncio.gather(*(db.add_finding(_f(f"https://a.test/{n}/{i}", engagement_id="e")) for i in range(8)))
        stored = len(await db.get_findings(engagement_id="e"))
        await db.close()
        return stored

    for n in (1, 2):
        loop = asyncio.new_event_loop()
        try:
            assert loop.run_until_complete(asyncio.wait_for(burst(n), 60)) == 8 * n
        finally:
            loop.close()


async def test_a_failed_open_is_not_kept_as_a_working_database(tmp_path, monkeypatch):
    db = FindingsDB(str(tmp_path / "f.db"))
    run_migrations = FindingsDB._run_migrations

    async def broken(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(FindingsDB, "_run_migrations", broken)
    with pytest.raises(OSError):
        await db.init()
    monkeypatch.setattr(FindingsDB, "_run_migrations", run_migrations)
    try:
        await db.add_finding(_f("https://a.test/", engagement_id="e", verification_recipe={"oracle": "x"}))
        assert len(await db.get_findings(engagement_id="e")) == 1
    finally:
        await db.close()


async def test_a_callback_only_matches_its_own_probe(tmp_path):
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        await db.add_pending_oob(
            engagement_id="e", correlation_id="abc123", payload_subdomain="abc123.oob.test", probe_name="ssrf",
            target="https://a.test/", finding_template={"title": "Blind SSRF"}, expires_at="2999-01-01",
        )
        for full_id in ("%", "abc%", "_bc123", "", "abc12"):
            assert await db.find_pending_oob_by_full_id("e", full_id) is None, full_id
        # Resolvers may change the case of a name on its way.
        for full_id in ("abc123", "ABC123"):
            row = await db.find_pending_oob_by_full_id("e", full_id)
            assert row and row["finding_template"]["title"] == "Blind SSRF"
    finally:
        await db.close()


@pytest.mark.parametrize("reported, stored", [(79, "CWE-79"), ("79", "CWE-79"), (None, "")])
async def test_bare_cwe_numbers_are_stored_as_cwe_ids(tmp_path, reported, stored):
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        await db.add_finding(_f("https://a.test/", engagement_id="e", cwe_id=reported))
        await db.add_finding(_f("https://a.test/", engagement_id="e2", cwe_id="CWE-89"))
        assert [f["cwe_id"] for f in await db.get_findings()] == [stored, "CWE-89"]
    finally:
        await db.close()


def test_database_path_from_the_name_docker_compose_sets(monkeypatch, tmp_path):
    for name in ("PTAI_DB_PATH", "PENTEST_DB_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PENTEST_AI_DB_PATH", str(tmp_path / "compose.db"))
    assert _default_db_path() == str(tmp_path / "compose.db")
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "mine.db"))
    assert _default_db_path() == str(tmp_path / "mine.db")


async def test_repeated_chain_discovery_returns_ids_that_exist(tmp_path):
    from agents.exploit_chain.chain_agent import ExploitChainAgent

    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        eng = await db.create_engagement(target="https://a.test")
        for i, category in enumerate(("sqli", "misc")):
            await db.add_finding(_f("https://a.test/", f"Flaw {i}", engagement_id=eng["id"], category=category))
        first = await ExploitChainAgent(db).discover_chains(eng["id"])
        again = await ExploitChainAgent(db).discover_chains(eng["id"])
        assert first and [c["id"] for c in again] == [c["id"] for c in first]
        assert all([await db.get_chain_by_id(c["id"]) for c in again])
        assert len(await db.get_attack_chains(eng["id"])) == len(first)
    finally:
        await db.close()


@pytest.mark.parametrize("lockfile", [
    {"packages": {"": {"name": "app"}, "node_modules/express": {"version": "4.16.0"},
                  "node_modules/express/node_modules/@s/qs": {"version": "6.5.1"}, "packages/web/node_modules/qs": {"version": "6.2.0"}}},
    {"dependencies": {"express": {"version": "4.16.0", "dependencies": {"@s/qs": {"version": "6.5.1", "dependencies": {"qs": {"version": "6.2.0"}}}}}}},
])
def test_nested_npm_packages_are_looked_up_by_their_own_name(lockfile):
    found = {(d["name"], d["version"]) for d in cve_db.parse_package_json(json.dumps(lockfile))}
    assert found == {("express", "4.16.0"), ("@s/qs", "6.5.1"), ("qs", "6.2.0")}


async def test_a_hidden_finding_that_is_found_again_is_judged_again(tmp_path):
    """Hidden while the target was down, a real one stayed hidden after a resume: only shown findings are replayed."""
    db = FindingsDB(str(tmp_path / "f.db"))
    try:
        eng = await db.create_engagement(target="https://a.test")
        finding = _f("https://a.test/s", tool_source="nuclei", engagement_id=eng["id"])
        first = await db.add_finding(finding)
        await db.update_finding_verdict(first, "unverified")
        assert await db.add_finding(finding) == first
        assert [(f["id"], f["verdict"]) for f in await db.get_findings(eng["id"])] == [(first, "candidate")]
        await db.update_finding_verdict(first, "verified", "{}")
        await db.add_finding(finding)
        assert [f["verdict"] for f in await db.get_findings(eng["id"])] == ["verified"], "an earned verdict stays"
    finally:
        await db.close()
