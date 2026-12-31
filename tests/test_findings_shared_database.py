"""One database is shared by the CLI, the MCP server and the API: nothing may be lost, doubled or locked there."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone

import aiosqlite
import pytest

from engine import cve_db
from engine.compliance import map_finding_compliance
from engine.dedup import FindingDeduplicator
from engine.diff import compute_diff
from engine.findings_db import FindingsDB


def _f(target: str = "https://a.test/", title: str = "Reflected XSS", **extra) -> dict:
    return {"title": title, "description": "d", "severity": "high", "category": "xss", "target": target, "evidence": "e",
            "engagement_id": "e", **extra}


@pytest.fixture
async def db(tmp_path):
    db = FindingsDB(str(tmp_path / "f.db"))
    yield db
    await db.close()


async def test_two_programs_may_upgrade_one_database_at_the_same_moment(db, monkeypatch):
    real = aiosqlite.Connection.execute

    def execute(self, sql, *args, **kwargs):
        if sql.lstrip().startswith("ALTER TABLE"):  # the other program is a moment faster
            with closing(sqlite3.connect(db.db_path)) as other:
                other.execute(sql)
        return real(self, sql, *args, **kwargs)

    monkeypatch.setattr(aiosqlite.Connection, "execute", execute)
    await db.add_finding(_f())
    assert len(await db.get_findings()) == 1


@pytest.mark.parametrize("odd, stored", [
    ({"evidence": "half an emoji \ud83d"}, {"evidence": "half an emoji \\ud83d"}),
    ({"evidence": {"status": 200}}, {"evidence": '{"status": 200}'}),
    ({"cve": ["CVE-2024-1"]}, {"cve": '["CVE-2024-1"]'}),
    ({"title": None, "description": None, "category": None}, {"title": "Unknown Finding", "description": "", "category": "general"}),
    ({"severity": " High "}, {"severity": "high"}),
    ({"severity": None}, {"severity": "info"}),
    ({"owasp": "A01:2021", "category": "access"}, {"owasp_category": "A01:2021"}),
], ids=["surrogate", "dict", "list", "null", "case", "no-severity", "owasp"])
async def test_an_odd_value_does_not_lose_the_finding(db, odd, stored):
    await db.add_finding(FindingDeduplicator().enrich(_f(target="https://a.test/x", **{"title": "Odd", **odd})))
    [row] = await db.get_findings()
    assert {k: row[k] for k in stored} == stored


async def test_a_write_that_fails_does_not_lock_the_others_out(db):
    with pytest.raises(sqlite3.IntegrityError):  # SQLite already holds the write lock when it notices
        await db.add_attack_chain({"engagement_id": "e", "name": None, "description": "d", "severity": "high", "steps": [], "finding_ids": [], "impact": "i"})
    with closing(sqlite3.connect(db.db_path, timeout=0.1)) as other:
        other.execute("UPDATE engagements SET status = 'completed'")
        other.commit()


async def test_a_write_waits_for_a_busy_database(db):
    connection = await db._get_db()
    async with connection.execute("PRAGMA busy_timeout") as cursor:
        assert (await cursor.fetchone())[0] >= 30_000


async def test_a_severity_from_an_older_version_is_counted_with_the_others(db):
    eid = (await db.create_engagement(target="https://a.test"))["id"]
    for title, severity in (("Low", "low"), ("Old", "High"), ("New", "high")):
        await db.add_finding(_f(title=title, severity=severity, engagement_id=eid))
    with closing(sqlite3.connect(db.db_path)) as other:  # what add_finding used to store
        other.execute("UPDATE findings SET severity = 'High' WHERE title = 'Old'")
        other.commit()
    summary = await db.get_engagement_summary(eid)
    assert {k: n for k, n in summary["by_severity"].items() if n} == {"high": 2, "low": 1}
    assert [f["severity"] for f in await db.get_findings(engagement_id=eid)] == ["high", "high", "low"]


async def test_a_phase_that_runs_again_does_not_double_its_findings(db):
    first = await db.add_finding(_f("https://a.test/?q=1", tool_source="dalfox"))
    assert await db.add_finding(_f("https://a.test/?q=1", tool_source="dalfox")) == first
    for other in (_f("https://a.test/?lang=1", tool_source="dalfox"), _f("https://a.test/?q=1", tool_source="dalfox", evidence="e2"),
                  _f("https://a.test/?q=1", tool_source="dalfox", engagement_id="e2")):
        assert await db.add_finding(other) != first
    assert len(await db.get_findings()) == 4


async def test_the_same_detection_rule_is_kept_once(db):
    rule = {"finding_id": "f", "engagement_id": "e", "format": "sigma", "rule": "title: x", "description": "d"}
    assert await db.add_detection_rule(rule) == await db.add_detection_rule(rule)
    await db.add_detection_rule({**rule, "rule": "title: y"})
    assert len(await db.get_detection_rules("e")) == 2


@pytest.mark.parametrize("sign_of_life, status", [("finding", "running"), ("tool_result", "running"), (None, "interrupted")])
async def test_a_long_scan_that_still_stores_results_is_not_interrupted(db, sign_of_life, status):
    eid = (await db.create_engagement(target="https://a.test"))["id"]
    if sign_of_life == "finding":
        await db.add_finding(_f(engagement_id=eid))
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    with closing(sqlite3.connect(db.db_path)) as other:
        if sign_of_life == "tool_result":
            columns = [c[1] for c in other.execute("PRAGMA table_info(tool_results)") if c[3] or c[5]]
            now = datetime.now(timezone.utc).isoformat()
            values = [{"engagement_id": eid, "created_at": now}.get(c, "x") for c in columns]
            other.execute(f"INSERT INTO tool_results ({','.join(columns)}) VALUES ({','.join('?' * len(columns))})", values)
        other.execute("UPDATE engagements SET created_at = ?, updated_at = ?", (old, old))
        other.commit()
    await db.reconcile_stale_engagements(max_age_minutes=30)
    assert (await db.get_engagement(eid))["status"] == status


async def test_cleaning_up_an_engagement_takes_its_awaited_callbacks_along(db):
    eid = (await db.create_engagement(target="https://a.test"))["id"]
    await db.add_pending_oob(engagement_id=eid, correlation_id="abc", payload_subdomain="abc.oob.test", probe_name="ssrf",
                             target="https://a.test/", finding_template={"title": "Blind SSRF"}, expires_at="2999-01-01")
    with closing(sqlite3.connect(db.db_path)) as other:
        other.execute("UPDATE engagements SET status = 'completed', updated_at = '2020-01-01'")
        other.commit()
    assert (await db.reap_engagements(older_than_minutes=60))["reaped_ids"] == [eid]
    with closing(sqlite3.connect(db.db_path)) as other:
        assert other.execute("SELECT COUNT(*) FROM pending_oob").fetchone() == (0,)


async def test_the_url_filter_is_text_not_a_pattern(db):
    await db.add_finding(_f("https://a.test/user_id"))
    await db.add_finding(_f("https://a.test/user-id"))
    assert [f["target"] for f in await db.get_findings(url="A.test/user_id")] == ["https://a.test/user_id"]


# --- what counts as the same finding ------------------------------------------


@pytest.mark.parametrize("one, other", [
    (_f("https://a.test/item?id=1"), _f("https://a.test/item?cat=1")),
    (_f(title="\u041e\u0442\u0440\u0430\u0436\u0451\u043d\u043d\u044b\u0439 XSS"), _f(title="\u0425\u0440\u0430\u043d\u0438\u043c\u044b\u0439 XSS")),
    (_f("https://a.test/#/search?q=1"), _f("https://a.test/#/track?q=1")),
    (_f("https://a.test/#/search?q=1"), _f("https://a.test/#/search?sort=1")),
    (_f(title="Discovered path: /env (HTTP 200)"), _f(title="Discovered path: /.env (HTTP 200)")),
], ids=["parameter", "non-latin title", "app route", "app route parameter", "path in the title"])
def test_different_findings_are_not_merged(one, other):
    dedup = FindingDeduplicator()
    assert [dedup.is_duplicate(f)[0] for f in (one, other, dict(one))] == [False, False, True]
    diff = compute_diff("before", "after", [one], [one, other])
    assert (len(diff.new), len(diff.resolved), len(diff.unchanged)) == (1, 0, 1)


@pytest.mark.parametrize("one, other", [
    (_f("https://a.test/"), _f("https://a.test/#/")), (_f("https://a.test/"), _f("https://a.test/#top")),
    (_f("https://a.test/#/search?q=1"), _f("https://a.test/#!/search/?q=2")), (_f(title="Found: '/admin'"), _f(title="found /admin")),
])
def test_one_finding_written_differently_is_still_one(one, other):
    assert FindingDeduplicator().fingerprint(one) == FindingDeduplicator().fingerprint(other)


@pytest.mark.parametrize("title, cwe", [("IDOR in order fulfillment API", "CWE-639"), ("Race condition while surfing the shop", "CWE-362"),
                                        ("LFI in download", "CWE-22"), ("php_lfi", "CWE-22"), ("Remote file inclusion (RFI)", "CWE-22")])
def test_a_cwe_needs_the_word_not_the_letters(title, cwe):
    assert FindingDeduplicator().enrich(_f(title=title, category="web"))["cwe_id"] == cwe


# --- compliance and package versions -------------------------------------------


@pytest.mark.parametrize("category, same_as", [("access_control", "authorization"), ("auth_bypass", "authentication"),
                                               ("secret", "secrets"), ("sqli", "injection"), ("xxe", "injection"),
                                               ("auth", "authentication"), ("xss_stored", "xss")])
def test_categories_our_probes_use_map_to_controls(category, same_as):
    controls = map_finding_compliance({"category": category})
    assert controls and controls == map_finding_compliance({"category": same_as})


def test_a_finding_with_its_own_owasp_category_gets_no_second_one():
    assert map_finding_compliance({"category": "web", "owasp_category": "A05:2021"})["owasp"] == ["A05:2021"]


def test_an_operator_followed_by_a_space_keeps_the_version():
    manifest = {"dependencies": {"express": ">= 4.16.0", "qs": "^6.5.1"}}
    assert {d["name"]: d["version"] for d in cve_db.parse_package_json(json.dumps(manifest))} == {"express": "4.16.0", "qs": "6.5.1"}


@pytest.mark.skipif(sys.platform == "win32", reason="Windows keeps the locks of each open file apart")
async def test_opening_the_database_again_keeps_the_lock_of_a_running_write(db):
    """POSIX drops all locks of a process on a file as soon as it closes that file once."""
    writer = await db._get_db()
    await writer.execute("BEGIN IMMEDIATE")
    second = FindingsDB(db.db_path)
    opening = asyncio.create_task(second._get_db())
    await asyncio.sleep(0.3)  # it waits for the writer from here on
    other = "import sqlite3, sys; sqlite3.connect(sys.argv[1], timeout=0).execute('BEGIN IMMEDIATE')"
    try:
        result = subprocess.run([sys.executable, "-c", other, db.db_path], capture_output=True, text=True, timeout=60)
    finally:
        await writer.execute("COMMIT")
        await opening
        await second.close()
    assert "database is locked" in result.stderr
