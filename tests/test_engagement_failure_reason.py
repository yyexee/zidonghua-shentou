"""A failed engagement must say why it failed.

Punch 34. `authenticated_scan`'s background task caught `AuthError` and
`Exception`, set the engagement to `failed`, and returned -- discarding the
message. `get_engagement_status` then reported `status: failed,
current_phase: null` with no diagnostic at all.

Measured 2026-10-12: engagement `702ac9e1` failed in 112ms and the cause was
only recoverable by reproducing the login against the library by hand. For an
MCP caller that is worse than a crash, because the model driving the scan has
nothing to act on and will usually just retry the same broken credentials.

The map lists `authenticated_scan` under "works" and as a flagship workhorse;
a failure mode that reports nothing belongs next to that claim.
"""

from __future__ import annotations

import pytest

from engine.findings_db import FindingsDB


@pytest.fixture
async def db(tmp_path, monkeypatch):
    monkeypatch.setenv("PTAI_DB_PATH", str(tmp_path / "f.db"))
    database = FindingsDB(str(tmp_path / "f.db"))
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_failure_reason_is_persisted_and_readable(db):
    eng = await db.create_engagement(target="http://t.test", scope="web", intensity="normal")

    await db.update_engagement_status(
        eng["id"],
        "failed",
        reason="login success_marker 'Logout' not in response (status 302)",
    )

    row = await db.get_engagement(eng["id"])
    assert row["status"] == "failed"
    assert row["status_reason"] == (
        "login success_marker 'Logout' not in response (status 302)"
    )


@pytest.mark.asyncio
async def test_reason_is_optional_and_defaults_empty(db):
    eng = await db.create_engagement(target="http://t.test", scope="web", intensity="normal")
    await db.update_engagement_status(eng["id"], "running")
    row = await db.get_engagement(eng["id"])
    assert row["status"] == "running"
    assert not row.get("status_reason")


@pytest.mark.asyncio
async def test_a_later_success_clears_a_stale_reason(db):
    """A retry that works must not keep showing the previous failure."""
    eng = await db.create_engagement(target="http://t.test", scope="web", intensity="normal")
    await db.update_engagement_status(eng["id"], "failed", reason="bad credentials")
    await db.update_engagement_status(eng["id"], "completed")

    row = await db.get_engagement(eng["id"])
    assert row["status"] == "completed"
    assert not row.get("status_reason"), "stale failure reason survived a success"


@pytest.mark.asyncio
async def test_authenticated_scan_records_the_auth_failure_reason(db, monkeypatch):
    """The handler must pass the AuthError message through, not swallow it.

    The message is the only diagnostic an MCP caller gets, and without it the
    model driving the scan retries the same broken credentials.
    """
    import asyncio

    import mcp_server.server as srv
    from engine.auth_session import AuthError

    async def rejected(**kwargs):
        raise AuthError("the form rejected the password")

    monkeypatch.setattr(srv, "findings_db", db)
    monkeypatch.setattr("engine.authenticated_scan.run_authenticated_scan", rejected)
    result = await srv.authenticated_scan("http://t.test", bearer_token="t")
    await asyncio.gather(*srv._BACKGROUND_TASKS)

    row = await db.get_engagement(result["engagement_id"])
    assert row["status"] == "failed"
    assert "the form rejected the password" in row["status_reason"]
