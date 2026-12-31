"""Ways past a scope that used to work, and scope that used to vanish unread."""

from __future__ import annotations

import json
import socket

import pytest

from engine.bounty.scope_import import import_scope
from engine.bugbounty import profile_from_toml, programs_naming
from engine.exec_context import current_scan_safety
from engine.findings_db import FindingsDB
from engine.orchestrator import AgentOrchestrator, engagement_context
from engine.probes._safety import host_allowed
from engine.probes.primitives import _strict_scope_block
from engine.scope import ScopeEnforcer, build_enforcer, get_current_scope, reset_current_scope, set_current_scope

DNS = {
    "db.internal": "10.0.0.9", "api.example.test": "10.0.0.9", "167772169": "10.0.0.9", "mapped.test": "::ffff:10.0.0.9",
    "status.example.test.": "10.0.0.7",
}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    def getaddrinfo(host, *_a, **_k):
        if host in DNS:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (DNS[host], 0))]
        raise socket.gaierror("no such host in this test")

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture
def enforcer():
    return ScopeEnforcer(["*.example.test", "10.0.0.0/24", "::/0"], ["10.0.0.9", "status.example.test"])


@pytest.mark.parametrize(
    "target",
    [
        "10.0.0.5/8", "10.0.0.0/24", "::/0", "x.example.test/16",  # ranges holding an excluded or unlisted host
        "evil.test?x.example.test", "evil.test,x.example.test", "evil.test x.example.test",
        "x.example.test:80@evil.test", "http://evil.test\\@x.example.test",
        "db.internal", "167772169", "api.example.test", "mapped.test",  # names of the excluded address
        "[::ffff:10.0.0.9]", "http://[::ffff:10.0.0.9]/", "::ffff:10.0.0.0/120",
        "status.example.test.", "http://\uff53tatus.example.test/", "http://\u200d.example.test/",
    ],
)
def test_no_spelling_gets_past_the_scope(enforcer, target):
    assert enforcer.check(target)[0] is False


@pytest.mark.parametrize(
    "target",
    [
        "10.0.0.16/30", "10.0.0.7:80", "example.test", "x.example.test:8443/a?b=c,d", "http://x.example.test/a@b",
        "https://u:p@x.example.test/", "http://b\u00fccher.example.test/", "http://[::ffff:10.0.0.7]/", "http://[2001:db8::1]/",
    ],
)
def test_ordinary_targets_stay_in_scope(enforcer, target):
    assert enforcer.check(target)[0] is True


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1", "http://127.0.0.1:5000", "http://10.0.0.5/", "10.0.0.5:8080", "10.0.0.0/24", "http://localhost:5000",
        "http://[::1]:80/", "app.example.test", "https://app.example.test/a?b=c", "app.example.test:8443", "HTTP://App.Example.Test./",
        "10.0.0.1-50", "10.0.0.1-10.0.0.50", "10.0.0.*", "10.0.0.5/32", "::1/128",
    ],
)
def test_an_engagement_may_scan_its_own_target(target):
    assert build_enforcer(target).check(target)[0] is True


@pytest.mark.parametrize("target", ["10.0.0.1-60", "10.0.0.40-10.0.0.51", "10.0.0.*", "10.0.0.0/24"])
def test_a_range_is_in_scope_only_as_a_whole(target):
    assert build_enforcer("10.0.0.1-50").check(target)[0] is False


def test_a_range_with_an_excluded_host_is_refused():
    enforcer = build_enforcer("10.0.0.1-50", excluded=["10.0.0.7"])
    assert enforcer.check("10.0.0.1-50")[0] is False
    assert enforcer.check("10.0.0.8-50")[0] is True


@pytest.mark.parametrize(
    ("entry", "target"),
    [
        ("api-*.example.test", "api-1.example.test"), ("api-*.example.test", "api-1.eu.example.test"), ("*.old.*", "a.old.example.test"),
        ("example.*", "example.test"), ("10.0.0.*", "10.0.0.4"), ("10.0.*", "10.0.0.4"), ("10.0.0.1-9", "10.0.0.4"),
        ("10.0.0.1 - 10.0.0.9", "10.0.0.4"), ("::ffff:10.0.0.0/120", "10.0.0.7"),
        ("b\u00fccher.example.test", "xn--bcher-kva.example.test"), ("xn--bcher-kva.example.test", "http://b\u00fccher.example.test/"),
    ],
)
def test_an_exclusion_excludes_what_it_describes(entry, target):
    assert ScopeEnforcer(["*.example.test", "example.test", "10.0.0.0/8"], [entry]).check(target)[0] is False


@pytest.mark.parametrize(
    "entry",
    ["*", "10.0.*.5", "10.0.0.1-300", ".example.test", "167772169", "a.example.test, b.example.test", "example.test (vendor)", "a.b\u00fc*.test"],
)
@pytest.mark.parametrize("side", ["allowed", "excluded"])
def test_an_entry_nobody_can_read_stops_with_its_name(side, entry):
    with pytest.raises(ValueError, match=side) as raised:
        ScopeEnforcer(**{f"{side}_targets": [entry]})
    assert repr(entry) in str(raised.value)


def test_an_allow_wildcard_is_never_wider_than_it_reads():
    allowed = ScopeEnforcer(["api-*.example.test"])
    assert [allowed.check(t)[0] for t in ("api-1.example.test", "api-1.evil.example.test")] == [True, False]
    with pytest.raises(ValueError, match="too wide"):
        ScopeEnforcer(["example.*"])


@pytest.mark.parametrize(
    ("target", "reached"),
    [
        ("10.0.0.0/24", True), ("10.0.0.1-9", True), ("10.0.0.1-8", False), ("10.0.0.*", True), ("::/0", True),
        ("::ffff:10.0.0.9", True), ("evil.test,x.acme.test", True), ("10.1.0.0/24,x.acme.test", True), ("http://\uff41.acme.test/", True),
        ("http://\u200d.test/", True),  # has no form a client could send, so assume the worst
        ("evil.test", False), ("x.acme.test:80@evil.test", False), ("http://evil.test/?a=1,x@acme.test", False),
    ],
)
def test_may_reach_answers_for_the_program_guards(target, reached):
    assert ScopeEnforcer(["10.0.0.9", "*.acme.test"]).may_reach(target) is reached


def test_a_saved_scope_reads_back_the_same():
    first = ScopeEnforcer(["*.example.test", "10.0.0.1-9", "b\u00fccher.test"], ["*.old.*", "10.0.0.*"]).summary()
    again = ScopeEnforcer(allowed_targets=first["allowed"], excluded_targets=first["excluded"], mode=first["mode"])
    assert again.summary() == first
    assert again.check("a.old.example.test")[0] is False


@pytest.fixture
async def started(tmp_path, monkeypatch):
    """Start or resume an engagement with its phases replaced; returns what ran and the row."""
    db = FindingsDB(str(tmp_path / "f.db"))

    async def run(method, target, allowed, excluded):
        saved = json.dumps({"mode": "strict", "allowed": allowed, "excluded": excluded, "allowed_ports": []})
        eng = await db.create_engagement(target=target, scope="web", scope_json=saved)
        seen: list[object] = []

        async def phase(*_a, **_k):
            seen.append(get_current_scope())

        orch = AgentOrchestrator(db)
        monkeypatch.setattr(orch, "_build_phase_list", lambda *_a, **_k: [("web", phase)])
        error = None
        try:
            await getattr(orch, method)(eng)
        except ValueError as exc:
            error = str(exc)
        return seen, error, await db.get_engagement(eng["id"])

    yield run
    await db.close()


@pytest.mark.parametrize("method", ["start_engagement", "resume_engagement"])
@pytest.mark.parametrize(
    ("allowed", "excluded", "said"),
    [
        (["*.example.test"], ["app.example.test"], "excluded"),
        (["other.test"], [], "not in scope"),
        (["app.example.test"], ["10.0.*.5"], "10.0.*.5"),
    ],
)
async def test_an_engagement_its_scope_rules_out_never_starts(started, method, allowed, excluded, said):
    seen, error, row = await started(method, "http://app.example.test/", allowed, excluded)
    assert (seen, row["status"]) == ([], "failed")
    assert said in error


async def test_phases_run_under_the_engagements_own_scope(started):
    seen, error, _ = await started("start_engagement", "http://app.example.test/", ["*.example.test"], ["admin.example.test"])
    assert error is None
    assert [seen[0].check(h)[0] for h in ("app.example.test", "admin.example.test")] == [True, False]
    assert get_current_scope() is None


def test_every_engagement_publishes_a_scope():
    with engagement_context({"id": "e", "target": "http://app.example.test:8080"}):
        assert [get_current_scope().check(h)[0] for h in ("app.example.test", "evil.test")] == [True, False]
        assert current_scan_safety.get() is not None


@pytest.mark.parametrize(
    ("target", "url", "allowed"),
    [
        ("app.example.test:8080", "http://app.example.test:8080/a", True), ("app.example.test:8080", "http://evil.test/", False),
        ("http://app.example.test/", "http://\uff41pp.example.test/x", True), ("a.test,b.test", "http://a.test/", False), ("", "http://any.test/", True),
    ],
)
def test_strict_scope_reads_a_target_without_a_scheme(target, url, allowed):
    assert host_allowed(url, target) is allowed


def test_a_published_scope_does_not_widen_strict_scope():
    """Strict scope is the target's host alone, whatever else the engagement allows."""
    extras = {"strict_scope": True, "engagement_target": "http://app.example.test/"}
    token = set_current_scope(ScopeEnforcer(["*.example.test"]))
    try:
        assert [_strict_scope_block(extras, f"http://{h}/") for h in ("app.example.test", "other.example.test")] == [False, True]
    finally:
        reset_current_scope(token)


PROFILE = {"handle": "h", "researcher": "me", "rps": 5, "scope": ["*.acme.test"]}


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"exclude": ["admin.acme.test"]}, "Did you mean 'excluded'"), ({"excluded": ["10.0.*.5"]}, "10.0.*.5"), ({"excluded": {"a": 1}}, "acme"),
        ({"rps": "fast"}, "rps"), ({"rps": -1}, "rps"), ({"per_host_rps": "x"}, "per_host_rps"), ({"probe_budget": float("nan")}, "probe_budget"),
        ({"allow_race": "false"}, "allow_race"), ({"scanners_allowed": "no"}, "scanners_allowed"),
    ],
)
def test_a_profile_rule_nobody_can_read_is_refused(change, said):
    with pytest.raises(ValueError, match="program 'acme'") as raised:
        profile_from_toml("acme", {**PROFILE, **change})
    assert said in str(raised.value)


def test_a_profile_keeps_a_rate_below_one_request_in_ten_seconds():
    profile = profile_from_toml("acme", {**PROFILE, "rps": 0.05, "excluded": "admin.acme.test"})
    assert profile.engagement_fields()["program_rps"] == 0.05
    assert profile.to_enforcer().check("admin.acme.test")[0] is False


def test_one_bad_entry_does_not_unguard_the_rest_of_a_profile(tmp_path):
    (tmp_path / "acme.toml").write_text('scope = ["*.acme.test"]\nexcluded = ["10.0.*.5", "vendor-*.other.test"]\n', encoding="utf-8-sig")
    assert [programs_naming(t, root=str(tmp_path)) for t in ("a.acme.test", "vendor-1.other.test", "evil.test")] == [["acme"], ["acme"], []]


@pytest.mark.parametrize(
    ("platform", "doc", "allowed", "excluded"),
    [
        ("bugcrowd", {"target_groups": [{"in_scope": False, "targets": [{"name": "old.acme.test"}]}, {"in_scope": True, "targets": [{"name": "acme.test"}]}]},
         ["acme.test"], ["old.acme.test"]),
        ("bugcrowd", {"targets": [{"name": "old.acme.test", "in_scope": "false"}]}, [], ["old.acme.test"]),
        ("intigriti", {"domains": [{"endpoint": "old.acme.test", "tier": "Out of scope"}, {"endpoint": "acme.test", "tier": "Tier 1"}]},
         ["acme.test"], ["old.acme.test"]),
        ("generic", {"in_scope": "acme.test", "out_of_scope": "old.acme.test"}, ["acme.test"], ["old.acme.test"]),
    ],
)
def test_an_import_keeps_what_the_program_ruled_out(platform, doc, allowed, excluded):
    scope = import_scope(platform, doc)
    assert (scope.allowed, scope.excluded) == (allowed, excluded)


def test_an_import_with_free_text_stops_instead_of_dropping_it():
    scope = import_scope("generic", {"in_scope": ["acme.test"], "out_of_scope": ["pay.acme.test, login.acme.test"]})
    with pytest.raises(ValueError, match="login.acme.test"):
        scope.to_enforcer()


@pytest.mark.parametrize(("allowed", "asked"), [(["*.acme.test"], []), (["*.acme.test", "10.0.0.0/24"], ["cdn.elsewhere.test"])])
def test_a_name_that_nothing_can_let_in_is_not_looked_up(monkeypatch, allowed, asked):
    """Every third party a page links to got a DNS query, although only names were in scope."""
    names: list[str] = []

    def getaddrinfo(host, *_a, **_k):
        names.append(host)
        raise socket.gaierror

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    scope = ScopeEnforcer(allowed, ["status.acme.test"])
    assert (scope.check("https://cdn.elsewhere.test/x.js")[0], names) == (False, asked)
