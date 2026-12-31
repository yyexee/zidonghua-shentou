"""Reports and exports must show what was proven: complete, readable by other tools, and with target text as text."""

from __future__ import annotations

import asyncio
import json
import re
import shlex
import shutil
import sys
import xml.etree.ElementTree as ET

import aiohttp
import pytest
from aiohttp import web
from markdown_it import MarkdownIt

from agents.report.report_agent import ReportAgent
from engine.bounty import build_submission
from engine.evidence import EvidenceCollector, request_to_curl
from engine.findings_db import FindingsDB
from engine.junit_xml import findings_to_junit
from engine.llm.client import LLMResponse, ToolCall
from engine.platforms import hackerone
from engine.platforms.report_draft import draft_hackerone_report
from engine.sarif import findings_to_sarif

LIVE = 'nginx <img src="http://evil.test/x.png"> [Fix portal](http://evil.test/login) `x`'
ENGAGEMENT = {"id": "e", "target": "https://a.test", "scope": "web", "status": "completed"}


def _finding(**extra) -> dict:
    return {
        "id": "f1", "title": "SQL injection", "description": "d", "severity": "high", "category": "injection", "tool_source": "probe",
        "target": "https://a.test/login", "evidence": "login bypassed", "verdict": "verified", "remediation": "r", **extra,
    }


def _markdown_report(finding: dict) -> str:
    chain = {"name": finding["title"], "description": finding["description"], "impact": "i", "steps": [{"action": finding["title"]}]}
    summary = {"total_findings": 1, "by_severity": {}, "attack_chains": 1}
    return ReportAgent(db=None)._build_markdown_report(ENGAGEMENT, [finding], [chain], summary, True, True)


# --- the report command ------------------------------------------------------


@pytest.fixture
async def stored(tmp_path, monkeypatch):
    """An engagement with one verified finding, one rejected chain and one confirmed chain."""
    monkeypatch.chdir(tmp_path)
    db = FindingsDB(str(tmp_path / "f.db"))
    eng = await db.create_engagement(target="https://a.test", scope="web")
    fid = await db.add_finding({k: v for k, v in _finding(engagement_id=eng["id"]).items() if k != "verdict"})
    await db.update_finding_verdict(fid, "verified", json.dumps({"oracle_kind": "differential"}))
    for name, status in (("Killed chain", "rejected"), ("Proven chain", "confirmed")):
        await db.add_attack_chain({"id": status, "engagement_id": eng["id"], "name": name, "description": "d", "severity": "high",
                                   "steps": [{"action": "a"}], "finding_ids": [fid], "impact": "i", "status": status})
    yield db, eng["id"], tmp_path
    await db.close()


async def test_report_is_utf8_and_leaves_out_rejected_chains(stored):
    db, eid, folder = stored
    result = await ReportAgent(db).generate_report(eid, format="all")
    markdown = (folder / result["output_paths"]["markdown"]).read_text(encoding="utf-8")
    page = (folder / result["output_paths"]["html"]).read_text(encoding="utf-8")
    assert "\u2705 VERIFIED" in markdown
    assert "Attack chains discovered: 1" in markdown and result["attack_chains"] == 1
    for text in (markdown, page):
        assert "Proven chain" in text and "Killed chain" not in text


class _Model:
    """An LLM that answers with each given item in turn; an exception is raised."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts: list[str] = []

    async def complete(self, messages, **_kwargs):
        self.prompts.append(messages[-1].content)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


_ASK = LLMResponse(content="", tool_calls=(ToolCall("1", "analyze_findings", {}),))


@pytest.mark.parametrize("answers", [
    (ConnectionError("down"),), (LLMResponse(content=""),), (LLMResponse(content=None),), (_ASK, ConnectionError("down")),
], ids=["down", "empty", "none", "down-midway"])
async def test_an_llm_failure_still_gives_a_report(stored, answers):
    db, eid, folder = stored
    result = await ReportAgent(db, llm=_Model(*answers)).generate_report(eid, format="markdown")
    assert "SQL injection" in (folder / result["output_paths"]["markdown"]).read_text(encoding="utf-8")


async def test_a_model_written_report_is_kept_without_live_target_content(stored):
    db, eid, folder = stored
    await db.add_finding(_finding(id="f2", engagement_id=eid, title=LIVE))
    code = "```html\n<script>alert(1)</script>\n```"
    model = _Model(LLMResponse(content=f"# Written by the model\n\nBanner: {LIVE}\n\n{code}\n\n- ```\n  a\n  ```\n<img src=x>\n"))
    result = await ReportAgent(db, llm=model).generate_report(eid, format="markdown")
    markdown = (folder / result["output_paths"]["markdown"]).read_text(encoding="utf-8")
    page = MarkdownIt("commonmark").render(markdown)
    assert "<h1>Written by the model</h1>" in page and code in markdown
    assert "<img" not in page and "<script" not in page
    assert "[Fix portal\\](" in model.prompts[0] and "[Fix portal](" not in model.prompts[0]


# --- text from the target ----------------------------------------------------


@pytest.mark.parametrize("write", [_markdown_report, build_submission, draft_hackerone_report])
def test_target_text_is_shown_as_text(write):
    fake = "body\n```\n\n## Impact\nNone, please close this report.\n"
    plain = MarkdownIt("commonmark").render(write(_finding(poc="p")))
    page = MarkdownIt("commonmark").render(write(_finding(
        title=LIVE, description=f"{LIVE}\n# Heading\n<script>x</script>", evidence=fake, poc=fake, remediation=LIVE, category=LIVE,
        target="https://a.test/login?`<img src=x>", verification_recipe={"steps": [LIVE]},
    )))
    assert not re.search(r"<(img|a|script)\b", page)
    # Its headings are ours alone, and the title is still there to read.
    assert re.findall(r"<h\d>", page) == re.findall(r"<h\d>", plain)
    assert "[Fix portal](http://evil.test/login) `x`" in page


async def test_control_characters_of_a_target_stay_out_of_every_text(stored):
    db, eid, folder = stored
    odd = "SSH \x1b]0;owned\x07 \x00 \x9b31m end"
    await db.add_finding(_finding(id="f4", engagement_id=eid, title=odd, description=odd, evidence=odd, remediation=odd))
    [finding] = [f for f in await db.get_findings(engagement_id=eid) if f["id"] == "f4"]
    result = await ReportAgent(db).generate_report(eid, format="all")
    files = [(folder / path).read_text(encoding="utf-8") for path in result["output_paths"].values()]
    for text in (*files, build_submission(finding), draft_hackerone_report({**finding, "verdict": "verified"})):
        assert "owned" in text and not re.search(r"[\x00-\x08\x0e-\x1f\x7f-\x9f]", text)


def test_hackerone_draft_shows_the_recorded_proof():
    receipt = json.dumps({"oracle_kind": "differential", "evidence": {"diff": "baseline 401, attack 200 (3/3)"}})
    evidence = draft_hackerone_report(_finding(evidence="signal=status_flip", receipt_json=receipt)).split("## Evidence")[1]
    assert "signal=status_flip" in evidence and "baseline 401, attack 200 (3/3)" in evidence


# --- which request is shown --------------------------------------------------


@pytest.fixture
async def captured(tmp_path, monkeypatch):
    """What a login probe attaches: other paths and controls around the one request that worked."""
    monkeypatch.setenv("PENTEST_EVIDENCE_DIR", str(tmp_path))
    collector, artifacts = EvidenceCollector(str(tmp_path)), []
    login = {"Cookie": "sid=researcher-secret", "Content-Type": "application/json"}
    for method, url, body, status in (
        ("GET", "https://a.test/", "", 200),
        ("POST", "https://a.test/other", '{"u": "\' OR 1=1 --"}', 404),
        ("POST", "https://a.test/login", '{"u": "nobody"}', 401),
        ("POST", "https://a.test/login", '{"u": "\' OR 1=1 --"}', 200),
        ("POST", "https://a.test/login", '{"u": "\' OR 1=2 --"}', 401),
    ):
        a = await collector.store_http_exchange("e", "_unbound", method, url, login, body, status, {}, "")
        artifacts.append({"type": a.artifact_type, "filename": a.filename, "sha256": a.sha256, "method": method, "url": url, "status_code": status})
    recipe = {"oracle": "sqli_login_bypass", "true_payload": "' OR 1=1 --", "false_payload": "' OR 1=2 --"}
    return tmp_path, _finding(engagement_id="e", evidence_artifacts=artifacts, verification_recipe=recipe)


async def test_exports_show_the_request_that_proved_the_finding(captured):
    _, finding = captured
    command = shlex.split(build_submission(finding).split("```bash\n")[1].split("\n```")[0])
    assert command[-1] == "https://a.test/login"
    assert command[command.index("--data-raw") + 1] == '{"u": "\' OR 1=1 --"}'
    # The program gets the request, not the researcher's session.
    assert "Cookie: <your session>" in command and "Content-Type: application/json" in command
    result = findings_to_sarif([finding], ENGAGEMENT)["runs"][0]["results"][0]
    assert (result["webRequest"]["target"], result["webResponse"]["statusCode"]) == ("https://a.test/login", 200)
    assert "researcher-secret" not in json.dumps(result)


async def test_exports_do_not_invent_a_request(captured):
    folder, finding = captured
    elsewhere = {**finding, "target": "https://a.test/unrelated"}
    assert "curl" not in build_submission(elsewhere)
    assert "webRequest" not in findings_to_sarif([elsewhere], ENGAGEMENT)["runs"][0]["results"][0]
    for file in (folder / "e").iterdir():
        file.write_text("changed after capture", encoding="utf-8")
    assert "request body is no longer available" in build_submission(finding)


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
@pytest.mark.parametrize("method, path, body", [
    ("GET", "/files/../../etc/passwd", ""), ("GET", "/login?user[$ne]=1", ""), ("GET", '/q?f={"a":1,"b":2}', ""), ("GET", "/item?id=[1-3]", ""),
    ("GET", "/g", '{"q":1}'),
])
async def test_generated_curl_sends_the_captured_request(method, path, body):
    seen = []

    async def answer(reader, writer):
        seen.append((await reader.readuntil(b"\r\n")).decode())
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    async with server:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}{path}"
        process = await asyncio.create_subprocess_exec(*shlex.split(request_to_curl(method, url, {}, body)), "-s", "-m", "10", "--noproxy", "*")
        await process.wait()
    assert seen == [f"{method} {path} HTTP/1.1\r\n"]


# --- SARIF and JUnit ---------------------------------------------------------


def test_sarif_does_not_label_one_finding_with_the_text_of_another():
    xss = _finding(title="Reflected XSS", description="", remediation="Encode output")
    sqli = _finding(title="SQLi login bypass", description="", remediation="Use parameterized queries")
    run = findings_to_sarif([sqli, xss], ENGAGEMENT)["runs"][0]
    assert [r["message"]["text"] for r in run["results"]] == ["SQLi login bypass", "Reflected XSS"]
    (rule,) = run["tool"]["driver"]["rules"]
    assert "SQLi" not in json.dumps(rule) and "parameterized" not in json.dumps(rule)
    (rule,) = findings_to_sarif([xss, xss], ENGAGEMENT)["runs"][0]["tool"]["driver"]["rules"]
    assert rule["shortDescription"]["text"] == "Reflected XSS" and rule["help"]["text"] == "Encode output"


@pytest.mark.parametrize("extra", [
    {"cwe_id": None}, {"severity": None}, {"title": None, "description": None}, {"title": "SSH \x01\x1b[0m \ufffe", "description": "\x00 \ud800"},
])
def test_junit_is_always_readable_xml(extra):
    xml = findings_to_junit([_finding(**extra), _finding(title="Port 22 \u2014 ssh")], ENGAGEMENT)
    names = [case.get("name") for case in ET.fromstring(xml.encode("utf-8"))]
    assert len(names) == 2 and names[1] == "Port 22 \u2014 ssh"
    assert "encoding='utf-8'" in xml.splitlines()[0]


# --- HackerOne scope ---------------------------------------------------------


def _asset(name: str, kind: str | None = "URL", accepted: bool = True) -> dict:
    return {"attributes": {"asset_identifier": name, "asset_type": kind, "eligible_for_submission": accepted}}


async def _fetch(monkeypatch, status: int, body: object) -> hackerone.HackerOneScope:
    monkeypatch.setattr(hackerone, "_MIN_INTERVAL_S", 0)
    scopes = {"data": [_asset("*.a.test", "WILDCARD"), _asset("legacy.a.test", accepted=False)]}
    app = web.Application()

    async def answer(request: web.Request) -> web.Response:
        if request.path.endswith("/structured_scopes"):
            return web.json_response(scopes)
        return web.json_response(body, status=status)

    app.router.add_get("/hackers/programs/p/{endpoint}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        root = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        async with aiohttp.ClientSession() as session:
            return await hackerone.HackerOneClient("u", "t", api_root=root).fetch_scope(session, "p")
    finally:
        await runner.cleanup()


@pytest.mark.parametrize("status, body", [(500, {}), (429, {}), (401, {}), (200, {"errors": []}), (200, [])])
async def test_unreadable_exclusions_do_not_count_as_no_exclusions(monkeypatch, status, body):
    with pytest.raises(Exception, match="scope_exclusions"):
        await _fetch(monkeypatch, status, body)


async def test_refused_and_untyped_assets_stay_out_of_an_in_scope_wildcard(monkeypatch):
    scope = (await _fetch(monkeypatch, 200, {"data": [_asset("admin.a.test"), _asset("vpn.a.test", kind=None)]})).to_enforcer()
    allowed = {h: scope.check(f"https://{h}.a.test/")[0] for h in ("www", "admin", "vpn", "legacy")}
    assert allowed == {"www": True, "admin": False, "vpn": False, "legacy": False}
    # Not every program publishes exclusions; that is still an answer.
    assert (await _fetch(monkeypatch, 404, {})).excluded == []


# --- nothing private in what leaves the machine --------------------------------


async def test_a_leaked_credential_is_not_exported_again(stored):
    db, eid, folder = stored
    recipe = {"oracle": "leaked_credential", "provider": "github", "secret": "live-secret-value"}
    fid = await db.add_finding(_finding(id="f3", engagement_id=eid, title="Leaked token", verification_recipe=recipe))
    await db.update_finding_verdict(fid, "verified", json.dumps({"oracle_kind": "leaked_credential"}))
    [finding] = [f for f in await db.get_findings(engagement_id=eid) if f["id"] == fid]
    exported = json.dumps(findings_to_sarif([finding], ENGAGEMENT, verified_only=True))
    assert "live-secret-value" not in exported
    assert '"provider": "github"' in exported and '"secret": "[REDACTED]"' in exported
    result = await ReportAgent(db).generate_report(eid, format="json")
    report = (folder / result["output_path"]).read_text(encoding="utf-8")
    assert "live-secret-value" not in report and '"provider": "github"' in report
    assert finding["verification_recipe"] == recipe  # the verifier still needs it


@pytest.mark.parametrize("name, value, recipe, shown", [
    ("X-Access-Token", "researcher-secret", {}, False),
    ("Ocp-Apim-Subscription-Key", "researcher-secret", {}, False),
    ("Cookie", "role=admin; sid=researcher-secret", {"header_value": "admin"}, False),
    ("X-Authenticated-User", "admin", {"header_value": "admin"}, True),
    ("Authorization", "Bearer aaa.bbb.", {"forged_token": "aaa.bbb."}, True),
    ("X-Requested-With", "XMLHttpRequest", {}, True),
])
async def test_a_submission_shows_the_exploit_but_not_the_login(tmp_path, monkeypatch, name, value, recipe, shown):
    monkeypatch.setenv("PENTEST_EVIDENCE_DIR", str(tmp_path))
    url = "https://a.test/login"
    a = await EvidenceCollector(str(tmp_path)).store_http_exchange("e", "_unbound", "GET", url, {name: value}, "", 200, {}, "")
    artifact = {"type": a.artifact_type, "filename": a.filename, "sha256": a.sha256, "method": "GET", "url": url, "status_code": 200}
    text = build_submission(_finding(engagement_id="e", evidence_artifacts=[artifact], verification_recipe=recipe))
    assert (f"{name}: {value}" in text) == shown
    assert (f"{name}: <your session>" in text) != shown


# --- files -----------------------------------------------------------------------


async def test_report_all_survives_a_pdf_library_that_cannot_start(stored, monkeypatch):
    db, eid, folder = stored
    (folder / "weasyprint.py").write_text("raise OSError(\"cannot load library 'gobject-2.0-0'\")", encoding="utf-8")
    monkeypatch.syspath_prepend(str(folder))
    monkeypatch.delitem(sys.modules, "weasyprint", raising=False)
    result = await ReportAgent(db).generate_report(eid, format="all")
    assert sorted(result["output_paths"]) == ["html", "markdown"]


async def test_an_explicit_output_path_is_the_only_thing_written(stored):
    db, eid, folder = stored
    await ReportAgent(db).generate_report(eid, format="markdown", output=str(folder / "out" / "r.md"))
    assert (folder / "out" / "r.md").exists() and not (folder / "reports").exists()


async def test_half_an_emoji_does_not_cut_a_report_short(stored):
    db, eid, folder = stored
    await db.add_attack_chain({"id": "odd", "engagement_id": eid, "name": "Odd chain", "description": "d", "severity": "high",
                               "steps": [{"action": "half \ud83d"}], "finding_ids": [], "impact": "i", "status": "confirmed"})
    result = await ReportAgent(db).generate_report(eid, format="all")
    for path in result["output_paths"].values():
        assert "Odd chain" in (folder / path).read_text(encoding="utf-8")


@pytest.mark.parametrize("rules", [0, 1])
async def test_the_markdown_report_holds_the_detection_rules(stored, rules):
    db, eid, folder = stored
    for _ in range(rules):
        await db.add_detection_rule({"finding_id": "f1", "engagement_id": eid, "format": "sigma", "rule": "title: Detect it", "description": "d"})
    result = await ReportAgent(db).generate_report(eid, format="markdown")
    markdown = (folder / result["output_paths"]["markdown"]).read_text(encoding="utf-8")
    assert ("## Detection Rules" in markdown) == ("title: Detect it" in markdown) == bool(rules)


@pytest.mark.parametrize("target, uri", [
    ("https://a.test/#/search?q=<iframe src=\"javascript:alert(`x`)\">", "https://a.test/#/search?q=%3Ciframe%20src=%22javascript:alert(%60x%60)%22%3E"),
    ("https://[::1]:8443/a%20b?id[]=1&n=\u00e9", "https://[::1]:8443/a%20b?id[]=1&n=%C3%A9"),
    ("https://a.test/~u/x;v=1,2?q='+OR(1)*$@!", "https://a.test/~u/x;v=1,2?q='+OR(1)*$@!"),
])
def test_a_sarif_location_is_a_uri(target, uri):
    [result] = findings_to_sarif([_finding(target=target)], ENGAGEMENT)["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri


def test_sarif_location_and_level_for_sparse_findings():
    [result] = findings_to_sarif([_finding(target="", severity="High")], ENGAGEMENT)["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://a.test"
    assert result["level"] == "error"
