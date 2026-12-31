"""The generated proof is a command the reader pastes into a shell, so it has to run, and only what it says may run."""
from __future__ import annotations

import shlex

import pytest

from agents.poc_validator.poc_agent import _POC_TEMPLATES, PoCAgent
from engine.bounty.submission import build_submission
from engine.findings_db import FindingsDB

HOSTILE = "http://t.invalid/a?q=';touch pwned;'"


def _poc(finding: dict) -> str:
    return PoCAgent(db=None)._generate_static_poc({"id": "f", **finding})["poc"]


def _words(poc: str) -> list[str]:
    """What a shell makes of it. A note that is not a comment ends up here too."""
    lexer = shlex.shlex(poc, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


@pytest.mark.parametrize("target", ["http://t.invalid/a", HOSTILE], ids=["plain", "hostile"])
@pytest.mark.parametrize("kind", sorted(_POC_TEMPLATES))
def test_a_template_is_one_command(kind, target):
    words = _words(_poc({"category": kind, "target": target}))
    assert words[0] in ("curl", "nmap")
    assert not {"(", ")", ";", "|", "touch"} & set(words), words


@pytest.mark.parametrize(
    "recipe",
    [{"oracle": "http_reflect"}, {"oracle": "http_reflect", "param": "x';touch pwned;'"}, {"oracle": "open_redirect", "param": "x';touch pwned;'"}],
)
def test_a_recipe_proof_quotes_what_it_was_given(recipe):
    words = _words(_poc({"target": "http://t.invalid/a?b=';touch pwned;'", "verification_recipe": recipe}))
    assert [w for w in words if w in ("curl", "|", "grep", ";", "touch")] == ["curl", "|", "grep"]


def test_a_differential_proof_stays_a_comment():
    recipe = {"oracle": "differential", "victim_url": "http://t.invalid/1\ntouch pwned", "id_field": "id\ntouch pwned", "expect_id": "1\r\ntouch pwned"}
    poc = _poc({"target": "http://t.invalid/1", "verification_recipe": recipe})
    assert _words(poc) == []


def test_a_differential_proof_claims_what_was_shown():
    recipe = {"oracle": "differential", "victim_url": "http://t.invalid/1", "expect_id": "1"}
    poc = _poc({"target": "http://t.invalid/1", "verification_recipe": recipe})
    assert "any member can read it" in poc and "shared content" in poc
    assert "neither owns it" not in poc and "broken object-level" not in poc


@pytest.mark.parametrize("oracle,param", [("http_reflect", "q"), ("open_redirect", "q"), ("http_reflect", None)])
def test_a_recipe_proof_sends_the_parameter_once(oracle, param):
    """The probe's own payload stayed on the URL, and a server that reads the first value never saw the proof's."""
    recipe = {"oracle": oracle, "param": param}
    words = _words(_poc({"target": "http://t.invalid/a?q=%3Cscript%3E&lang=en#top", "verification_recipe": recipe}))
    assert "http://t.invalid/a?lang=en" in words
    assert words[words.index("--data-urlencode") + 1].startswith("q=")


@pytest.mark.parametrize(
    "finding,args",
    [
        ({"target": "https://t.invalid/login"}, ["-p", "443", "t.invalid"]),
        ({"target": "http://t.invalid:8080/x"}, ["-p", "8080", "t.invalid"]),
        ({"target": "10.0.0.5:22"}, ["-p", "22", "10.0.0.5"]),
        ({"target": "10.0.0.5", "port": 22}, ["-p", "22", "10.0.0.5"]),
        ({"target": "10.0.0.0/24"}, ["10.0.0.0/24"]),
    ],
)
def test_nmap_gets_a_host_and_the_port_of_the_finding(finding, args):
    assert _words(_poc({"category": "discovery", **finding})) == ["nmap", "-sV", *args]


async def test_a_stored_proof_is_not_called_confirmed_and_names_no_file_nobody_has():
    db = FindingsDB(":memory:")
    try:
        eng = await db.create_engagement("t.invalid", "full", "", "normal")
        finding = {
            "engagement_id": eng["id"], "title": "Reflected XSS", "severity": "high", "category": "injection", "evidence": "echoed",
            "target": "http://t.invalid/a?q=1", "verification_recipe": {"oracle": "http_reflect", "param": "q"},
        }
        await db.add_finding(finding)
        await PoCAgent(db).validate_all(eng["id"])
        stored = (await db.get_findings(engagement_id=eng["id"]))[0]
    finally:
        await db.close()
    assert stored["poc_status"] == "recipe"
    assert "curl" in stored["poc"]
    # Only `ptai demo` and prove_attack_chain write a capsule, so a triager has none to replay.
    assert "capsule" not in build_submission({**stored, "verdict": "verified"})
