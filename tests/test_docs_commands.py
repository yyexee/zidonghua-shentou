"""Every ptai command line in the docs has to exist.

Nothing is run. Each line is looked up in the command tree, so a renamed or
removed option fails here instead of on the reader's machine.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
import typer

from cli.main import app

_ROOT = Path(__file__).resolve().parent.parent
_DOCS = [_ROOT / "README.md", _ROOT / "AGENTS.md", *sorted((_ROOT / "docs").rglob("*.md"))]
_FENCE = re.compile(r"^```[^\n]*\n(.*?)^```", re.MULTILINE | re.DOTALL)
_SEPARATORS = {"|", "||", "&&", ";", "&", "--"}


def _ptai_arguments(line: str) -> list[list[str]]:
    """The arguments of each ptai call in one shell line."""
    line = re.sub(r"<[^<>\s]+>", "VALUE", line)  # a placeholder
    line = re.sub(r"\s\d?>+\s*&?\S+", " ", line)  # a redirection
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    calls: list[list[str]] = []
    at_start, call = True, None
    for word in lexer:
        if word in _SEPARATORS:
            at_start, call = True, None
        elif call is not None:
            call.append(word)
        elif at_start and word.rsplit("/", 1)[-1] in ("ptai", "zidonghua-shentou"):
            call = []
            calls.append(call)
        elif word != "$" and not re.match(r"\w+=", word):
            at_start = False
    return calls


def _problem(arguments: list[str], shortened: bool = False) -> str:
    """What the command line would refuse, or an empty string.

    ``shortened`` is for a command named inside a sentence, which may leave the
    value of its last option out.
    """
    command, words = typer.main.get_command(app), list(arguments)
    while words and words[0] in getattr(command, "commands", {}):
        command = command.commands[words.pop(0)]
    if getattr(command, "commands", None) and words and not words[0].startswith("-"):
        return f"no command {words[0]!r}"
    try:
        _, unexpected, _ = command.make_parser(command.context_class(command)).parse_args(words)
    except Exception as exc:  # noqa: BLE001 - typer brings its own copy of click, so its classes have no fixed home
        return "" if shortened and type(exc).__name__ == "BadOptionUsage" else str(exc)
    return f"unexpected {unexpected}" if unexpected and not getattr(command, "commands", None) else ""


def _documented() -> list[tuple[str, list[str], bool]]:
    found = []
    for path in _DOCS:
        name, text = path.relative_to(_ROOT).as_posix(), path.read_text(encoding="utf-8")
        prose = _FENCE.sub("", text)
        lines = [line for block in _FENCE.findall(text) for line in block.replace("\\\n", " ").splitlines()]
        lines += re.findall(r"^ {4}(ptai .+)", prose, re.MULTILINE)
        for line in lines:
            if re.search(r"\b(ptai|zidonghua-shentou)\b", line.split("#")[0]):
                found += [(name, call, False) for call in _ptai_arguments(line)]
        for span in re.findall(r"`(ptai [^`]+)`", prose):
            found += [(name, call, True) for call in _ptai_arguments(" ".join(span.split()))]
    return found


def test_every_documented_command_exists():
    documented = _documented()
    assert len(documented) > 50, "the docs were not read"
    wrong = [
        f"{name}: ptai {shlex.join(call)}: {problem}"
        for name, call, shortened in documented
        if (problem := _problem(call, shortened))
    ]
    assert not wrong, "the docs name commands ptai does not have:\n" + "\n".join(wrong)


@pytest.mark.parametrize("line, refused", [
    ("codex mcp add zidonghua-shentou -- ptai mcp", False),
    ("PTAI_PRICE_LIMIT=50 ptai start http://target 2>&1 | grep -i llm", False),
    ("/tmp/venv/bin/ptai report <engagement-id> --format html  # comment", False),
    ("ptai auth profile add staging --login-link https://example.com", True),
    ("ptai reports ID", True),
    ("ptai diff ONE TWO THREE", True),
    ("ptai start http://target --program", True),
])
def test_a_wrong_command_is_noticed(line, refused):
    calls = _ptai_arguments(line)
    assert len(calls) == 1
    assert bool(_problem(calls[0])) is refused, _problem(calls[0])
