"""Write text that ptai did not author into Markdown, as text.

Titles, URLs, headers and evidence come from the target. Pasted as they are, a
server banner becomes a live image or link in the report, and evidence with a
code fence in it closes ours and adds its own sections to a submission.
"""

from __future__ import annotations

import re
from typing import Any

# Only what CommonMark acts on: `user_id`, `a < b` and `C:\dir` stay readable.
_INLINE = re.compile(
    r"[`*\[\]~]|<(?=[A-Za-z/!?])|&(?=#?\w+;)|\\(?=[!-/:-@\[-`{-~]|$)|(?<![^\W_])_|_(?![^\W_])"
)
_LINE_START = re.compile(r"^(?:(?=#{1,6}(?:\s|$)|>|[-+](?:\s|$)|[-=:|][-=:|\s]*$)|(\d+)(?=[.)](?:\s|$)))")
# An escape sequence in a banner would act on the terminal the report is read in; a NUL makes the file binary.
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")


def printable(value: Any) -> str:
    return _CONTROL.sub("", "" if value is None else str(value))


def _line(text: str) -> str:
    return _LINE_START.sub(r"\1\\", _INLINE.sub(r"\\\g<0>", text.strip()))


def _longest_backtick_run(text: str) -> int:
    return max(map(len, re.findall("`+", text)), default=0)


def md_text(value: Any) -> str:
    """One line of plain text, for a heading, a list item or a label."""
    return _line(" ".join(printable(value).split()))


def md_block(value: Any) -> str:
    """Plain text over several lines. Each line stays a line when rendered."""
    lines = [_line(line) for line in printable(value).splitlines()]
    return re.sub(r"(?<=\S)\n(?=\S)", "  \n", "\n".join(lines))


def md_code(value: Any) -> str:
    """Inline code."""
    text = " ".join(printable(value).split())
    ticks = "`" * (_longest_backtick_run(text) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def md_fence(value: Any, language: str = "") -> str:
    """A code block whose fence is longer than any run of backticks inside it."""
    text = printable(value)
    ticks = "`" * max(3, _longest_backtick_run(text) + 1)
    return f"{ticks}{language}\n{text}\n{ticks}"
