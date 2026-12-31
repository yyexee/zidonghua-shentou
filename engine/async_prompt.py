"""Async wrapper around ``input()`` with a hard timeout.

Used by the smart-install flow to ask "install X, Y, Z? [y/n]" without
blocking the agent loop forever. Honors ``sys.stdin.isatty()`` and the
``PTAI_NON_INTERACTIVE`` environment variable so CI runs never hang.

Rendered through ``rich.console.Console`` so the prompt matches the rest of
ptai's CLI look.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import select
import sys
import threading
from collections.abc import Callable
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

_console = Console()


def is_non_interactive() -> bool:
    """Return True when we should auto-default without prompting.

    Mirrors the convention used at ``cli/main.py:464`` plus the explicit
    ``PTAI_NON_INTERACTIVE`` env override.
    """
    if os.environ.get("PTAI_NON_INTERACTIVE", "").strip() in ("1", "true", "yes"):
        return True
    return not sys.stdin.isatty()


async def _ask(prompt: str) -> str:
    """input(), but one that can be given up.

    A thread that waits in input() cannot be stopped. On a terminal it held the
    finished program open until somebody pressed Enter, or made it abort when
    the output went to a pipe, and it took the line typed for the next prompt.
    """
    if sys.platform != "win32" and sys.stdin.isatty():
        print(prompt, end="", flush=True)
        while not select.select([sys.stdin], [], [], 0)[0]:
            await asyncio.sleep(0.1)
        line = sys.stdin.readline()
        if not line:
            raise EOFError
        return line

    # Windows cannot select() on a console. Not asyncio.to_thread: asyncio.run()
    # waits for its threads.
    loop = asyncio.get_running_loop()
    answer: asyncio.Future[str] = loop.create_future()

    def settle(done: Callable[[Any], None], value: Any) -> None:
        if not answer.done():
            done(value)

    def read() -> None:
        done: Callable[[Any], None] = answer.set_result
        value: Any = None
        try:
            value = input(prompt)
        except Exception as e:  # noqa: BLE001 - handed to the caller
            done, value = answer.set_exception, e
        with contextlib.suppress(RuntimeError):  # too late, the loop is closed
            loop.call_soon_threadsafe(settle, done, value)

    threading.Thread(target=read, name="ptai-prompt", daemon=True).start()
    return await answer


async def prompt_with_timeout(
    message: str,
    *,
    default: str,
    timeout_s: float = 30.0,
    title: str | None = None,
) -> str:
    """Ask the user a question and wait up to ``timeout_s`` seconds for an answer.

    Returns the user's response stripped of whitespace, or ``default`` if the
    timer expires, stdin is not a TTY, ``PTAI_NON_INTERACTIVE=1`` is set,
    or the underlying ``input()`` raises ``EOFError`` (closed stdin).

    The renderer is rich; ``title`` is shown as the panel heading when set.
    """
    if is_non_interactive():
        return default

    if title:
        # Text: as markup, rich drops the "[y/N]" that says what to answer.
        _console.print(Panel.fit(Text(message), title=title, border_style="cyan"))
        prompt = "> "
    else:
        prompt = f"{message} "

    try:
        answer = await asyncio.wait_for(_ask(prompt), timeout=timeout_s)
    except asyncio.TimeoutError:
        _console.print(f"[dim](no answer in {timeout_s:g}s; defaulting to {default!r})[/dim]")
        return default
    except EOFError:
        return default
    return (answer or "").strip() or default
