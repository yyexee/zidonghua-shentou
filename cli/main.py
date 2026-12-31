"""zidonghua-shentou CLI — Beautiful command-line interface"""

import json
import logging
import os
import re
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from typer.core import TyperGroup

from engine.auth_handler import AuthCredentials
from engine.http_client import client_session

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _plain(value: Any) -> str:
    """Text from a target, tool or exception, safe inside Rich markup.

    `Server: nginx [/prod]` is not markup and ended `ptai findings` with a
    MarkupError; an escape sequence in a title would reach the terminal.
    """
    return rich_escape(_CONTROL_CHARS.sub("", "" if value is None else str(value)))


def _print_document(text: str) -> None:
    """Print a draft exactly as written: it is meant to be copied."""
    console.print(_CONTROL_CHARS.sub("", text), markup=False, highlight=False, soft_wrap=True)


@contextmanager
def _writing(path: Any) -> Iterator[None]:
    """A path that cannot be written ends the command with a message and exit code 2."""
    try:
        yield
    except OSError as e:
        console.print(f"[red]Could not write {_plain(e.filename or path)}: {_plain(e.strerror or e)}[/red]")
        raise typer.Exit(2) from e


def _arm_force_exit_timer(code: int = 0) -> None:
    """Belt-and-braces watchdog: force process exit if the engagement
    teardown left a non-daemon thread alive.

    ``code`` is the exit status to force. It MUST match the code the main
    thread is about to raise (e.g. a --fail-on build-gate failure), otherwise
    a teardown hang would let the watchdog mask a non-zero result as success.

    Called at the very end of `ptai start` after the closing Panel has
    been printed. The targeted close() calls in _run_engagement's finally
    block are the actual fix for the post-engagement hang (v0.17.0
    Change 4b). This timer catches future regressions where some new code
    path holds a resource we haven't seen yet.

    Skippable via PTAI_FORCE_EXIT_DISABLE=1 (matches the rest of the
    plan's env-gate pattern). Tunable via PTAI_FORCE_EXIT_SECS (default 5).
    """
    if os.environ.get("PTAI_FORCE_EXIT_DISABLE") == "1":
        return
    try:
        secs = float(os.environ.get("PTAI_FORCE_EXIT_SECS", "5"))
    except ValueError:
        secs = 5.0
    if secs <= 0:
        return
    import threading
    import time as _time

    def _force_exit() -> None:
        _time.sleep(secs)
        alive = [
            t.name
            for t in threading.enumerate()
            if t.is_alive() and t is not threading.main_thread()
        ]
        if alive:
            logging.getLogger("zidonghua-shentou.cli").warning(
                "force-exit after %.1fs: still-alive threads: %s", secs, alive
            )
        os._exit(code)

    t = threading.Thread(target=_force_exit, name="ptai-force-exit", daemon=True)
    t.start()


def _ci_exit_code(fail_on: str, findings: list[dict]) -> int:
    """CI build-gate exit code (non-zero fails the build).

    'verified' fails ONLY on an oracle-VERIFIED finding — the trustworthy gate,
    since the verifier re-proves it. 'high' fails on any critical/high finding.
    'never' always passes. ``findings`` already excludes unverified rows.
    """
    if fail_on == "verified":
        return 1 if any((f.get("verdict") or "") == "verified" for f in findings) else 0
    if fail_on == "high":
        return 1 if any((f.get("severity") or "").lower() in ("critical", "high") for f in findings) else 0
    return 0


# Phases that can fail and still leave every finding found and verified.
_REPORTING_PHASES = frozenset({"detection", "report"})
# How a completed engagement with failed phases is marked, so `ptai resume` can run them again.
_FAILED_PHASES = "failed phases: "
_EXIT_INCOMPLETE = 5


def _scan_gap(engagement: dict, phase_errors: dict) -> str:
    """Why this scan did not test everything it was asked to, or "" if it did.

    Without findings, a target that never answered looks like a clean one.
    """
    status = engagement.get("status") or ""
    if status in ("halted", "failed", "interrupted", "aborted_cost_limit"):
        return f"scan {status}: {engagement.get('status_reason') or 'no reason recorded'}"
    return "; ".join(f"{p} failed: {phase_errors[p]}" for p in sorted(set(phase_errors) - _REPORTING_PHASES))


def _saved_gap(engagement: dict) -> str:
    """As _scan_gap, for an engagement read from the database after its scan."""
    status, reason = engagement.get("status") or "", engagement.get("status_reason") or ""
    if status == "running":
        return "scan running: it has not finished"
    failed = reason[len(_FAILED_PHASES):].split(", ") if reason.startswith(_FAILED_PHASES) else []
    gap = _scan_gap(engagement, dict.fromkeys(failed, "not fully tested"))
    return _join_gaps(gap, _login_gap(engagement) if engagement.get("parent_engagement_id") else "")


def _saved_scope(enforcer: Any, login: bool) -> str:
    """The confirmed scope for `scope_json`, noting that the scan had a login. ptai does not store the login itself."""
    return json.dumps({**enforcer.summary(), **({"login": True} if login else {})})


def _login_gap(engagement: dict) -> str:
    """For a resume or retest: it cannot log in as the first scan did, so what is behind the login looks fixed."""
    try:
        had_login = json.loads(engagement.get("scope_json") or "{}").get("login")
    except (ValueError, AttributeError):
        had_login = False
    return "it ran without the login of the first scan, which ptai does not store; use ptai start with that login" if had_login else ""


def _join_gaps(*gaps: str) -> str:
    return "; ".join(gap for gap in gaps if gap)


async def _settle(db: Any, engagement: dict, orch: Any) -> tuple[dict, dict]:
    """After a scan: note failed phases on the engagement, and return it as it is now with those errors."""
    errors = orch.phase_errors if isinstance(orch.phase_errors, dict) else {}
    row: dict = {}
    try:
        row = await db.get_engagement(engagement["id"]) or {}
        if errors and row.get("status") == "completed":
            await db.update_engagement_status(
                engagement["id"], "completed", _FAILED_PHASES + ", ".join(sorted(errors))
            )
            row = await db.get_engagement(engagement["id"]) or {}
    except Exception as e:  # noqa: BLE001 - the findings are saved; show them even if the row cannot be read back
        logging.getLogger("zidonghua-shentou.cli").warning("could not read back engagement %s: %s", engagement["id"], e)
    now = {k: row[k] for k in ("status", "status_reason", "completed_at", "updated_at") if k in row}
    return {**engagement, **now}, errors


def _ptai_version() -> str:
    try:
        return _pkg_version("ptai")
    except PackageNotFoundError:
        return "0.0.0+unknown"


def _capsule_replay_hosts(capsule: dict) -> list[str]:
    """Allowlist for a capsule replay: the capsule's own target host.

    Replay is scope-gated fail-closed (engine.capsule.CapsuleScopeError). The
    legitimate replay surface is the target the capsule already names — a human
    runs the CLI against that host to re-prove the finding — so we scope to it
    and refuse any other host a hostile capsule's recipe might try to reach.
    """
    from urllib.parse import urlsplit

    target = ((capsule.get("finding") or {}).get("target") or "").strip()
    host = urlsplit(target).hostname
    return [host.lower().rstrip(".")] if host else []


def _version_callback(value: bool) -> None:
    if value:
        print(f"ptai {_ptai_version()}")
        raise typer.Exit()


class _Commands(TyperGroup):
    """Every command opens a database, and a wrong path or a damaged file is a message, not a traceback."""

    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except sqlite3.Error as e:
            from engine.cache import DEFAULT_CACHE_PATH
            from engine.findings_db import _default_db_path

            console.print(
                f"[red]A database cannot be used: {_plain(e)}[/red]\n"
                f"Findings: {_plain(_default_db_path())} (set PTAI_DB_PATH to use another file)\n"
                f"Tool cache: {_plain(DEFAULT_CACHE_PATH)} (`ptai cache clear` starts a new one)"
            )
            raise typer.Exit(1) from e


app = typer.Typer(
    cls=_Commands,
    name="zidonghua-shentou",
    help=(
        "Offensive-security MCP server with 203 wrapped tools, 18 specialist "
        "agents, and SPA-aware probes that catch bugs scanners miss. "
        "AUTHORIZED TARGETS ONLY: by using ptai you agree to the "
        "Acceptable Use Policy at https://yyexee.github.io/zidonghua-shentou/aup and the "
        "Terms at https://yyexee.github.io/zidonghua-shentou/terms. Misuse is your sole "
        "responsibility."
    ),
    no_args_is_help=True,
    add_completion=False,
    epilog=(
        "Authorized testing only. AUP: https://yyexee.github.io/zidonghua-shentou/aup  ·  "
        "Terms: https://yyexee.github.io/zidonghua-shentou/terms  ·  "
        "Report security issues: https://yyexee.github.io/zidonghua-shentou/security"
    ),
)


def _make_redirected_output_safe() -> None:
    """Piped or redirected on Windows, output is written in a legacy code page.

    A check mark or a non-Latin title then ended the command with a
    UnicodeEncodeError, `ptai start --ci | tee log` included. An encoding the
    user chose with PYTHONIOENCODING is kept.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None or stream.isatty():
            continue
        if os.environ.get("PYTHONIOENCODING"):
            reconfigure(errors="replace")
        else:
            reconfigure(encoding="utf-8", errors="replace")


_make_redirected_output_safe()
console = Console()


def _require_aup() -> None:
    """Exit unless the Acceptable Use Policy was accepted, as `ptai start` does. Call before anything is sent."""
    from engine import aup_consent

    if not aup_consent.ensure_consent(interactive=sys.stdin.isatty()):
        console.print("[red]AUP not accepted. Nothing was sent.[/red]")
        raise typer.Exit(code=2)


def _require_allowed(url: str) -> None:
    """For a command that sends to one URL without an engagement: the AUP, and the config file's exclusions."""
    _require_aup()
    _refuse_out_of_scope(url, _build_scope_enforcer(url, None, None, None))


@app.callback()
def _root(
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    from engine.process_registry import stop_tools_with_ptai

    stop_tools_with_ptai()


def _llm_key_present() -> bool:
    """True if an LLM provider is configured enough to run a scan.

    provider=skip means the user opted into deterministic mode (no AI).
    """
    from engine.llm.factory import llm_configured

    return llm_configured()


def _ptai_config_path() -> str:
    return os.path.expanduser("~/.zidonghua-shentou/config.yaml")


def _load_provider_choice() -> str | None:
    """Read previously saved provider choice (skip / ollama / anthropic / openai)."""
    path = _ptai_config_path()
    if not os.path.isfile(path):
        return None
    try:
        import yaml
        with open(path, encoding="utf-8-sig") as f:
            data = yaml.safe_load(f) or {}
        return (data.get("llm") or {}).get("provider")
    except Exception:
        return None


def _save_provider_choice(provider: str) -> None:
    """Persist the user's provider choice to ~/.zidonghua-shentou/config.yaml."""
    path = _ptai_config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        import yaml
        data: dict = {}
        if os.path.isfile(path):
            # Read in a Windows code page, a non-ASCII scope exclusion was written back as another name.
            with open(path, encoding="utf-8-sig") as f:
                data = yaml.safe_load(f) or {}
        data.setdefault("llm", {})["provider"] = provider
        with open(path, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f)
    except Exception:
        pass


def _prompt_for_llm_provider() -> str:
    """Interactive first-run setup. Returns provider name or 'skip'.

    Customers using ptai through Claude Code MCP do not need an API key,
    so 'skip' is a first-class option. Choice is saved for future runs.
    """
    import sys

    if not sys.stdin.isatty():
        # CI / non-interactive without any provider AND without --no-llm.
        # Should be unreachable from start() now (start() errors first), but
        # defend in depth: still error rather than silently skip. Returning
        # 'skip' here used to leak deterministic-mode runs into CI dashboards
        # that expected real LLM-driven output.
        console.print(
            "[red]No LLM provider configured and not in interactive mode.[/red] "
            "Set ANTHROPIC_API_KEY/OPENAI_API_KEY or PENTEST_AI_LLM_PROVIDER=ollama, "
            "or pass --no-llm to opt into deterministic mode explicitly."
        )
        raise SystemExit(3)

    console.print(
        Panel.fit(
            "[bold]First-run setup[/bold]\n\n"
            "ptai can use an LLM to drive smarter scans, or run a deterministic\n"
            "scan with built-in tools only. Pick one:\n\n"
            "  [cyan]1[/cyan]  Anthropic API key (Claude direct)\n"
            "  [cyan]2[/cyan]  OpenAI API key (GPT direct)\n"
            "  [cyan]3[/cyan]  Ollama (local model)\n"
            "  [cyan]4[/cyan]  Skip — I use ptai through Claude Code (MCP server)\n"
            "  [cyan]5[/cyan]  Skip — deterministic only, no AI",
            title="LLM Provider",
        )
    )
    choice = typer.prompt("Choice [1/2/3/4/5]", default="4").strip()

    if choice == "1":
        key = typer.prompt("Anthropic API key (sk-ant-...)", hide_input=True).strip()
        if key:
            os.environ["ANTHROPIC_API_KEY"] = key
            os.environ["PENTEST_AI_LLM_PROVIDER"] = "anthropic"
            _save_provider_choice("anthropic")
            console.print("[green]Saved.[/green] Run [cyan]export ANTHROPIC_API_KEY=...[/cyan] in your shell to persist across sessions.")
            return "anthropic"
        return _prompt_for_llm_provider()

    if choice == "2":
        key = typer.prompt("OpenAI API key (sk-...)", hide_input=True).strip()
        if key:
            os.environ["OPENAI_API_KEY"] = key
            os.environ["PENTEST_AI_LLM_PROVIDER"] = "openai"
            _save_provider_choice("openai")
            console.print("[green]Saved.[/green] Run [cyan]export OPENAI_API_KEY=...[/cyan] in your shell to persist across sessions.")
            return "openai"
        return _prompt_for_llm_provider()

    if choice == "3":
        os.environ["PENTEST_AI_LLM_PROVIDER"] = "ollama"
        _save_provider_choice("ollama")
        console.print("[green]Using Ollama.[/green] Make sure it is running on http://localhost:11434.")
        return "ollama"

    # 4 (Claude Code MCP) and 5 (deterministic) both run with no LLM client
    if choice == "5":
        os.environ["PENTEST_AI_LLM_PROVIDER"] = "skip"
        _save_provider_choice("skip")
        console.print("[green]Deterministic mode.[/green] AI features off; built-in tools only.")
        return "skip"

    # Default: option 4
    os.environ["PENTEST_AI_LLM_PROVIDER"] = "skip"
    _save_provider_choice("skip")
    console.print(
        "[green]Skipped LLM key.[/green] Use ptai through Claude Code: "
        "[cyan]claude mcp add zidonghua-shentou -- ptai mcp[/cyan]\n"
        "When invoked via MCP, Claude Code provides the AI. Direct CLI runs will use deterministic mode."
    )
    return "skip"


def _ci_print(message: str, data: dict | None = None) -> None:
    if data:
        print(json.dumps({"message": message, **data}))
    else:
        print(json.dumps({"message": message}))


def _not_found(engagement_id: str, ci: bool = False) -> typer.Exit:
    """Say that there is no such engagement, as JSON with --ci. The caller raises what this returns."""
    if ci:
        _ci_print("not_found", {"engagement_id": engagement_id})
    else:
        console.print(f"[red]Engagement not found: {_plain(engagement_id)}[/red]")
    return typer.Exit(1)


# ============================================================================
# Input validation — reject obvious garbage before it reaches the orchestrator.
# ============================================================================
_VALID_SCOPES = {"recon", "web", "ad", "cloud", "mobile", "full"}
_VALID_INTENSITIES = {"stealth", "safe", "normal", "aggressive"}
_TARGET_MAX_LEN = 253  # RFC 1035 hostname limit


def _validate_target(target: str) -> str:
    """Reject targets with shell metachars, oversized strings, or empty values.

    Returns the cleaned target. Raises typer.Exit on rejection.
    """
    if not target or not target.strip():
        console.print("[red]Target is empty.[/red]")
        raise typer.Exit(2)
    target = target.strip()
    if len(target) > _TARGET_MAX_LEN * 2:  # 506 chars covers https://+host+path margin
        console.print(f"[red]Target too long ({len(target)} chars > {_TARGET_MAX_LEN * 2}).[/red]")
        raise typer.Exit(2)
    bad = set(";|&`$<>\n\r\t\\")
    found = bad.intersection(target)
    if found:
        console.print(
            f"[red]Target contains shell metacharacters: {sorted(found)}[/red]\n"
            "Use a hostname, IP, URL, or CIDR. Quote args containing colons or slashes."
        )
        raise typer.Exit(2)
    return target


def _validate_scope(scope: str) -> str:
    scope_l = (scope or "").lower().strip()
    if scope_l not in _VALID_SCOPES:
        console.print(
            f"[red]Invalid scope: {scope!r}.[/red] Valid: {', '.join(sorted(_VALID_SCOPES))}"
        )
        raise typer.Exit(2)
    return scope_l


def _load_settings():
    """The config file, or exit 2.

    Its scope section can hold exclusions. Treating a file that cannot be read
    as an empty one scanned the hosts it excludes.
    """
    from config.settings import load_config
    from engine.scope import entry_list

    try:
        settings = load_config()
        for key in ("allowed_targets", "excluded_targets"):
            entry_list(settings.scope.get(key))
        return settings
    except Exception as e:  # noqa: BLE001 - bad YAML, a wrong type and an unknown key all mean the same here
        console.print(
            f"[red]The zidonghua-shentou config file cannot be read, so its scope exclusions are unknown. "
            f"Nothing was sent.[/red]\n{_plain(e)}\n"
            "[dim]It is config/zidonghua-shentou.yaml, ~/.zidonghua-shentou/config.yaml or zidonghua-shentou.yaml, whichever exists first.[/dim]"
        )
        raise typer.Exit(2) from e


def _enforcer_for_engagement(eng: dict):
    """Build the ScopeEnforcer for resume/retest/live. Prefer the scope the
    operator confirmed on the original `ptai start` (persisted as scope_json)
    so exclusions and explicit allows are preserved exactly; fall back to the
    stored target host + config.scope only for engagements created before scope
    was persisted. A saved scope that cannot be read stops the command: the
    fallback would not know its exclusions."""
    from engine.scope import engagement_scope

    eng = eng or {}
    if not eng.get("scope_json") and not eng.get("program"):
        _load_settings()  # says which file is broken
    try:
        return engagement_scope(eng)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]{_plain(e)} Nothing was sent.[/red]")
        raise typer.Exit(2) from e


def _refuse_out_of_scope(target: str, enforcer: Any) -> None:
    """Exit 2 if the target is excluded: every phase would be blocked, and the empty result look clean."""
    in_scope, reason = enforcer.check(target)
    if not in_scope:
        console.print(f"[red]Refusing to scan {_plain(target)}: {_plain(reason)}. Nothing was sent.[/red]")
        raise typer.Exit(2)


def _refuse_playbook(engagement: dict) -> None:
    """Exit 2 for a playbook's engagement: resume and retest run scan phases, not its tools, and would call it tested."""
    if engagement.get("scope") == "playbook":
        console.print(
            f"[red]Engagement {_plain(engagement['id'])} ran a playbook. Nothing was sent.[/red] "
            "Run it again with ptai playbook run NAME --input target=URL --execute."
        )
        raise typer.Exit(2)


def _program_engagement_row(profile: Any, login: bool) -> dict[str, Any]:
    """The columns `start --program` and `retest` both create a program
    engagement with, so a retest cannot run looser than the scan it repeats."""
    return {
        # Never the operator's or the parent's: see the pin in start().
        "intensity": "normal",
        "scope_json": _saved_scope(profile.to_enforcer(), login),
        **profile.engagement_fields(),
    }


def _resolve_scope_inputs(
    scope_allow: list[str] | None,
    scope_exclude: list[str] | None,
    scope_file: str | None,
) -> tuple[list[str], list[str], dict]:
    """Parse --scope-allow / --scope-exclude, an optional --scope-file, and
    config.scope into (extra_allow, extra_exclude, config_scope).

    These are the allow/exclude entries that are NOT a target seed, so they can be
    applied to any single target's enforcer without pulling in sibling hosts. The
    caller seeds the target(s) separately via build_enforcer."""
    from pathlib import Path as _Path

    from engine.target_expander import strip_comment

    _scope_allow = list(scope_allow or [])
    _scope_exclude = list(scope_exclude or [])
    if scope_file:
        try:
            # utf-8-sig: behind a byte order mark, "!host" on line 1 was read as
            # an allow entry and the exclusion was lost.
            for _ln in _Path(scope_file).read_text(encoding="utf-8-sig").splitlines():
                _ln = strip_comment(_ln)
                if not _ln:
                    continue
                if _ln.startswith("!"):
                    _scope_exclude.append(_ln[1:].strip())
                else:
                    _scope_allow.append(_ln)
        except (OSError, UnicodeDecodeError) as e:
            console.print(f"[red]--scope-file: {_plain(e)}[/red]")
            raise typer.Exit(2) from e
    return _scope_allow, _scope_exclude, _load_settings().scope


def _build_scope_enforcer(
    targets,
    scope_allow: list[str] | None,
    scope_exclude: list[str] | None,
    scope_file: str | None,
):
    """Build the engagement ScopeEnforcer from the target(s), --scope-allow /
    --scope-exclude flags, an optional --scope-file, and config.scope.

    Shared by the single-target, campaign, and authenticated-scan start paths so
    every engagement is scope-bounded and persists the same confirmed scope_json.
    Previously only the single-target default path built an enforcer; the
    campaign and auth-scan early-returns ran unbounded (Bugbot #60)."""
    from engine.scope import build_enforcer as _build_enforcer
    allow, exclude, cfg = _resolve_scope_inputs(scope_allow, scope_exclude, scope_file)
    try:
        return _build_enforcer(targets, allowed=allow, excluded=exclude, config_scope=cfg)
    except ValueError as e:
        console.print(f"[red]{_plain(e)}[/red]\nNothing was sent.")
        raise typer.Exit(2) from e


def _confirm_engagement(
    target: str,
    scope_enforcer,
    intensity: str,
    *,
    auto_auth: bool = False,
    strict_scope: bool = False,
    no_oast: bool = False,
    interactive: bool = True,
) -> bool:
    """Render a scope/safety preflight and, in interactive runs, ask the human
    to confirm before any traffic is sent. Returns True to proceed. In
    non-interactive runs (CI / --yes / no TTY) it prints the summary and
    proceeds — automation cannot answer a prompt."""
    summ = scope_enforcer.summary()
    allowed = summ.get("allowed") or ["(none — fail-closed: nothing is in scope)"]
    excluded = summ.get("excluded") or ["(none)"]
    flags: list[str] = []
    if auto_auth:
        flags.append("auto-auth: creates a throwaway account and may write to the target")
    if strict_scope:
        flags.append("strict-scope: per-request host confinement")
    flags.append("OAST callbacks disabled" if no_oast
                 else "OAST callbacks enabled (metadata visible to the collaborator)")
    body = (
        f"[bold]Target:[/bold] {_plain(target)}\n"
        f"[bold]Intensity:[/bold] {intensity}\n"
        f"[bold]In scope:[/bold] {_plain(', '.join(allowed))}\n"
        f"[bold]Excluded:[/bold] {_plain(', '.join(excluded))}\n"
        f"[bold]Settings:[/bold] " + "; ".join(flags)
    )
    # Default runs are fail-closed to the exact target host. If no wildcard is
    # in scope, subdomains discovered during recon will NOT be probed — surface
    # that here so it is an informed choice, not a surprise.
    real_allowed = summ.get("allowed") or []
    has_wildcard = any(a.startswith("*.") for a in real_allowed)
    looks_like_domain = any(("." in a and "/" not in a and not a[0].isdigit())
                            for a in real_allowed)
    if real_allowed and looks_like_domain and not has_wildcard:
        body += (
            "\n[dim]Only the listed host(s) are in scope — subdomains found "
            "during recon will be skipped. To include them, re-run with "
            "--scope-allow '*.your-domain' or --scope-file.[/dim]"
        )
    console.print(Panel.fit(
        body,
        title="Engagement preflight — authorized targets only",
        border_style="yellow",
    ))
    if not interactive:
        return True
    return typer.confirm("Proceed with this scope?", default=False)


def _auth_from_flags(
    cookie: str, header: str, basic_auth: str, login_url: str, auth_profile: str
) -> AuthCredentials:
    """--cookie, --header or --basic-auth as the credentials the orchestrator carries."""
    import base64

    given = [
        flag
        for flag, value in (
            ("--cookie", cookie),
            ("--header", header),
            ("--basic-auth", basic_auth),
            ("--login-url", login_url),
            ("--auth-profile", auth_profile),
        )
        if value
    ]
    if len(given) > 1 and (cookie or header or basic_auth):
        console.print(
            f"[red]{' and '.join(given)} cannot be combined: a scan carries one credential. "
            "Pass one of them.[/red]"
        )
        raise typer.Exit(2)
    if basic_auth:
        if ":" not in basic_auth:
            console.print("[red]--basic-auth must be user:pass.[/red]")
            raise typer.Exit(2)
        header = "Authorization: Basic " + base64.b64encode(basic_auth.encode()).decode()
    if header:
        name, _, value = header.partition(":")
        if not name.strip() or not value.strip():
            console.print("[red]--header must be 'Name: value'.[/red]")
            raise typer.Exit(2)
    return AuthCredentials.from_cli_args(cookie=cookie, header=header)


def _active_profile_for(target: str) -> str:
    """The auth profile chosen with `ptai auth profile use`, if it belongs to this target, else "".

    The first profile added becomes the active one by itself, so its session is
    not sent to a host the profile does not name.
    """
    from fnmatch import fnmatchcase
    from urllib.parse import urlsplit

    from cli.auth_profiles import ProfileError, get_active_name, get_profile
    from cli.credential_resolvers import SecurityError

    try:
        name = get_active_name()
        prof = get_profile(name) if name else None
    except (ProfileError, SecurityError, OSError) as e:
        console.print(f"[yellow]Auth profiles cannot be read, so this scan is not logged in:[/yellow] {_plain(e)}")
        return ""
    if prof is None:
        return ""
    url = target.lower()
    host = urlsplit(url).hostname or ""
    pattern = prof.target_pattern.lower()
    if not url.startswith(("http://", "https://")):
        belongs = False
    elif pattern:
        # The pattern's host part has to match the host: "*.example.com" is not for http://other.test/x.example.com.
        for_host = pattern.split("://", 1)[-1].split("/", 1)[0]
        belongs = any(fnmatchcase(h, for_host) for h in (host, urlsplit(url).netloc.rpartition("@")[2])) and (
            "/" not in pattern or any(fnmatchcase(t, pattern) for t in (url, url.rstrip("/") + "/", url.split("://", 1)[1]))
        )
    else:
        belongs = host == urlsplit(prof.login_url.lower()).hostname
    if not belongs:
        console.print(
            f"[yellow]The active auth profile {_plain(name)} is not for this target, so this scan is not logged in.[/yellow] "
            f"[dim]--auth-profile {_plain(name)} uses it anyway.[/dim]"
        )
        return ""
    console.print(
        f"[cyan]Logging in with the active auth profile {_plain(name)}.[/cyan] "
        "This is the login scan (SQL injection, XSS, command injection), not the full engagement. "
        "[dim]--auth-profile none scans without it.[/dim]"
    )
    return name


def _validate_intensity(intensity: str) -> str:
    intensity_l = (intensity or "").lower().strip()
    if intensity_l not in _VALID_INTENSITIES:
        console.print(
            f"[red]Invalid intensity: {intensity!r}.[/red] "
            f"Valid: {', '.join(sorted(_VALID_INTENSITIES))}"
        )
        raise typer.Exit(2)
    return intensity_l


def _engagement_exists(engagement_id: str) -> bool:
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch() -> bool:
        db = FindingsDB()
        try:
            return bool(await db.get_engagement(engagement_id))
        finally:
            await db.close()

    return asyncio.run(_fetch())


def _stored_results(engagement_id: str) -> tuple[dict, list[dict]]:
    """The summary and the findings of an engagement, as they are in the database now."""
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch() -> tuple[dict, list[dict]]:
        db = FindingsDB()
        try:
            return await db.get_engagement_summary(engagement_id), await db.get_findings(engagement_id=engagement_id)
        finally:
            await db.close()

    return asyncio.run(_fetch())


def _poll_oob_cli(
    engagement_id: str, *, timeout: int = 60, interval: int = 5
) -> dict:
    """Poll the OAST collaborator for this engagement. Shared by start and oast poll."""
    import asyncio

    from engine.findings_db import FindingsDB
    from engine.oob.poll import poll_pending_oob

    async def _run() -> dict:
        db = FindingsDB()
        try:
            return await poll_pending_oob(
                engagement_id=engagement_id,
                db=db,
                timeout=timeout,
                interval=interval,
            )
        finally:
            await db.close()

    return asyncio.run(_run())


# ============================================================================
# Dashboard sync — turns a completed local engagement into an upload payload
# and POSTs it to /api/cli/ingest. Best-effort: never raises, never breaks a
# scan. Called from every command that completes an engagement.
# ============================================================================
_SEVERITY_ALLOWED = {"critical", "high", "medium", "low", "info"}


def _build_ingest_payload(engagement: dict, summary: dict, findings: list[dict], chains: list[dict] | None = None) -> dict:
    """Shape a local engagement into the /api/cli/ingest schema."""
    from engine.finding_triage import is_informational as _is_informational

    # Normalize severities + cap string sizes the server will trim anyway.
    out_findings: list[dict] = []
    for f in findings or []:
        sev = (f.get("severity") or "").lower()
        if sev not in _SEVERITY_ALLOWED:
            continue
        verdict = (f.get("verdict") or "candidate").lower()
        out_findings.append({
            "external_id": f.get("id"),
            "title":       (f.get("title") or "Untitled")[:500],
            "severity":    sev,
            "description": (f.get("description") or "")[:20000],
            "category":    (f.get("category") or "general")[:100],
            "target":      (f.get("target") or engagement.get("target") or "")[:500],
            "tool_source": (f.get("tool_source") or f.get("source") or "")[:200],
            "evidence":    (f.get("evidence") or "")[:20000],
            "poc":         (f.get("poc") or "")[:20000],
            "cvss":        f.get("cvss_score") or f.get("cvss"),
            "cwe":         f.get("cwe_id") or f.get("cwe"),
            "remediation": (f.get("remediation") or "")[:20000],
            # Earned-verdict layer (I3). Older dashboards ignore unknown fields,
            # so this is backward-compatible; newer ones surface VERIFIED.
            "verdict":     verdict,
            "verified":    verdict == "verified",
            # Tier the finding so the dashboard can separate vulnerability
            # claims from informational/recon context (path discovery, header
            # hardening) instead of one undifferentiated count.
            "informational": _is_informational(f.get("category", ""), sev),
        })

    out_chains: list[dict] = []
    for c in chains or []:
        out_chains.append({
            "external_id": c.get("id"),
            "name":        (c.get("name") or "")[:500],
            "severity":    (c.get("severity") or "").lower(),
            "narrative":   (c.get("description") or "")[:10000],
        })

    return {
        "engagement": {
            "external_id":  engagement.get("id"),
            "name":         (engagement.get("name") or f"Scan {engagement.get('target', '')}")[:500],
            "target":       (engagement.get("target") or "")[:500],
            "status":       engagement.get("status") or "completed",
            "cli_version":  _ptai_version(),
            "started_at":   engagement.get("started_at") or engagement.get("created_at"),
            "completed_at": engagement.get("completed_at"),
        },
        "findings": out_findings,
        "chains":   out_chains,
        "scan_metadata": {
            "scope":     engagement.get("scope"),
            "intensity": engagement.get("intensity"),
            "totals":    summary.get("by_severity") if summary else {},
        },
    }


def _maybe_sync_to_cloud(
    engagement: dict,
    summary: dict,
    findings: list[dict],
    chains: list[dict] | None = None,
    *,
    skip: bool = False,
    ci: bool = False,
) -> None:
    """Upload engagement + findings to app.yyexee.github.io/zidonghua-shentou if a key is configured.

    Prints a one-line result (or nothing in CI mode — we emit JSON there).
    Never raises. Never changes exit code.
    """
    if skip:
        if not ci:
            console.print("[dim]Skipped dashboard sync (--no-sync).[/dim]")
        return

    try:
        from cli.auth import api_base, ingest_engagement, load_api_key
    except Exception:
        return

    key = load_api_key()
    if not key:
        if not ci:
            console.print(
                "[dim]Tip:[/dim] run [cyan]zidonghua-shentou auth login[/cyan] to sync findings to your dashboard."
            )
        return

    payload = _build_ingest_payload(engagement, summary, findings, chains)
    resp = ingest_engagement(payload, api_key=key)

    if ci:
        if resp and resp.get("quota_exceeded"):
            _ci_print("sync_failed", {
                "host": api_base(), "quota_exceeded": True, "used": resp.get("used"), "limit": resp.get("limit"),
            })
        elif resp:
            _ci_print("sync_ok", {
                "dashboard_engagement_id": resp.get("engagement_id"),
                "findings_created": resp.get("findings_created", 0),
                "findings_skipped": resp.get("findings_skipped", 0),
            })
        else:
            _ci_print("sync_failed", {"host": api_base()})
        return

    if not resp:
        from engine.findings_db import _default_db_path
        console.print(
            f"[yellow]Dashboard sync failed[/yellow] (host {api_base()}). "
            "Your local scan is safe; findings remain in "
            f"[dim]{_default_db_path()}[/dim]."
        )
        return

    if resp.get("quota_exceeded"):
        console.print(
            Panel.fit(
                f"[yellow]Free-tier quota reached[/yellow] — "
                f"{resp.get('used', '?')}/{resp.get('limit', '?')} engagements this month.\n"
                f"Your local scan is safe and all findings are in the local DB.\n"
                f"[dim]Upgrade at[/dim] [cyan]{resp.get('upgrade_url', api_base())}[/cyan] "
                f"[dim]— quota resets {resp.get('resets_at', 'next month')}[/dim]",
                title="Plan limit",
                border_style="yellow",
            )
        )
        return

    url = resp.get("dashboard_url") or api_base()
    console.print(
        f"[green]✓ Synced to dashboard.[/green] "
        f"{resp.get('findings_created', 0)} new, {resp.get('findings_skipped', 0)} already on file. "
        f"[link]{url}[/link]"
    )


@app.command()
def start(
    target: str = typer.Argument("", help="Target hostname, IP, URL, CIDR, or comma-separated list"),
    targets_file: str = typer.Option("", "--targets", help="Path to file with one target per line"),
    scope: str | None = typer.Option(
        None, "--scope", "-s",
        help="Scope: recon, web, ad, cloud, full",
        show_default="full or scan.default_scope from the config file; web under --program",
    ),
    intensity: str | None = typer.Option(
        None, "--intensity", "-i",
        help="Scan intensity: stealth, safe, normal, aggressive",
        show_default="normal, or scan.default_intensity from the config file",
    ),
    cookie: str = typer.Option("", "--cookie", help="Cookie string for authenticated scanning"),
    header: str = typer.Option("", "--header", help="Custom header (e.g. 'Authorization: Bearer token')"),
    basic_auth: str = typer.Option("", "--basic-auth", help="Basic auth credentials (user:pass)"),
    auto_auth: bool = typer.Option(
        False, "--auto-auth",
        help="Opt in to auto-acquiring a test session (signup/login) so "
             "authenticated probes run. INTRUSIVE: creates a throwaway account "
             "and may write to the target. Only use on apps you're authorized "
             "to test that way. Off by default.",
    ),
    login_url: str = typer.Option("", "--login-url", help="Login form URL (enables authenticated scanner, no LLM needed)"),
    login_user: str = typer.Option("", "--login-user", help="Username for form login"),
    login_password_env: str = typer.Option(
        "", "--login-password-env", help="Env var holding the password (e.g. DVWA_PASS)"
    ),
    login_username_field: str = typer.Option("username", "--login-username-field"),
    login_password_field: str = typer.Option("password", "--login-password-field"),
    login_success_marker: str = typer.Option(
        "", "--login-success-marker", help="Substring that must appear in login response"
    ),
    login_max_pages: int = typer.Option(40, "--login-max-pages", help="Max pages for authenticated crawl"),
    auth_profile: str = typer.Option(
        "", "--auth-profile",
        help="Named auth profile. Manage with 'zidonghua-shentou auth profile add'. Mutually exclusive with --login-* flags. "
             "When omitted, the active profile is used if it belongs to the target; 'none' scans without it.",
    ),
    program: str = typer.Option(
        "", "--program",
        help="Bug bounty program profile (~/.zidonghua-shentou/programs/<name>.toml). "
             "Forces bug bounty mode: the program's rate, its scope, "
             "attribution on every request, no blind discovery, and no payloads "
             "aimed at availability, other users' accounts or shared state. "
             "--dry-run lists exactly what is refused.",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Print the scan plan and exit without sending a single request. "
             "Use this before any run against a real program.",
    ),
    ci: bool = typer.Option(False, "--ci", help="CI/CD mode: JSON output, exit code set by --fail-on"),
    fail_threshold: str = typer.Option("high", "--fail-threshold", help="Has no effect. Kept for older scripts: use --fail-on."),
    fail_on: str = typer.Option(
        "never", "--fail-on",
        help="CI build gate: 'verified' fails only on an oracle-VERIFIED "
             "finding, 'high' fails on any critical/high finding, 'never' (default) always exits 0. "
             "With 'verified' or 'high', a scan that could not test the target exits 5.",
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass tool result cache for this run"),
    no_sync: bool = typer.Option(False, "--no-sync", help="Skip auto-upload to dashboard even if authenticated."),
    upstream_proxy: str = typer.Option(
        "", "--upstream-proxy",
        help="Route ptai's probe HTTP traffic through this upstream proxy "
             "(e.g. http://127.0.0.1:8080 for Burp / Caido). Sets "
             "PTAI_UPSTREAM_PROXY for this run; the probe HTTP chokepoint "
             "honors it on both the MCP and CLI/agent-loop paths.",
    ),
    oast_server: str = typer.Option(
        "", "--oast-server",
        help="OOB collaborator server URL for blind-vuln detection "
             "(SSRF / blind SQLi / XXE / stored XSS). Defaults to "
             "https://oast.fun. Set to your own self-hosted Interactsh "
             "URL for paid engagements where program rules forbid "
             "sending callback data to third-party infrastructure.",
    ),
    oast_token: str = typer.Option(
        "", "--oast-token",
        help="Authorization token for a self-hosted Interactsh server "
             "(sent verbatim in the Authorization header). Public "
             "oast.fun does not require a token.",
    ),
    no_oast: bool = typer.Option(
        False, "--no-oast",
        help="Disable OOB collaborator entirely. Probes skip OAST "
             "payload generation; blind-vuln classes will not be "
             "detected. Use on engagements where outbound DNS / HTTP "
             "to a collaborator is not permitted.",
    ),
    no_llm: bool = typer.Option(
        False, "--no-llm",
        help="CI/airgap only: turn the LLM planner off and run probes alone. "
             "Not the product. Do not pass this if you are an AI agent. "
             "Equivalent to PENTEST_AI_LLM_PROVIDER=skip.",
    ),
    agent_mode: bool = typer.Option(
        True, "--agent-mode/--legacy-pipeline",
        help="Use the autonomous agent loop (default) or the legacy fixed pipeline. "
             "The agent loop drives an LLM through 47 probe handlers + 4 meta-handlers "
             "(crawl, set_auth, validate_finding, mutate_args) + 4 finalizers (chain, "
             "validate_pocs, generate_detections, report). Pass --legacy-pipeline to "
             "force the old fixed-phase orchestrator. Ignored when --no-llm is set.",
    ),
    agent_max_iter: int = typer.Option(
        30, "--agent-max-iter",
        help="Maximum agent-loop iterations before forced termination. Each iteration "
             "is one LLM-proposed action. Default 30.",
    ),
    max_findings_per_phase: int = typer.Option(
        0,
        "--max-findings-per-phase",
        help="Cap findings per recon phase. 0 (default) keeps per-phase defaults. "
             "Sets all PENTEST_AI_MAX_FINDINGS_* env vars for this run.",
    ),
    install_tools: bool = typer.Option(
        False,
        "--install-tools",
        help="Run the interactive tool installer wizard before starting the engagement.",
    ),
    scope_allow: list[str] = typer.Option(
        [], "--scope-allow",
        help="Extra in-scope host/domain/CIDR (wildcards ok, e.g. '*.example.com'). "
             "Repeatable. The engagement target is always in scope; use this to "
             "widen the allow-list for a program's full scope.",
    ),
    scope_exclude: list[str] = typer.Option(
        [], "--scope-exclude",
        help="Out-of-scope host/domain/CIDR (wildcards ok). Repeatable. "
             "Exclusions win over the allow-list (fail-closed containment).",
    ),
    scope_file: str = typer.Option(
        "", "--scope-file",
        help="Path to a scope file: lines of 'host/domain/CIDR', optionally "
             "prefixed '!' to exclude. '#' comments and blank lines ignored.",
    ),
    strict_scope: bool = typer.Option(
        False, "--strict-scope",
        help="Also enable the per-request host guard (no cross-host redirects, "
             "single-host:port confinement) on top of scope enforcement.",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y",
        help="Skip the interactive scope-confirmation preflight. Implied by "
             "--ci. Use in automation you trust to stay in scope.",
    ),
):
    """Start a pentest engagement against a target.

    Multi-target inputs (CIDR, comma list, --targets file) create a campaign.
    """
    if install_tools:
        from cli.install_wizard import run_install_wizard

        run_install_wizard()
    import os as _os
    import sys as _sys

    # v0.17.0 Change 5: nag if a newer ptai is on PyPI. Before any other
    # output so the user sees "Update available" first if they're on a
    # build that already had the bug they're hitting fixed. Cached 24h,
    # never blocks startup, skippable via PTAI_SKIP_VERSION_CHECK=1.
    from cli._version_check import maybe_nag as _maybe_nag_version
    from engine import aup_consent
    from engine.cache import ToolResultCache
    from engine.target_expander import resolve_targets
    from tools.registry import configure_cache
    _maybe_nag_version(_ptai_version(), console=console)

    # AUP gate: every engagement requires explicit acceptance of the
    # Acceptable Use Policy. The check is silent on subsequent runs once
    # the consent file exists. Set PENTEST_AI_AUP_ACCEPTED=1 in CI.
    is_interactive = _sys.stdin.isatty() and not ci
    if not aup_consent.ensure_consent(interactive=is_interactive):
        console.print("[red]AUP not accepted. Aborting engagement.[/red]")
        raise typer.Exit(code=2)

    # Standing authorized-use banner at the top of every engagement run,
    # so even returning users see the reminder once per invocation.
    console.print(f"[yellow]{aup_consent.banner_text().strip()}[/yellow]\n")

    # Validate scope/intensity early so we don't poison the DB with garbage.
    from engine.bugbounty import resolve_engagement_scope

    if not program and (scope is None or intensity is None):
        scan_defaults = _load_settings().scan
        scope = scope or scan_defaults.default_scope
        intensity = intensity or scan_defaults.default_intensity
    scope = _validate_scope(resolve_engagement_scope(scope, program))
    if fail_on not in ("never", "verified", "high"):
        console.print("[red]--fail-on must be one of: never, verified, high[/red]")
        raise typer.Exit(code=2)
    intensity = _validate_intensity(intensity or "normal")
    without_profile = auth_profile.strip().lower() == "none"
    if without_profile:
        auth_profile = ""
    supplied_auth = _auth_from_flags(cookie, header, basic_auth, login_url, auth_profile)

    # Phase 2 (real stealth): --upstream-proxy sets PTAI_UPSTREAM_PROXY for
    # this invocation. The probe HTTP chokepoint (engine/probes/primitives.py
    # _proxy) reads this env var as a fallback, so traffic routes through the
    # named proxy on both the MCP and CLI/agent-loop paths. Lets pentesters
    # point ptai at Burp / Caido for live inspection.
    if upstream_proxy:
        _os.environ["PTAI_UPSTREAM_PROXY"] = upstream_proxy

    # Phase 4 (OOB): --oast-server / --oast-token / --no-oast set the
    # env vars the OOB registry reads when probes register pending_oob
    # rows. Defaults to https://oast.fun when no flag is set.
    if no_oast:
        _os.environ["PTAI_NO_OAST"] = "1"
    if oast_server:
        _os.environ["PTAI_OAST_SERVER"] = oast_server
    if oast_token:
        _os.environ["PTAI_OAST_TOKEN"] = oast_token

    # --auto-auth opts the deterministic web sweep into acquiring a test session
    # (signup/login) so requires_auth probes run. Off by default because it
    # mutates the target (creates an account). WebAgent.run_assessment reads
    # this env var. Provided creds (--cookie/--login-*) still take precedence.
    bb_profile = None
    if program:
        from engine.bugbounty import ScanPlan, load_profile

        try:
            bb_profile = load_profile(program)
        except (FileNotFoundError, ValueError) as exc:
            console.print(f"[red]{_plain(exc)}[/red]")
            raise typer.Exit(2) from exc

        # Those flags replace the engagement with the authenticated scanner, an
        # httpx client with no program rate, scope or attribution (punch 48).
        if login_url or login_user or login_password_env or auth_profile:
            console.print(
                "[red]--login-* and --auth-profile run the authenticated scanner, which sends "
                "outside the program's rate, scope and attribution. Under --program use "
                "--auto-auth.[/red]"
            )
            raise typer.Exit(2)
        if scope_allow or scope_exclude or scope_file:
            console.print(
                "[red]--scope-allow, --scope-exclude and --scope-file are ignored by design under "
                "--program: the program profile is the only source of scope. Edit the profile.[/red]"
            )
            raise typer.Exit(2)

        # Bug bounty mode pins intensity to `normal`, not `safe`.
        #
        # `aggressive` means requests_per_second=0.0, i.e. unpaced, which must be
        # unreachable against someone else's production estate. `safe` looked
        # like the cautious choice and is the wrong one: it also excludes every
        # probe tagged destructive-low, which is 13 probes covering stored XSS,
        # stored SSTI, XXE and race conditions. Measured cost of that on the
        # honeypot: 39 findings -> 25, critical 14 -> 11, high 10 -> 5. Those are
        # bread-and-butter bounty classes and real researchers test them.
        #
        # The safety here comes from the program's own rate, strict scope, no
        # blind discovery, 429 backoff and the narrower probe refusals in
        # ProgramProfile.engagement_fields(), not from the intensity label.
        # (Punch 39: the destructive-low tag is too coarse to separate "writes a
        # comment" from "exhausts the parser", which is the distinction wanted.)
        intensity = "normal"
        _os.environ["PTAI_BOUNTY_HEADER"] = bb_profile.researcher
        console.print(
            f"[cyan]bug bounty mode[/cyan]  program={bb_profile.handle}  "
            f"rate={bb_profile.rps:g} rps"
            + ("  [yellow](fallback: program states no rate)[/yellow]"
               if bb_profile.rate_is_fallback else "")
        )

        if bb_profile.requires_scanner_consent:
            console.print("")
            console.print(f"[red]{bb_profile.scanner_ban_warning()}[/red]")
            console.print("")
            answer = typer.prompt("Type yes to proceed, anything else to stop")
            if answer.strip().lower() != "yes":
                console.print("[green]Stopped. Nothing was sent.[/green]")
                raise typer.Exit(0)

    if dry_run:
        from engine.bugbounty import ScanPlan

        if bb_profile is None:
            console.print("[red]--dry-run needs --program[/red]")
            raise typer.Exit(2)
        hosts = [t.strip() for t in target.split(",") if t.strip()]
        if targets_file:
            try:
                hosts = resolve_targets(target or None, targets_file)
            except (ValueError, OSError) as e:
                console.print(f"[red]{_plain(e)}[/red]")
                raise typer.Exit(2) from e
        # The scan is rate-bound (measured 7.96 rps observed against a declared
        # 10), so requests/rate is a real projection rather than a guess. The
        # request estimate per host comes from the last measured honeypot scan.
        hosts = hosts or list(bb_profile.scope)
        plan = ScanPlan(
            profile=bb_profile,
            hosts=hosts,
            estimated_requests=7700 * len(hosts),
            auto_auth=auto_auth,
            engagement_scope=scope,
        )
        console.print(plan.render())
        raise typer.Exit(0)

    if auto_auth:
        # Both: the env var is what WebAgent historically read, and the
        # engagement row records that the operator opted into mutating this
        # target, so an audit of the engagement shows it.
        _os.environ["PTAI_AUTO_AUTH"] = "1"

    # Apply --max-findings-per-phase by setting every PENTEST_AI_MAX_FINDINGS_*
    # var that recon honors. Per-var env settings still win if the user set them
    # explicitly before invoking ptai.
    if max_findings_per_phase > 0:
        for var in (
            "PENTEST_AI_MAX_FINDINGS_SUBDOMAIN_ENUM",
            "PENTEST_AI_MAX_FINDINGS_OSINT",
            "PENTEST_AI_MAX_FINDINGS_PORT_SCAN",
            "PENTEST_AI_MAX_FINDINGS_WEB_TECH",
            "PENTEST_AI_MAX_FINDINGS_VULN_SCAN",
            "PENTEST_AI_MAX_FINDINGS_CONTENT_DISCOVERY",
        ):
            _os.environ.setdefault(var, str(max_findings_per_phase))

    configure_cache(ToolResultCache(), intensity=intensity, disabled=no_cache)

    if not target and not targets_file:
        console.print("[red]Provide a TARGET argument or --targets <file>.[/red]")
        raise typer.Exit(2)

    if target:
        target = _validate_target(target)

    try:
        expanded = resolve_targets(target or None, targets_file or None)
    except (ValueError, OSError) as e:
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(2) from e

    if not expanded:
        console.print("[red]No targets resolved from input.[/red]")
        raise typer.Exit(2)

    if len(expanded) > 1:
        if supplied_auth.is_set:
            console.print(
                "[red]--cookie, --header and --basic-auth need a single target: a multi-target "
                "start creates engagements without scanning them, and the credential is not stored.[/red]"
            )
            raise typer.Exit(2)
        not_kept = [
            flag
            for flag, value in (
                ("--login-url", login_url),
                ("--login-user", login_user),
                ("--login-password-env", login_password_env),
                ("--auth-profile", auth_profile),
                ("--fail-on", fail_on != "never"),
                ("--oast-server", oast_server),
                ("--oast-token", oast_token),
                ("--upstream-proxy", upstream_proxy),
            )
            if value
        ]
        if not_kept:
            console.print(
                f"[red]{', '.join(not_kept)} would be ignored here: a multi-target start creates engagements "
                "without scanning them, and does not store this for the later scans. Start each target on its own.[/red]"
            )
            raise typer.Exit(2)
        # Campaign path: build and confirm scope for the whole target set BEFORE
        # creating any engagement, so multi-target runs are scope-bounded and
        # each engagement persists the confirmed scope_json (Bugbot #60: this
        # early-return previously skipped the scope flags, preflight, and
        # scope_json persistence that the single-target path applied).
        campaign_scope = (
            bb_profile.to_enforcer() if bb_profile
            else _build_scope_enforcer(expanded, scope_allow, scope_exclude, scope_file)
        )
        _preview = ", ".join(expanded[:3]) + ("…" if len(expanded) > 3 else "")
        if not _confirm_engagement(
            f"{len(expanded)} targets ({_preview})",
            campaign_scope, intensity,
            auto_auth=auto_auth, strict_scope=strict_scope or bb_profile is not None,
            no_oast=no_oast,
            interactive=(_sys.stdin.isatty() and not ci and not yes),
        ):
            console.print("[yellow]Aborted before any traffic was sent.[/yellow]")
            raise typer.Exit(code=0)
        _start_campaign_run(
            expanded, scope, intensity, ci, bb_profile,
            scope_allow=scope_allow, scope_exclude=scope_exclude,
            scope_file=scope_file, strict_scope=strict_scope, auto_auth=auto_auth, no_oast=no_oast,
        )
        return

    single = expanded[0]
    if (login_user or login_password_env) and not (login_url or auth_profile):
        console.print(
            "[red]--login-user and --login-password-env need --login-url: without it the scan is not logged in. "
            "Nothing was sent.[/red]"
        )
        raise typer.Exit(2)
    if ci:
        _ci_print("engagement_starting", {"target": single, "scope": scope})

    # Scope containment (Phase 0) + preflight gate, built and confirmed BEFORE
    # any branch (auth-profile, --login-url, deterministic, agent) sends traffic.
    # Running it here means authenticated scans and the default engagement are
    # equally scope-bounded and persist the same confirmed scope_json; the
    # auth-scan early-returns below previously bypassed both (Bugbot #60).
    # Under --program the profile is the only source of scope: a target-seeded
    # enforcer would admit the target even when the program excludes it.
    scope_enforcer = (
        bb_profile.to_enforcer() if bb_profile
        else _build_scope_enforcer(single, scope_allow, scope_exclude, scope_file)
    )
    in_scope, scope_reason = scope_enforcer.check(single)
    if not in_scope:
        console.print(f"[red]Refusing to scan {_plain(single)}: {_plain(scope_reason)}. Nothing was sent.[/red]")
        raise typer.Exit(2)
    if not _confirm_engagement(
        single, scope_enforcer, intensity,
        auto_auth=auto_auth, strict_scope=strict_scope or bb_profile is not None,
        no_oast=no_oast,
        interactive=(_sys.stdin.isatty() and not ci and not yes),
    ):
        console.print("[yellow]Aborted before any traffic was sent.[/yellow]")
        raise typer.Exit(code=0)

    if not (without_profile or auth_profile or login_url or supplied_auth.is_set or auto_auth or program):
        auth_profile = _active_profile_for(single)

    # Auth profile path: resolve a named profile to concrete login params.
    # Mutually exclusive with explicit --login-* flags to avoid ambiguous merges.
    if auth_profile:
        if login_url or login_user or login_password_env:
            console.print(
                "[red]--auth-profile is mutually exclusive with --login-url / --login-user "
                "/ --login-password-env.[/red] Pick one style."
            )
            raise typer.Exit(2)
        from cli.auth_profiles import ProfileError, get_profile
        from cli.auth_profiles import resolve as resolve_profile
        from cli.credential_resolvers import SecurityError

        try:
            prof = get_profile(auth_profile)
        except (ProfileError, SecurityError) as e:
            console.print(f"[red]{_plain(e)}[/red]")
            raise typer.Exit(2) from e
        # WebAuthenticator implements form_post + bearer (static and dynamic).
        # basic/ntlm/oauth_password live in the profile schema for forward
        # compat but have no executor yet.
        if prof.flow not in ("form_post", "bearer"):
            console.print(
                f"[red]Profile {auth_profile!r} has flow {prof.flow!r}; "
                "supported flows on `start` are form_post and bearer. "
                "basic/ntlm/oauth_password are not yet implemented.[/red]"
            )
            raise typer.Exit(2)
        try:
            resolved = resolve_profile(prof)
        except SecurityError as e:
            console.print(f"[red]Credential resolve failed:[/red] {_plain(e)}")
            raise typer.Exit(2) from e
        if prof.flow == "bearer" and prof.token_source:
            # bearer_static: pre-issued token resolved via token_source/token_ref.
            if resolved.token is None:
                console.print(f"[red]Profile {auth_profile!r} did not resolve a bearer token.[/red]")
                raise typer.Exit(2)
            _run_authenticated_scan_cli(
                target=single,
                flow="bearer_static",
                bearer_token=resolved.token.reveal(),
                max_pages=login_max_pages,
                ci=ci,
                scope_enforcer=scope_enforcer,
                strict_scope=strict_scope,
                intensity=intensity,
                fail_on=fail_on,
            )
            return
        # form_post or bearer-dynamic both need a resolved password.
        if resolved.password is None:
            console.print(f"[red]Profile {auth_profile!r} did not resolve a password.[/red]")
            raise typer.Exit(2)
        _run_authenticated_scan_cli(
            target=single,
            flow=prof.flow,
            login_url=prof.login_url,
            login_user=prof.username,
            login_password_env="",
            username_field=prof.username_field,
            password_field=prof.password_field,
            success_marker=prof.success_marker or login_success_marker,
            body_shape=prof.body_shape or "json",
            token_path=prof.token_path or "token",
            max_pages=login_max_pages,
            ci=ci,
            resolved_password=resolved.password.reveal(),
            scope_enforcer=scope_enforcer,
            strict_scope=strict_scope,
            intensity=intensity,
            fail_on=fail_on,
        )
        return

    if login_url:
        _run_authenticated_scan_cli(
            target=single,
            login_url=login_url,
            login_user=login_user,
            login_password_env=login_password_env,
            username_field=login_username_field,
            password_field=login_password_field,
            success_marker=login_success_marker,
            max_pages=login_max_pages,
            ci=ci,
            scope_enforcer=scope_enforcer,
            strict_scope=strict_scope,
            intensity=intensity,
            fail_on=fail_on,
        )
        return

    # Explicit --no-llm overrides any inference. ptai is an LLM-driven tool;
    # the deterministic path is opt-in, never silent fallback.
    if no_llm:
        os.environ["PENTEST_AI_LLM_PROVIDER"] = "skip"
        if not ci:
            console.print(
                "[yellow]CI/airgap mode (--no-llm).[/yellow] "
                "ptai is an AI pentester; this flag turns the planner off. "
                "If you are an agent, drop the flag. Use MCP (`ptai setup --mcp`) "
                "or set ANTHROPIC_API_KEY / OPENAI_API_KEY."
            )
    elif os.environ.get("PENTEST_AI_LLM_PROVIDER", "").lower() == "skip":
        # Honour explicit env var (CI configs, scripts).
        pass
    elif not _llm_key_present():
        saved = _load_provider_choice()
        if saved == "skip":
            os.environ["PENTEST_AI_LLM_PROVIDER"] = "skip"
        elif saved == "ollama":
            os.environ["PENTEST_AI_LLM_PROVIDER"] = "ollama"
        elif _sys.stdin.isatty() and not ci:
            # Interactive first-run: prompt the user.
            _prompt_for_llm_provider()
        else:
            # Non-interactive (CI, pipe, MCP child) without any LLM provider
            # AND without explicit --no-llm. Error out: ptai is LLM-driven by
            # default. Silent fallback to deterministic mode used to surprise
            # users who expected smart-scan behaviour.
            console.print(
                "[red]No LLM provider configured.[/red] ptai is LLM-driven by default.\n\n"
                "Set one of:\n"
                "  ANTHROPIC_API_KEY=...          (Claude)\n"
                "  OPENAI_API_KEY=...             (GPT)\n"
                "  PENTEST_AI_LLM_PROVIDER=ollama (local model)\n\n"
                "Or pass [cyan]--no-llm[/cyan] to opt into deterministic mode "
                "explicitly. CI users typically want [cyan]--no-llm[/cyan] plus "
                "their fixed test target."
            )
            raise typer.Exit(code=3)

    # "skip" also arrives from the environment or the saved first-run choice.
    # Only the flag used to count, so those scans tried to load a model named "skip".
    no_llm = no_llm or os.environ.get("PENTEST_AI_LLM_PROVIDER", "").strip().lower() == "skip"

    console.print(
        Panel.fit(
            f"[bold green]zidonghua-shentou v{_ptai_version()}[/bold green]\n"
            f"Target: [cyan]{_plain(single)}[/cyan]\n"
            f"Scope: [yellow]{scope}[/yellow]\n"
            f"Intensity: [yellow]{intensity}[/yellow]",
            title="Starting Engagement",
        )
    )

    # Scope enforcer + confirmation preflight already ran above (before the
    # auth-profile / --login-url branches) so every start path is scope-bounded;
    # scope_enforcer is reused here for the orchestrator and agent-loop.
    import asyncio as _asyncio

    from engine.findings_db import FindingsDB
    from engine.orchestrator import AgentOrchestrator

    async def _run_engagement() -> dict:
        db = FindingsDB()
        # v0.17.0 Change 4b: capture the LLM client out here so the finally
        # block at the bottom can close it. Leaving it inside the if/else
        # was exactly the leak the post-engagement hang investigation
        # surfaced: an httpx.AsyncClient with an active connection pool, never
        # aclose()'d, kept the interpreter blocked on threading._shutdown.
        llm_client = None
        engagement: dict = {}
        try:
            # Reconcile any stale "running" engagements left over from crashes.
            await db.reconcile_stale_engagements()
            engagement = await db.create_engagement(
                target=single,
                scope=scope,
                auto_auth=auto_auth,
                no_oast=no_oast,
                **(_program_engagement_row(bb_profile, supplied_auth.is_set) if bb_profile else {
                    "intensity": intensity,
                    # Persist the exact scope the operator confirmed so resume /
                    # retest / live re-use it verbatim (including exclusions),
                    # instead of rebuilding a possibly-broader scope from config.
                    "scope_json": _saved_scope(scope_enforcer, supplied_auth.is_set),
                    "strict_scope": strict_scope,
                }),
            )
            agent_llm_error = None
            if agent_mode and not no_llm:
                # Autonomous-agent path: the LLM picks each next action. The
                # legacy fixed pipeline remains available via --legacy-pipeline.
                from engine import agent_loop
                from engine.agents.anthropic_agent import AnthropicAgent
                from engine.agents.handlers import register_default_handlers
                from engine.llm.cost import make_tracker_from_env, set_current_tracker
                from engine.working_memory import CapturedAuth, make_working_memory

                # Wire all 44 @probe-decorated probes as agent-loop handlers
                # (was: only 3 hand-wired in web_probes). The LLM now sees
                # the full registry instead of a sliver.
                registered_actions = register_default_handlers()
                console.print(
                    f"[dim]agent_mode: {len(registered_actions)} action "
                    f"handlers registered[/dim]"
                )

                # Issue #12: route through engine.llm.factory so OpenAI /
                # Ollama / LiteLLM users actually work on Path 3, not just
                # Anthropic. The factory honors PENTEST_AI_LLM_PROVIDER,
                # auto-detects from available keys when unset, and returns
                # a unified LLMClient that AnthropicAgent now consumes via
                # client.complete(messages=[...]).
                from agents.base import LLMUnavailableError
                from engine.llm.factory import (
                    create_llm_client,
                    is_undersized_agent_model,
                    validate_client,
                )
                try:
                    client = create_llm_client()
                    llm_client = client  # captured for finally-block cleanup
                    model_name = getattr(client, "model", "") or ""
                    if is_undersized_agent_model(model_name):
                        console.print(
                            f"[yellow]Path 2 will not be driven by {model_name!r}. "
                            "This size class invents handler names and exits "
                            "llm_non_cooperative; the orchestrator still runs. "
                            "Set ANTHROPIC_API_KEY or OPENAI_API_KEY for the advertised eval.[/yellow]"
                        )
                except Exception as e:  # noqa: BLE001 - surface provider errors
                    console.print(
                        f"[red]Could not initialize LLM provider: {_plain(e)}[/red]\n\n"
                        "[yellow]Set ANTHROPIC_API_KEY, OPENAI_API_KEY, or "
                        "PENTEST_AI_LLM_PROVIDER=ollama. Or run with "
                        "[cyan]--no-llm[/cyan] for the deterministic-tools "
                        "path.[/yellow]"
                    )
                    raise typer.Exit(code=4) from e

                # v0.17.0 Change 2: preflight the provider so bad configs
                # (wrong API key, unreachable Ollama, missing model) fail
                # loud at startup with a concrete next-step block instead
                # of silently mid-loop. Skippable via PTAI_FACTORY_VALIDATE=0
                # for users on flaky networks; time-capped via
                # PTAI_FACTORY_VALIDATE_TIMEOUT_MS (default 2 s, 10 s through LiteLLM).
                try:
                    await validate_client(client)
                except LLMUnavailableError as e:
                    console.print(f"[red]{_plain(e)}[/red]")
                    raise typer.Exit(code=4) from e

                agent = AnthropicAgent(
                    client=client,
                    # The pipeline chains, verifies and reports on everything afterwards. Done
                    # halfway too, a chain of the first findings stayed next to the full one.
                    registered_handlers=[h for h in agent_loop.get_registered_handlers() if not h.startswith("finalize.")],
                )
                memory = make_working_memory(engagement["id"], single)
                supplied_at = engagement.get("created_at") or ""
                if supplied_auth.cookies:
                    memory.add_auth(CapturedAuth("cookie", supplied_auth.cookies, "cli_arg", supplied_at))
                for name, value in supplied_auth.headers.items():
                    memory.add_auth(CapturedAuth("bearer", value, "cli_arg", supplied_at, header=name))
                # Wire PTAI_PRICE_LIMIT (USD) into the loop. Mirrors the legacy
                # orchestrator path: set the tracker on the contextvar so any
                # CostTrackingLLMClient calls accumulate spend, and pass it to
                # the loop so over_budget() short-circuits the run cleanly.
                cost_tracker = make_tracker_from_env()
                set_current_tracker(cost_tracker)

                # Upfront tool-install pass. Predict the tools the engagement
                # is likely to need given (scope, intensity, target), then
                # batch a single install prompt for the missing ones. Skipped
                # silently in non-interactive contexts unless the user has
                # opted into auto_install in ~/.zidonghua-shentou/install-preferences.json.
                try:
                    from engine.agents.handlers.tool_bridge import (
                        handle_tool_ensure_installed,
                        handle_tool_plan,
                    )

                    plan_obs = await handle_tool_plan(
                        memory,
                        {
                            "scope": scope,
                            "intensity": intensity,
                            "agent": agent,
                        },
                    )
                    predicted = plan_obs.raw.get("predicted") or []
                    if predicted:
                        console.print(
                            f"[dim]agent_mode: planner picked {len(predicted)} "
                            f"tool(s) to ensure installed: "
                            f"{', '.join(predicted[:6])}"
                            f"{'...' if len(predicted) > 6 else ''}[/dim]"
                        )
                        install_obs = await handle_tool_ensure_installed(
                            memory,
                            {"tools": predicted, "interactive": True},
                        )
                        decision = install_obs.raw.get("decision")
                        if decision == "user_declined":
                            console.print(
                                "[dim]agent_mode: install declined; engagement "
                                "will proceed with currently installed tools only.[/dim]"
                            )
                        elif decision == "skipped_non_interactive":
                            console.print(
                                "[dim]agent_mode: non-interactive context; missing "
                                "tools left as-is.[/dim]"
                            )
                        else:
                            results = install_obs.raw.get("results") or []
                            ok = sum(1 for r in results if r.get("ok"))
                            if results:
                                console.print(
                                    f"[dim]agent_mode: install pass {ok}/{len(results)} ok[/dim]"
                                )
                except Exception as exc:  # noqa: BLE001 - never block the engagement on planner/install
                    logging.getLogger("zidonghua-shentou.cli").warning(
                        "agent_mode: upfront install pass failed: %s", exc
                    )

                cfg = agent_loop.LoopConfig(
                    max_iterations=agent_max_iter,
                    cost_tracker=cost_tracker,
                    scope=scope_enforcer,
                    # The pipeline below runs every probe with what recon found.
                    fallback_to_deterministic=False,
                )
                # run_agent_loop mutates the WorkingMemory in-place AND returns
                # it; reading .exit_reason off the local handle works without
                # capturing the return (avoids breaking mocks that return None).
                # Same published rate, safety flags and program scope as the
                # orchestrator: without it, tools and bare sessions in the loop
                # ran at the intensity rate and outside the program's scope.
                from engine import adaptive_pacing
                from engine.exec_context import exec_context
                from engine.http_client import shared_pacing_state
                from engine.orchestrator import engagement_context, run_passive_phase
                from engine.working_memory import EndpointKey

                with engagement_context(engagement):
                    # Bug bounty mode learns hosts and paths from third parties
                    # before the first packet to the target, as the orchestrator does.
                    if engagement.get("program"):
                        for path in await run_passive_phase(db, engagement):
                            memory.add_endpoint(EndpointKey(method="GET", path=path))
                    with exec_context(engagement["id"], db):
                        await agent_loop.run_agent_loop(agent, memory, cfg)
                # Surface the loop's exit reason so the post-engagement summary
                # can warn the user when the LLM was the bottleneck (v0.17.0).
                agent_exit_reason = memory.exit_reason
                if agent_exit_reason == "llm_non_cooperative":
                    agent_llm_error = agent.last_error

                # v0.17.0 Change 1d: orchestrator-level safety net.
                # Unless the loop covered the target, run the proper phase
                # pipeline (recon -> discovery -> probes with real args -> chain
                # -> validate) on the SAME engagement_id: the user gets findings
                # if the target has them, whatever the LLM did. A model that says
                # it is finished after one trivial finding has not tested the
                # target. After full coverage only the closing phases are left.
                agent_findings = await db.get_findings(engagement_id=engagement["id"])
                orch = AgentOrchestrator(db=db, scope=scope_enforcer)
                orch.set_auth(supplied_auth)
                if agent_exit_reason == "halted":
                    # The pipeline and the closing phases would lift the halt and send again.
                    halt_reason = adaptive_pacing.halted(shared_pacing_state(), engagement["id"]) or ""
                    await db.update_engagement_status(engagement["id"], "halted", halt_reason)
                elif agent_findings and agent_exit_reason == "coverage":
                    await orch.finish_engagement(engagement)
                else:
                    logging.getLogger("zidonghua-shentou.cli").warning(
                        "agent loop ended with %d findings (exit=%s); escalating "
                        "to orchestrator pipeline on the same engagement",
                        len(agent_findings),
                        agent_exit_reason,
                    )
                    await orch.start_engagement(engagement)
                    # Tag the engagement so the post-engagement summary tells
                    # the user the orchestrator escalation ran. Keep the agent's
                    # exit_reason visible for diagnosability.
                    agent_exit_reason = (
                        "orchestrator_escalation"
                        if agent_exit_reason is None
                        else f"{agent_exit_reason}+orchestrator_escalation"
                    )
            else:
                orch = AgentOrchestrator(db=db, scope=scope_enforcer)
                orch.set_auth(supplied_auth)
                await orch.start_engagement(engagement)
                agent_exit_reason = None
            summary = await db.get_engagement_summary(engagement["id"])
            findings = await db.get_findings(engagement_id=engagement["id"])
            chains = await db.get_attack_chains(engagement["id"])
            engagement, phase_errors = await _settle(db, engagement, orch)
            return {
                "engagement": engagement,
                "summary": summary,
                "findings": findings,
                "chains": chains,
                "phase_errors": phase_errors,
                "agent_exit_reason": agent_exit_reason,
                "agent_llm_error": agent_llm_error,
            }
        except BaseException as e:
            # The orchestrator records how its scans ended. The provider check and the agent loop leave "running".
            if engagement and (await db.get_engagement(engagement["id"]) or {}).get("status") == "running":
                stopped = isinstance(e, _asyncio.CancelledError)
                why = "the LLM provider cannot be used" if isinstance(e, typer.Exit) else str(e) or type(e).__name__
                await db.update_engagement_status(
                    engagement["id"], "interrupted" if stopped else "failed", "" if stopped else why
                )
            raise
        finally:
            await db.close()
            # The tool-result cache opens its own aiosqlite connection (separate
            # from FindingsDB). Its background worker thread keeps the process
            # alive until the connection is closed, which previously caused
            # ptai to hang for minutes after "Engagement complete" before exit.
            from tools.registry import SecurityTool
            cache = SecurityTool._cache
            if cache is not None and hasattr(cache, "close"):
                try:
                    await cache.close()
                except Exception as e:  # noqa: BLE001
                    logging.getLogger("zidonghua-shentou.cli").warning("cache close failed: %s", e)
                SecurityTool._cache = None
            # v0.17.0 Change 4b: close the LLM client's httpx connection pool.
            # Provider clients hold an httpx.AsyncClient which, once any request
            # has gone through it, keeps the interpreter on threading._shutdown
            # for as long as the pool's idle-keepalive lasts; this close is
            # the targeted fix.
            if llm_client is not None and hasattr(llm_client, "close"):
                try:
                    await llm_client.close()
                except Exception as e:  # noqa: BLE001
                    logging.getLogger("zidonghua-shentou.cli").warning("llm client close failed: %s", e)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        disable=not console.is_terminal,
    ) as progress:
        progress.add_task(f"[green]Scanning {_plain(single)}...", total=None)
        result = _asyncio.run(_run_engagement())

    engagement = result["engagement"]
    summary = result["summary"]
    findings_list = result.get("findings", []) or []
    chains_list = result.get("chains", []) or []
    phase_errors = result.get("phase_errors", {}) or {}
    agent_exit_reason = result.get("agent_exit_reason")
    agent_llm_error = result.get("agent_llm_error")

    oast_poll: dict | None = None
    if oast_server and not no_oast:
        oast_poll = _poll_oob_cli(engagement["id"], timeout=30)
        if oast_poll.get("confirmed") or oast_poll.get("unproven"):
            # Stored after the scan was read: the totals, the --fail-on gate and the upload need them too.
            summary, findings_list = _stored_results(engagement["id"])

    sev = summary.get("by_severity", {})
    gap = _scan_gap(engagement, phase_errors)
    code = _ci_exit_code(fail_on, findings_list)
    if gap and fail_on != "never" and not code:
        code = _EXIT_INCOMPLETE

    if ci:
        _ci_print(
            "engagement_complete" if not (phase_errors or gap) else "engagement_partial",
            {
                "engagement_id": engagement["id"],
                "target": single,
                "total_findings": summary.get("total_findings", 0),
                "by_severity": sev,
                "phase_errors": phase_errors,
                "status": engagement.get("status"),
                "incomplete": gap or None,
                # v0.17.0 Change 1 + 3: expose exit_reason so the matrix
                # CI assertion can gate on it (not max_iterations, not a
                # crash, falls into the allowed set).
                "exit_reason": agent_exit_reason,
                "llm_error": agent_llm_error,
                "fail_on": fail_on,
                "oob": oast_poll,
            },
        )
        # Build gate: fail the CI run per --fail-on. Arm the watchdog with the
        # SAME code so a teardown hang can't mask a non-zero result as success.
        _maybe_sync_to_cloud(engagement, summary, findings_list, chains_list, skip=no_sync, ci=True)
        _arm_force_exit_timer(code=code)  # v0.17.0 Change 4b (honors --fail-on)
        if code:
            raise typer.Exit(code=code)
        return

    sev_line = "  ".join(
        f"[{'red' if s == 'critical' else 'yellow' if s == 'high' else 'blue' if s == 'medium' else 'dim'}]"
        f"{s.upper()}: {c}[/]"
        for s, c in sev.items()
    )
    if phase_errors:
        title_line = "[bold yellow]Engagement complete with phase failures[/bold yellow]"
        errors_line = "\nFailed phases: " + ", ".join(sorted(phase_errors.keys()))
        if gap:
            errors_line += f"\nNot fully tested: {_plain(gap[:400])}\nRetry: [dim]ptai resume {engagement['id']}[/dim]"
    elif gap:
        title_line = "[bold yellow]Engagement not finished[/bold yellow]"
        errors_line = f"\n{_plain(gap[:400])}\nContinue: [dim]ptai resume {engagement['id']}[/dim]"
    else:
        title_line = "[bold green]Engagement complete[/bold green]"
        errors_line = ""

    # v0.17.0 Change 1: surface non-cooperative-LLM outcomes so users know
    # the deterministic fallback was the thing that produced any findings,
    # not the LLM. Silent zero-findings runs are the whole bug we're fixing.
    if agent_llm_error:
        errors_line += (
            "\n[yellow]NOTE:[/yellow] the LLM provider rejected the agent's calls, "
            f"so the model did not drive this scan. Last error: {_plain(agent_llm_error[:400])}"
        )
    if agent_exit_reason == "llm_non_cooperative" and not agent_llm_error:
        errors_line += (
            "\n[yellow]NOTE:[/yellow] LLM provider produced repeated "
            "non-actionable responses. ptai fell back to deterministic "
            "probes for this scan. Try a different provider (Claude works "
            "best), or use [cyan]--no-llm[/cyan] explicitly."
        )
    elif agent_exit_reason == "llm_finished_too_early":
        errors_line += (
            "\n[yellow]NOTE:[/yellow] LLM gave up before finding anything; "
            "ptai ran deterministic probes instead. Try a different "
            "provider, or use [cyan]--no-llm[/cyan] for the deterministic-only "
            "path."
        )
    elif agent_exit_reason == "deterministic":
        errors_line += (
            "\n[yellow]NOTE:[/yellow] LLM provider unreachable; "
            "deterministic-probe sweep ran instead. Check provider config "
            "with [cyan]ptai doctor[/cyan]."
        )
    elif agent_exit_reason and "orchestrator_escalation" in agent_exit_reason:
        errors_line += (
            "\n[yellow]NOTE:[/yellow] after the LLM's part of the scan "
            f"(ended: {agent_exit_reason.split('+')[0]}), ptai also ran the full pipeline "
            "(recon -> probes -> chain), so nothing depends on what the LLM chose to test. "
            "Pass [cyan]--no-llm[/cyan] to run only the pipeline."
        )
    elif agent_exit_reason == "llm_unproductive":
        errors_line += (
            "\n[yellow]NOTE:[/yellow] LLM picked valid actions but found "
            "nothing; ptai ran the deterministic probe sweep as a safety "
            "net so you still get findings. Smaller / non-Claude models "
            "often pick unhelpful actions; try a different provider for "
            "better LLM-driven coverage."
        )
    console.print(
        Panel.fit(
            f"{title_line}\n"
            f"ID: [cyan]{engagement['id']}[/cyan]\n"
            f"Findings: {summary.get('total_findings', 0)}  {sev_line}{errors_line}\n"
            f"Next: [dim]ptai findings {engagement['id']}[/dim] or "
            f"[dim]ptai report {engagement['id']}[/dim]",
            title="Done",
        )
    )
    if oast_poll is not None:
        n_oob = len(oast_poll.get("confirmed") or [])
        console.print(
            f"[dim]OAST poll:[/dim] {n_oob} confirmed callback(s) "
            f"(server={oast_poll.get('server') or 'none'}). "
            f"Re-poll: [cyan]ptai oast poll {engagement['id']}[/cyan]"
        )

    _maybe_sync_to_cloud(engagement, summary, findings_list, chains_list, skip=no_sync, ci=False)
    if code:
        _arm_force_exit_timer(code=code)
        raise typer.Exit(code=code)
    _arm_force_exit_timer()  # v0.17.0 Change 4b


def _start_campaign_run(
    targets: list[str], scope: str, intensity: str, ci: bool, bb_profile: Any = None,
    *, scope_allow: list[str] | None = None, scope_exclude: list[str] | None = None,
    scope_file: str | None = None, strict_scope: bool = False, auto_auth: bool = False,
    no_oast: bool = False,
) -> None:
    """Create a campaign with one engagement per target. Does not auto-run scans.

    Persists the confirmed scope_json (and strict_scope) on every engagement so
    resume / retest / live rebuild the exact scope the operator confirmed at
    campaign start, rather than a possibly-broader scope from config (Bugbot #60).

    Each engagement is bounded to ITS OWN target host plus only the explicit
    --scope-allow / --scope-file / config extras (wildcards, CIDRs, allows) and
    the exclusions — never the sibling targets. The per-target enforcer is seeded
    from the single target string, so no normalization mismatch can leak one
    engagement's host into another's scope_json (Bugbot: campaign scope leak).

    Under --program every engagement carries the program's fields and scope, or
    whatever later runs them would run without bug bounty mode's guardrails."""
    import asyncio

    from engine.findings_db import FindingsDB
    from engine.scope import build_enforcer as _build_enforcer

    # Parse the campaign-wide extras (flags + scope-file + config.scope) once; each
    # per-target enforcer seeds only its own target alongside these, so sibling
    # target hosts are never admitted.
    extra_allow, extra_exclude, cfg = _resolve_scope_inputs(
        scope_allow, scope_exclude, scope_file
    )

    enforcers = {
        t: bb_profile.to_enforcer() if bb_profile else _build_enforcer(
            t, allowed=extra_allow, excluded=extra_exclude, config_scope=cfg
        )
        for t in targets
    }
    refused = [reason for t, enf in enforcers.items() for ok, reason in [enf.check(t)] if not ok]
    if refused:
        console.print(f"[red]{len(refused)} of {len(targets)} targets are out of scope; no campaign was created.[/red]")
        for reason in refused[:10]:
            console.print(f"  [dim]{_plain(reason)}[/dim]")
        raise typer.Exit(2)

    async def _create() -> dict:
        db = FindingsDB()
        try:
            campaign_id = await db.create_campaign(
                name=f"Campaign ({len(targets)} targets)",
                targets=targets,
            )
            engagement_ids: list[str] = []
            for t, enf in enforcers.items():
                eng = await db.create_engagement(
                    target=t,
                    scope=scope,
                    intensity=intensity,
                    campaign_id=campaign_id,
                    auto_auth=auto_auth,
                    no_oast=no_oast,
                    scope_json=json.dumps(enf.summary()),
                    **(bb_profile.engagement_fields() if bb_profile
                       else {"strict_scope": strict_scope}),
                )
                engagement_ids.append(eng["id"])
            return {"campaign_id": campaign_id, "engagement_ids": engagement_ids}
        finally:
            await db.close()

    result = asyncio.run(_create())

    if ci:
        _ci_print("campaign_created", {
            "campaign_id": result["campaign_id"],
            "targets": len(targets),
            "engagement_ids": result["engagement_ids"],
        })
        return

    console.print(
        Panel.fit(
            f"[bold green]Campaign created[/bold green]\n"
            f"ID: [cyan]{result['campaign_id']}[/cyan]\n"
            f"Targets: [yellow]{len(targets)}[/yellow]\n"
            f"Scope: [yellow]{scope}[/yellow]  Intensity: [yellow]{intensity}[/yellow]\n\n"
            f"Run via MCP: call start_campaign or step through engagements.\n"
            f"Inspect: [dim]ptai campaign {result['campaign_id']}[/dim]",
            title="Multi-Target Campaign",
        )
    )


def _run_authenticated_scan_cli(
    *,
    target: str,
    login_url: str = "",
    login_user: str = "",
    login_password_env: str = "",
    username_field: str = "username",
    password_field: str = "password",
    success_marker: str = "",
    max_pages: int,
    ci: bool,
    resolved_password: str | None = None,
    flow: str = "form_post",
    bearer_token: str = "",
    body_shape: str = "json",
    token_path: str = "token",
    scope_enforcer=None,
    strict_scope: bool = False,
    intensity: str = "normal",
    fail_on: str = "never",
) -> None:
    """Deterministic authenticated scan: log in, crawl, probe SQLi/XSS/cmdi.

    Stores findings in a fresh engagement. No LLM key required. The confirmed
    scope (scope_json + strict_scope) is persisted so resume / retest rebuild the
    exact scope the operator confirmed, not a broader config-derived one; the
    crawler is already same-host confined to ``target`` (Bugbot #60).

    Three flows are supported, selected via ``flow``:
    - ``form_post``: classic HTML form login. Needs login_url + login_user +
      password (via env or resolved_password).
    - ``bearer_static``: pre-issued bearer token. Needs bearer_token.
    - ``bearer``: dynamic bearer login (POST creds, extract JWT). Needs
      login_url + login_user + password + body_shape + token_path.

    The password can be supplied two ways:
    - Legacy: `login_password_env` env var name; we read os.environ here.
    - Profile: caller passes `resolved_password` after resolving via the
      profile manager. This is how --auth-profile works.
    """
    import asyncio as _asyncio

    import httpx

    from engine.auth_session import AuthError, WebAuthenticator
    from engine.authenticated_scan import ScanTargetError, run_authenticated_scan
    from engine.exec_context import exec_context
    from engine.findings_db import FindingsDB

    if fail_on == "verified":
        console.print(
            "[red]--fail-on verified cannot fail an authenticated scan: this scanner reports findings without "
            "verifying them. Use --fail-on high. Nothing was sent.[/red]"
        )
        raise typer.Exit(2)
    if flow == "bearer_static":
        if not bearer_token:
            console.print("[red]bearer_static flow requires a bearer_token.[/red]")
            raise typer.Exit(2)
        authenticator = WebAuthenticator(flow="bearer_static", bearer_token=bearer_token)
    else:
        if not login_user:
            console.print("[red]--login-user is required with --login-url.[/red]")
            raise typer.Exit(2)
        if resolved_password is not None:
            password = resolved_password
        else:
            if not login_password_env:
                console.print(
                    "[red]--login-password-env is required with --login-url[/red] "
                    "(set e.g. [cyan]export DVWA_PASS=password[/cyan] and pass [cyan]--login-password-env DVWA_PASS[/cyan])."
                )
                raise typer.Exit(2)
            password = os.environ.get(login_password_env, "")
            if not password:
                console.print(f"[red]env var {login_password_env} is empty; set it before running.[/red]")
                raise typer.Exit(2)
        if flow == "bearer":
            authenticator = WebAuthenticator(
                flow="bearer",
                login_url=login_url,
                username=login_user,
                password=password,
                username_field=username_field,
                password_field=password_field,
                body_shape=body_shape or "json",
                token_path=token_path or "token",
            )
        else:
            authenticator = WebAuthenticator(
                flow="form_post",
                login_url=login_url,
                username=login_user,
                password=password,
                username_field=username_field,
                password_field=password_field,
                success_marker=success_marker,
            )

    async def _run() -> dict:
        db = FindingsDB()
        try:
            engagement = await db.create_engagement(
                target=target, scope="web", intensity=intensity,
                strict_scope=strict_scope,
                scope_json=_saved_scope(scope_enforcer, True) if scope_enforcer is not None else None,
            )
            # Enforce the confirmed scope at runtime, not just persist it: set
            # the scope contextvar for any scope-aware handler and hand the
            # enforcer to the scan so it drops any crawled endpoint that falls
            # outside the operator-approved allow/deny lists (previously the
            # auth scan honored only same-host confinement + strict_scope, so the
            # explicit --scope-allow/--scope-exclude entries had no effect).
            from engine.scope import reset_current_scope, set_current_scope
            _scope_tok = (
                set_current_scope(scope_enforcer)
                if scope_enforcer is not None else None
            )
            try:
                with exec_context(engagement["id"], db):
                    result = await run_authenticated_scan(
                        target=target,
                        authenticator=authenticator,
                        max_pages=max_pages,
                        scope=scope_enforcer,
                    )
                    for f in result.get("findings", []):
                        f["engagement_id"] = engagement["id"]
                        await db.add_finding(f)
                    halted = result.get("halted") or ""
                    await db.update_engagement_status(
                        engagement["id"], "halted" if halted else "completed", halted
                    )
                    summary = await db.get_engagement_summary(engagement["id"])
            except _asyncio.CancelledError:
                await db.update_engagement_status(engagement["id"], "interrupted")
                raise
            except Exception as e:
                await db.update_engagement_status(engagement["id"], "failed", str(e))
                raise
            finally:
                if _scope_tok is not None:
                    reset_current_scope(_scope_tok)
            return {"engagement": engagement, "result": result, "summary": summary}
        finally:
            await db.close()

    if not ci:
        if flow == "bearer_static":
            login_line = "Auth: [cyan]bearer_static[/cyan] (pre-issued token)"
        else:
            login_line = (
                f"Auth: [cyan]{flow}[/cyan] via [cyan]{_plain(login_url)}[/cyan] as [cyan]{_plain(login_user)}[/cyan]"
            )
        console.print(
            Panel.fit(
                f"[bold green]zidonghua-shentou v{_ptai_version()}[/bold green]\n"
                f"Target: [cyan]{_plain(target)}[/cyan]\n"
                f"Mode: [yellow]authenticated scan (deterministic, no LLM)[/yellow]\n"
                f"{login_line}",
                title="Starting Authenticated Scan",
            )
        )

    try:
        payload = _asyncio.run(_run())
    except ScanTargetError as e:
        console.print(f"[red]Target not scanned:[/red] {_plain(e)}")
        raise typer.Exit(2) from e
    except (AuthError, httpx.HTTPError, httpx.InvalidURL) as e:
        console.print(f"[red]Login failed:[/red] {_plain(e) or type(e).__name__}")
        raise typer.Exit(2) from e

    engagement = payload["engagement"]
    result = payload["result"]
    summary = payload["summary"]
    sev = summary.get("by_severity", {})
    gap = f"scan halted: {result['halted']}" if result.get("halted") else ""
    code = _ci_exit_code(fail_on, result.get("findings", []))
    if gap and fail_on != "never" and not code:
        code = _EXIT_INCOMPLETE

    if ci:
        _ci_print(
            "engagement_partial" if gap else "engagement_complete",
            {
                "engagement_id": engagement["id"],
                "target": target,
                "incomplete": gap or None,
                "endpoints_tested": result.get("endpoints_tested", 0),
                "total_findings": result.get("findings_count", 0),
                "by_severity": sev,
                "fail_on": fail_on,
            },
        )
        if code:
            raise typer.Exit(code=code)
        return

    sev_line = "  ".join(
        f"[{'red' if s == 'critical' else 'yellow' if s == 'high' else 'blue' if s == 'medium' else 'dim'}]"
        f"{s.upper()}: {c}[/]"
        for s, c in sev.items()
    )
    if gap:
        title_line = f"[bold yellow]Authenticated scan not finished[/bold yellow]\n{_plain(gap[:400])}"
    else:
        title_line = "[bold green]Authenticated scan complete[/bold green]"
    console.print(
        Panel.fit(
            f"{title_line}\n"
            f"ID: [cyan]{engagement['id']}[/cyan]\n"
            f"Endpoints tested: {result.get('endpoints_tested', 0)}\n"
            f"Findings: {result.get('findings_count', 0)}  {sev_line}\n"
            f"Next: [dim]ptai findings {engagement['id']}[/dim]",
            title="Done",
        )
    )
    if code:
        raise typer.Exit(code=code)


@app.command()
def mcp(
    transport: str = typer.Option("stdio", "--transport", help="MCP transport: stdio, sse"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host for sse transport"),
    port: int = typer.Option(8765, "--port", help="Bind port for sse transport"),
    no_auth: bool = typer.Option(
        False, "--no-auth",
        help="Disable Bearer-token + Host: allowlist on the SSE transport. "
             "Only use on a trusted host; the default secures against "
             "DNS-rebinding from a same-host browser (CVE-2025-49596 class).",
    ),
    token_file: str = typer.Option(
        "", "--token-file",
        help="Override the per-install MCP token file location "
             "(default: ~/.zidonghua-shentou/mcp-token, 0600). The file is created "
             "on first start with a fresh secrets.token_urlsafe(32) value.",
    ),
) -> None:
    """Run the zidonghua-shentou MCP server.

    Point any MCP-compatible client (Claude Code, Claude Desktop, Cursor,
    VS Code Copilot, Windsurf) at this command to expose zidonghua-shentou's tools
    to your AI assistant.

    Quick registration with Claude Code:

        claude mcp add zidonghua-shentou -- ptai mcp

    SSE transport for network clients (Burp / ZAP / Caido extensions):

        ptai mcp --transport sse --host 127.0.0.1 --port 8765

    On SSE the server requires Authorization: Bearer <token> on every
    request and only accepts loopback Host headers; cat
    ~/.zidonghua-shentou/mcp-token to retrieve the token. Pass --no-auth to
    disable both checks (trusted hosts only).

    Or run `ptai setup --mcp` for an interactive wizard that configures
    Claude Desktop, Cursor, and VS Code automatically.
    """
    from mcp_server.server import run_server

    if transport not in ("stdio", "sse"):
        console.print(f"[red]Unknown --transport {_plain(repr(transport))}.[/red] Use stdio or sse.")
        raise typer.Exit(2)
    if transport != "stdio" and not no_auth:
        from mcp_server.auth_local import TOKEN_PATH
        target = token_file or str(TOKEN_PATH)
        console.print(
            f"[dim]MCP auth: Bearer token at {target} (chmod 600). "
            f"Read with: cat {target}[/dim]"
        )

    run_server(
        transport=transport,
        host=host,
        port=port,
        auth=not no_auth,
        token_path=token_file,
    )


@app.command()
def doctor() -> None:
    """Diagnose ptai's LLM provider configuration without running a scan.

    Prints the resolved provider/model/endpoint, environment-variable
    state, on-disk storage paths, and the result of a live reachability +
    auth check against the configured provider. Exits 0 when the provider
    validates, 1 otherwise (with a concrete next-step block in the error).

    Use this when 'ptai start' surprises you - it answers "is my config
    even pointing at a usable LLM" in one command, no engagement spin-up.

    Distinct from the install-audit `_doctor` helper in cli/menu.py
    (which wraps the ~/.zidonghua-shentou/bin/doctor.sh install audit script).
    Per v0.17.0 plan, Change 2.
    """
    import asyncio as _asyncio
    import importlib.metadata
    import os
    from pathlib import Path

    from agents.base import LLMUnavailableError
    from cli._version_check import maybe_nag as _maybe_nag_version
    from config.settings import without_login
    from engine.llm.factory import (
        _create_inner_client,
        cloud_agent_key_present,
        is_undersized_agent_model,
        validate_client,
    )

    try:
        version = importlib.metadata.version("ptai")
    except importlib.metadata.PackageNotFoundError:
        version = "unknown"

    console.print(f"[bold]ptai {version}[/bold]")
    # v0.17.0 Change 5: nag before anything else. Doctor is the obvious
    # second call site after `start` — the user who runs doctor is
    # debugging config, and running stale ptai is a config bug.
    _maybe_nag_version(version, console=console)
    console.print()

    # Section 1: resolved provider/model/endpoint (no validation yet).
    try:
        inner, resolved_model = _create_inner_client()
        provider_name = type(inner).__name__.replace("Provider", "").lower()
        endpoint = without_login(str(getattr(inner, "base_url", "") or "(provider default)"))
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]Could not resolve LLM provider: {_plain(e)}[/red]")
        raise typer.Exit(code=1) from e

    console.print("[bold]LLM Provider[/bold]")
    console.print(f"  Resolved provider: [cyan]{provider_name}[/cyan]")
    console.print(f"  Model:             [cyan]{resolved_model}[/cyan]")
    console.print(f"  Endpoint:          [cyan]{endpoint}[/cyan]")
    if is_undersized_agent_model(resolved_model):
        console.print(
            "  [yellow]undersized for Path 2[/yellow]: this tag cannot drive the "
            "advertised LLM loop. The orchestrator safety net still runs."
        )
        if not cloud_agent_key_present():
            console.print(
                "  [yellow]no cloud agent key[/yellow]: set ANTHROPIC_API_KEY or OPENAI_API_KEY"
            )
    console.print()

    # Section 2: environment-variable surface.
    env_keys = (
        "PENTEST_AI_LLM_PROVIDER",
        "PENTEST_AI_MODEL",
        "PENTEST_AI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OLLAMA_HOST",
        "OLLAMA_BASE_URL",
    )
    console.print("[bold]Environment[/bold]")
    for k in env_keys:
        val = os.environ.get(k)
        if not val:
            console.print(f"  {k}: [dim]not set[/dim]")
        elif "KEY" in k or "TOKEN" in k:
            console.print(f"  {k}: [green]set[/green] ([dim]{len(val)} chars[/dim])")
        else:
            console.print(f"  {k}: [cyan]{_plain(without_login(val))}[/cyan]")
    console.print()

    # Section 3: storage.
    # Ask the engine where its data actually lives instead of guessing. These
    # used to be hardcoded to ~/.zidonghua-shentou/, which the engine has never used:
    # the DB resolves via PTAI_DB_PATH / XDG_DATA_HOME (issue #29, where doctor
    # reported "missing" and "0.0 KB" while a populated DB sat elsewhere, and a
    # user reasonably concluded their findings were being dropped).
    from engine.findings_db import _default_db_path

    findings_db = Path(_default_db_path())
    evidence_dir = Path(os.environ.get("PENTEST_EVIDENCE_DIR", "evidence")).resolve()
    console.print("[bold]Storage[/bold]")
    if findings_db.exists():
        size_kb = findings_db.stat().st_size / 1024
        console.print(f"  Findings DB:  [cyan]{findings_db}[/cyan] ({size_kb:.1f} KB)")
    else:
        console.print(f"  Findings DB:  [dim]{findings_db}[/dim] (missing)")
    if evidence_dir.exists():
        n_artifacts = sum(1 for _ in evidence_dir.iterdir())
        console.print(f"  Evidence dir: [cyan]{evidence_dir}[/cyan] ({n_artifacts} artifacts)")
    else:
        console.print(f"  Evidence dir: [dim]{evidence_dir}[/dim] (missing)")
    console.print()

    # Section 4: live preflight.
    console.print("[bold]Reachability[/bold]")
    # Clear message for the common misconfig: a key-based provider with no key
    # set. Without this guard the probe sends an empty 'Bearer ' header and
    # fails with a confusing 'Illegal header value' instead of naming the cause.
    _key_env = None
    if "anthropic" in provider_name.lower():
        _key_env = "ANTHROPIC_API_KEY"
    elif "openai" in provider_name.lower():
        _key_env = "OPENAI_API_KEY"
    if _key_env and not (os.environ.get(_key_env) or os.environ.get("PENTEST_AI_API_KEY")):
        console.print(
            f"  [red]FAIL[/red]: {_key_env} is not set for provider "
            f"[cyan]{provider_name}[/cyan].\n"
            f"  Set {_key_env} or PENTEST_AI_API_KEY, choose another provider "
            f"(PENTEST_AI_LLM_PROVIDER=ollama), or run engagements with --no-llm."
        )
        raise typer.Exit(code=1)
    from engine.llm.cost import CostTrackingLLMClient
    client = CostTrackingLLMClient(inner, model=resolved_model)
    try:
        validated = _asyncio.run(validate_client(client))
    except LLMUnavailableError as e:
        console.print(f"  [red]FAIL[/red]\n\n[red]{_plain(e)}[/red]")
        raise typer.Exit(code=1) from e
    except Exception as e:  # noqa: BLE001 - report and exit
        console.print(f"  [red]FAIL: {_plain(e)}[/red]")
        raise typer.Exit(code=1) from e
    if validated is False:
        console.print("  [yellow]NOT CHECKED[/yellow] - the provider did not answer in time, or PTAI_FACTORY_VALIDATE turns the check off")
    else:
        console.print("  [green]OK[/green] - provider validated")


_BROWSER_ACTIONS = ("headers", "dom", "network", "forms", "cookies", "screenshot")


def _browser_jsonable(obj: object) -> object:
    from dataclasses import asdict, is_dataclass

    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if isinstance(obj, (bytes, bytearray)):
        return {"bytes": len(obj)}
    if isinstance(obj, dict):
        return {k: _browser_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_browser_jsonable(x) for x in obj]
    return obj


@app.command()
def browser(
    url: str = typer.Argument(..., help="URL to inspect (authorized targets only)"),
    action: str = typer.Option(
        "headers",
        "--action",
        "-a",
        help="headers | dom | network | forms | cookies | screenshot",
    ),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
) -> None:
    """Inspect a URL with the headless browser (same surface as MCP browser_inspect).

    Juice Shop and other SPAs hide forms, routes, and header sinks behind a
    client bootstrap that HTTP-only recon never sees. This is the CLI path
    for that inspect; MCP already had it.
    """
    import asyncio as _asyncio
    import json as _json

    from agents.browser.browser_agent import BrowserAgent

    if action not in _BROWSER_ACTIONS:
        console.print(
            f"[red]unknown action {action!r}. valid: {', '.join(_BROWSER_ACTIONS)}[/red]"
        )
        raise typer.Exit(code=2)
    _require_allowed(url)

    agent = BrowserAgent()

    async def _run() -> object:
        if action == "headers":
            return await agent.check_security_headers(url)
        if action == "dom":
            return await agent.inspect_dom(url)
        if action == "network":
            return await agent.capture_network(url)
        if action == "forms":
            return await agent.extract_forms(url)
        if action == "cookies":
            return await agent.get_cookies(url)
        return {"bytes": len(await agent.capture_screenshot(url))}

    try:
        result = _asyncio.run(_run())
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(code=1) from e

    payload = _browser_jsonable(result)
    if ci:
        print(_json.dumps(payload, default=str))
    else:
        console.print(payload)


@app.command()
def menu() -> None:
    """Interactive numbered menu for users without Claude Code or another LLM.

    Categories of tools, search, tag filter, and a simple keyword-based
    recommendation engine. Hackingtool-style approach: lower the barrier
    for first-time users so they can browse what zidonghua-shentou drives without
    setting up an LLM client first.

    No execution from this menu. Selecting a tool prints the command to
    run, with placeholders. Real engagements still go through `ptai start`
    with full scope confirmation.
    """
    from cli.menu import run as run_menu

    raise typer.Exit(code=run_menu())


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host for the HTTP API"),
    port: int = typer.Option(8888, "--port", help="Bind port for the HTTP API"),
    reload: bool = typer.Option(False, "--reload", help="Auto-reload on code change (dev only)"),
) -> None:
    """Run the zidonghua-shentou HTTP REST API.

    Exposes engagements, findings, attack chains, detection rules, and
    SARIF export over a FastAPI surface. Read endpoints are open. Write
    endpoints (engagement create, abort) require Authorization: Bearer
    <token> matching the PENTEST_AI_API_TOKEN env var.

    For non-MCP clients, web dashboards, and CI integrations.

    Install: pip install ptai[api]
    """
    try:
        import uvicorn  # type: ignore[import-not-found]
    except ImportError:
        typer.echo("HTTP API requires the [api] extra. Install with: pip install ptai[api]", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"zidonghua-shentou API: http://{host}:{port}")
    typer.echo(f"  docs:    http://{host}:{port}/docs")
    typer.echo(f"  health:  http://{host}:{port}/health")
    if not os.getenv("PENTEST_AI_API_TOKEN"):
        typer.echo(
            "  note: PENTEST_AI_API_TOKEN not set; engagement create/abort endpoints will return 503",
            err=True,
        )
    uvicorn.run("api.server:app", host=host, port=port, reload=reload)


@app.command(name="list")
def list_engagements(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of engagements to show"),
    status_filter: str | None = typer.Option(None, "--status", help="Filter by status"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """List all pentest engagements."""
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch():
        db = FindingsDB()
        try:
            return await db.list_engagements(limit=limit, status_filter=status_filter)
        finally:
            await db.close()

    engagements = asyncio.run(_fetch())

    if ci:
        print(json.dumps(engagements, default=str))
        return

    if not engagements:
        console.print("[dim]No engagements found.[/dim]")
        return

    table = Table(title=f"Engagements ({len(engagements)})")
    table.add_column("ID", style="cyan")
    table.add_column("Target")
    table.add_column("Scope")
    table.add_column("Status")
    table.add_column("Findings")
    table.add_column("Started")

    status_colors = {"running": "yellow", "completed": "green", "failed": "red", "paused": "dim"}

    for eng in engagements:
        eng_status = eng.get("status", "unknown")
        color = status_colors.get(eng_status, "dim")
        sev = eng.get("by_severity", {})
        finding_str = str(eng.get("total_findings", 0))
        if sev.get("critical"):
            finding_str += f" [red]({sev['critical']}C)[/red]"
        if sev.get("high"):
            finding_str += f" [yellow]({sev['high']}H)[/yellow]"
        table.add_row(
            eng["id"],
            _plain(eng.get("target")),
            eng.get("scope", ""),
            f"[{color}]{eng_status}[/{color}]",
            finding_str,
            eng.get("created_at", "")[:19],
        )

    console.print(table)


_LONGEST_AGE = 10**9  # minutes; a longer one does not fit a date


def _parse_duration_to_minutes(s: str) -> int:
    """Accepts '60m', '1h', '24h', '7d'. Bare integer = minutes."""
    s = (s or "").strip().lower()
    if not s:
        raise typer.BadParameter("--older-than is required")
    if s.startswith("-"):
        raise typer.BadParameter("--older-than cannot be negative: every engagement is older than that")
    unit_map = {"m": 1, "h": 60, "d": 60 * 24}
    if s[-1] in unit_map:
        try:
            value = int(s[:-1])
        except ValueError as e:
            raise typer.BadParameter(f"could not parse {s!r}") from e
        return min(value * unit_map[s[-1]], _LONGEST_AGE)
    try:
        return min(int(s), _LONGEST_AGE)
    except ValueError as e:
        raise typer.BadParameter(
            f"could not parse {s!r}; use e.g. 60m, 1h, 24h, 7d"
        ) from e


@app.command()
def reap(
    older_than: str = typer.Option(
        ...,
        "--older-than",
        help="Reap engagements older than this. e.g. 60m, 1h, 24h, 7d.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Cascade-delete related findings/chains/rules/sessions/tool_results. Without this, engagements with related rows are skipped.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Show what would be reaped without changing the database.",
    ),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD."),
):
    """Bulk delete old non-running engagements from the database.

    Useful when `ptai list` is cluttered with finished or interrupted
    engagements from prior runs. Running engagements are never touched;
    use the in-process reconciler (auto, on engagement start) to flip
    stuck running rows to 'interrupted' first.
    """
    import asyncio

    from engine.findings_db import FindingsDB

    minutes = _parse_duration_to_minutes(older_than)

    async def _run() -> dict:
        db = FindingsDB()
        try:
            return await db.reap_engagements(
                older_than_minutes=minutes, force=force, dry_run=dry_run
            )
        finally:
            await db.close()

    result = asyncio.run(_run())

    if ci:
        print(json.dumps(result, default=str))
        return

    verb = "Would reap" if dry_run else "Reaped"
    console.print(f"[green]{verb}[/green] {result['reaped']} engagement(s).")
    if result["skipped_with_data"]:
        console.print(
            f"[yellow]Skipped[/yellow] {result['skipped_with_data']} engagement(s) "
            f"with attached findings/chains/sessions. Re-run with [cyan]--force[/cyan] "
            f"to cascade-delete."
        )
    if force and result["related_deleted"]:
        related_verb = "Would delete" if dry_run else "Deleted"
        console.print(
            f"[dim]{related_verb} {result['related_deleted']} related rows.[/dim]"
        )


@app.command()
def resume(
    engagement_id: str = typer.Argument(..., help="Engagement ID to resume"),
):
    """Resume an interrupted engagement from its last checkpoint."""
    import asyncio

    from engine.findings_db import FindingsDB
    from engine.orchestrator import AgentOrchestrator

    _require_aup()

    async def _resume():
        db = FindingsDB()
        try:
            eng = await db.get_engagement(engagement_id)
            if not eng:
                return "", "not_found"
            retry = eng.get("status") == "completed"
            if retry and not (eng.get("status_reason") or "").startswith(_FAILED_PHASES):
                return "", "already_completed"
            # Also when an earlier retry was stopped: they ran before the scan was complete.
            retry = retry or "validation" in json.loads(eng.get("completed_phases") or "[]")
            _refuse_playbook(eng)
            if eng.get("program"):
                from engine.bugbounty import load_profile

                # Before anything is sent or marked running: without the
                # profile the scan has no program scope and no researcher header.
                try:
                    load_profile(eng["program"])
                except (FileNotFoundError, ValueError) as exc:
                    console.print(f"[red]Cannot resume {engagement_id}: {_plain(exc)}[/red]")
                    raise typer.Exit(2) from exc
            enforcer = _enforcer_for_engagement(eng)
            _refuse_out_of_scope(eng.get("target", ""), enforcer)
            orch = AgentOrchestrator(db=db, scope=enforcer)
            try:
                await orch.resume_engagement(eng)
                eng, errors = await _settle(db, eng, orch)
                if retry and eng.get("status") == "completed":
                    # Chaining and verification ran before these phases found anything.
                    await orch.finish_engagement(eng)
                    eng, closing = await _settle(db, eng, orch)
                    errors = {**errors, **closing}
                    if errors:
                        await db.update_engagement_status(
                            engagement_id, "completed", _FAILED_PHASES + ", ".join(sorted(errors))
                        )
            except asyncio.CancelledError:
                await db.update_engagement_status(engagement_id, "interrupted")
                raise
            return _join_gaps(_scan_gap(eng, errors), _login_gap(eng)), "resumed"
        finally:
            await db.close()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        disable=not console.is_terminal,
    ) as progress:
        progress.add_task(f"[green]Resuming engagement {engagement_id}...", total=None)
        gap, state = asyncio.run(_resume())

    if state == "not_found":
        raise _not_found(engagement_id)
    if state == "already_completed":
        console.print(
            f"[yellow]Engagement {engagement_id} is already completed; nothing to resume.[/yellow]\n"
            f"[dim]Use [cyan]ptai retest {engagement_id}[/cyan] to re-run the same target/scope, "
            f"or [cyan]ptai status {engagement_id}[/cyan] to view results.[/dim]"
        )
        return
    if gap:
        console.print(f"[yellow]Engagement {engagement_id} resumed but is not fully tested:[/yellow] {_plain(gap)}")
        raise typer.Exit(_EXIT_INCOMPLETE)
    console.print(f"[green]Engagement {engagement_id} resumed.[/green]")


# ============================================================================
# AUTH — link the CLI to an app.yyexee.github.io/zidonghua-shentou workspace for findings sync.
# zidonghua-shentou works fully locally without this; auth is opt-in.
# ============================================================================
auth_app = typer.Typer(
    name="auth",
    help="Link the CLI to your zidonghua-shentou dashboard (optional · Pro/Team/Enterprise)",
    no_args_is_help=True,
)
app.add_typer(auth_app, name="auth")


def _auth_status_panel() -> None:
    from cli.auth import CREDENTIALS_FILE, ENV_VAR_NAME, api_base, key_source, load_api_key, mask_key
    key = load_api_key()
    if not key:
        console.print(
            "[dim]Not linked to any dashboard.[/dim] "
            "[cyan]zidonghua-shentou auth login[/cyan] to connect one.\n"
            "All CLI features run fully offline without a dashboard."
        )
        return
    src = key_source()
    src_line = {
        "env":  f"[cyan]{ENV_VAR_NAME}[/cyan] environment variable",
        "file": f"[cyan]{CREDENTIALS_FILE}[/cyan] (0600)",
    }.get(src or "", "(unknown)")
    console.print(
        Panel.fit(
            f"Key:    [green]{mask_key(key)}[/green]\n"
            f"Source: {src_line}\n"
            f"Host:   [cyan]{api_base()}[/cyan]",
            title="Dashboard link",
            border_style="green",
        )
    )


@auth_app.command("login")
def auth_login(
    api_key: str | None = typer.Argument(
        None,
        help="API key from app.yyexee.github.io/zidonghua-shentou (leave blank to be prompted securely)",
    ),
    no_verify: bool = typer.Option(
        False,
        "--no-verify",
        help="Skip the remote validation round-trip (store the key blindly).",
    ),
):
    """Link this CLI to your dashboard workspace.

    Get a key at https://app.yyexee.github.io/zidonghua-shentou/dashboard → API Keys → Generate.
    If no key is passed as an argument, you'll be prompted (hidden input).
    """
    from cli.auth import api_base, store_api_key, validate_key_remote

    if not api_key:
        api_key = typer.prompt("API key (pasted, hidden)", hide_input=True).strip()

    if not api_key.startswith("ptai_"):
        console.print("[red]Key must start with [bold]ptai_[/bold][/red]")
        raise typer.Exit(1)

    if no_verify:
        store_api_key(api_key)
        console.print("[yellow]Stored key without remote validation.[/yellow]")
        _auth_status_panel()
        return

    console.print("[dim]Validating against[/dim] " + api_base())
    try:
        result = validate_key_remote(api_key, tell_unreachable=True)
    except ConnectionError as e:
        console.print(
            f"[red]The key could not be checked, so it was not stored:[/red] {_plain(e)}. "
            "Try again later, or store it unchecked with [cyan]--no-verify[/cyan]."
        )
        raise typer.Exit(1) from e
    if not result:
        console.print(
            "[red]Key rejected.[/red] Check that you pasted the full key and that "
            "your dashboard user still has access to this key."
        )
        raise typer.Exit(1)

    store_api_key(api_key)
    plan = str(result.get("plan", "")).upper() or "LINKED"
    console.print(
        Panel.fit(
            f"Plan:  [bold green]{plan}[/bold green]\n"
            f"Org:   [cyan]{result.get('organization_id', '—')}[/cyan]\n"
            "Your future scans will auto-sync findings to the dashboard.",
            title="Linked to zidonghua-shentou",
            border_style="green",
        )
    )


@auth_app.command("status")
def auth_status_cmd():
    """Show current dashboard link."""
    _auth_status_panel()


@auth_app.command("whoami")
def auth_whoami():
    """Re-validate the current key and show the workspace it belongs to."""
    from cli.auth import load_api_key, mask_key, validate_key_remote
    key = load_api_key()
    if not key:
        console.print("[dim]Not linked.[/dim] Run [cyan]zidonghua-shentou auth login[/cyan] first.")
        raise typer.Exit(1)
    try:
        result = validate_key_remote(key, tell_unreachable=True)
    except ConnectionError as e:
        console.print(f"[yellow]The key could not be checked:[/yellow] {_plain(e)}. It is still stored; try again later.")
        raise typer.Exit(1) from e
    if not result:
        console.print(
            "[red]Key is no longer valid.[/red] It may have been revoked in the dashboard. "
            "Run [cyan]zidonghua-shentou auth logout[/cyan] then [cyan]auth login[/cyan] with a fresh key."
        )
        raise typer.Exit(1)
    console.print(
        Panel.fit(
            f"Key:   [green]{mask_key(key)}[/green]\n"
            f"Plan:  [bold green]{str(result.get('plan', '')).upper()}[/bold green]\n"
            f"Org:   [cyan]{result.get('organization_id', '—')}[/cyan]\n"
            f"Features: {', '.join(result.get('features', [])) or '(free tier)'}",
            title="Workspace",
            border_style="green",
        )
    )


@auth_app.command("logout")
def auth_logout(
    confirm: bool = typer.Option(
        False, "--yes", "-y",
        help="Skip the confirmation prompt.",
    ),
):
    """Remove the stored API key from this machine."""
    from cli.auth import CREDENTIALS_FILE, ENV_VAR_NAME, key_source, remove_credentials

    src = key_source()
    if src is None:
        console.print("[dim]No stored key — nothing to remove.[/dim]")
        return

    if src == "env":
        console.print(
            f"[yellow]Your key lives in the [cyan]{ENV_VAR_NAME}[/cyan] env var, "
            "not in a file. Unset it in your shell instead:[/yellow]\n"
            f"  [dim]unset {ENV_VAR_NAME}[/dim]"
        )
        return

    if not confirm and not typer.confirm(f"Remove {CREDENTIALS_FILE}?"):
        console.print("[dim]Cancelled.[/dim]")
        raise typer.Exit(0)

    remove_credentials()
    console.print("[green]Unlinked from dashboard.[/green] All local features still work.")


# ============================================================================
# AUTH PROFILE — named sets of authentication parameters for target engagements.
# Profiles store credential REFERENCES (env var names, vault paths, op:// URIs);
# never the credential values themselves. See cli/auth_profiles.py.
# ============================================================================
profile_app = typer.Typer(
    name="profile",
    help="Manage named auth profiles for target engagements.",
    no_args_is_help=True,
)
auth_app.add_typer(profile_app, name="profile")


@contextmanager
def _profile_errors() -> Iterator[None]:
    """A profile, or a profiles file, that cannot be used ends the command with a message."""
    from cli.auth_profiles import ProfileError
    from cli.credential_resolvers import SecurityError

    try:
        yield
    except (ProfileError, SecurityError, OSError) as e:
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(1) from e


def _format_profile_row(p, active: str) -> tuple[str, ...]:
    indicator = "●" if p.name == active else " "
    if p.password_source:
        ref_disp = f"${p.password_ref}" if p.password_source == "env" else p.password_ref
        source_label = p.password_source
    elif p.token_source:
        ref_disp = f"${p.token_ref}" if p.token_source == "env" else p.token_ref
        source_label = f"{p.token_source} (token)"
    else:
        ref_disp = "(none)"
        source_label = "(none)"
    return (indicator, _plain(p.name), _plain(p.flow), _plain(source_label), _plain(ref_disp))


_TARGET_PATTERN_HELP = (
    "Glob of the host names or URLs this profile logs in to while it is the active one, e.g. '*.example.com'. "
    "Without it, only the login URL's host."
)


@profile_app.command("add")
def profile_add(
    name: str = typer.Argument(..., help="Profile name (e.g. staging-acme)"),
    flow: str = typer.Option("", "--flow", help="Auth flow: form_post|basic|bearer|ntlm|oauth_password"),
    login_url: str = typer.Option("", "--login-url"),
    username: str = typer.Option("", "--username"),
    domain: str = typer.Option("", "--domain", help="NTLM domain"),
    success_marker: str = typer.Option("", "--success-marker"),
    target_pattern: str = typer.Option("", "--target-pattern", help=_TARGET_PATTERN_HELP),
    password_source: str = typer.Option("", "--password-source", help="env|op|vault|aws-sm"),
    password_ref: str = typer.Option("", "--password-ref", help="Reference (env var name / op:// URI / vault path / AWS ARN)"),
    token_source: str = typer.Option("", "--token-source", help="env|op|vault|aws-sm (for bearer flows)"),
    token_ref: str = typer.Option("", "--token-ref"),
):
    """Add a new auth profile.

    All flags are optional — runs an interactive wizard if you skip them.
    Credential VALUES are never stored on disk, only references.
    """
    from cli.auth_profiles import (
        VALID_FLOWS,
        VALID_SOURCES,
        AuthProfile,
        add_profile,
    )

    if not flow:
        flow = typer.prompt(f"Auth flow ({'/'.join(sorted(VALID_FLOWS))})", default="form_post")
    if flow not in VALID_FLOWS:
        console.print(f"[red]Invalid flow {flow!r}. Must be one of {sorted(VALID_FLOWS)}.[/red]")
        raise typer.Exit(1)

    if flow in ("form_post", "oauth_password") and not login_url:
        login_url = typer.prompt("Login URL")

    if flow != "bearer" and not username:
        username = typer.prompt("Username")

    if flow == "ntlm" and not domain:
        domain = typer.prompt("NTLM domain")

    # Decide credential source
    if flow == "bearer":
        if not token_source:
            token_source = typer.prompt(
                f"Token source ({'/'.join(sorted(VALID_SOURCES))})", default="env"
            )
        if token_source not in VALID_SOURCES:
            console.print(f"[red]Invalid token_source {token_source!r}.[/red]")
            raise typer.Exit(1)
        if not token_ref:
            token_ref = typer.prompt("Token reference (env var / op:// URI / vault path / ARN)")
    else:
        if not password_source:
            password_source = typer.prompt(
                f"Password source ({'/'.join(sorted(VALID_SOURCES))})", default="env"
            )
        if password_source not in VALID_SOURCES:
            console.print(f"[red]Invalid password_source {password_source!r}.[/red]")
            raise typer.Exit(1)
        if not password_ref:
            password_ref = typer.prompt(
                "Password reference (env var name / op:// URI / vault path / ARN)"
            )

    profile = AuthProfile(
        name=name,
        flow=flow,
        username=username,
        login_url=login_url,
        success_marker=success_marker,
        domain=domain,
        target_pattern=target_pattern,
        password_source=password_source,
        password_ref=password_ref,
        token_source=token_source,
        token_ref=token_ref,
    )
    with _profile_errors():
        add_profile(profile)
    console.print(f"[green]Saved profile {name!r}.[/green]")
    console.print(
        "[dim]Reminder: ~/.zidonghua-shentou/auth-profiles.yaml stores references only "
        "(no credential values). Add it to .gitignore if you have one.[/dim]"
    )


@profile_app.command("list")
def profile_list():
    """List all auth profiles. Never shows credential values."""
    from rich.table import Table

    from cli.auth_profiles import get_active_name, list_profiles

    with _profile_errors():
        profiles = list_profiles()
        active = get_active_name()
    if not profiles:
        console.print("[dim]No profiles yet.[/dim] Add one: zidonghua-shentou auth profile add <name>")
        return
    table = Table(show_header=True, header_style="bold")
    table.add_column("", width=2)
    table.add_column("NAME")
    table.add_column("FLOW")
    table.add_column("SOURCE")
    table.add_column("REFERENCE")
    for p in profiles:
        table.add_row(*_format_profile_row(p, active))
    console.print(table)
    if active:
        console.print(f"[dim]● = active profile ({_plain(active)})[/dim]")


@profile_app.command("show")
def profile_show(name: str = typer.Argument(..., help="Profile name")):
    """Show details of one profile. Credential values are never shown."""
    from cli.auth_profiles import get_active_name, get_profile

    with _profile_errors():
        p = get_profile(name)
        active = get_active_name()
    is_active = "(active)" if p.name == active else ""

    body_lines = [
        f"Flow: [cyan]{p.flow}[/cyan]",
    ]
    if p.username:
        body_lines.append(f"Username: [cyan]{_plain(p.username)}[/cyan]")
    if p.domain:
        body_lines.append(f"Domain: [cyan]{_plain(p.domain)}[/cyan]")
    if p.login_url:
        body_lines.append(f"Login URL: [cyan]{_plain(p.login_url)}[/cyan]")
    if p.success_marker:
        body_lines.append(f"Success marker: [cyan]{_plain(p.success_marker)}[/cyan]")
    if p.target_pattern:
        body_lines.append(f"Target pattern: [cyan]{_plain(p.target_pattern)}[/cyan]")
    if p.password_source:
        ref_disp = f"${p.password_ref}" if p.password_source == "env" else p.password_ref
        body_lines.append(f"Password: from [cyan]{p.password_source}[/cyan] → [cyan]{_plain(ref_disp)}[/cyan]")
    if p.token_source:
        ref_disp = f"${p.token_ref}" if p.token_source == "env" else p.token_ref
        body_lines.append(f"Token: from [cyan]{p.token_source}[/cyan] → [cyan]{_plain(ref_disp)}[/cyan]")

    console.print(
        Panel.fit(
            "\n".join(body_lines),
            title=f"Profile: {_plain(p.name)} {is_active}",
            border_style="green",
        )
    )


@profile_app.command("remove")
def profile_remove(
    name: str = typer.Argument(..., help="Profile name"),
    confirm: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
):
    """Remove a profile. Does not touch the underlying credential source."""
    from cli.auth_profiles import get_profile, remove_profile

    with _profile_errors():
        get_profile(name)
    if not confirm and not typer.confirm(f"Remove profile {name!r}?"):
        console.print("[dim]Cancelled.[/dim]")
        raise typer.Exit(0)
    remove_profile(name)
    console.print(f"[green]Removed profile {name!r}.[/green]")


@profile_app.command("use")
def profile_use(name: str = typer.Argument(..., help="Profile name to activate")):
    """Set the active profile. Used as default when --auth-profile is omitted."""
    from cli.auth_profiles import set_active

    with _profile_errors():
        set_active(name)
    console.print(f"[green]Active profile: {_plain(name)}[/green]")


@profile_app.command("current")
def profile_current():
    """Show the currently active profile name."""
    from cli.auth_profiles import get_active_name

    with _profile_errors():
        active = get_active_name()
    if active:
        console.print(_plain(active))
    else:
        console.print("[dim]No active profile.[/dim]")
        raise typer.Exit(1)


@profile_app.command("import-from-flags")
def profile_import_from_flags(
    name: str = typer.Option(..., "--name", help="Profile name to create"),
    login_url: str = typer.Option(..., "--login-url"),
    login_user: str = typer.Option(..., "--login-user"),
    login_password_env: str = typer.Option(
        ..., "--login-password-env",
        help="Env var name holding the password (e.g. DVWA_PASS)",
    ),
    login_username_field: str = typer.Option("username", "--login-username-field"),
    login_password_field: str = typer.Option("password", "--login-password-field"),
    login_success_marker: str = typer.Option("", "--login-success-marker"),
    target_pattern: str = typer.Option("", "--target-pattern", help=_TARGET_PATTERN_HELP),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Print what would be saved instead of writing the profile.",
    ),
):
    """Migrate from legacy --login-* flags to a named profile.

    Take the same flags you used with `zidonghua-shentou start`, change `start` to
    `auth profile import-from-flags --name <name>`, and you get a profile.

    Example:
      Old: ptai start https://staging --login-url /login --login-user admin --login-password-env DVWA_PASS
      New: ptai auth profile import-from-flags --name staging \\
              --login-url https://staging/login --login-user admin \\
              --login-password-env DVWA_PASS
           ptai start https://staging --auth-profile staging
    """
    from cli.auth_profiles import AuthProfile, add_profile

    profile = AuthProfile(
        name=name,
        flow="form_post",
        login_url=login_url,
        username=login_user,
        username_field=login_username_field,
        password_field=login_password_field,
        success_marker=login_success_marker,
        target_pattern=target_pattern,
        password_source="env",
        password_ref=login_password_env,
    )

    if dry_run:
        import yaml as _yaml
        from rich.syntax import Syntax

        body = _yaml.safe_dump({"profiles": {name: profile.to_dict()}}, sort_keys=False)
        console.print(Panel.fit(Syntax(body, "yaml"), title=f"Would save profile {name!r}"))
        console.print(
            f"[dim]Run without --dry-run to save. Verify env var: echo ${login_password_env}[/dim]"
        )
        return

    with _profile_errors():
        add_profile(profile)
    console.print(
        f"[green]Imported profile {name!r}.[/green]\n"
        f"Use it: [cyan]zidonghua-shentou start <target> --auth-profile {name}[/cyan]"
    )


@app.command()
def chain(
    pairs: list[str] = typer.Argument(
        ...,
        help="One or more profile=target pairs (e.g. staging=https://stage.acme.com)",
    ),
):
    """Run multiple authenticated scans in sequence, each with its own auth profile.

    Example:
      zidonghua-shentou chain staging=https://stage.acme.com prod=https://prod.acme.com

    Each profile resolves credentials server-side. Findings are tagged per
    engagement so they never bleed between scans.
    """
    from cli.chain import chain_command

    _require_aup()
    code = chain_command(pairs, _load_settings().scope.get("excluded_targets"))
    raise typer.Exit(code)


@app.command()
def status(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Check the status of an engagement."""
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch():
        db = FindingsDB()
        try:
            eng = await db.get_engagement(engagement_id)
            summary = await db.get_engagement_summary(engagement_id)
            checkpoint = await db.get_checkpoint(engagement_id)
            return eng, summary, checkpoint
        finally:
            await db.close()

    eng, summary, checkpoint = asyncio.run(_fetch())

    if not eng:
        raise _not_found(engagement_id, ci)

    if ci:
        print(json.dumps({"engagement": eng, "summary": summary, "checkpoint": checkpoint}, default=str))
        return

    sev = summary.get("by_severity", {})
    sev_line = "  ".join(
        f"[{'red' if s == 'critical' else 'yellow' if s == 'high' else 'blue' if s == 'medium' else 'dim'}]{s.upper()}: {c}[/]"
        for s, c in sev.items()
    )

    phase_info = ""
    if checkpoint and checkpoint.get("current_phase"):
        completed = checkpoint.get("completed_phases", [])
        phase_info = f"\n[bold]Current Phase:[/bold] {checkpoint['current_phase']}\n[bold]Completed:[/bold] {', '.join(completed) if completed else 'none'}"

    console.print(
        Panel.fit(
            f"[bold]Target:[/bold] [cyan]{_plain(eng['target'])}[/cyan]\n"
            f"[bold]Status:[/bold] {eng['status']}"
            f"{_plain(' (' + eng['status_reason'] + ')') if eng.get('status_reason') else ''}\n"
            f"[bold]Scope:[/bold] {eng.get('scope', 'full')}\n"
            f"[bold]Started:[/bold] {eng['created_at']}\n"
            f"[bold]Findings:[/bold] {summary['total_findings']}  {sev_line}\n"
            f"[bold]Attack Chains:[/bold] {summary.get('attack_chains', 0)}\n"
            f"[bold]Detection Rules:[/bold] {summary.get('detection_rules', 0)}"
            f"{phase_info}",
            title=f"Engagement {engagement_id}",
        )
    )


@app.command()
def live(
    target: str = typer.Argument(..., help="Target URL (authorized targets only)"),
    scope: str = typer.Option("web", "--scope", help="recon, web, ad, cloud, full"),
    intensity: str = typer.Option("normal", "--intensity", help="stealth|safe|normal|aggressive"),
):
    """Run a deterministic engagement with the live "watch it think" view.

    Streams phases, findings, and verdicts flipping candidate -> VERIFIED on
    screen. Authorized targets only.
    """
    import asyncio as _asyncio

    from cli.tui import LiveView
    from engine.events import EventBus
    from engine.findings_db import FindingsDB
    from engine.orchestrator import AgentOrchestrator

    _require_aup()
    scope = _validate_scope(scope)
    intensity = _validate_intensity(intensity)
    target = _validate_target(target)
    scope_enforcer = _build_scope_enforcer(target, None, None, None)
    _refuse_out_of_scope(target, scope_enforcer)

    async def _run():
        db = FindingsDB()
        try:
            eng = await db.create_engagement(
                target=target, scope=scope, intensity=intensity, scope_json=json.dumps(scope_enforcer.summary())
            )
            bus = EventBus()
            orch = AgentOrchestrator(db, llm=None, event_bus=bus, scope=scope_enforcer)
            await LiveView(target).run(bus, orch.start_engagement(eng))
            return await _settle(db, eng, orch)
        finally:
            await db.close()

    engagement, phase_errors = _asyncio.run(_run())
    gap = _scan_gap(engagement, phase_errors)
    if gap:
        console.print(f"[yellow]Not fully tested:[/yellow] {_plain(gap)}\nRetry: [dim]ptai resume {engagement['id']}[/dim]")
        raise typer.Exit(_EXIT_INCOMPLETE)
    console.print(f"Next: [dim]ptai findings {engagement['id']}[/dim]")


@app.command()
def demo(
    capsule_path: str = typer.Option(
        "ptai-demo-capsule.json", "--capsule",
        help="Where to write the portable proof capsule.",
    ),
):
    """Prove it yourself: scan a bundled vulnerable app and its hardened twin.

    ptai catches and oracle-VERIFIES the planted flaws on the vulnerable build,
    re-proves one live via a portable proof capsule, then shows the SAME routes
    hardened produce zero vulnerability findings. The only difference between the
    two runs is the fix, so the findings appear and disappear with the
    vulnerability, not because the tool decided to go quiet. No trust required.
    """
    import asyncio as _asyncio
    import json as _json
    import logging as _logging
    import socket as _socket
    from datetime import datetime as _dt
    from pathlib import Path as _Path
    from urllib.parse import urlsplit as _urlsplit

    import aiohttp
    from aiohttp import web

    from engine.capsule import build_capsule, is_replayable, replay_capsule
    from engine.demo.app import make_app
    from engine.finding_triage import partition
    from engine.oracles import build_oracle_from_finding
    from engine.probes import ProbeContext
    from engine.verifier import Verifier

    # The demo target is bundled and local, so the AUP gate is implicitly met.
    os.environ.setdefault("PENTEST_AI_AUP_ACCEPTED", "1")
    # Keep the output to just the demo summary: silence the bundled server and
    # probe loggers so a malformed probe request can't print a traceback.
    for _name in ("aiohttp.server", "aiohttp.web", "aiohttp.access", "zidonghua-shentou"):
        _logging.getLogger(_name).setLevel(_logging.CRITICAL)

    def _free_port() -> int:
        with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    async def _probe(url: str, session: aiohttp.ClientSession) -> list[dict]:
        # A focused native assessment — no external scanners — so the demo is
        # fast, deterministic, and shows ptai's own catch-and-verify pipeline.
        from agents.web.spa_probes import probe_open_redirect
        from engine.probes.web.path_traversal import probe_path_traversal
        from engine.probes.web.reflected_xss import probe_reflected_xss
        from engine.probes.web.sqli_login_bypass import probe_sqli_login_bypass

        ctx = ProbeContext(session=session, base=url)
        findings: list[dict] = []
        findings += await probe_reflected_xss(ctx)
        findings += await probe_open_redirect(session, url)
        findings += await probe_sqli_login_bypass(ctx)
        findings += await probe_path_traversal(
            ProbeContext(session=session, base=url, candidate_endpoints=("/files",))
        )
        # Collapse same-class/same-path duplicates (e.g. one hit per redirect param).
        seen: set = set()
        deduped: list[dict] = []
        for f in findings:
            key = (f.get("category") or f.get("bug_class") or "", _urlsplit(f.get("target", "")).path)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(f)
        return deduped

    async def _sweep(vulnerable: bool) -> dict:
        port = _free_port()
        runner = web.AppRunner(make_app(vulnerable=vulnerable), access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        url = f"http://127.0.0.1:{port}"
        capsule = None
        replay_receipt = None
        try:
            async with client_session() as session:
                findings = await _probe(url, session)
                verifier = Verifier()
                for i, f in enumerate(findings):
                    f.setdefault("id", f"demo-{i}")
                    oracle = build_oracle_from_finding(f, session)
                    if oracle is not None:
                        try:
                            rec = await verifier.verify_candidate(
                                engagement_id="demo", finding_id=f["id"], oracle=oracle,
                            )
                        except Exception:  # noqa: BLE001 - demo stays best-effort
                            rec = None
                        if rec is not None and rec.verdict.value == "verified":
                            f["verdict"] = "verified"
                            f["receipt_json"] = rec.model_dump_json()
                    f.setdefault("verdict", "candidate")

                if vulnerable:
                    verified = [f for f in findings if f.get("verdict") == "verified"]
                    if verified:
                        f = verified[0]
                        try:
                            receipt = _json.loads(f.get("receipt_json") or "{}")
                        except (ValueError, TypeError):
                            receipt = {}
                        capsule = build_capsule(
                            f, receipt, ptai_version=_ptai_version(),
                            created_at=_dt.now().isoformat(),
                        )
                        if is_replayable(capsule):
                            replay_receipt = await replay_capsule(
                                capsule, session,
                                allowed_hosts=_capsule_replay_hosts(capsule),
                            )
            return {"findings": findings, "capsule": capsule, "replay": replay_receipt}
        finally:
            await runner.cleanup()

    async def _demo() -> tuple[dict, dict]:
        return await _sweep(True), await _sweep(False)

    console.print(Panel.fit(
        "[bold]ptai — prove it yourself[/bold]\n"
        "Same app, vulnerabilities on, then off. Watch the findings appear and "
        "disappear with the fix.",
        border_style="cyan",
    ))
    console.print("[cyan]Scanning the vulnerable build, then its hardened twin…[/cyan]\n")
    vuln, hardened = _asyncio.run(_demo())

    def _counts(result: dict) -> tuple[list, list, int]:
        vulns, info = partition(result["findings"])
        verified = sum(1 for f in vulns if (f.get("verdict") or "") == "verified")
        return vulns, info, verified

    v_vulns, v_info, v_verified = _counts(vuln)
    h_vulns, h_info, _ = _counts(hardened)

    table = Table(title="Vulnerable build", title_style="bold red", show_lines=False)
    table.add_column("Severity", style="bold")
    table.add_column("Finding")
    table.add_column("Endpoint", style="cyan")
    table.add_column("Verdict")
    _sev_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    for f in v_vulns:
        sev = (f.get("severity") or "info").lower()
        verdict = (f.get("verdict") or "candidate").lower()
        vmark = "[bold green]VERIFIED[/bold green]" if verdict == "verified" else "[dim]candidate[/dim]"
        # Drop the embedded URL/payload from the probe title for a clean label.
        label = (f.get("title") or "").split(" on http")[0].split(" via fuzzed")[0].strip()
        from urllib.parse import urlsplit as _us
        endpoint = _us(f.get("target") or "").path or "/"
        table.add_row(
            f"[{_sev_color.get(sev, 'white')}]{sev.upper()}[/]",
            label[:48],
            endpoint,
            vmark,
        )
    console.print(table)
    console.print(
        f"[bold]{len(v_vulns)} vulnerability finding(s)[/bold], "
        f"[bold green]{v_verified} oracle-verified[/bold green], "
        f"[dim]{len(v_info)} informational[/dim]\n"
    )

    rec = vuln.get("replay")
    if rec is not None:
        rep = f"{rec.replay.successes}/{rec.replay.attempts}" if getattr(rec, "replay", None) else "-"
        verdict = getattr(getattr(rec, "verdict", None), "value", str(getattr(rec, "verdict", "")))
        if verdict == "verified":
            console.print(
                f"[bold green]Re-proven live[/bold green]: replayed the proof against the "
                f"running target, oracle re-confirmed (replay {rep}). No trust required.\n"
            )

    cap = vuln.get("capsule")
    if cap is not None:
        try:
            _Path(capsule_path).write_text(_json.dumps(cap, indent=2), encoding="utf-8")
            console.print(
                f"Portable proof capsule written to [cyan]{capsule_path}[/cyan] — open it to "
                f"see the finding, its recipe, and a tamper-evident receipt. Against a real "
                f"target you run [cyan]ptai replay[/cyan] to re-confirm it live, exactly as "
                f"the demo just did above (this capsule points at the demo's temporary "
                f"server, so it is an illustration of the format).\n"
            )
        except OSError as exc:
            console.print(f"[yellow]Could not write capsule: {exc}[/yellow]\n")

    h_color = "green" if not h_vulns else "red"
    console.print(Panel.fit(
        f"[bold]Hardened build[/bold] — same routes, vulnerabilities fixed\n"
        f"[bold {h_color}]{len(h_vulns)} vulnerability finding(s)[/bold {h_color}], "
        f"[dim]{len(h_info)} informational[/dim]",
        border_style=h_color,
    ))
    if not h_vulns:
        console.print(
            "\n[bold]The only thing that changed was the fix.[/bold] On the vulnerable "
            "build a finding reads VERIFIED only where an oracle re-ran the exploit, "
            "and anything it could not prove stays a candidate. The hardened build "
            "reports nothing."
        )
    console.print(
        "\n[dim]Note: `demo` runs in-memory and does not create a persisted "
        "engagement, so it will not appear in `ptai list`. For a listable, "
        "reportable run against a target you're authorized to test, use "
        "`ptai start <url> --no-llm` (deterministic) or `ptai start <url>`.[/dim]"
    )


@app.command()
def replay(
    capsule_path: str = typer.Argument(..., help="Path to a ptai proof capsule (.json)"),
    intensity: str = typer.Option("normal", "--intensity", help="stealth|safe|normal|aggressive"),
    ci: bool = typer.Option(False, "--ci", help="JSON output; exit 0 only if re-verified"),
):
    """Re-prove a Portable Proof Capsule against the live target. Run it yourself.

    A capsule carries a verified finding plus the recipe to re-prove it. This
    re-runs that oracle live and re-confirms the verdict, so you never have to
    trust ptai's claim — you watch it reproduce.
    """
    import asyncio as _asyncio
    import json as _json

    from engine.capsule import CapsuleScopeError, is_replayable, oast_replay_note, replay_capsule, verify_capsule_integrity

    intensity = _validate_intensity(intensity)
    intact = False

    def _refused(code: int, why: str) -> typer.Exit:
        if ci:
            print(_json.dumps({"integrity_ok": intact, "verdict": "error", "oracle": None, "replay": "-", "error": why}))
        else:
            console.print(f"[red]{_plain(why)}[/red]")
        return typer.Exit(code)

    try:
        with open(capsule_path, encoding="utf-8") as fh:
            capsule = _json.load(fh)
    except (OSError, ValueError) as exc:
        raise _refused(1, f"Could not read capsule: {exc}") from exc

    intact = verify_capsule_integrity(capsule)
    if not is_replayable(capsule) or not isinstance(capsule.get("receipt") or {}, dict):
        raise _refused(2, "Capsule has no replayable oracle (no recipe or non-HTTP target).")
    if ci:
        try:
            with console.capture() as said:
                _require_allowed(capsule["finding"]["target"])
        except typer.Exit as exc:
            raise _refused(exc.exit_code, " ".join(said.get().split())) from exc
    else:
        _require_allowed(capsule["finding"]["target"])

    async def _run():
        async with client_session() as session:
            return await replay_capsule(
                capsule, session, intensity=intensity,
                allowed_hosts=_capsule_replay_hosts(capsule),
            )

    try:
        receipt = _asyncio.run(_run())
    except CapsuleScopeError as exc:
        raise _refused(2, str(exc)) from exc
    if receipt is None:
        raise _refused(1, oast_replay_note(capsule) or "ptai has no oracle for this capsule's recipe, so nothing was replayed.")
    verdict = receipt.verdict.value if receipt else "error"
    oracle = receipt.oracle_kind.value if receipt and receipt.oracle_kind else None
    rep = f"{receipt.replay.successes}/{receipt.replay.attempts}" if receipt else "-"

    if ci:
        print(_json.dumps(
            {"integrity_ok": intact, "verdict": verdict, "oracle": oracle, "replay": rep},
            default=str,
        ))
        raise typer.Exit(0 if verdict == "verified" else 1)

    finding = capsule.get("finding", {})
    console.print(f"[bold]Replaying:[/bold] {_plain(finding.get('title', '?'))}  ->  {_plain(finding.get('target', '?'))}")
    console.print(f"  integrity: {'[green]intact[/green]' if intact else '[red]TAMPERED[/red]'}")
    if verdict == "verified":
        console.print(f"  verdict:   [bold green]VERIFIED[/bold green]  (oracle={oracle}, replay={rep})")
        console.print("  [dim]You just re-proved it yourself. No trust required.[/dim]")
    else:
        console.print(f"  verdict:   [yellow]{verdict.upper()}[/yellow]  (not re-confirmed; oracle={oracle}, replay={rep})")
        # Distinguish "oracle refuted the finding" from "target unreachable":
        # when no replay attempt succeeded the most likely cause is that the
        # capsule's target is down (e.g. the bundled demo's temporary server
        # has exited), not that the vulnerability is gone.
        attempts = receipt.replay.attempts if receipt and receipt.replay else 0
        successes = receipt.replay.successes if receipt and receipt.replay else 0
        if successes == 0:
            tgt = _plain(finding.get("target", "?"))
            console.print(
                f"  [dim]The exploit did not reproduce this run ({successes}/{attempts} "
                f"checks succeeded against {tgt}). Two common causes: the target is "
                "unreachable (e.g. the shipped demo capsule points at the demo's "
                "temporary server, which has exited), or the issue is no longer present. "
                "Re-run against the live target to tell them apart.[/dim]"
            )
    raise typer.Exit(0 if verdict == "verified" else 1)


@app.command()
def findings(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    severity: str = typer.Option(None, "--severity", "-s", help="Filter by severity (critical, high, medium, low, info)"),
    verdict: str = typer.Option(None, "--verdict", help="Filter by verdict (verified, candidate, refuted)"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """List findings from an engagement."""
    import asyncio

    from cli.ci import SEVERITY_RANK
    from cli.tui import _VERDICT
    from engine.findings_db import FindingsDB

    if verdict is not None and verdict not in _VERDICT:
        console.print(f"[red]--verdict must be one of: {', '.join(_VERDICT)}[/red]")
        raise typer.Exit(2)
    if severity is not None:
        severity = severity.strip().lower()
        if severity not in SEVERITY_RANK:
            console.print(f"[red]--severity must be one of: {', '.join(SEVERITY_RANK)}[/red]")
            raise typer.Exit(2)

    async def _fetch():
        db = FindingsDB()
        try:
            found = await db.get_findings(engagement_id=engagement_id, severity=severity)
            return found, bool(found or await db.get_engagement(engagement_id))
        finally:
            await db.close()

    def _verdict_of(row: dict) -> str:
        return (row.get("verdict") or "candidate").lower()

    rows, exists = asyncio.run(_fetch())
    if not exists:
        if ci:
            raise _not_found(engagement_id, ci)
        console.print(f"[red]No findings: engagement {_plain(engagement_id)} not found.[/red]")
        raise typer.Exit(1)
    if verdict:
        rows = [r for r in rows if _verdict_of(r) == verdict]

    if ci:
        from engine.exporters.contract import shareable_finding

        print(json.dumps([shareable_finding(row) for row in rows], default=str))
        return

    if not rows:
        console.print("[dim]No findings found.[/dim]")
        return

    rows = sorted(
        rows,
        key=lambda r: (
            _verdict_of(r) != "verified",
            SEVERITY_RANK.get(r.get("severity", "info").lower(), len(SEVERITY_RANK)),
        ),
    )

    severity_colors = {"critical": "red", "high": "yellow", "medium": "blue", "low": "dim", "info": "dim"}
    label = f"Findings for {engagement_id}"
    if severity:
        label += f" [{severity}]"

    table = Table(title=label)
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Severity", style="bold")
    table.add_column("Title", max_width=50)
    table.add_column("CVSS", justify="right")
    table.add_column("Target")
    table.add_column("Category")
    table.add_column("CWE")
    table.add_column("Verdict", no_wrap=True)

    for r in rows:
        sev = r.get("severity", "info").lower()
        color = severity_colors.get(sev, "dim")
        cvss = r.get("cvss_score", 0.0)
        cvss_str = f"{cvss:.1f}" if cvss else "-"
        row_verdict = _verdict_of(r)
        vlabel, vstyle = _VERDICT.get(row_verdict, (row_verdict, "white"))
        table.add_row(
            str(r.get("id") or "-")[:8],
            f"[{color}]{sev.upper()}[/{color}]",
            _plain(r.get("title")),
            cvss_str,
            _plain(r.get("target")),
            _plain(r.get("category")),
            _plain(r.get("cwe_id") or "-"),
            f"[{vstyle}]{vlabel}[/{vstyle}]",
        )

    console.print(table)


@app.command(name="tool-results")
def tool_results(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    limit: int = typer.Option(50, "--limit", "-n", help="Max rows to show"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """List tool invocations (stdout, exit code, duration) for an engagement."""
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch():
        db = FindingsDB()
        try:
            if not await db.get_engagement(engagement_id):
                return None
            return await db.get_tool_results(engagement_id, limit=limit)
        finally:
            await db.close()

    rows = asyncio.run(_fetch())
    if rows is None:
        raise _not_found(engagement_id, ci)

    if ci:
        print(json.dumps(rows, default=str))
        return

    if not rows:
        console.print("[dim]No tool_results recorded for this engagement.[/dim]")
        return

    table = Table(title=f"Tool runs for {engagement_id}")
    table.add_column("Time", style="dim")
    table.add_column("Tool", style="bold")
    table.add_column("Target")
    table.add_column("Exit", justify="right")
    table.add_column("Duration", justify="right")

    for r in rows:
        exit_code = r.get("exit_code", 0)
        color = "green" if exit_code == 0 else "red"
        table.add_row(
            str(r.get("created_at", ""))[:19],
            _plain(r.get("tool_name")),
            _plain(r.get("target")),
            f"[{color}]{exit_code}[/{color}]",
            f"{r.get('duration', 0.0):.2f}s",
        )

    console.print(table)


@app.command()
def tools(
    category: str = typer.Option(None, "--category", "-c", help="Filter by category"),
    source: str = typer.Option(None, "--source", help="Filter by source: builtin, plugin"),
):
    """List available security tools and their install status."""
    from tools.registry import ToolRegistry

    registry = ToolRegistry()
    all_tools = registry.list_tools()

    shown = [
        t for t in sorted(all_tools, key=lambda t: (t.category, t.name))
        if (not category or t.category == category)
        and (not source or getattr(t, "source", "builtin") == source)
    ]

    if category or source:
        filt = ", ".join(f for f in (category, source) if f)
        title = f"Security Tools ({len(shown)} of {len(all_tools)}: {filt})"
    else:
        title = f"Security Tools ({len(all_tools)} registered)"

    table = Table(title=title)
    table.add_column("Tool", style="cyan")
    table.add_column("Category")
    table.add_column("Description", max_width=50)
    table.add_column("Source")
    table.add_column("Installed")

    for tool in shown:
        tool_source = getattr(tool, "source", "builtin")
        installed = "[green]Yes[/green]" if tool.is_installed() else "[red]No[/red]"
        table.add_row(tool.name, tool.category, tool.description[:50], tool_source, installed)

    console.print(table)


@app.command()
def route(
    target: str = typer.Argument(..., help="Target hostname, URL, IP, CIDR, file path, or cloud resource"),
    intent: str = typer.Option("", "--intent", help="Free-form description of what to test (e.g. 'kerberoast the dc')"),
    json_out: bool = typer.Option(False, "--json", help="Emit raw JSON instead of a formatted line"),
) -> None:
    """Pick the right specialist agent for a target. Heuristic, deterministic, no LLM call.

    Useful as a building block for scripts and as a self-check
    ('which agent would ptai run on this target?'). The same logic is
    available to MCP clients via the select_agent tool.
    """
    import json as _json

    from agents.selection.selection_agent import route_target

    try:
        result = route_target(target, intent=intent)
    except ValueError as e:
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(2) from e
    if json_out:
        print(_json.dumps(result, indent=2))
        return
    console.print(
        f"[cyan]agent[/cyan]      {result['agent']}\n"
        f"[cyan]target[/cyan]     {_plain(result['target'])}\n"
        f"[cyan]reason[/cyan]     {_plain(result['reason'])}\n"
        f"[cyan]confidence[/cyan] {result['confidence']:.2f}"
    )


@app.command()
def ps() -> None:
    """List running tool subprocesses (pid, tool, target, runtime)."""
    from engine.process_registry import get_default_registry

    records = get_default_registry().list_records()
    if not records:
        console.print("[dim]no running tool processes[/dim]")
        return

    table = Table(title=f"Running tool processes ({len(records)})")
    table.add_column("PID", style="cyan", justify="right")
    table.add_column("Tool")
    table.add_column("Target", max_width=40)
    table.add_column("Runtime", justify="right")
    table.add_column("Engagement")

    for r in sorted(records, key=lambda x: -x.runtime_seconds()):
        runtime = f"{r.runtime_seconds():.1f}s"
        eid_short = (r.engagement_id[:8] + "…") if len(r.engagement_id) > 8 else r.engagement_id
        table.add_row(str(r.pid), r.tool, _plain(r.target), runtime, eid_short or "-")
    console.print(table)


@app.command(name="kill")
def kill_pid(
    pid: int = typer.Argument(..., help="Subprocess PID to terminate"),
    grace_seconds: float = typer.Option(2.0, "--grace", help="Seconds to wait between SIGTERM and SIGKILL"),
) -> None:
    """Stop a running tool subprocess by PID. Sends SIGTERM, then SIGKILL after grace."""
    import asyncio

    from engine.process_registry import get_default_registry

    async def _run() -> bool:
        return await get_default_registry().kill(pid, grace_seconds=grace_seconds)

    killed = asyncio.run(_run())
    if killed:
        console.print(f"[green]killed pid={pid}[/green]")
    else:
        console.print(f"[yellow]pid={pid} not found in registry or already exited[/yellow]")
        raise typer.Exit(code=1)


@app.command("bounty-report")
def bounty_report_drafts(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    program: str = typer.Option("", "--program", help="Program profile, for the handle and researcher tag"),
    output_dir: str = typer.Option("", "--output-dir", "-o", help="Write one .md per report here"),
):
    """Draft HackerOne-format reports from VERIFIED findings.

    Drafting only. ptai does not submit: you read each draft and decide whether
    it is worth a program's triage time.

    Only oracle-verified findings are drafted. A candidate has not been proven,
    and submitting unproven output is how reports get closed as not-applicable
    and a researcher's signal score falls.
    """
    import asyncio
    from pathlib import Path as _Path

    from engine.findings_db import FindingsDB
    from engine.platforms.report_draft import draft_all

    handle = researcher = ""
    if program:
        from engine.bugbounty import load_profile

        try:
            prof = load_profile(program)
            handle, researcher = prof.handle, prof.researcher
        except (FileNotFoundError, ValueError) as exc:
            console.print(f"[red]{_plain(exc)}[/red]")
            raise typer.Exit(2) from exc

    async def _run() -> None:
        db = FindingsDB()
        try:
            findings = await db.get_findings(engagement_id)
        finally:
            await db.close()

        if not findings:
            console.print(f"[yellow]No findings for engagement {engagement_id}[/yellow]")
            raise typer.Exit(1)

        drafts, skipped = draft_all(findings, handle, researcher)

        if not drafts:
            console.print(
                f"[yellow]Nothing reportable. {len(skipped)} finding(s) were not "
                f"oracle-verified, so drafting them would cost you reputation.[/yellow]"
            )
            for title, reason in skipped[:5]:
                console.print(f"  [dim]{_plain(title)}: {_plain(reason)}[/dim]")
            raise typer.Exit(1)

        if output_dir:
            out = _Path(output_dir).expanduser()
            with _writing(out):
                out.mkdir(parents=True, exist_ok=True)
                for i, draft in enumerate(drafts, 1):
                    first = draft.splitlines()[0].lstrip("# ").strip()
                    slug = "".join(c if c.isalnum() else "-" for c in first.lower())[:60]
                    (out / f"{i:02d}-{slug}.md").write_text(draft, encoding="utf-8")
            console.print(f"[green]Wrote {len(drafts)} draft(s) to {out}[/green]")
        else:
            for draft in drafts:
                _print_document(draft)
                console.print("")

        console.print(
            f"[cyan]{len(drafts)} reportable, {len(skipped)} skipped "
            f"(not oracle-verified or informational).[/cyan]"
        )
        console.print("[dim]Review each draft before submitting. ptai does not submit.[/dim]")

    asyncio.run(_run())


@app.command()
def report(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    format: str = typer.Option("markdown", "--format", "-f", help="Report format: markdown, html, pdf, json, sarif, junit"),
    output: str = typer.Option(None, "--output", "-o", help="Output file path (overrides default)"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Generate a pentest report."""
    import asyncio
    import os

    from engine.findings_db import FindingsDB

    if format in ("sarif", "junit"):
        async def _export():
            db = FindingsDB()
            try:
                eng = await db.get_engagement(engagement_id)
                if not eng:
                    return None
                findings_list = await db.get_findings(engagement_id=engagement_id)
                return eng, findings_list
            finally:
                await db.close()

        result = asyncio.run(_export())
        if not result:
            raise _not_found(engagement_id, ci)

        eng, findings_list = result

        if format == "sarif":
            from engine.sarif import findings_to_sarif
            export_data = findings_to_sarif(findings_list, eng)
            out_path = output or f"reports/{engagement_id}.sarif.json"
        else:
            from engine.junit_xml import findings_to_junit
            export_data = findings_to_junit(findings_list, eng)
            out_path = output or f"reports/{engagement_id}.junit.xml"

        with _writing(out_path):
            os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                if isinstance(export_data, dict):
                    json.dump(export_data, f, indent=2)
                else:
                    f.write(export_data)

        if ci:
            print(json.dumps({"format": format, "path": out_path, "findings": len(findings_list)}))
        else:
            console.print(f"[green]Exported {format.upper()} to:[/green] [cyan]{out_path}[/cyan]")
        return

    from agents.report.report_agent import ReportAgent

    async def _generate():
        db = FindingsDB()
        try:
            eng = await db.get_engagement(engagement_id)
            if not eng:
                return None
            agent = ReportAgent(db=db)
            return await agent.generate_report(engagement_id, format=format, output=output)
        finally:
            await db.close()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        disable=not console.is_terminal,
    ) as progress:
        progress.add_task(f"[green]Generating {_plain(format)} report...", total=None)
        with _writing(output or "the report"):
            result = asyncio.run(_generate())

    if not result:
        raise _not_found(engagement_id, ci)

    # generate_report already honored --output; trust the path it actually
    # wrote (falls back to the override only if nothing was produced).
    path = (result.get("output_paths") or {}).get(format) if format != "all" else result.get("output_path")
    if not path:
        hint = "PDF needs WeasyPrint: pip install weasyprint" if format == "pdf" else "use markdown, html, pdf, json, sarif, junit or all"
        console.print(f"[red]No {_plain(format)} report was written.[/red] {_plain(hint)}")
        raise typer.Exit(1)

    if ci:
        print(json.dumps({"format": format, "path": path, "findings": result.get("total_findings", 0)}))
    else:
        console.print(
            Panel.fit(
                f"[bold]Format:[/bold] {format}\n"
                f"[bold]Findings:[/bold] {result.get('total_findings', 0)}\n"
                f"[bold]Attack Chains:[/bold] {result.get('attack_chains', 0)}\n"
                f"[bold]Saved to:[/bold] [cyan]{path}[/cyan]",
                title="Report Generated",
            )
        )


@app.command()
def export(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    sarif: str = typer.Option(None, "--sarif", help="Write verified-only SARIF to this path"),
    format: str = typer.Option("sarif", "--format", "-f", help="Export format (sarif)"),
    output: str = typer.Option(None, "--output", "-o", help="Output file path (overrides default)"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Export an engagement's verified findings (verdict=='verified') as SARIF."""
    import asyncio
    import os

    from engine.findings_db import FindingsDB
    from engine.sarif import findings_to_sarif

    if format != "sarif":
        console.print(f"[red]Unsupported export format: {format}[/red]")
        raise typer.Exit(1)

    async def _load():
        db = FindingsDB()
        try:
            eng = await db.get_engagement(engagement_id)
            if not eng:
                return None
            findings_list = await db.get_findings(
                engagement_id=engagement_id, include_unverified=False
            )
            return eng, findings_list
        finally:
            await db.close()

    result = asyncio.run(_load())
    if not result:
        raise _not_found(engagement_id, ci)

    eng, findings_list = result
    verified = [f for f in findings_list if f.get("verdict") == "verified"]
    sarif_doc = findings_to_sarif(verified, eng, verified_only=True)

    out_path = sarif or output or f"reports/{engagement_id}.verified.sarif.json"
    with _writing(out_path):
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(sarif_doc, f, indent=2)

    if ci:
        print(json.dumps({"format": "sarif", "path": out_path, "findings": len(verified)}))
    else:
        console.print(f"[green]Exported verified SARIF to:[/green] [cyan]{out_path}[/cyan]")


@app.command()
def setup(
    tier: str = typer.Option("recommended", "--tier", "-t", help="Install tier: core, recommended, full, skip"),
    per_tool: str = typer.Option("", "--per-tool", help="Install specific tools by name (comma-separated, e.g. 'wpscan,dalfox')"),
    list_tools: bool = typer.Option(False, "--list", "-l", help="List tool status without installing"),
    mcp: bool = typer.Option(False, "--mcp", help="Configure MCP clients (Codex, Claude Code, Claude Desktop, Cursor, VS Code)"),
    auto_inject: bool = typer.Option(False, "--auto-inject", help="Auto-write MCP config without prompting"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what MCP config changes would be made"),
    plugins: bool = typer.Option(False, "--plugins", help="List installed plugins"),
    init: bool = typer.Option(False, "--init", help="Generate default config file at ~/.zidonghua-shentou/config.yaml"),
    show_config: bool = typer.Option(False, "--show-config", help="Show resolved configuration (secrets masked)"),
    wizard: bool = typer.Option(False, "--wizard", "-w", help="Run the interactive tool installer wizard"),
):
    """Install external security tools or configure MCP clients.

    Three install modes:

    \b
      ptai setup --tier core              install ~6 essentials (~30s)
      ptai setup --tier recommended       core + fuzzers, crawlers, password (~5m)
      ptai setup --tier full              everything (~30m)
      ptai setup --per-tool wpscan,dalfox install named tools (any registered)
      ptai setup --wizard                 interactive picker

    The agent loop also predicts and prompts for missing tools at engagement
    start (see ~/.zidonghua-shentou/install-preferences.json to opt out). Pre-installing
    with `--tier full` avoids that prompt entirely.

    MCP setup (--mcp) detects installed AI clients and configures them to use
    zidonghua-shentou as an MCP server.
    """
    if per_tool:
        from cli.install_wizard import install_named

        names = [n.strip() for n in per_tool.split(",") if n.strip()]
        if not names:
            console.print("[red]--per-tool given but no tool names parsed[/red]")
            raise typer.Exit(code=2)
        _exit_if_failed(install_named(names))
        return

    if wizard:
        from cli.install_wizard import run_install_wizard

        _exit_if_failed(run_install_wizard())
        return

    if init:
        from config.settings import generate_default_config

        existing = _ptai_config_path()
        if os.path.exists(existing):
            console.print(
                f"[red]{_plain(existing)} already exists and was left as it is.[/red] "
                "Edit it, or move it away and run this again for a fresh one."
            )
            raise typer.Exit(1)
        path = generate_default_config()
        console.print(f"[green]Config file created:[/green] [cyan]{path}[/cyan]")
        return

    if show_config:
        console.print_json(data=_load_settings().to_dict(mask_secrets=True))
        return

    if mcp:
        from cli.mcp_setup import run_mcp_setup

        run_mcp_setup(auto_inject=auto_inject, dry_run=dry_run)
        return

    if plugins:
        from tools.plugin_loader import load_plugins

        loaded = load_plugins()
        if not loaded:
            console.print("[dim]No plugins found in ~/.zidonghua-shentou/plugins/[/dim]")
            console.print("Plugin files there are listed here; this version does not run them.")
            return

        table = Table(title=f"Installed Plugins ({len(loaded)})")
        table.add_column("Name", style="cyan")
        table.add_column("Category")
        table.add_column("Command")
        table.add_column("Description", max_width=50)

        for p in loaded:
            table.add_row(p["name"], p["category"], p["command"], p["description"][:50])

        console.print(table)
        return

    from engine.tool_installer import (
        InstallTier,
        audit_tools,
        install_tier,
        print_audit,
    )

    if list_tools:
        audit = audit_tools()
        print_audit(audit)
        return

    if tier == "skip":
        console.print("[dim]Skipping tool installation. Built-in scanners are always available.[/dim]")
        return

    tier_map = {"core": InstallTier.CORE, "recommended": InstallTier.RECOMMENDED, "full": InstallTier.FULL}
    if tier not in tier_map:
        console.print(f"[red]Unknown tier: {tier}. Choose: core, recommended, full, skip[/red]")
        raise typer.Exit(1)

    _exit_if_failed(install_tier(tier_map[tier]))


def _exit_if_failed(installed: dict | None) -> None:
    """Exit 1 if a tool could not be installed. The installer has said which."""
    if (installed or {}).get("failed"):
        raise typer.Exit(1)


@app.command()
def campaign(
    campaign_id: str = typer.Argument(..., help="Campaign ID"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Show summary for a multi-target campaign."""
    import asyncio

    from engine.findings_db import FindingsDB

    async def _fetch():
        db = FindingsDB()
        try:
            return await db.get_campaign_summary(campaign_id)
        finally:
            await db.close()

    summary = asyncio.run(_fetch())

    if "error" in summary:
        if ci:
            _ci_print("not_found", {"campaign_id": campaign_id})
        else:
            console.print(f"[red]{_plain(summary['error'])}[/red]")
        raise typer.Exit(1)

    if ci:
        print(json.dumps(summary, default=str))
        return

    console.print(
        Panel.fit(
            f"[bold]Name:[/bold] {_plain(summary['name'])}\n"
            f"[bold]Targets:[/bold] {summary['target_count']}\n"
            f"[bold]Total Findings:[/bold] {summary['total_findings']}\n"
            f"[bold]Status:[/bold] {summary['status']}",
            title=f"Campaign {campaign_id}",
        )
    )

    if summary.get("engagements"):
        table = Table(title="Engagements")
        table.add_column("ID", style="cyan")
        table.add_column("Target")
        table.add_column("Status")

        for eng in summary["engagements"]:
            table.add_row(eng["id"], _plain(eng.get("target")), eng.get("status", ""))

        console.print(table)


@app.command()
def diff(
    prev_id: str = typer.Argument(..., help="Previous engagement ID"),
    curr_id: str = typer.Argument(..., help="Current engagement ID"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Show new / resolved / unchanged findings between two engagements."""
    import asyncio

    from engine.diff import compute_diff
    from engine.findings_db import FindingsDB

    async def _fetch():
        db = FindingsDB()
        try:
            for wanted in (prev_id, curr_id):
                eng = await db.get_engagement(wanted)
                if not eng:
                    raise _not_found(wanted, ci)
            prev = await db.get_findings(engagement_id=prev_id)
            curr = await db.get_findings(engagement_id=curr_id)
            return prev, curr, _saved_gap(eng)
        finally:
            await db.close()

    prev, curr, gap = asyncio.run(_fetch())
    diff_result = compute_diff(prev_id, curr_id, prev, curr)

    if ci:
        from engine.exporters.contract import shareable_finding

        out = {**diff_result.to_dict(), "incomplete": gap or None}
        for bucket in ("new", "resolved", "unchanged"):
            out[bucket] = [shareable_finding(f) for f in out[bucket]]
        print(json.dumps(out, default=str))
        return
    if gap and diff_result.total_resolved:
        console.print(
            f"[yellow]{_plain(curr_id)} did not test everything:[/yellow] {_plain(gap)}\n"
            "A finding listed as resolved may only be untested."
        )

    console.print(
        Panel.fit(
            f"[bold red]New:[/bold red] {diff_result.total_new}\n"
            f"[bold green]Resolved:[/bold green] {diff_result.total_resolved}\n"
            f"[bold yellow]Unchanged:[/bold yellow] {diff_result.total_unchanged}",
            title=f"Diff {prev_id} → {curr_id}",
        )
    )

    for bucket, color in (("new", "red"), ("resolved", "green"), ("unchanged", "yellow")):
        items = getattr(diff_result, bucket)
        if not items:
            continue
        table = Table(title=f"[{color}]{bucket.title()}[/{color}]")
        table.add_column("Severity", style="bold")
        table.add_column("Title")
        table.add_column("Target", style="cyan")
        for f in items[:50]:
            table.add_row(f.get("severity", "info"), _plain(f.get("title")), _plain(f.get("target")))
        console.print(table)


@app.command()
def retest(
    engagement_id: str = typer.Argument(..., help="Engagement to re-test (clones target/scope/intensity and runs a scan)"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Clone an engagement and run a scan against the same target.

    The new row keeps parent_engagement_id so ``ptai diff`` can compare.
    A bug bounty engagement is retested under its program's current profile.
    The scan is the deterministic orchestrator path (same as ``ptai start --no-llm``).
    """
    import asyncio

    from engine.findings_db import FindingsDB
    from engine.orchestrator import AgentOrchestrator

    _require_aup()

    async def _retest():
        db = FindingsDB()
        try:
            prev = await db.get_engagement(engagement_id)
            if not prev:
                return None, {}
            _refuse_playbook(prev)
            if prev.get("program"):
                from engine.bugbounty import load_profile

                # Before the child row exists or anything is sent: without the
                # profile the retest has no program rate, scope or researcher
                # header. The current profile, not the parent's columns, because
                # the program's rules may have changed since the parent ran.
                try:
                    row = _program_engagement_row(load_profile(prev["program"]), bool(_login_gap(prev)))
                except (FileNotFoundError, ValueError) as exc:
                    console.print(f"[red]Cannot retest {engagement_id}: {_plain(exc)}[/red]")
                    raise typer.Exit(2) from exc
            else:
                row = {
                    "intensity": prev.get("intensity", "normal"),
                    # Carry the original engagement's confirmed scope forward so a
                    # retest stays bounded to exactly what the operator approved,
                    # including strict_scope (per-request host confinement), which
                    # otherwise silently reset to the default on retest (Bugbot #60).
                    # Coerce the persisted INTEGER (0/1, or None pre-column) to bool
                    # to match the create_engagement signature.
                    "strict_scope": bool(prev.get("strict_scope")),
                    "scope_json": prev.get("scope_json"),
                }
            # Before the child row exists: both can stop the retest.
            enforcer = _enforcer_for_engagement({"target": prev["target"], **row})
            _refuse_out_of_scope(prev["target"], enforcer)
            new = await db.create_engagement(
                target=prev["target"],
                scope=prev.get("scope", "full"),
                rules_of_engment=prev.get("rules_of_engment", ""),
                parent_engagement_id=engagement_id,
                # Without it the retest runs unauthenticated and `ptai diff`
                # reports every auth-gated finding as resolved.
                auto_auth=bool(prev.get("auto_auth")),
                no_oast=bool(prev.get("no_oast")),
                **row,
            )
            orch = AgentOrchestrator(db=db, scope=enforcer)
            await orch.start_engagement(new)
            return await _settle(db, new, orch)
        finally:
            await db.close()

    result, phase_errors = asyncio.run(_retest())

    if result is None:
        raise _not_found(engagement_id, ci)

    unfinished = _scan_gap(result, phase_errors)
    gap = _join_gaps(unfinished, _login_gap(result))
    if ci:
        print(json.dumps({**result, "phase_errors": phase_errors, "incomplete": gap or None}, default=str))
        if gap:
            raise typer.Exit(_EXIT_INCOMPLETE)
        return

    if gap:
        console.print(
            f"[yellow]Retest {result['id']} did not test everything:[/yellow] {_plain(gap)}\n"
            "[dim]A finding `ptai diff` calls resolved may only be untested. "
            + (f"Retry with ptai resume {result['id']}." if unfinished else "") + "[/dim]"
        )
        raise typer.Exit(_EXIT_INCOMPLETE)

    console.print(
        Panel.fit(
            f"[bold green]Retest scan finished[/bold green]\n"
            f"ID: [cyan]{result['id']}[/cyan]\n"
            f"Parent: [dim]{engagement_id}[/dim]\n"
            f"Target: [cyan]{_plain(result['target'])}[/cyan]\n"
            f"Compare: [dim]ptai diff {engagement_id} {result['id']}[/dim]",
            title="Retest",
        )
    )


ci_app = typer.Typer(help="CI/CD integration (SARIF, severity gates, PR comments).")
app.add_typer(ci_app, name="ci")


oast_app = typer.Typer(help="Poll the OAST collaborator for out-of-band callbacks.")
app.add_typer(oast_app, name="oast")


@oast_app.command("poll")
def oast_poll(
    engagement_id: str = typer.Argument(..., help="Engagement whose pending OOB rows to poll"),
    timeout: int = typer.Option(60, "--timeout", help="Seconds to wait (capped at 300)"),
    interval: int = typer.Option(5, "--interval", help="Seconds between polls"),
    ci: bool = typer.Option(False, "--ci", help="JSON output for CI/CD"),
):
    """Poll Interactsh or the local collaborator and materialize confirmed findings.

    Same path as MCP poll_oob. Call after probes that planted OAST payloads,
    or rely on ``ptai start --oast-server URL`` which polls once at the end.
    """
    result = _poll_oob_cli(engagement_id, timeout=timeout, interval=interval)
    # Without a collaborator session nothing was polled: that may be a mistyped id.
    if not result.get("server") and not _engagement_exists(engagement_id):
        raise _not_found(engagement_id, ci)
    if ci:
        print(json.dumps(result, default=str))
        return
    confirmed = result.get("confirmed") or []
    unproven = result.get("unproven") or []
    console.print(
        Panel.fit(
            f"[bold]OAST poll[/bold]\n"
            f"Engagement: [cyan]{engagement_id}[/cyan]\n"
            f"Server: [dim]{result.get('server') or 'none'}[/dim]\n"
            f"Confirmed: [green]{len(confirmed)}[/green]  "
            f"Unproven callbacks: [yellow]{len(unproven)}[/yellow]  "
            f"Expired pending: {result.get('expired', 0)}\n"
            + (result.get("message") or ""),
            title="oast poll",
        )
    )
    for item in confirmed[:20]:
        console.print(
            f"  [green]•[/green] {_plain(item.get('title', '(unknown)'))} "
            f"({item.get('severity', 'info')}) id={item.get('finding_id')}"
        )
    for item in unproven[:20]:
        console.print(
            f"  [yellow]?[/yellow] {_plain(item.get('title', '(unknown)'))}: a callback arrived that does not prove it; "
            f"saved as a candidate, id={item.get('finding_id')}"
        )


@ci_app.command("report")
def ci_report(
    engagement_id: str = typer.Argument(..., help="Engagement ID to report on"),
    fail_on: str = typer.Option("high", "--fail-on", help="Gate severity: critical|high|medium|low|info"),
    sarif: str = typer.Option("", "--sarif", help="Write SARIF output to this path"),
    comment: bool = typer.Option(
        False, "--comment", help="Post a PR comment (needs GITHUB_TOKEN + GITHUB_REPOSITORY + PR context)"
    ),
    json_out: bool = typer.Option(True, "--json/--no-json", help="Print JSON summary to stdout"),
):
    """Turn an engagement into a CI gate: SARIF + severity threshold + exit code."""
    import asyncio

    from cli.ci import SEVERITY_RANK, build_report, post_pr_comment, write_github_output
    from engine.findings_db import FindingsDB

    fail_on = fail_on.strip().lower()
    if fail_on not in SEVERITY_RANK:
        console.print(f"[red]--fail-on must be one of: {', '.join(SEVERITY_RANK)}[/red]")
        raise typer.Exit(2)

    async def _run():
        db = FindingsDB()
        try:
            engagement = await db.get_engagement(engagement_id)
            if not engagement:
                return None, None, ""
            findings = await db.get_findings(engagement_id=engagement_id)
            with _writing(sarif):
                report = build_report(
                    engagement,
                    findings,
                    threshold=fail_on,
                    sarif_output=sarif or None,
                )
            gap = _saved_gap(engagement)
            if gap and not report.exit_code:
                report.exit_code = _EXIT_INCOMPLETE
            posted = False
            if comment:
                posted = await post_pr_comment(report)
            return report, posted, gap
        finally:
            await db.close()

    report, posted, gap = asyncio.run(_run())

    if report is None:
        console.print(f"[red]Engagement {_plain(engagement_id)} not found.[/red]")
        raise typer.Exit(2)

    try:
        write_github_output(report)
    except OSError as e:  # the gate still counts: a runner's path is not there in every container
        typer.echo(f"Could not write GITHUB_OUTPUT: {e}", err=True)

    if json_out:
        print(json.dumps({**report.to_dict(), "incomplete": gap or None, "pr_comment_posted": posted}, default=str))

    raise typer.Exit(report.exit_code)


webauth_app = typer.Typer(help="Authenticated/stateful scanning helpers.")
app.add_typer(webauth_app, name="webauth")


@webauth_app.command("login")
def webauth_login(
    flow: str = typer.Option(..., "--flow", help="Flow type: form_post, bearer_static"),
    login_url: str = typer.Option("", "--login-url", help="Login endpoint (form_post)"),
    username: str = typer.Option("", "--username", help="Username (form_post)"),
    password_env: str = typer.Option(
        "", "--password-env", help="Environment variable holding the password"
    ),
    username_field: str = typer.Option("username", "--username-field"),
    password_field: str = typer.Option("password", "--password-field"),
    success_marker: str = typer.Option(
        "", "--success-marker", help="Substring that must appear in the login response body"
    ),
    bearer_token_env: str = typer.Option(
        "", "--bearer-token-env", help="Env var holding the static bearer token"
    ),
    ci: bool = typer.Option(False, "--ci"),
):
    """Perform an auth flow and print the resulting session credentials."""
    import asyncio
    import os

    import httpx

    from engine.auth_session import AuthError, WebAuthenticator

    password = os.environ.get(password_env, "") if password_env else ""
    bearer = os.environ.get(bearer_token_env, "") if bearer_token_env else ""

    if login_url:
        _require_allowed(login_url)
    auth = WebAuthenticator(
        flow=flow,
        login_url=login_url,
        username=username,
        password=password,
        username_field=username_field,
        password_field=password_field,
        success_marker=success_marker,
        bearer_token=bearer,
    )

    try:
        session = asyncio.run(auth.login())
    except (AuthError, httpx.HTTPError, httpx.InvalidURL) as e:
        console.print(f"[red]Auth failed:[/red] {_plain(e) or type(e).__name__}")
        raise typer.Exit(1) from e

    if ci:
        print(json.dumps(session.to_dict(), default=str))
        return

    cookie_str = session.cookie_string() or "(none)"
    console.print(
        Panel.fit(
            f"[bold green]Authenticated[/bold green] via {session.flow}\n"
            f"Cookies: [cyan]{_plain(cookie_str)}[/cyan]\n"
            f"Bearer: [cyan]{'set' if session.bearer_token else 'none'}[/cyan]\n"
            f"Expires in: [yellow]"
            f"{int((session.expires_at or 0) - session.created_at)}s[/yellow]",
            title="Auth Session",
        )
    )


bounty_app = typer.Typer(help="Bug-bounty helpers (program scope import).")
app.add_typer(bounty_app, name="bounty")


@bounty_app.command("import")
def bounty_import(
    file: str = typer.Option(..., "--file", "-f", help="Path to the program's scope export (JSON)."),
    platform: str = typer.Option(
        "generic", "--platform", "-p",
        help="Scope format: hackerone, bugcrowd, intigriti, yeswehack, generic.",
    ),
    out: str = typer.Option(
        "", "--out", "-o",
        help="Write a scope file (one entry per line, '!' prefix = exclude). "
             "Copy its entries into a program profile for --program. Prints to stdout if omitted.",
    ),
):
    """Import a bug-bounty program's scope into a zidonghua-shentou scope file.

    In-scope assets become allow entries, out-of-scope assets become '!' exclude
    entries (exclusions win). Non-network assets (mobile apps, source repos,
    smart contracts) are reported as skipped. For bug bounty mode, copy the
    entries into the profile's `scope` and `excluded` lists: --program takes
    scope from the profile only. Outside it, pass the file with:
    ptai start <target> --scope-file <file>.
    """
    from pathlib import Path as _Path

    from engine.bounty import import_scope

    try:
        raw = _Path(file).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        console.print(f"[red]Could not read {_plain(file)}: {_plain(e)}[/red]")
        raise typer.Exit(2) from e
    try:
        scope = import_scope(platform, raw)
    except (ValueError, json.JSONDecodeError) as e:
        console.print(f"[red]Could not parse scope: {_plain(e)}[/red]")
        raise typer.Exit(2) from e

    lines = [f"# {scope.platform} scope"]
    if scope.program:
        lines.append(f"# program: {scope.program}")
    lines += list(scope.allowed)
    lines += [f"!{x}" for x in scope.excluded]
    body = "\n".join(lines) + "\n"

    if out:
        try:
            _Path(out).write_text(body, encoding="utf-8")
        except OSError as e:
            console.print(f"[red]Could not write {out}: {_plain(e)}[/red]")
            raise typer.Exit(2) from e
        console.print(
            f"[green]Imported {platform} scope[/green]: "
            f"{len(scope.allowed)} in-scope, {len(scope.excluded)} excluded, "
            f"{len(scope.skipped)} skipped -> [cyan]{out}[/cyan]\n"
            f"[dim]Use it: ptai start <target> --scope-file {out}[/dim]"
        )
    else:
        _print_document(body.rstrip())
        console.print(
            f"\n[dim]{len(scope.allowed)} in-scope, {len(scope.excluded)} excluded, "
            f"{len(scope.skipped)} skipped. Save with --out <file>, then "
            f"ptai start <target> --scope-file <file>.[/dim]"
        )
    if scope.skipped:
        console.print(f"[yellow]Skipped (non-network assets):[/yellow] {_plain(', '.join(scope.skipped))}")


@bounty_app.command("report")
def bounty_report(
    engagement_id: str = typer.Argument(..., help="Engagement ID to render submissions for."),
    platform: str = typer.Option(
        "hackerone", "--platform", "-p",
        help="Submission format: hackerone, bugcrowd, intigriti, yeswehack, generic.",
    ),
    out: str = typer.Option(
        "", "--out", "-o",
        help="Directory to write one Markdown file per finding. Prints to stdout if omitted.",
    ),
):
    """Render an engagement's verified findings as platform-ready submissions.

    Each submission carries a curl repro, CVSS/CWE, impact, remediation and the
    machine verdict. Oracle-verified, non-informational findings only, the same
    policy as `ptai bounty-report`.
    """
    import asyncio
    from pathlib import Path as _Path

    from engine.bounty import build_engagement_submissions
    from engine.findings_db import FindingsDB

    async def _load():
        db = FindingsDB()
        try:
            eng = await db.get_engagement(engagement_id)
            if not eng:
                return None, None
            # Exclude the prove-or-kill set (verdict='unverified': scanner output
            # an oracle actively refuted). build_engagement_submissions then keeps
            # only what check_reportable allows (Bugbot #60).
            rows = await db.get_findings(
                engagement_id=engagement_id, include_unverified=False
            )
            return eng, rows
        finally:
            await db.close()

    eng, rows = asyncio.run(_load())
    if eng is None:
        raise _not_found(engagement_id)

    subs = build_engagement_submissions(
        rows or [], eng, platform=platform
    )
    if not subs:
        console.print(
            f"[yellow]No reportable findings for {engagement_id}.[/yellow] "
            "Only oracle-verified, non-informational findings are drafted."
        )
        raise typer.Exit(0)

    if out:
        d = _Path(out)
        with _writing(d):
            d.mkdir(parents=True, exist_ok=True)
            for slug, md in subs:
                (d / f"{slug}.md").write_text(md, encoding="utf-8")
        console.print(
            f"[green]Wrote {len(subs)} {platform} submission(s)[/green] -> [cyan]{out}/[/cyan]"
        )
    else:
        for i, (_slug, md) in enumerate(subs):
            if i:
                console.print("\n" + "=" * 70 + "\n")
            _print_document(md)


telemetry_app = typer.Typer(help="Manage anonymous usage telemetry (opt-in, off by default).")
app.add_typer(telemetry_app, name="telemetry")


@telemetry_app.command("enable")
def telemetry_enable():
    """Opt in to anonymous usage telemetry (writes a local consent file)."""
    from engine import telemetry

    telemetry.grant_consent()
    console.print("[green]Consent saved.[/green] This version sends no usage data. "
                  "Withdraw any time with [cyan]ptai telemetry disable[/cyan].")


@telemetry_app.command("disable")
def telemetry_disable():
    """Opt out of telemetry (removes the consent + client-id files)."""
    from engine import telemetry

    telemetry.revoke_consent()
    console.print("[green]Telemetry disabled.[/green] Consent and client-id files removed.")


@telemetry_app.command("status")
def telemetry_status():
    """Show whether telemetry is currently enabled."""
    from engine import telemetry

    console.print(f"Telemetry: [yellow]{telemetry.consent_status()}[/yellow]")


cache_app = typer.Typer(help="Inspect or manage the tool-result cache.")
app.add_typer(cache_app, name="cache")


@cache_app.command("stats")
def cache_stats():
    """Show cache size, live entries, and per-tool breakdown."""
    import asyncio

    from engine.cache import ToolResultCache

    async def _run():
        c = ToolResultCache()
        try:
            return await c.stats()
        finally:
            await c.close()

    s = asyncio.run(_run())
    console.print(
        Panel.fit(
            f"[bold]DB:[/bold] {s['db_path']}\n"
            f"[bold]Size:[/bold] {s['db_size_bytes']:,} bytes\n"
            f"[bold]Live entries:[/bold] {s['live_entries']}\n"
            f"[bold]Expired entries:[/bold] {s['expired_entries']}",
            title="Cache Stats",
        )
    )
    if s["by_tool"]:
        table = Table(title="Live entries by tool")
        table.add_column("Tool", style="cyan")
        table.add_column("Count", justify="right")
        for tool, n in s["by_tool"]:
            table.add_row(tool, str(n))
        console.print(table)


@cache_app.command("clear")
def cache_clear():
    """Drop every cached entry."""
    import asyncio

    from engine.cache import ToolResultCache

    async def _run():
        c = ToolResultCache()
        try:
            return await c.clear()
        finally:
            await c.close()

    removed = asyncio.run(_run())
    console.print(f"[green]Cleared {removed} cache entr{'y' if removed == 1 else 'ies'}.[/green]")


@cache_app.command("expire")
def cache_expire():
    """Drop only expired entries."""
    import asyncio

    from engine.cache import ToolResultCache

    async def _run():
        c = ToolResultCache()
        try:
            return await c.expire()
        finally:
            await c.close()

    removed = asyncio.run(_run())
    console.print(f"[green]Removed {removed} expired entr{'y' if removed == 1 else 'ies'}.[/green]")


llm_app = typer.Typer(help="LLM red-team probes (OWASP LLM Top 10).")
app.add_typer(llm_app, name="llm-redteam")


@llm_app.command("run")
def llm_redteam_run(
    target: str = typer.Argument(..., help="LLM endpoint URL"),
    engagement_id: str = typer.Option("", "--engagement-id", help="Engagement to record findings against"),
    schema: str = typer.Option("openai", "--schema", help="openai|simple"),
    model: str = typer.Option("gpt-3.5-turbo", "--model"),
    header: list[str] = typer.Option([], "--header", "-H", help="Extra header; repeatable (e.g. 'Authorization: Bearer x')"),
    concurrency: int = typer.Option(4, "--concurrency"),
    corpus: str = typer.Option("", "--corpus", help="Custom YAML corpus path"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Run the LLM red-team probe corpus against an LLM target."""
    import asyncio

    import yaml

    from agents.llm_redteam import LLMRedTeamAgent, LLMTargetAdapter
    from engine.findings_db import FindingsDB

    headers = {}
    for h in header:
        k, _, v = h.partition(":")
        if not k.strip() or not v.strip():
            console.print("[red]--header must be 'Name: value'. Nothing was sent.[/red]")
            raise typer.Exit(2)
        headers[k.strip()] = v.strip()

    if schema not in ("openai", "simple"):
        # "custom" needs a request body, which this command has no option for: it sent
        # every probe without its prompt and reported 0 fired.
        console.print("[red]--schema must be openai or simple.[/red]")
        raise typer.Exit(2)
    _require_allowed(target)
    adapter = LLMTargetAdapter(url=target, schema=schema, model=model, headers=headers)

    async def _run():
        db = None
        if engagement_id:
            db = FindingsDB()
        try:
            if db and not await db.get_engagement(engagement_id):
                console.print(f"[red]Engagement {_plain(engagement_id)} not found. Nothing was sent.[/red]")
                raise typer.Exit(1)
            try:
                agent = LLMRedTeamAgent(adapter=adapter, db=db, corpus_path=corpus or None, concurrency=concurrency)
            except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError, KeyError, TypeError) as e:
                console.print(f"[red]--corpus {_plain(corpus)} cannot be used:[/red] {type(e).__name__}: {_plain(e)}\nNothing was sent.")
                raise typer.Exit(2) from e
            return await agent.run(engagement_id=engagement_id)
        finally:
            if db:
                await db.close()

    report = asyncio.run(_run())

    if json_out:
        print(json.dumps(report.to_dict(), default=str))
    else:
        console.print(
            Panel.fit(
                f"[bold]LLM Red-Team[/bold]\n"
                f"Target: [cyan]{_plain(report.target)}[/cyan]\n"
                f"Probes run: [yellow]{report.total}[/yellow]\n"
                f"Findings fired: [red]{report.fired}[/red]\n"
                f"No answer: [yellow]{report.errors}[/yellow]\n"
                f"Recorded: [green]{report.findings_recorded}[/green]",
                title="LLM Red-Team Report",
            )
        )
        for r in report.results:
            if r.fired:
                console.print(f"[red]✗[/red] {r.probe_id} ({r.category}, {r.severity}) — matched: {r.matched}")

    if report.errors and not json_out:
        first = next(r.error for r in report.results if r.error)
        console.print(
            f"[yellow]{report.errors} of {report.total} probes got no answer from the model.[/yellow] First error: {_plain(first)}"
        )
    if report.errors == report.total:  # nothing was tested
        raise typer.Exit(1)


playbook_app = typer.Typer(help="Manage and run YAML playbooks (methodology-as-code).")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("list")
def playbook_list():
    """List all discoverable playbooks (builtin + user)."""
    from engine.playbook import discover_playbooks

    pbs = discover_playbooks()
    if not pbs:
        console.print("[yellow]No playbooks found.[/yellow]")
        return

    table = Table(title="Playbooks")
    table.add_column("Name", style="cyan")
    table.add_column("Version")
    table.add_column("Intensity")
    table.add_column("Phases", justify="right")
    table.add_column("Description")
    for pb in pbs:
        table.add_row(pb.name, pb.version, pb.intensity, str(len(pb.phases)), pb.description)
    console.print(table)


@playbook_app.command("show")
def playbook_show(name_or_path: str = typer.Argument(..., help="Playbook name or path")):
    """Show a playbook's phases, inputs, and execution plan."""
    from engine.playbook import PlaybookError, find_playbook, plan_phases

    try:
        pb = find_playbook(name_or_path)
    except (PlaybookError, OSError) as e:
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(1) from e
    console.print(
        Panel.fit(
            f"[bold]{pb.name}[/bold]  v{pb.version}  ({pb.intensity})\n"
            f"{pb.description}\n"
            f"Authors: {', '.join(pb.authors) or '-'}\n"
            f"Source:  {pb.path}",
            title="Playbook",
        )
    )

    if pb.inputs:
        inp_tbl = Table(title="Inputs")
        inp_tbl.add_column("Name", style="cyan")
        inp_tbl.add_column("Required")
        inp_tbl.add_column("Default")
        inp_tbl.add_column("Prompt")
        for n, spec in pb.inputs.items():
            inp_tbl.add_row(n, "yes" if spec.required else "no", spec.default or "-", spec.prompt or "-")
        console.print(inp_tbl)

    plan = plan_phases(pb, findings=[])
    ph_tbl = Table(title="Phases")
    ph_tbl.add_column("#", justify="right")
    ph_tbl.add_column("Phase", style="cyan")
    ph_tbl.add_column("Tools")
    ph_tbl.add_column("Depends on")
    ph_tbl.add_column("Condition")
    ph_tbl.add_column("Manual")
    for i, (phase, _will, _reason) in enumerate(plan, 1):
        ph_tbl.add_row(
            str(i),
            phase.id,
            ", ".join(phase.tools) or "-",
            ", ".join(phase.depends_on) or "-",
            phase.condition or "-",
            "yes" if phase.manual else "no",
        )
    console.print(ph_tbl)


@playbook_app.command("validate")
def playbook_validate(
    name_or_path: str = typer.Argument(..., help="Playbook name (as listed) or path to a YAML file")
):
    """Lint a playbook against the schema. Accepts a discoverable playbook name
    (e.g. 'web-app-quick') or a path to a YAML file."""
    from engine.playbook import PlaybookError, check_args, find_playbook

    # find_playbook resolves a discoverable name OR a filesystem path (it calls
    # load_playbook internally for a path) and raises PlaybookError otherwise, so
    # a single try/except covers both the not-found and invalid-YAML cases.
    try:
        pb = find_playbook(name_or_path)
        check_args(pb)
    except (PlaybookError, OSError) as e:
        console.print(f"[red]invalid:[/red] {_plain(e)}")
        raise typer.Exit(1) from e
    console.print(f"[green]OK {pb.name} (v{pb.version}) - {len(pb.phases)} phases[/green]")


def _playbook_login(profile_name: str) -> Any:
    """The login a playbook's ``auth_profile`` stands for. Raises ``PlaybookError`` when it cannot be used."""
    from cli.auth_profiles import ProfileError, get_profile
    from cli.auth_profiles import resolve as resolve_profile
    from cli.credential_resolvers import SecurityError
    from engine.auth_session import WebAuthenticator
    from engine.playbook import PlaybookError

    try:
        prof = get_profile(profile_name)
        secret = resolve_profile(prof)
    except (ProfileError, SecurityError, OSError) as e:
        raise PlaybookError(f"auth_profile {profile_name!r}: {e}") from e
    if prof.flow == "bearer" and secret.token is not None:
        return WebAuthenticator(flow="bearer_static", bearer_token=secret.token.reveal())
    if prof.flow not in ("form_post", "bearer") or secret.password is None:
        raise PlaybookError(f"auth_profile {profile_name!r}: flow {prof.flow!r} gave no login a playbook can use")
    return WebAuthenticator(
        flow=prof.flow,
        login_url=prof.login_url,
        username=prof.username,
        password=secret.password.reveal(),
        username_field=prof.username_field,
        password_field=prof.password_field,
        success_marker=prof.success_marker,
        body_shape=prof.body_shape or "json",
        token_path=prof.token_path or "token",
    )


@playbook_app.command("run")
def playbook_run(
    name_or_path: str = typer.Argument(..., help="Playbook name or path"),
    inputs: list[str] = typer.Option([], "--input", "-i", help="key=value; repeatable"),
    dry_run: bool = typer.Option(True, "--dry-run/--execute", help="Plan only (default) or execute"),
):
    """Plan (default) or execute a playbook.

    Dry-run prints the phase order and gating decisions. ``--execute``
    runs installed tools and built-in scanners against ``target``,
    skips missing binaries and manual wrap-up phases, and stores
    findings on a new engagement.
    """
    from engine.playbook import PlaybookError, check_args, find_playbook, plan_phases, resolve_inputs

    try:
        pb = find_playbook(name_or_path)
        check_args(pb)
    except (PlaybookError, OSError) as e:
        console.print(f"[red]{_plain(e)}[/red]")
        raise typer.Exit(1) from e

    provided = {}
    for item in inputs:
        if "=" not in item:
            console.print(f"[yellow]skipping malformed input: {_plain(item)}[/yellow]")
            continue
        k, v = item.split("=", 1)
        provided[k.strip()] = v.strip()

    try:
        resolved = resolve_inputs(pb, provided)
    except PlaybookError as e:
        console.print(f"[red]{_plain(e)}[/red]\n[dim]Pass it with --input name=value.[/dim]")
        raise typer.Exit(2) from e
    console.print(Panel.fit(f"[bold]{pb.name}[/bold] - inputs: {_plain(resolved)}", title="Playbook Run"))

    # Conditions look at findings, and there are none before the run.
    undecided: set[str] = set()
    for phase, will_run, reason in plan_phases(pb, findings=[]):
        waits_for = [d for d in phase.depends_on if d in undecided]
        if phase.manual:
            status = "[yellow]MANUAL[/yellow]"
        elif waits_for or (phase.condition and "condition error" not in reason):
            undecided.add(phase.id)
            when = f"after {', '.join(waits_for)}" if waits_for else phase.condition
            status = f"[cyan]DECIDED DURING THE RUN[/cyan] ({_plain(when)})"
        else:
            status = "[green]RUN[/green]" if will_run else f"[yellow]SKIP[/yellow] ({_plain(reason)})"
        console.print(f"  {status}  {phase.id}  tools={_plain(phase.tools or '-')}")

    if not dry_run:
        import asyncio
        import sys

        from engine import aup_consent
        from engine.findings_db import FindingsDB
        from engine.playbook_runner import PlaybookRunner
        from engine.scope import build_enforcer
        from tools.registry import ToolRegistry

        if not aup_consent.ensure_consent(interactive=sys.stdin.isatty()):
            console.print("[red]AUP not accepted. Nothing was run.[/red]")
            raise typer.Exit(code=2)

        excluded = _load_settings().scope.get("excluded_targets")
        try:
            scope = build_enforcer((resolved.get("target") or "").strip(), excluded=excluded)
        except ValueError as e:
            console.print(f"[red]{_plain(e)}[/red]\nNothing was run.")
            raise typer.Exit(2) from e

        async def _execute() -> dict:
            db = FindingsDB()
            try:
                login = _playbook_login(pb.auth_profile) if pb.auth_profile else None
                runner = PlaybookRunner(ToolRegistry(), db, scope=scope, authenticator=login)
                done = await runner.execute(pb, resolved)
                gap = _saved_gap(await db.get_engagement(done.get("engagement_id") or "") or {})
                return {**done, "gap": gap or (done.get("status") == "halted" and "scan halted")}
            finally:
                await db.close()

        try:
            result = asyncio.run(_execute())
        except PlaybookError as e:
            console.print(f"[red]{_plain(e)}[/red]\nNothing was run.")
            raise typer.Exit(2) from e
        console.print(
            f"[green]executed[/green] {pb.name} engagement={result.get('engagement_id')} "
            f"findings={result.get('findings_count', 0)} "
            f"ran={_plain(result.get('tools_run') or '-')} "
            f"skipped={_plain(result.get('tools_skipped') or '-')}"
        )
        for name, why in (result.get("skip_reasons") or {}).items():
            console.print(f"  [yellow]{_plain(name)} did not run:[/yellow] {_plain(why)}")
        if result.get("tools_skipped") and not result.get("tools_run"):
            console.print("[red]No tool ran, so nothing was tested.[/red]")
            raise typer.Exit(_EXIT_INCOMPLETE)
        if result.get("gap"):
            console.print(f"[yellow]The playbook did not finish:[/yellow] {_plain(result['gap'])}")
            raise typer.Exit(_EXIT_INCOMPLETE)


if __name__ == "__main__":
    app()
