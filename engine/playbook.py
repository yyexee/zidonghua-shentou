"""YAML playbook engine for zidonghua-shentou.

A playbook encodes a methodology: an ordered list of phases, each with tools
to invoke, optional gating conditions against the live findings DB, and
optional dependencies on earlier phases. Playbooks are how pentesters share
repeatable testing approaches the same way Nuclei templates share detection
rules.

This module handles: parsing, validating, listing, and previewing
playbooks. Execution is ``PlaybookRunner`` (``ptai playbook run --execute``).
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .playbook_conditions import ConditionContext, eval_condition

logger = logging.getLogger("zidonghua-shentou.playbook")

_BUILTIN_DIR = Path(__file__).resolve().parent.parent / "playbooks" / "builtin"
_USER_DIR = Path.home() / ".zidonghua-shentou" / "playbooks"


class PlaybookError(Exception):
    """Raised on any invalid playbook state."""


def _text(raw: dict[str, Any], key: str, default: str = "") -> str:
    """The text under ``key``. A key with nothing after it is None in YAML and counts as left out."""
    value = raw.get(key)
    return default if value is None else str(value)


def _texts(raw: dict[str, Any], key: str) -> list[str]:
    """The list under ``key``. A single value may stand there without a list."""
    value = raw.get(key)
    if value is None:
        return []
    if isinstance(value, dict):
        raise PlaybookError(f"{key!r} must be a list")
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


@dataclass
class PlaybookInput:
    name: str
    required: bool = False
    default: str = ""
    prompt: str = ""

    @classmethod
    def from_raw(cls, name: str, raw: Any) -> PlaybookInput:
        if isinstance(raw, dict):
            return cls(
                name=name,
                required=bool(raw.get("required", False)),
                default=_text(raw, "default"),
                prompt=_text(raw, "prompt"),
            )
        return cls(name=name, default="" if raw is None else str(raw))


@dataclass
class Phase:
    id: str
    tools: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    condition: str = ""
    args: dict[str, str] = field(default_factory=dict)
    manual: bool = False
    checklist: list[str] = field(default_factory=list)

    @classmethod
    def from_raw(cls, raw: Any) -> Phase:
        if not isinstance(raw, dict) or "id" not in raw:
            raise PlaybookError("phase missing required field 'id'")
        args = raw.get("args") or {}
        if not isinstance(args, dict):
            raise PlaybookError(f"phase '{raw['id']}': 'args' must map a tool to its flags, as in nmap: \"-sV\"")
        return cls(
            id=str(raw["id"]),
            tools=_texts(raw, "tools"),
            depends_on=_texts(raw, "depends_on"),
            condition=_text(raw, "condition"),
            args={k: _text(args, k) for k in args},
            manual=bool(raw.get("manual", False)),
            checklist=_texts(raw, "checklist"),
        )


@dataclass
class Playbook:
    name: str
    description: str = ""
    version: str = "0.1.0"
    authors: list[str] = field(default_factory=list)
    intensity: str = "normal"
    inputs: dict[str, PlaybookInput] = field(default_factory=dict)
    phases: list[Phase] = field(default_factory=list)
    path: str = ""
    auth_profile: str = ""  # name of an auth profile to use for the whole playbook run

    @classmethod
    def from_dict(cls, raw: Any, path: str = "") -> Playbook:
        if not isinstance(raw, dict) or raw.get("name") is None:
            raise PlaybookError(f"{path or 'playbook'}: missing required 'name'")
        if not raw.get("phases"):
            raise PlaybookError(f"{raw['name']}: must declare at least one phase")
        if not isinstance(raw["phases"], list):
            raise PlaybookError(f"{raw['name']}: 'phases' must be a list")

        inputs_raw = raw.get("inputs") or {}
        if not isinstance(inputs_raw, dict):
            raise PlaybookError(f"{raw['name']}: 'inputs' must be a mapping")

        # Refuse to load any playbook that has bare credential keys.
        for forbidden in ("password", "token", "secret"):
            if forbidden in raw:
                raise PlaybookError(
                    f"{raw['name']}: refusing to load playbook with bare {forbidden!r} key. "
                    f"Use auth_profile: <name> instead, and store credentials via "
                    f"`zidonghua-shentou auth profile add`."
                )

        return cls(
            name=str(raw["name"]),
            description=_text(raw, "description"),
            version=_text(raw, "version", "0.1.0"),
            authors=_texts(raw, "authors"),
            intensity=_text(raw, "intensity", "normal"),
            inputs={n: PlaybookInput.from_raw(n, v) for n, v in inputs_raw.items()},
            phases=[Phase.from_raw(p) for p in raw["phases"]],
            path=path,
            auth_profile=_text(raw, "auth_profile"),
        )

    def validate(self) -> None:
        """Raise ``PlaybookError`` on semantic issues (dupes, dangling deps, ...)."""
        seen: set[str] = set()
        for phase in self.phases:
            if phase.id in seen:
                raise PlaybookError(f"{self.name}: duplicate phase id '{phase.id}'")
            seen.add(phase.id)
        earlier: set[str] = set()
        for phase in self.phases:
            for dep in phase.depends_on:
                if dep not in seen:
                    raise PlaybookError(
                        f"{self.name}: phase '{phase.id}' depends on unknown phase '{dep}'"
                    )
                if dep not in earlier:
                    # Phases run in the order they are written.
                    raise PlaybookError(f"{self.name}: phase '{phase.id}' depends on '{dep}', which has to come before it")
            earlier.add(phase.id)
            try:
                eval_condition(phase.condition, ConditionContext())
            except Exception as e:
                raise PlaybookError(f"{self.name}: phase '{phase.id}' has a condition that cannot be read: {e}") from e
        if self.intensity not in {"stealth", "normal", "aggressive"}:
            raise PlaybookError(
                f"{self.name}: intensity must be stealth|normal|aggressive (got '{self.intensity}')"
            )


def load_playbook(path: str | Path) -> Playbook:
    """Load and validate a single playbook from a YAML file."""
    p = Path(path)
    if not p.exists():
        raise PlaybookError(f"playbook not found: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise PlaybookError(f"{p}: invalid YAML: {e}") from e
    except (OSError, ValueError) as e:  # ValueError: not UTF-8, or a date that does not exist
        raise PlaybookError(f"{p}: cannot be read: {e}") from e
    pb = Playbook.from_dict(data, path=str(p))
    pb.validate()
    return pb


def discover_playbooks(extra_dirs: list[Path] | None = None) -> list[Playbook]:
    """Return all playbooks found under builtin + user + extra directories."""
    dirs: list[Path] = [_BUILTIN_DIR, _USER_DIR]
    if extra_dirs:
        dirs.extend(extra_dirs)
    seen: set[str] = set()
    out: list[Playbook] = []
    for d in dirs:
        if not d.exists():
            continue
        for f in sorted(d.glob("*.yaml")):
            try:
                pb = load_playbook(f)
            except PlaybookError as e:
                logger.warning("skipped %s, which is not a valid playbook: %s", f, e)
                continue
            if pb.name in seen:
                continue
            seen.add(pb.name)
            out.append(pb)
    return out


def find_playbook(name_or_path: str) -> Playbook:
    """Resolve by bare name (searches builtin + user dirs) or by path."""
    p = Path(name_or_path)
    if p.exists() and p.is_file():
        return load_playbook(p)
    for pb in discover_playbooks():
        if pb.name == name_or_path:
            return pb
    raise PlaybookError(
        f"playbook '{name_or_path}' not found (searched {_BUILTIN_DIR} and {_USER_DIR})"
    )


def decide_phase(phase: Phase, ctx: ConditionContext, skipped: set[str]) -> tuple[bool, str]:
    """(will_run, reason) for the next phase, noted in ``ctx`` and ``skipped`` for the phases after it.

    ``ctx.findings`` must hold what the phases before it found, so a run asks
    this right before each phase.
    """
    reason = ""
    missing_dep = next((d for d in phase.depends_on if d in skipped), None)
    if missing_dep:
        reason = f"dependency '{missing_dep}' was skipped"
    elif phase.condition:
        try:
            if not eval_condition(phase.condition, ctx):
                reason = f"condition did not match: {phase.condition}"
        except Exception as e:
            reason = f"condition error: {e}"

    if reason:
        skipped.add(phase.id)
    ctx.phase_results[phase.id] = not reason and not phase.manual
    return not reason, reason


def plan_phases(
    playbook: Playbook, findings: list[dict[str, Any]] | None = None
) -> list[tuple[Phase, bool, str]]:
    """Return [(phase, will_run, reason), ...] — honours conditions + depends_on."""
    ctx = ConditionContext(findings=findings or [], phase_results={})
    skipped: set[str] = set()
    return [(phase, *decide_phase(phase, ctx, skipped)) for phase in playbook.phases]


# The flags a phase may add to a tool under ``args``, each with the values it may
# take (None: it takes none). Anything else is refused, because a flag can also
# name another host, lift the rate limit or write a file.
_PORTS = r"[\d,-]+"
_TOOL_FLAGS: dict[str, dict[str, str | None]] = {
    "nmap": {
        "-sS": None, "-sT": None, "-sV": None, "-sC": None, "-Pn": None, "-n": None,
        "-p": _PORTS, "--top-ports": r"\d+",
    },
    "masscan": {"-p": _PORTS},
    "nuclei": {"-t": r"(?!.*\.\.)\w[\w./-]*", "-tags": r"\w[\w,-]*", "-severity": r"[a-z,]+"},
}


def tool_flags(phase: Phase, tool: str) -> list[tuple[str, str | None]]:
    """The flags ``phase.args`` adds to ``tool`` as (flag, value). Raises ``PlaybookError`` for one not allowed."""
    allowed = _TOOL_FLAGS.get(tool, {})
    words = phase.args.get(tool, "").split()
    out: list[tuple[str, str | None]] = []
    while words:
        word = words.pop(0)
        flag, value = word, None
        if re.match(r"-p[\d-]", word):
            flag, value = "-p", word[2:]
        elif allowed.get(word):
            value = words.pop(0) if words else ""
        pattern = allowed.get(flag)
        if flag not in allowed or (pattern and not re.fullmatch(pattern, value or "")):
            raise PlaybookError(
                f"phase '{phase.id}': args for {tool} cannot contain '{word}'. "
                f"Allowed: {' '.join(allowed) or 'none for this tool'}"
            )
        out.append((flag, value))
    return out


def check_args(playbook: Playbook) -> None:
    """Raise ``PlaybookError`` if a phase has ``args`` that would not reach a tool."""
    for phase in playbook.phases:
        for tool in phase.args:
            if tool not in phase.tools:
                raise PlaybookError(f"phase '{phase.id}': args for '{tool}', which is not one of its tools")
            tool_flags(phase, tool)


def builtin_dir() -> Path:
    """Exposed so tests and CLI can locate bundled playbooks."""
    return _BUILTIN_DIR


def user_dir() -> Path:
    return _USER_DIR


def resolve_inputs(playbook: Playbook, provided: dict[str, str]) -> dict[str, str]:
    """Fill defaults + env expansions; raise if a required input is missing."""
    out: dict[str, str] = {}
    for name, spec in playbook.inputs.items():
        value = provided.get(name, spec.default)
        if not value:
            value = os.environ.get(f"PTAI_INPUT_{name.upper()}", "")
        if not value and spec.required:
            raise PlaybookError(f"{playbook.name}: required input '{name}' not provided")
        out[name] = value
    for k, v in provided.items():
        if k not in out:
            out[k] = v
    return out
