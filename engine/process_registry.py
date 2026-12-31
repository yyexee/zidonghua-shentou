"""Live process registry for security tool subprocesses.

Every SecurityTool.execute() that spawns an asyncio subprocess registers
its PID, tool name, and target here. Operators can then list running
processes (`ptai ps`), kill one (`ptai kill <pid>`), or query the
registry from MCP clients via list_processes / kill_process tools.

Threading model: the registry is a plain dict keyed by PID with a
threading.Lock for mutation. Reads return a snapshot copy so callers
can safely iterate without holding the lock.

The registry is process-local. ptai runs in a single process per
engagement, so this is sufficient. For cross-process tracking you'd
need a row in findings_db or a Redis hash, neither of which the
current operational model needs.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from types import FrameType
from typing import Any

logger = logging.getLogger("zidonghua-shentou.process_registry")

# Windows has no SIGKILL; kill_tree() uses taskkill there. The fallback only
# keeps this module importable.
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)

# Windows access right that lets a process be waited on (winnt.h).
_SYNCHRONIZE = 0x00100000

# Seconds ptai has to save what it has after a signal that ends it.
_WIND_DOWN_S = 15

# Set once such a signal has arrived: a tool started after that is killed at once.
_ending = False


@dataclass
class ProcessRecord:
    pid: int
    tool: str
    target: str
    started_at: float
    engagement_id: str = ""
    cmd: str = ""

    def runtime_seconds(self) -> float:
        return max(0.0, time.time() - self.started_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "tool": self.tool,
            "target": self.target,
            "started_at": self.started_at,
            "runtime_seconds": round(self.runtime_seconds(), 2),
            "engagement_id": self.engagement_id,
            "cmd": self.cmd,
        }


@dataclass
class ProcessRegistry:
    _records: dict[int, ProcessRecord] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def register(self, record: ProcessRecord) -> None:
        with self._lock:
            self._records[record.pid] = record
        if _ending:
            kill_tree(record.pid)

    def unregister(self, pid: int) -> None:
        with self._lock:
            self._records.pop(pid, None)

    def get(self, pid: int) -> ProcessRecord | None:
        with self._lock:
            return self._records.get(pid)

    def list_records(self) -> list[ProcessRecord]:
        with self._lock:
            return list(self._records.values())

    async def kill(self, pid: int, grace_seconds: float = 2.0) -> bool:
        """Send SIGTERM then escalate to SIGKILL if still alive after grace.

        Returns True if a registered tool subprocess was killed, False if
        the PID is not in this registry or no longer alive. The registry
        check is a SAFETY GATE: ptai will only signal PIDs it spawned
        itself, never arbitrary system PIDs the user typed by mistake.
        """
        record = self.get(pid)
        if record is None:
            # Refuse to signal PIDs we did not spawn. This is the guard that
            # prevents `ptai kill 1` (or kill_process MCP call) from
            # terminating init or other unrelated processes on a privileged
            # host or container. List with list_processes() to see what's
            # actually killable.
            logger.info("kill refused: pid=%s not in process registry", pid)
            return False
        if not _pid_alive(pid):
            self.unregister(pid)
            return False

        # First try graceful term. Windows has none (SIGTERM there is
        # TerminateProcess on this one process), so take the whole tree at once
        # while the parent link that finds the children still exists.
        try:
            if sys.platform == "win32":
                kill_tree(pid)
            else:
                _signal_group(pid, signal.SIGTERM)
        except ProcessLookupError:
            self.unregister(pid)
            return False
        except PermissionError:
            logger.warning("no permission to kill pid=%s", pid)
            return False

        # Wait up to grace_seconds for it to die
        deadline = time.time() + max(0.0, grace_seconds)
        while time.time() < deadline:
            if not _pid_alive(pid):
                if sys.platform != "win32":
                    kill_tree(pid)  # what it started may ignore SIGTERM and outlive it
                self.unregister(pid)
                return True
            await asyncio.sleep(0.05)

        # Escalate
        kill_tree(pid)
        # Give the kernel a moment to reap
        await asyncio.sleep(0.05)
        self.unregister(pid)
        return True


def stop_tools_with_ptai() -> None:
    """Make a closed terminal, `kill` or Ctrl-\\ stop the running tools too, as Ctrl-C does.

    Each tool runs in a session of its own, so these signals reach ptai alone
    and the tool would go on scanning without it. Call this once at start-up,
    from the main thread. Nothing to do on Windows, where a tool stays attached
    to the console and closes with it.
    """
    if sys.platform == "win32" or threading.current_thread() is not threading.main_thread():
        return
    for signum in (signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT):
        # Only where the default is in place: under nohup SIGHUP is ignored on purpose.
        if signal.getsignal(signum) == signal.SIG_DFL:
            signal.signal(signum, _end_like_ctrl_c)


def _end_like_ctrl_c(signum: int, frame: FrameType | None) -> None:
    global _ending
    _ending = True
    # A second signal, or a wind-down that hangs, ends ptai the ordinary way:
    # the MCP server can sit in a read of stdin that nothing interrupts.
    signal.signal(signum, signal.SIG_DFL)
    if sys.platform != "win32":
        signal.alarm(_WIND_DOWN_S)
    # The tools go first, whatever happens next. No lock is taken here: the code
    # this interrupted may be holding it.
    for pid in list(_default._records) if _default is not None else []:
        kill_tree(pid)
    # While a scan runs this is asyncio's own handler. It cancels the scan, so
    # execute() records what each tool had printed.
    on_ctrl_c = signal.getsignal(signal.SIGINT)
    if not callable(on_ctrl_c):
        raise KeyboardInterrupt
    on_ctrl_c(signal.SIGINT, frame)


def kill_tree(pid: int) -> None:
    """Hard-kill a tool and everything it started.

    Killing only the process we spawned leaves the real scanner running when
    that process is a launcher: a pip console script, a shell or perl wrapper,
    sudo, or rustscan starting nmap.
    """
    if sys.platform == "win32":
        taskkill = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
        try:
            ended = subprocess.run([taskkill, "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=10, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("could not kill the process tree of pid=%s: %s", pid, e)
            ended = False
        if not ended:
            # taskkill is blocked or too slow: end the tool itself at least.
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGTERM)
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        _signal_group(pid, _SIGKILL)


def _signal_group(pid: int, sig: int) -> None:
    if sys.platform == "win32":
        return
    try:
        leads_group = os.getpgid(pid) == pid
    except ProcessLookupError:
        leads_group = True  # already gone, but what it started may not be
    # execute() starts each tool as its own group leader. Any other group may
    # be the one ptai itself is in.
    if leads_group:
        os.killpg(pid, sig)
    else:
        os.kill(pid, sig)


def _pid_alive(pid: int) -> bool:
    """Cheap liveness check. Returns False on PermissionError too, since a
    process we can't signal is one we can't manage."""
    if sys.platform == "win32":
        # os.kill(pid, 0) is no probe here: signal 0 is CTRL_C_EVENT.
        import _winapi

        try:
            handle = _winapi.OpenProcess(_SYNCHRONIZE, False, pid)
        except OSError:
            return False
        try:
            return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
        finally:
            _winapi.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


# ─── Singleton helper ────────────────────────────────────────────────────

_default: ProcessRegistry | None = None
_default_lock = threading.Lock()


def get_default_registry() -> ProcessRegistry:
    global _default
    with _default_lock:
        if _default is None:
            _default = ProcessRegistry()
        return _default
