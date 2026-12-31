#!/usr/bin/env python3
"""False-positive sweep against a known-clean fixture app.

Runs ptai's full deterministic web sweep (``--no-llm``) against the hardened
fixture in ``tests/cleanapp`` — an app with ZERO planted vulnerabilities whose
routes are deliberately attackable-looking but correctly implemented. Because
nothing there is vulnerable, every finding the sweep emits is a pure false
positive. The script prints the false-positive count (the number that backs the
"no noise" pitch) and lists each one so the source probe is obvious.

This is the public, reproducible counterpart to the private honeypot
catch-rate benchmark: that one measures recall on real bugs, this one measures
precision on a safe surface. Together they are the paired "catches the bug,
doesn't cry wolf on the same shapes" story. Anyone can run it:

    python benchmarks/clean_fp_sweep.py

Unlike the honeypot benchmark it embeds no answer key, so it lives in the public
repo. A green run (0 false positives) is the launch-credibility gate; a non-zero
run names exactly which probe to fix. Exit code 1 means a false positive, 2 that
the sweep did not finish and so measured nothing.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from benchmarks.scoring.common import is_informational  # noqa: E402

PY = sys.executable
PORT = int(os.environ.get("CLEANAPP_PORT", "4111"))
TARGET = f"http://127.0.0.1:{PORT}"
SWEEP_TIMEOUT_S = 600


def _wait_up(url: str, timeout_s: int = 20) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return True
        except Exception:
            time.sleep(0.4)
    return False


def _start_cleanapp() -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": str(REPO), "CLEANAPP_PORT": str(PORT)}
    proc = subprocess.Popen(
        [PY, "-m", "tests.cleanapp.server"],
        cwd=str(REPO), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if not _wait_up(f"{TARGET}/", 20):
        proc.terminate()
        raise RuntimeError(f"clean fixture app did not come up on :{PORT}")
    return proc


def _run_sweep(db_path: Path) -> tuple[int, str]:
    env = {
        **os.environ,
        "PTAI_DB_PATH": str(db_path),
        "PENTEST_AI_AUP_ACCEPTED": "1",
        "PYTHONPATH": str(REPO),
    }
    cmd = [
        PY, "-c", "from cli.main import app; app()",
        "start", TARGET,
        "--scope", "web", "--no-llm", "--intensity", "normal",
        "--no-sync", "--ci",
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=str(REPO), env=env, timeout=SWEEP_TIMEOUT_S,
            capture_output=True, text=True,
        )
    except subprocess.TimeoutExpired:
        return 124, f"the sweep did not end within {SWEEP_TIMEOUT_S}s"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _why_unfinished(db_path: Path) -> str:
    """Why the sweep did not test the whole app, or "". ``ptai start`` exits 0 for a scan that failed, too."""
    if not db_path.exists():
        return "no scan was saved"
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        row = con.execute("SELECT * FROM engagements ORDER BY created_at DESC LIMIT 1").fetchone()
    finally:
        con.close()
    if not row:
        return "no scan was saved"
    scan = dict(row)
    reason = scan.get("status_reason") or ""
    if scan["status"] == "completed" and not reason:
        return ""
    return f"scan {scan['status']}: {reason or 'no reason recorded'}"


def _read_findings(db_path: Path) -> list[dict]:
    if not db_path.exists():
        return []
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        eid = con.execute(
            "SELECT id FROM engagements ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        if not eid:
            return []
        rows = con.execute(
            "SELECT title, target, severity, category, verdict FROM findings WHERE engagement_id = ? "
            "AND (verdict IS NULL OR verdict != 'unverified')",
            (eid["id"],),
        ).fetchall()
    finally:
        con.close()
    return [dict(r) for r in rows]


def main() -> int:
    db_path = REPO / ".bench_cleanfp.db"
    if db_path.exists():
        db_path.unlink()

    app = _start_cleanapp()
    try:
        rc, log = _run_sweep(db_path)
    finally:
        app.terminate()
        try:
            app.wait(timeout=5)
        except subprocess.TimeoutExpired:
            app.kill()

    findings = _read_findings(db_path)
    # A vulnerability finding asserts a flaw; informational/recon output (path
    # discovery, header-hardening notes) is true context, not a false alarm. On
    # a clean app only a vulnerability finding is a false positive.
    vuln = [f for f in findings if not is_informational(f["category"], f["severity"])]
    info = [f for f in findings if is_informational(f["category"], f["severity"])]

    # Nothing found by a sweep that did not finish is no measurement.
    unfinished = f"ptai exited with {rc}" if rc else _why_unfinished(db_path)

    print("=" * 64)
    print(f"ptai clean-app FP sweep  (sweep rc={rc})")
    print("=" * 64)
    print(f"false positives : {len(vuln)}  (vulnerability findings on a clean app)")
    print(f"clean           : {'NO' if vuln else f'NOT MEASURED ({unfinished})' if unfinished else 'YES'}")
    print(f"informational   : {len(info)}  (recon/hardening context, not false alarms)")
    if vuln:
        print("false positives (severity | title @ target):")
        for f in vuln:
            print(f"  - {f['severity']:<8} {f['title']!r} @ {f['target']}")
    if info:
        print("informational (not counted as FPs):")
        for f in info:
            print(f"  - {f['severity']:<8} {f['title']!r} @ {f['target']}")
    if unfinished:
        print("\n[the sweep did not finish; tail of sweep log]")
        print("\n".join(log.splitlines()[-15:]))
    # 1: a vulnerability finding (a real FP) appeared. 2: nothing was measured.
    return 1 if vuln else 2 if unfinished else 0


if __name__ == "__main__":
    raise SystemExit(main())
