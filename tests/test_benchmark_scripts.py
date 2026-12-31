"""A benchmark run that failed must not be published as a result."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from benchmarks.scripts import score_juiceshop
from engine.findings_db import FindingsDB

REPO = Path(__file__).resolve().parents[1]


def _load(path: str):
    spec = importlib.util.spec_from_file_location(Path(path).stem, REPO / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _save_scan(path: Path, status: str, reason: str = "", findings: int = 0) -> None:
    db = FindingsDB(str(path))
    try:
        scan = await db.create_engagement(target="http://t.test", scope="web", intensity="normal")
        for n in range(findings):
            await db.add_finding(
                {"engagement_id": scan["id"], "title": f"SQL injection {n}", "severity": "high", "category": "sqli", "target": f"http://t.test/{n}"}
            )
        await db.update_engagement_status(scan["id"], status, reason=reason)
    finally:
        await db.close()


@pytest.mark.parametrize(
    "rc, scan, code, line",
    [
        (0, ("completed", "", 0), 0, "YES"),
        (0, ("completed", "", 1), 1, "NO"),
        (0, ("failed", "http://t.test did not answer", 0), 2, "NOT MEASURED"),
        (0, ("completed", "failed phases: web", 0), 2, "NOT MEASURED"),
        (3, None, 2, "NOT MEASURED"),
        (0, None, 2, "NOT MEASURED"),
    ],
)
async def test_a_sweep_that_did_not_finish_is_not_a_clean_one(tmp_path, monkeypatch, capsys, rc, scan, code, line):
    sweep = _load("benchmarks/clean_fp_sweep.py")
    monkeypatch.setattr(sweep, "REPO", tmp_path)
    monkeypatch.setattr(sweep, "_start_cleanapp", MagicMock())
    monkeypatch.setattr(sweep, "_run_sweep", lambda db_path: (rc, "log"))
    if scan:
        # main() removes an old database first, so save the scan where the sweep would.
        await _save_scan(tmp_path / "scan.db", scan[0], scan[1], scan[2])
        monkeypatch.setattr(sweep, "_run_sweep", lambda db_path: ((tmp_path / "scan.db").rename(db_path), (rc, "log"))[1])
    assert sweep.main() == code
    clean = next(row for row in capsys.readouterr().out.splitlines() if row.startswith("clean "))
    assert line in clean


@pytest.fixture
def juice(tmp_path, monkeypatch):
    module = _load("scripts/benchmark_juice_shop.py")
    monkeypatch.setattr(module, "ARTIFACT_DIR", tmp_path / "results")
    module.ARTIFACT_DIR.mkdir()
    monkeypatch.setattr(module, "ZAP_DIR", tmp_path)
    (tmp_path / "zap.sh").touch()
    monkeypatch.setattr(module.shutil, "which", lambda name: name)
    monkeypatch.setattr(module, "start_juice_shop", MagicMock())
    monkeypatch.setattr(module, "stop_juice_shop", MagicMock())
    monkeypatch.setattr(module, "count_solved_challenges", lambda: 7)
    return module


def _rows(juice) -> list[str]:
    csv = juice.ARTIFACT_DIR / "solved-challenges.csv"
    return [",".join(row.split(",")[:2]) for row in csv.read_text().splitlines()[1:]] if csv.exists() else []


async def test_a_ptai_run_that_saved_nothing_does_not_take_an_older_scan(tmp_path, monkeypatch, juice):
    monkeypatch.setenv("HOME", str(tmp_path))
    users_db = tmp_path / ".local/share/zidonghua-shentou/findings.db"
    users_db.parent.mkdir(parents=True)
    await _save_scan(users_db, "completed", findings=2)
    monkeypatch.setattr(juice.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 2, "", "no such option"))
    assert juice.main(["x", "ptai-sweep:unauthed"]) == 1
    assert _rows(juice) == []
    assert not (juice.ARTIFACT_DIR / "ptai-sweep/unauthed-findings.json").exists()


@pytest.mark.parametrize("status, reason, rows", [("completed", "", ["ptai-sweep,unauthed"]), ("failed", "no answer", [])])
async def test_a_ptai_run_counts_when_its_scan_finished(tmp_path, monkeypatch, juice, status, reason, rows):
    await _save_scan(tmp_path / "scan.db", status, reason, findings=1)

    def run(cmd, env=None, **kwargs):
        (tmp_path / "scan.db").rename(env["PTAI_DB_PATH"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(juice.subprocess, "run", run)
    assert juice.main(["x", "ptai-sweep:unauthed"]) == (0 if rows else 1)
    assert _rows(juice) == rows
    if rows:
        assert len(json.loads((juice.ARTIFACT_DIR / "ptai-sweep/unauthed-findings.json").read_text())) == 1


def test_nuclei_keeps_what_it_found_until_the_cap_and_a_failure_is_no_row(monkeypatch, juice):
    results = juice.ARTIFACT_DIR / "nuclei"

    def run(cmd, timeout=None, **kwargs):
        if any("Bearer" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 1, "", "no templates found")
        (results / "unauthed/findings.jsonl").write_text("{}\n")
        raise subprocess.TimeoutExpired(cmd, timeout, output=b"partial")

    monkeypatch.setattr(juice, "juice_login", lambda: "jwt")
    monkeypatch.setattr(juice.subprocess, "run", run)
    assert juice.main(["x", "nuclei"]) == 1
    assert _rows(juice) == ["nuclei,unauthed"]


def test_an_unknown_mode_runs_nothing(monkeypatch, juice):
    monkeypatch.setattr(juice.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    assert juice.main(["x", "nuclei:auth"]) == 1
    assert _rows(juice) == []


@pytest.mark.parametrize(
    "findings, code, precision",
    [
        ([], 2, None),
        ([{"title": "Server header", "verdict": "candidate"}], 2, None),
        ([{"title": "SQL Injection in login", "verdict": "verified"}], 0, 1.0),
        # A proof counts even if its title names no challenge: hits by title are secondary.
        ([{"title": "JWT alg none accepted", "verdict": "verified"}], 0, 1.0),
        ([{"title": "SQL Injection in login", "verdict": "refuted"}], 2, 0.0),
    ],
)
def test_the_scorer_fails_a_run_that_proved_nothing(tmp_path, capsys, findings, code, precision):
    challenges = tmp_path / "challenges.yml"
    challenges.write_text("- key: sql\n  name: Login Injection\n  category: Injection\n  tags: []\n")
    dump = tmp_path / "findings.json"
    dump.write_text(json.dumps(findings))
    assert score_juiceshop.main(dump, challenges, tmp_path / "out") == code
    assert json.loads((tmp_path / "out/manifest.json").read_text())["precision"] == precision
    assert ("100.00%" in capsys.readouterr().out) == (precision == 1.0)
