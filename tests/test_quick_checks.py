"""The checks that run before the full suite must stay whole.

A guard that points at a renamed file, or a hook that calls a missing script,
would go unnoticed exactly when it is needed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _guards() -> list[str]:
    lines = (ROOT / "tests" / "guards.txt").read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip() and not line.startswith("#")]


def _workflow(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def test_every_guard_exists_once():
    guards = _guards()
    assert guards
    assert [g for g in guards if not (ROOT / g).is_file()] == []
    assert len(guards) == len(set(guards))


def test_the_required_check_keeps_its_name_and_waits_for_nothing():
    """Branch protection asks for "pytest (Python 3.12)", and takes a skipped job for a passed one."""
    job = _workflow("ci.yml")["jobs"]["pytest"]
    assert job["name"] == "pytest (Python ${{ matrix.python-version }})"
    assert "3.12" in job["strategy"]["matrix"]["python-version"]
    assert "needs" not in job
    assert "if" not in job


def test_every_image_that_is_released_is_built_on_a_pull_request():
    jobs = _workflow("docker.yml")["jobs"]

    def targets(job: str) -> set[str]:
        return {step["with"]["target"] for step in jobs[job]["steps"] if "target" in step.get("with", {})}

    assert targets("build") <= targets("verify")


@pytest.mark.skipif(sys.platform == "win32", reason="runs a bash script")
def test_the_push_hook_runs_the_quick_check(tmp_path):
    """Also in a worktree, whose .git is a file, and on the first push of a new branch."""

    def git(*args: str, cwd: Path) -> None:
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", *identity, *args], cwd=cwd, env=env, check=True, capture_output=True)

    remote, clone, tree = tmp_path / "remote.git", tmp_path / "clone", tmp_path / "tree"
    git("init", "--bare", str(remote), cwd=tmp_path)
    git("init", "-b", "main", str(clone), cwd=tmp_path)
    (clone / "scripts").mkdir()
    (clone / "scripts" / "install-git-hooks.sh").write_bytes((ROOT / "scripts" / "install-git-hooks.sh").read_bytes())
    (clone / "scripts" / "quick-check.sh").write_text("echo ran >> ../calls; exit 1\n", encoding="utf-8")
    git("add", ".", cwd=clone)
    git("commit", "-m", "x", cwd=clone)
    git("remote", "add", "origin", str(remote), cwd=clone)
    git("worktree", "add", "-b", "new", str(tree), cwd=clone)

    subprocess.run(["bash", "scripts/install-git-hooks.sh"], cwd=tree, check=True, capture_output=True)
    with pytest.raises(subprocess.CalledProcessError):
        git("push", "origin", "new", cwd=tree)
    assert (tmp_path / "calls").read_text(encoding="utf-8") == "ran\n"
