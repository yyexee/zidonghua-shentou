"""The GitHub Action hands its inputs to ptai as data."""

from pathlib import Path

import yaml
from typer.testing import CliRunner

from cli.main import app

ROOT = Path(__file__).parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def test_no_input_is_pasted_into_a_shell_command():
    commands = [step["run"] for step in ACTION["runs"]["steps"] if "run" in step]
    assert any("ptai start" in c for c in commands)
    assert not [c for c in commands if "${{" in c]


def test_no_workflow_pastes_text_someone_typed_into_a_shell_command():
    typed = ("github.event.", "inputs.", "github.head_ref", "github.ref_name", "steps.meta.")
    assert WORKFLOWS
    for path in WORKFLOWS:
        jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
        commands = [step["run"] for job in jobs.values() for step in job.get("steps", []) if "run" in step]
        pasted = [part.split("}}")[0] for command in commands for part in command.split("${{")[1:]]
        assert not [p for p in pasted if any(t in p for t in typed)], path.name


def test_an_image_built_by_hand_is_built_from_the_tag_it_carries():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "docker.yml").read_text(encoding="utf-8"))
    checkout = workflow["jobs"]["build"]["steps"][0]
    assert "actions/checkout" in checkout["uses"]
    assert "github.event.inputs.tag" in checkout["with"]["ref"]


def test_a_target_that_looks_like_an_option_stays_a_target():
    """`--help` as the target would print the help, exit 0 and pass the build."""
    result = CliRunner().invoke(app, ["start", "--ci", "--no-llm", "--", "--help"], env={"PENTEST_AI_AUP_ACCEPTED": "1"})
    assert result.exit_code != 0
