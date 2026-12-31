"""Findings must outlive the container that wrote them."""

from pathlib import Path, PurePosixPath

import pytest
import yaml

_SERVICES = yaml.safe_load((Path(__file__).parents[1] / "docker-compose.yml").read_text(encoding="utf-8"))["services"]


@pytest.mark.parametrize("name", sorted(_SERVICES))
def test_the_findings_database_is_on_a_host_folder(name):
    service = _SERVICES[name]
    env = dict(item.split("=", 1) for item in service.get("environment", []))
    mounts = [v.split(":")[1] for v in service.get("volumes", []) if v.startswith(".")]
    database = PurePosixPath(env["PENTEST_AI_DB_PATH"])
    assert any(database.is_relative_to(mount) for mount in mounts), (str(database), mounts)
