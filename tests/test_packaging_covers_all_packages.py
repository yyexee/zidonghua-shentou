"""Every top-level package in the repo must actually ship in the wheel.

`api/` existed, imported cleanly, was covered by tests, and was **not** in
`[tool.setuptools.packages.find] include`. So it never went into the wheel, and
`ptai serve` raised `ModuleNotFoundError: No module named 'api'` for every
pip-installed user while working perfectly from a source checkout. Reported by
@mango00y against 1.2.1 and still live in 1.3.0.

This is the packaging flavour of the failure mode that runs through this
codebase: something that looks present and working from where the developer sits
is absent where the user sits. A source checkout puts the repo root on sys.path,
which hides a missing package completely.

The check compares directories on disk against the include patterns, so adding a
new top-level package fails here until packaging is updated.
"""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Not shipped, deliberately.
_NOT_SHIPPED = {"tests"}


def _repo_packages() -> set[str]:
    """Top-level directories that are importable Python packages."""
    out = set()
    for name in os.listdir(_ROOT):
        path = os.path.join(_ROOT, name)
        if not os.path.isdir(path) or name.startswith((".", "_")):
            continue
        if os.path.isfile(os.path.join(path, "__init__.py")):
            out.add(name)
    return out - _NOT_SHIPPED


def _setuptools_config() -> dict:
    with open(os.path.join(_ROOT, "pyproject.toml"), "rb") as fh:
        return tomllib.load(fh)["tool"]["setuptools"]


def _include_patterns() -> list[str]:
    return _setuptools_config()["packages"]["find"]["include"]


def test_every_package_is_covered_by_packaging():
    packages = _repo_packages()
    patterns = _include_patterns()

    missing = sorted(
        pkg for pkg in packages
        if not any(fnmatch.fnmatch(pkg, pat) for pat in patterns)
    )

    assert not missing, (
        f"these packages exist in the repo but no pattern in "
        f"[tool.setuptools.packages.find] include matches them: {missing}. "
        f"They will be absent from the wheel, so anything importing them raises "
        f"ModuleNotFoundError for pip-installed users while working fine from a "
        f"source checkout. Add '<name>*' to the include list. "
        f"Current patterns: {patterns}"
    )


def test_api_specifically_ships():
    """Pinned by name because this one already shipped broken."""
    assert any(
        fnmatch.fnmatch("api", pat) for pat in _include_patterns()
    ), "api/ dropped out of the packaging include list again; ptai serve needs it"


def test_every_data_file_is_in_the_wheel():
    """api/static was in no package-data pattern, so a pip install had no dashboard: `ptai serve` answered 404 on /."""
    root = Path(_ROOT)
    shipped = {
        path
        for package, patterns in _setuptools_config()["package-data"].items()
        for pattern in patterns
        for path in root.joinpath(*package.split(".")).glob(pattern)
    }
    missing = sorted(
        path.relative_to(root).as_posix()
        for package in _repo_packages()
        for path in (root / package).rglob("*")
        if path.is_file() and path.suffix not in (".py", ".pyc") and path not in shipped
    )
    assert not missing, f"no pattern in [tool.setuptools.package-data] matches these files, so pip leaves them out: {missing}"
