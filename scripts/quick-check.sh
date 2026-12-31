#!/usr/bin/env bash
# The checks worth running before every push: lint, types and tests/guards.txt.
# Takes a minute or two. CI runs the same three and the whole suite on top.
#
# On Windows the tests are left to CI, because antivirus software takes the
# scanner's own test payloads for an attack. PTAI_CHECK_TESTS=1 runs them anyway.
#
# Usage: bash scripts/quick-check.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PY=python
for candidate in .venv/bin/python .venv/Scripts/python.exe; do
    if [[ -x "$candidate" ]]; then PY="$candidate"; fi
done
if ! "$PY" -c "import mypy, pytest, ruff" 2>/dev/null; then
    echo "[quick-check] ruff, mypy or pytest is missing. Install them with: pip install -e '.[dev]'"
    exit 1
fi

echo "[quick-check] ruff"
"$PY" -m ruff check .
echo "[quick-check] mypy"
"$PY" -m mypy mcp_server engine tools agents --ignore-missing-imports

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        if [[ "${PTAI_CHECK_TESTS:-}" != 1 ]]; then
            echo "[quick-check] tests: left to CI on Windows"
            exit 0
        fi
        ;;
esac
echo "[quick-check] tests/guards.txt"
grep -vE '^(#|[[:space:]]*$)' tests/guards.txt | xargs "$PY" -m pytest -q --tb=short
