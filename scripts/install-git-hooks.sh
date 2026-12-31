#!/usr/bin/env bash
# Run scripts/quick-check.sh before every push. Once per clone:
#
#   bash scripts/install-git-hooks.sh
#
# The hook only calls the script, so it never goes out of date.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# A worktree has a .git file and keeps its hooks in the main clone, so ask git.
HOOK="$(git rev-parse --git-path hooks)/pre-push"
mkdir -p "$(dirname "$HOOK")"

if [[ -e "$HOOK" ]] && ! grep -q "zidonghua-shentou pre-push hook" "$HOOK"; then
    echo "error: $HOOK exists and is not ours; nothing was changed"
    exit 1
fi

cat > "$HOOK" <<'PREPUSH'
#!/usr/bin/env bash
# zidonghua-shentou pre-push hook
exec bash "$(git rev-parse --show-toplevel)/scripts/quick-check.sh"
PREPUSH
chmod +x "$HOOK"
echo "installed $HOOK"
