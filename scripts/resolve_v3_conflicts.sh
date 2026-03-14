#!/usr/bin/env bash
set -euo pipefail

# Resolve known V3 merge conflicts by taking this branch's curated versions.
# Usage:
#   scripts/resolve_v3_conflicts.sh --apply
#   scripts/resolve_v3_conflicts.sh --check

FILES=(
  "README.md"
  "SOCMINT_IDENTITY_OPERATIONS_GUIDE.md"
  "framework/modules/osint/identity_fusion.py"
  "tests/test_identity_fusion_module.py"
)

mode="check"
if [[ "${1:-}" == "--apply" ]]; then
  mode="apply"
elif [[ "${1:-}" == "--check" || -z "${1:-}" ]]; then
  mode="check"
else
  echo "Usage: $0 [--check|--apply]" >&2
  exit 2
fi

# Ensure we're in a git repo
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Not inside a git repository." >&2
  exit 1
fi

unmerged=0
for f in "${FILES[@]}"; do
  if git ls-files -u -- "$f" | grep -q .; then
    unmerged=$((unmerged + 1))
    echo "conflict: $f"
  fi
done

if [[ "$mode" == "check" ]]; then
  if [[ "$unmerged" -eq 0 ]]; then
    echo "No V3 target conflicts detected in tracked files."
  else
    echo "Detected $unmerged conflicted file(s). Run with --apply to resolve."
    exit 1
  fi
  exit 0
fi

if [[ "$unmerged" -eq 0 ]]; then
  echo "No V3 target conflicts detected; nothing to apply."
  exit 0
fi

for f in "${FILES[@]}"; do
  if git ls-files -u -- "$f" | grep -q .; then
    git checkout --ours -- "$f"
    git add "$f"
    echo "resolved (ours): $f"
  fi
done

echo "Resolved conflicts for known V3 files."
echo "Next: git commit -m 'Resolve V3 merge conflicts'"
