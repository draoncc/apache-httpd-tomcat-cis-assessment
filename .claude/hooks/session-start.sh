#!/usr/bin/env bash
# SessionStart: refresh origin and warn when this checkout lags origin/main,
# so agents don't read stale docs before entering a worktree.
# A failed fetch leaves origin/main stale, so say so instead of staying quiet.
if ! git fetch --quiet origin 2>/dev/null; then
  echo "git fetch origin failed: origin/main may be stale; run git fetch" \
    "before trusting this checkout's docs."
fi
behind=$(git rev-list --count HEAD..origin/main 2>/dev/null) || exit 0
if [ "$behind" -gt 0 ]; then
  echo "This checkout is $behind commit(s) behind origin/main. Read repo docs" \
    "(CODING_STANDARDS.md, benchmarks/*.yml) inside a worktree or via" \
    "git show origin/main:<path>."
fi
