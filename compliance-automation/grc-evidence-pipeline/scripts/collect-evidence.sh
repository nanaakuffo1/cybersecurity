#!/usr/bin/env bash
# collect-evidence.sh - Pull read-only configuration snapshots for GRC evidence.
#
# Usage:
#   bash collect-evidence.sh <output-dir>
#
# Writes snapshots to <output-dir>. Never writes credentials and never
# modifies the repository. Any snapshot it cannot read is recorded as
# unavailable with a reason, instead of failing the run.
#
# Evidence collected:
#   run-metadata.json       - repository, commit, branch, run id, timestamp
#   git-log.txt             - last 20 commits
#   branch-protection.json  - main branch protection rules (GitHub API, read-only)
#   workflows.txt           - workflow files present in .github/workflows
set -euo pipefail

OUT_DIR="${1:?Usage: collect-evidence.sh <output-dir>}"
mkdir -p "$OUT_DIR"

REPO="${GITHUB_REPOSITORY:-nanaakuffo1/cybersecurity}"
SHA="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
RUN_ID="${GITHUB_RUN_ID:-local}"
BRANCH="${GITHUB_REF_NAME:-$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)}"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "$OUT_DIR/run-metadata.json" <<EOF
{
  "repository": "$REPO",
  "commit_sha": "$SHA",
  "branch": "$BRANCH",
  "run_id": "$RUN_ID",
  "collected_at": "$TIMESTAMP",
  "collector": "collect-evidence.sh"
}
EOF

if git log -20 --pretty=format:'%H %ad %an %s' --date=iso > "$OUT_DIR/git-log.txt" 2>/dev/null; then
  :
else
  echo "git log unavailable in this environment" > "$OUT_DIR/git-log.txt"
fi

if command -v gh >/dev/null 2>&1 && [ -n "${GH_TOKEN:-}" ]; then
  if gh api "repos/$REPO/branches/main/protection" > "$OUT_DIR/branch-protection.json" 2>/dev/null; then
    :
  else
    cat > "$OUT_DIR/branch-protection.json" <<EOF
{
  "status": "unavailable",
  "reason": "branch protection is not configured on main, or the token cannot read it",
  "checked_at": "$TIMESTAMP"
}
EOF
  fi
else
  cat > "$OUT_DIR/branch-protection.json" <<EOF
{
  "status": "unavailable",
  "reason": "gh CLI or GH_TOKEN not available in this environment",
  "checked_at": "$TIMESTAMP"
}
EOF
fi

if [ -d .github/workflows ]; then
  ls -1 .github/workflows > "$OUT_DIR/workflows.txt"
else
  echo "no .github/workflows directory" > "$OUT_DIR/workflows.txt"
fi

echo "Evidence collected in $OUT_DIR"
ls -1 "$OUT_DIR"
