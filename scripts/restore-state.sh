#!/usr/bin/env bash
# Restore the newest orchestrator-state artifact of a weekly or reconcile run. State flows weekly -> reconcile -> weekly ...
# Artifacts are listed directly: one exists as soon as it is uploaded, while a run's "completed" status can lag behind by seconds, which
# made a reconcile started right after a weekly run restore a stale state. Only artifacts uploaded by weekly.yml / reconcile.yml on this
# repository's main branch are accepted (a pull request must never be able to supply state).
set -u
mkdir -p state
repo="${GH_REPO:?}"
candidates=$(gh api "repos/$repo/actions/artifacts?name=orchestrator-state&per_page=20" --jq '.artifacts[]
  | select((.expired | not) and .workflow_run.head_branch == "main" and .workflow_run.head_repository_id == .workflow_run.repository_id)
  | "\(.created_at) \(.workflow_run.id)"' | sort -r | awk '{print $2}')
for id in $candidates; do
  path=$(gh api "repos/$repo/actions/runs/$id" --jq .path 2>/dev/null)
  case "$path" in .github/workflows/weekly.yml*|.github/workflows/reconcile.yml*) ;; *) continue ;; esac
  if gh run download "$id" --name orchestrator-state --dir state >/dev/null 2>&1; then
    echo "restored state from run $id"
    exit 0
  fi
done
echo "no earlier state found (first run)"
