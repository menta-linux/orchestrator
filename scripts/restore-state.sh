#!/usr/bin/env bash
# Restore the newest orchestrator-state artifact among the finished weekly and reconcile runs (a failed run uploads its state too, and dropping it would forget what it dispatched). State flows weekly -> reconcile -> weekly ...: the
# freshest snapshot is whichever of the two finished last, never "the last reconcile" or "the last weekly" by workflow.
set -u
mkdir -p state
ids=$( { for wf in weekly.yml reconcile.yml; do
           gh run list --workflow "$wf" --status completed --limit 6 --json databaseId,createdAt --jq '.[]|"\(.createdAt) \(.databaseId)"'
         done; } | sort -r | awk '{print $2}')
for id in $ids; do
  if gh run download "$id" --name orchestrator-state --dir state >/dev/null 2>&1; then
    echo "restored state from run $id"
    exit 0
  fi
done
echo "no earlier state found (first run)"
