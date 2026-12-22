#!/usr/bin/env bash
# fetch-logs.sh <out-dir> <run-id>... : saves the log of every
# "java-vendors / java on <vendor> <jdk>" job of the given workflow runs as
# <out-dir>/<MMDD>-<vendor>-<jdk>.log, through the REST API only.
set -euo pipefail
OUT=$1; shift
REPO_SLUG=emindeniz99/apple-purchase-receipt-verifier
mkdir -p "$OUT"
for run in "$@"; do
  day=$(gh api "repos/$REPO_SLUG/actions/runs/$run" --jq '.created_at[5:7] + .created_at[8:10]')
  for page in 1 2; do
    gh api "repos/$REPO_SLUG/actions/runs/$run/jobs?per_page=100&page=$page" \
      --jq '.jobs[] | select(.name | startswith("java-vendors / java on ")) | [.id, (.name | sub("java-vendors / java on "; "") | gsub(" "; "-"))] | @tsv'
  done | while IFS=$'\t' read -r id leg; do
    gh api "repos/$REPO_SLUG/actions/jobs/$id/logs" > "$OUT/$day-$leg.log"
  done
done
