#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/10minuteremail}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Installing GitHub ruleset on ${REPO}..."
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" \
  --input "${SCRIPT_DIR}/main-rules.json"

echo "Verifying active rulesets on ${REPO}:"
gh api "/repos/${REPO}/rulesets" --jq '.[] | {id, name, enforcement}'
