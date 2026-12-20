#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/10minuteremail}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TITLE="Standing Governance Guide: 4-Layer Production Standard & CI Gate"

EXISTING_NUM="$(gh issue list --repo "${REPO}" --state open --search "${TITLE} in:title" --json number --jq '.[0].number // empty')"

if [[ -n "${EXISTING_NUM}" ]]; then
  echo "Updating existing standing guide issue #${EXISTING_NUM}..."
  gh issue edit "${EXISTING_NUM}" --repo "${REPO}" --body-file "${SCRIPT_DIR}/standing-guide-issue.md"
  ISSUE_NUM="${EXISTING_NUM}"
else
  echo "Creating standing guide issue..."
  URL="$(gh issue create --repo "${REPO}" --title "${TITLE}" --body-file "${SCRIPT_DIR}/standing-guide-issue.md")"
  ISSUE_NUM="${URL##*/}"
fi

echo "Standing guide issue #${ISSUE_NUM} ready. Pin it in GitHub UI or via GraphQL pinIssue mutation."
