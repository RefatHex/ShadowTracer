#!/usr/bin/env bash
# Optional: re-capture just the four data-heavy views that loaded empty in the main
# run (agents, TI settings, vulnerabilities, ATT&CK coverage) at the readable viewport,
# waiting for their tables to populate. No database changes, no Fig 4.9 seeding.
#   bash shadowtracer/docs/report/capture-r3-tables.sh
set -euo pipefail
ST_URL="${ST_URL:-https://localhost:8443}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT="$REPO/shadowtracer/docs/report/r2new"; mkdir -p "$OUT"
read -r -p "Account email [approver@test.lab]: " CAP_EMAIL
CAP_EMAIL="${CAP_EMAIL:-approver@test.lab}"
read -r -s -p "Password for $CAP_EMAIL: " CAP_PASSWORD; echo
export ST_URL CAP_EMAIL CAP_PASSWORD OUT ONLY
cd "$REPO/shadowtracer/console/frontend"
node e2e/report-screenshots-r3-tables.mjs
echo; echo "Re-captured into: $OUT  (ping Claude to crop + rebuild)"
