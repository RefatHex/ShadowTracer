#!/usr/bin/env bash
# Re-capture the console screenshots at a readable viewport AND capture Fig 4.9
# (a real pending approval + the genuine four-eyes refusal). Run this yourself;
# it prompts for the account and password and never takes them on the command line.
#
#   bash shadowtracer/docs/report/capture-r3.sh
#
# Use ANY test-tenant admin you remember the password for (list is printed below).
# The script temporarily makes that same account the owner of the demo playbook so
# that approving it is refused by four-eyes (the approver cannot own the playbook),
# then restores the owner and deletes the seed. Only the TEST tenant is touched.
set -euo pipefail

ST_URL="${ST_URL:-https://localhost:8443}"
INCIDENT_ID="${INCIDENT_ID:-496013}"
TENANT="6da85d3ba8d9b0974ea6d3e712575eca"
PB="builtin-ti-malicious-ip"
PG=(docker exec -i shadowtracer-lab-postgres-1 psql -U shadowtracer -d shadowtracer -qtAc)
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FE="$REPO/shadowtracer/console/frontend"
OUT="$REPO/shadowtracer/docs/report/r2new"
mkdir -p "$OUT"

echo "Test-tenant admin accounts you can use:"
"${PG[@]}" "SELECT '  - '||email FROM users WHERE tenant_id=10 AND role='admin' ORDER BY id;"
read -r -p "Account email [approver@test.lab]: " CAP_EMAIL
CAP_EMAIL="${CAP_EMAIL:-approver@test.lab}"
read -r -s -p "Password for $CAP_EMAIL: " CAP_PASSWORD; echo
export ST_URL CAP_EMAIL CAP_PASSWORD INCIDENT_ID OUT

CAP_ID=$("${PG[@]}" "SELECT id FROM users WHERE email='${CAP_EMAIL//\'/}' AND tenant_id=10;")
[ -n "$CAP_ID" ] || { echo "No test-tenant account '$CAP_EMAIL' — pick one from the list."; exit 1; }

# Make the capturing user the playbook owner (so four-eyes refuses its own approval),
# saving the real owner to restore afterwards.
OLD_OWNER=$("${PG[@]}" "SELECT COALESCE(promoted_by,'') FROM soar_playbooks WHERE playbook_key='$PB' AND tenant_key='$TENANT';")
"${PG[@]}" "UPDATE soar_playbooks SET promoted_by='$CAP_ID' WHERE playbook_key='$PB' AND tenant_key='$TENANT';" >/dev/null

# Seed ONE real pending block_ip approval on that playbook.
"${PG[@]}" "DELETE FROM soar_actions WHERE reason='four-eyes demo figure';" >/dev/null
SEED_ID=$("${PG[@]}" "INSERT INTO soar_actions
  (tenant_key, incident_id, playbook_key, action_type, target, agent_id, mode, status,
   signals, block_seconds, reason, requested_by, created_at, updated_at)
  VALUES ('$TENANT', $INCIDENT_ID, '$PB', 'block_ip', '203.0.113.77', '064', 'approval', 'requested',
   '[{\"type\":\"rule_match\",\"counts\":true,\"detail\":\"2 rule(s): 5710, 5712\"},{\"type\":\"ti_hit\",\"counts\":true,\"detail\":\"threat-intel match (confidence 80)\"}]'::jsonb,
   3600, 'four-eyes demo figure', 'worker', now(), now())
  RETURNING id;")
echo "owner of $PB -> user $CAP_ID (was '${OLD_OWNER:-none}'); seeded pending approval id=$SEED_ID"

cleanup() {
  "${PG[@]}" "DELETE FROM soar_actions WHERE id=$SEED_ID;" >/dev/null
  if [ -n "$OLD_OWNER" ]; then
    "${PG[@]}" "UPDATE soar_playbooks SET promoted_by='$OLD_OWNER' WHERE playbook_key='$PB' AND tenant_key='$TENANT';" >/dev/null
  else
    "${PG[@]}" "UPDATE soar_playbooks SET promoted_by=NULL WHERE playbook_key='$PB' AND tenant_key='$TENANT';" >/dev/null
  fi
  echo "restored $PB owner and removed seed id=$SEED_ID"
}
trap cleanup EXIT

cd "$FE"
node e2e/report-screenshots-r3.mjs

echo
echo "Screenshots written to: $OUT"
echo "Playbook owner restored and the seeded approval removed. Nothing else changed."
