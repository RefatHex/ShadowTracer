#!/usr/bin/env bash
# Undo inject-lab-ioc.sh: remove the lab-test 45.33.32.50 IOC + its matches + source (TEST TENANT
# ONLY). Runs as the owner role via the postgres container: incident_ti (the matcher's match rows,
# which FK-reference the IOC) is not writable by the ti-sync app role, so this does NOT go through
# ti-sync like inject does.
set -euo pipefail
cd "$(dirname "$0")"
TK=6da85d3ba8d9b0974ea6d3e712575eca   # shadowtracer-lab-test
docker compose exec -T postgres sh -c "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -v ON_ERROR_STOP=1 <<SQL
delete from incident_ti where ioc_id in (select id from iocs where tenant_key='$TK' and value='45.33.32.50');
delete from ioc_sightings where source_id in (select id from ti_sources where name='lab-test');
delete from iocs where tenant_key='$TK' and value='45.33.32.50';
delete from ti_sources where name='lab-test';
SQL"
echo "OK lab-test IOC removed"
