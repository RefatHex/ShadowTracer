#!/usr/bin/env bash
# TEMP / LAB-ONLY: add 45.33.32.50 as a clearly-labelled "lab-test" IOC, TEST TENANT ONLY,
# so a brute force from it carries a 2nd gate signal (ti_hit) and auto-mode can execute.
# trust 0.6 x source_confidence 1.0 => confidence 60 (>=50 counts as a signal; <75 keeps it on
# the builtin-ssh-brute-force playbook). Remove with deploy/lab/remove-lab-ioc.sh after the demo.
set -euo pipefail
cd "$(dirname "$0")"
docker compose run --rm --no-deps -T ti-sync python3 - <<'PY'
import datetime as dt
from sqlalchemy import create_engine, text
from shadowtracer_intel.sync import database_url
from shadowtracer_intel import store
from shadowtracer_intel.feeds import Observation

TK = "6da85d3ba8d9b0974ea6d3e712575eca"   # shadowtracer-lab-test
now = dt.datetime.now(dt.timezone.utc)
eng = create_engine(database_url())
with eng.begin() as conn:
    sid = store.ensure_source(conn, name="lab-test", kind="manual", tenant_key=TK, trust=0.6)
    obs = Observation("ipv4", "45.33.32.50", source_ref="lab-test-demo",
                      source_info="LAB-ONLY demo IOC (test tenant); remove after SOAR demo",
                      source_confidence=1.0, labels=["lab-only", "demo"],
                      first_seen=now, last_seen=now, valid_until=now + dt.timedelta(days=30))
    counts = store.apply_observations(conn, sid, TK, [obs], snapshot=False, now=now)
    row = conn.execute(text("select id, type, value, confidence from iocs "
                            "where tenant_key=:t and value='45.33.32.50'"), {"t": TK}).fetchone()
    print("OK source_id=", sid, "counts=", counts, "ioc_row=", row)
PY
