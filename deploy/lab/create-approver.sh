#!/usr/bin/env bash
# TEMP: creates the demo four-eyes approver in the TEST tenant. Delete after the SOAR demo.
set -euo pipefail
cd "$(dirname "$0")"
docker compose exec -T -e PW='ApproverDemo123!' console-backend-1 python3 -c "import os; from sqlalchemy import select; from app import security; from app.config import load_settings; from app.db import make_session_factory; from app.models import tenants, users; db=make_session_factory(load_settings())(); t=db.execute(select(tenants).where(tenants.c.name=='shadowtracer-lab-test')).mappings().first(); db.execute(users.insert().values(tenant_id=t['id'], email='approver@test.lab', password_hash=security.hash_password(os.environ['PW']), role='admin')); db.commit(); print('OK created approver@test.lab /', t['name'])"
