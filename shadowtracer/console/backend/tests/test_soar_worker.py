"""Phase 9 (a): SOAR worker — confidence gate, safety rails, idempotent overlap-window polling,
audited action records. Hits the real isolated test Postgres (conftest), never a mock DB.
"""
import datetime

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from app.soar import worker
from app.soar.models import soar_actions, soar_global_settings, soar_tenant_settings, soar_worker_state
from conftest import insert_tenant

TK = "soar-test-tenant"
NOW = datetime.datetime(2026, 11, 22, 12, 0, 0, tzinfo=datetime.timezone.utc)
# Public IPs the tests use, all treated as reaching us through a trusted network decoder field (A4).
_TRUST = {"8.8.8.8", "9.9.9.9", "1.1.1.1", "208.67.222.222"}
TRUSTF = lambda tk, aids: _TRUST


@pytest.fixture
def sf(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture(autouse=True)
def _reset_singletons(db):
    # worker_state cursor and global kill switch are singletons the fixture TRUNCATE doesn't touch.
    db.execute(text("UPDATE soar_worker_state SET cursor_updated_at='epoch', cursor_id=0 WHERE id=1"))
    db.execute(text("UPDATE soar_global_settings SET kill_switch=false WHERE id=1"))
    db.commit()
    worker._TENANT_ID.clear()


def _mk_incident(db, *, tenant_key=TK, source_ips, updated_at=NOW, sources=2, ti=None,
                 rule_groups=("authentication_failures",), mitre=()):
    """Insert one open incident plus `sources` distinct incident_alerts rows (for anti-spoof)."""
    row = db.execute(text("""
        INSERT INTO incidents (tenant_key, correlation_key, correlation_basis, agent_id,
            first_seen, last_seen, state, source_ips, rule_ids, rule_groups, mitre_ids,
            ti_confidence, updated_at)
        VALUES (:t, :ck, 'source_ip', '001', :now, :now, 'open', :ips, '{5710}', :rg, :mitre, :ti, :upd)
        RETURNING id"""), {
        "t": tenant_key, "ck": f"ck-{source_ips[0] if source_ips else rule_groups[0]}", "now": NOW, "ips": list(source_ips),
        "rg": list(rule_groups), "mitre": list(mitre), "ti": ti, "upd": updated_at}).scalar()
    for i in range(sources):
        db.execute(text("""INSERT INTO incident_alerts (incident_id, tenant_key, node, alert_id, alert_time)
            VALUES (:iid, :t, :node, :aid, :now)"""),
            {"iid": row, "t": tenant_key, "node": f"node-{i}", "aid": f"{row}-{i}", "now": NOW})
    db.commit()
    return row


def _actions(db, incident_id):
    return db.execute(soar_actions.select().where(soar_actions.c.incident_id == incident_id)
                      ).mappings().all()


def test_brute_force_public_ip_shadow_records_would_have_acted(db, sf):
    # Default mode is shadow: a qualifying incident records a would-have action, executes nothing.
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["8.8.8.8"])
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    acts = _actions(db, iid)
    assert len(acts) == 1
    a = acts[0]
    assert a["status"] == "shadow" and a["mode"] == "shadow"
    assert a["action_type"] == "block_ip" and a["target"] == "8.8.8.8" and a["block_seconds"] == 3600
    assert any(s["type"] == "rule_match" for s in a["signals"])
    audit = db.execute(text("SELECT action, outcome FROM audit_log WHERE actor='soar-worker'")).mappings().all()
    assert ("soar.shadow", "shadow") in {(r["action"], r["outcome"]) for r in audit}


def test_internal_ip_is_refused_by_allowlist(db, sf):
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["10.0.0.5"])
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    acts = _actions(db, iid)
    assert len(acts) == 1 and acts[0]["status"] == "refused"
    assert acts[0]["refuse_reason"] == "allowlist:rfc1918_internal"


def test_agent_own_ip_is_refused(db, sf):
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["8.8.8.8"])
    worker.poll_once(sf, protected_ips_fn=lambda t: {"8.8.8.8"}, blockable_ips_fn=TRUSTF, now=NOW)   # 8.8.8.8 is an agent IP here
    assert _actions(db, iid)[0]["refuse_reason"] == "allowlist:manager_or_agent_ip"


def test_anti_spoof_single_source_no_ti_refused(db, sf):
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=1)               # one corroborating alert, no TI
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _actions(db, iid)[0]["refuse_reason"] == "anti_spoof:single_observation_no_ti"


def test_anti_spoof_single_source_with_ti_allowed(db, sf):
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=1, ti=90)        # TI overrides single source
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _actions(db, iid)[0]["status"] == "shadow"                       # allowed -> would-have (default mode)


def test_global_kill_switch_refuses(db, sf):
    insert_tenant(db, TK)
    db.execute(text("UPDATE soar_global_settings SET kill_switch=true WHERE id=1"))
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"])
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _actions(db, iid)[0]["refuse_reason"] == "kill_switch"


def test_overlap_window_processes_late_incident_exactly_once(db, sf):
    # Condition 2: an incident whose updated_at is EARLIER than the stored cursor must still be
    # processed, and re-reads (overlap) must not duplicate it — the idempotency key is the guard.
    insert_tenant(db, TK)
    db.execute(text("UPDATE soar_worker_state SET cursor_updated_at=:c, cursor_id=999 WHERE id=1"),
               {"c": NOW})                                                  # cursor ahead of the incident
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], updated_at=NOW - datetime.timedelta(seconds=30))
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)         # within the 120s overlap
    assert len(_actions(db, iid)) == 1
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)         # re-read: idempotent no-op
    assert len(_actions(db, iid)) == 1
    # cursor never regressed below the late row
    cur = db.execute(text("SELECT cursor_updated_at FROM soar_worker_state WHERE id=1")).scalar()
    assert cur == NOW


def test_scope_limit_trips_breaker_and_caps_targets(db, sf):
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_tenant_settings (tenant_key, scope_limit_per_run) VALUES (:t, 2)"),
               {"t": TK})
    db.commit()
    ips = ["8.8.8.8", "9.9.9.9", "1.1.1.1", "208.67.222.222"]
    iid = _mk_incident(db, source_ips=ips, ti=90)                           # ti so anti-spoof passes
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert len(_actions(db, iid)) == 2                                      # capped to scope_limit
    tripped = db.execute(text("SELECT circuit_breaker_tripped, circuit_breaker_reason "
                              "FROM soar_tenant_settings WHERE tenant_key=:t"), {"t": TK}).mappings().first()
    assert tripped["circuit_breaker_tripped"] and tripped["circuit_breaker_reason"] == "scope_limit"


def test_auto_mode_with_two_signals_auto_executes(db, sf, monkeypatch):
    # Promoted playbook in auto: an incident that clears the confidence gate (rule + TI = 2 signals)
    # on a 'full' asset is DISPATCHED with no human — through the same execute_action the approve path
    # uses — and recorded 'executed'/approved_by='auto'. (Regression: the worker used to record
    # 'approved' and never dispatch, so an auto block never reached the agent.)
    from app import wazuh_api
    from app.soar import actions as actions_mod
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ti-malicious-ip', 'auto')"), {"t": TK})
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'agent', '001', 'full')"), {"t": TK})   # auto needs a 'full' asset
    db.commit()
    calls = []
    monkeypatch.setattr(wazuh_api, "endpoints", lambda: {TK: "https://mgr:55000"})
    monkeypatch.setattr(actions_mod, "apply_action",
                        lambda at, base, aid, tgt, ttl_seconds=None: calls.append((at, base, aid, tgt, ttl_seconds)))
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = _actions(db, iid)[0]
    assert a["status"] == "executed" and a["mode"] == "auto" and a["approved_by"] == "auto"
    assert a["executed_by"] == "auto" and a["executed_at"] is not None
    assert calls == [("block_ip", "https://mgr:55000", "001", "8.8.8.8", a["block_seconds"])]


def test_auto_mode_with_single_signal_downgrades_to_approval(db, sf):
    # Auto playbook but only one counted signal (rule match, no TI/repeat) -> gate fails -> the action
    # is NOT auto-executed; it falls back to an approval request. (Gate keeps weak incidents out of auto.)
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ssh-brute-force', 'auto')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)               # corroborated, but no TI/repeat
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = _actions(db, iid)[0]
    assert a["status"] == "requested" and a["mode"] == "approval" and a["approved_by"] is None


def _setup_auto(db):
    """Promoted ssh-brute-force playbook in auto + a 'full' asset (auto needs both)."""
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ssh-brute-force', 'auto')"), {"t": TK})
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'agent', '001', 'full')"), {"t": TK})
    db.commit()


def _prior_block(db, ip, *, approved_by, status="executed", created_at=None, fp=False):
    """Insert a prior closed incident + one block_ip action on `ip` (confirmed-offence history)."""
    created_at = created_at or (NOW - datetime.timedelta(days=1))
    iid = db.execute(text("""
        INSERT INTO incidents (tenant_key, correlation_key, correlation_basis, agent_id,
            first_seen, last_seen, state, triage_status, source_ips, rule_ids, rule_groups, updated_at)
        VALUES (:t, :ck, 'source_ip', '001', :ca, :ca, 'closed', :ts, :ips, '{5710}',
                '{authentication_failures}', :ca) RETURNING id"""), {
        "t": TK, "ck": f"prior-{ip}-{created_at.isoformat()}",
        "ts": "false_positive" if fp else "escalated", "ips": [ip], "ca": created_at}).scalar()
    aid = db.execute(text("""
        INSERT INTO soar_actions (tenant_key, incident_id, playbook_key, action_type, target,
            agent_id, mode, status, approved_by, created_at)
        VALUES (:t, :iid, 'builtin-ssh-brute-force', 'block_ip', :ip, '001', 'approval', :st, :ab, :ca)
        RETURNING id"""), {
        "t": TK, "iid": iid, "ip": ip, "st": status, "ab": approved_by, "ca": created_at}).scalar()
    db.commit()
    return aid


def _block_action(db, iid):
    return [x for x in _actions(db, iid) if x["action_type"] == "block_ip"][0]


def test_prior_confirmed_offence_human_approved_counts_auto(db, sf, monkeypatch):
    # A 2nd brute force from an IP a HUMAN previously blocked (executed, not undone, non-FP, in window)
    # auto-blocks on rule_match + prior_confirmed_offence — no TI/IOC. The action records the prior id.
    from app import wazuh_api
    from app.soar import actions as actions_mod
    _setup_auto(db)
    prior = _prior_block(db, "8.8.8.8", approved_by="admin@test.lab", status="executed")
    calls = []
    monkeypatch.setattr(wazuh_api, "endpoints", lambda: {TK: "https://mgr:55000"})
    monkeypatch.setattr(actions_mod, "apply_action",
                        lambda at, base, aid, tgt, ttl_seconds=None: calls.append((at, tgt)))
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)        # incident carries only rule_match
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = _block_action(db, iid)
    assert a["status"] == "executed" and a["mode"] == "auto" and a["approved_by"] == "auto"
    sig = next(s for s in a["signals"] if s["type"] == "prior_confirmed_offence")
    assert sig["counts"] is True and prior in sig["prior_action_ids"]
    assert ("block_ip", "8.8.8.8") in calls


def test_prior_auto_block_does_not_count(db, sf):
    # An AUTO prior block must NOT confirm the offender — stops one mistake re-arming itself forever.
    _setup_auto(db)
    _prior_block(db, "8.8.8.8", approved_by="auto", status="executed")
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _block_action(db, iid)["status"] == "requested"


def test_prior_undone_block_does_not_count(db, sf):
    # A reversed (undone) prior block is not a confirmed offence.
    _setup_auto(db)
    _prior_block(db, "8.8.8.8", approved_by="admin@test.lab", status="undone")
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _block_action(db, iid)["status"] == "requested"


def test_prior_block_on_false_positive_incident_does_not_count(db, sf):
    # A prior block on an incident an analyst later verdicted false_positive does not confirm anything.
    _setup_auto(db)
    _prior_block(db, "8.8.8.8", approved_by="admin@test.lab", status="executed", fp=True)
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _block_action(db, iid)["status"] == "requested"


def test_prior_block_outside_window_does_not_count(db, sf):
    # Older than the look-back window (default 30 days) -> not counted.
    _setup_auto(db)
    _prior_block(db, "8.8.8.8", approved_by="admin@test.lab", status="executed",
                 created_at=NOW - datetime.timedelta(days=40))
    iid = _mk_incident(db, source_ips=["8.8.8.8"], sources=3)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _block_action(db, iid)["status"] == "requested"


def test_rate_limit_trips_breaker(db, sf):
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_tenant_settings (tenant_key, rate_limit_per_hour) VALUES (:t, 1)"),
               {"t": TK})
    # rate limit counts real (non-shadow) actions, so put the playbook in approval mode
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ti-malicious-ip', 'approval')"), {"t": TK})
    db.commit()
    _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    _mk_incident(db, source_ips=["9.9.9.9"], ti=90)
    # rate limit counts rows created in the last real hour, so the poll's logical `now` must be real
    # time here (not the fixed future NOW used for cursor math elsewhere).
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=datetime.datetime.now(datetime.timezone.utc))
    tripped = db.execute(text("SELECT circuit_breaker_tripped, circuit_breaker_reason "
                              "FROM soar_tenant_settings WHERE tenant_key=:t"), {"t": TK}).mappings().first()
    assert tripped["circuit_breaker_tripped"] and tripped["circuit_breaker_reason"] == "rate_limit"


# --- Phase 9 follow-up A1/A2/A4 ---

def test_asset_level_none_refuses_containment(db, sf):
    # A1: a 'none' asset is never contained; the action is refused (notify still runs elsewhere).
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'agent', '001', 'none')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = _actions(db, iid)[0]
    assert a["status"] == "refused" and a["refuse_reason"] == "asset_level_none"


def test_asset_level_approval_never_auto(db, sf):
    # A1: an 'approval' asset never auto-executes even under an auto playbook.
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ti-malicious-ip', 'auto')"), {"t": TK})
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'agent', '001', 'approval')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = _actions(db, iid)[0]
    assert a["status"] == "requested" and a["approved_by"] is None       # downgraded, not auto


def test_role_tag_level_applies_when_no_agent_override(db, sf):
    # A1: resolution falls back to the agent's role_tag level.
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO agent_role_tags (tenant_key, agent_id, role_tag) VALUES (:t, '001', 'crown-jewels')"),
               {"t": TK})
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'role_tag', 'crown-jewels', 'none')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    assert _actions(db, iid)[0]["refuse_reason"] == "asset_level_none"


def test_repeat_offender_escalates_duration(db, sf):
    # A2: a second block on the same IP within the window gets the next (longer) schedule step.
    insert_tenant(db, TK)
    # a prior executed block on 8.8.8.8 (first offense already happened)
    pi = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    db.execute(text("INSERT INTO soar_actions (tenant_key, incident_id, playbook_key, action_type, "
                    "target, mode, status, created_at) VALUES (:t, :i, 'builtin-ti-malicious-ip', "
                    "'block_ip', '8.8.8.8', 'approval', 'executed', :c)"),
               {"t": TK, "i": pi, "c": NOW - datetime.timedelta(hours=1)})
    # put the playbook in approval mode so the new action is a real (non-shadow) block_ip
    db.execute(text("INSERT INTO soar_playbooks (tenant_key, playbook_key, mode) "
                    "VALUES (:t, 'builtin-ti-malicious-ip', 'approval')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF, now=NOW)
    a = [x for x in _actions(db, iid) if x["status"] == "requested"][0]
    assert a["block_seconds"] == 21600                                   # 2nd offense -> 6h (schedule[1])
    assert any(s["type"] == "repeat_offender" for s in a["signals"])


def test_malware_yara_collect_auto_quarantine_approval(db, sf, monkeypatch):
    # A YARA incident (ti_yara) acts on the matched FILE path, not an IP: collect_evidence is
    # read-only and auto-dispatched (no human); quarantine_file is destructive + admin and recorded
    # 'requested' (a human approves it in the console). Targets come from the malware file lookup,
    # not triggers.match — so a YARA incident with no source IP still produces both actions.
    from app import wazuh_api
    from app.soar import actions as actions_mod
    insert_tenant(db, TK)
    calls = []
    monkeypatch.setattr(wazuh_api, "endpoints", lambda: {TK: "https://mgr:55000"})
    monkeypatch.setattr(actions_mod, "apply_action",
                        lambda at, base, aid, tgt, ttl_seconds=None: calls.append((at, base, aid, tgt, ttl_seconds)))
    iid = _mk_incident(db, source_ips=[], rule_groups=("ossec", "syscheck", "ti_high", "ti_yara"))
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF,
                     malware_files_fn=lambda tk, aids: {"/root/downloads/eicar.com"}, now=NOW)
    acts = {a["action_type"]: a for a in _actions(db, iid)}
    assert set(acts) == {"collect_evidence", "quarantine_file"}
    ce = acts["collect_evidence"]
    assert ce["status"] == "executed" and ce["mode"] == "auto" and ce["approved_by"] == "auto"
    qf = acts["quarantine_file"]
    assert qf["status"] == "requested" and qf["mode"] == "approval" and qf["approved_by"] is None
    assert qf["target"] == "/root/downloads/eicar.com" and qf["block_seconds"] is None
    # only collect_evidence dispatched (quarantine waits for approval)
    assert calls == [("collect_evidence", "https://mgr:55000", "001", "/root/downloads/eicar.com", None)]


def test_malware_yara_asset_none_refuses_both(db, sf):
    # A 'none' asset is never contained — both malware steps are refused, nothing dispatched.
    insert_tenant(db, TK)
    db.execute(text("INSERT INTO soar_asset_levels (tenant_key, scope_type, scope_value, level) "
                    "VALUES (:t, 'agent', '001', 'none')"), {"t": TK})
    db.commit()
    iid = _mk_incident(db, source_ips=[], rule_groups=("syscheck", "ti_yara"))
    worker.poll_once(sf, protected_ips_fn=lambda t: set(), blockable_ips_fn=TRUSTF,
                     malware_files_fn=lambda tk, aids: {"/root/downloads/eicar.com"}, now=NOW)
    acts = _actions(db, iid)
    assert len(acts) == 2 and all(a["status"] == "refused" and a["refuse_reason"] == "asset_level_none"
                                  for a in acts)


def test_provenance_untrusted_field_refused(db, sf):
    # A4: an IP that did NOT arrive via a trusted network decoder field is never blockable, regardless
    # of count/TI. Models a log-injection line where the IP only appears inside a username field.
    insert_tenant(db, TK)
    iid = _mk_incident(db, source_ips=["8.8.8.8"], ti=90, sources=5)
    worker.poll_once(sf, protected_ips_fn=lambda t: set(),
                     blockable_ips_fn=lambda tk, aids: set(), now=NOW)   # provenance: no trusted field
    a = _actions(db, iid)[0]
    assert a["status"] == "refused" and a["refuse_reason"] == "anti_spoof:untrusted_field"
