# Chapter 4 — Implementation and Results

This chapter reports what was built and how it is run (§4.1), how it is tested (§4.2), and the
measured results (§4.3) — including an honest reconciliation of the delivered system against the
FYDP-1 proposal (§4.3.7) — before the chapter summary (§4.4). Every benchmark was run on the quiet,
healthy lab host of §4.1; each figure states its measurement protocol, and no figure is quoted from a
superseded source.

## 4.1 Environment Setup

ShadowTracer is implemented as a fork of Wazuh 4.14.8 (fork point `f470ad7`, 2026-09-29, tag
`st-base-4.14.8`) together with original pipeline, intelligence, machine-learning, SOAR, and console
subsystems. The running stack comprises: a per-tenant Apache Kafka broker (3.9.0); a ClickHouse
event store (24.8); a PostgreSQL incident and control-plane store (16); an MLflow model registry
(3.18.0) backed by PostgreSQL; a Qdrant vector store (1.12.4) for similar-incident retrieval; a
locally hosted LLM runtime (Gemma-class model via Ollama) for the investigation agent; and the
console (FastAPI backend + React/Vite front-end) served over TLS behind a reverse proxy. The
pipeline services (shipper, writer, correlator) and side consumers (threat-intelligence matcher,
machine-learning scorer, SOAR worker) run as independent containers.

The laboratory host for the measurements in this chapter is an **AMD Ryzen 5 7600 (6 cores / 12
threads)** with **≈ 15.6 GiB RAM available to the container runtime**; the default compose profile
budgets ≈ 10.6 GiB with a ceiling of ≈ 13.8 GiB. All data used is laboratory or synthetic data: a
synthetic event corpus, public attack-telemetry replay, and recorded adversary-emulation runs. The
adversary emulation (Atomic Red Team / Caldera) is run by the team and recorded with the
project's recorder; the recorder, replay, and machine-learning components are the project's
contribution, not the attack tooling.

The vulnerability subsystem warrants a precise statement because it diverges from stock Wazuh: the
Wazuh indexer (OpenSearch) is **not** run; the vulnerability-detector module **is** run, with the
indexer-connector pointed at a lightweight shim that writes vulnerability state into the columnar
store. The shim **replaces** the indexer for this one data path, so the vulnerability feature is
retained rather than dropped.

The rendered console screens throughout this chapter were captured from the running lab against the
**test tenant only**, at the console's content width (1152 CSS pixels, rendered at 2.5× device scale
for print clarity); every image was screened to contain no real email address,
operating-system username, access token, or other tenant's data.

## 4.2 Testing and Evaluation

Testing follows a pyramid (Figure 4.1): a broad base of fast unit tests over the pipeline,
intelligence, machine-learning, SOAR, and console logic; a middle band of integration tests against
real store instances; and a thin top of live, end-to-end verifications against the lab (§4.3.5).

![Figure 4.1 — Test pyramid](../diagrams/out/22-test-pyramid.png)

The testing process is shown in Figure 4.2: a change extends the relevant tests, `run-ci.sh` enforces
the collect-count floors, then the unit/no-lab, integration, and live/end-to-end layers run in order
(integration suites run sequentially because the lab PostgreSQL is memory-constrained), followed by
audit-chain verification before a change is accepted.

![Figure 4.2 — Test plan (process)](../diagrams/out/27-test-plan.png)

The suites are run through a committed `run-ci.sh` that executes them against local stores, so
continuous integration incurs no paid service (a project constraint). Figure 4.3 is the per-suite
count from a run of that script. The counts in `run-ci.sh` are enforced floors; a fresh run on a
quiet host confirms the current actuals.

![Figure 4.3 — run-ci.sh per-suite counts](../r2/cli/run-ci-counts.png)

#### 4.2.1 Test coverage by feature

Tables 4.1–4.6 list the automated test modules by feature and the number of test cases in each. The
counts are test functions in the current repository; because several tests are parametrised, the
cases *collected* by pytest at runtime are equal to or greater than these figures, and `run-ci.sh`
enforces collected-count floors (console ≥ 259, ingest ≥ 66, correlate ≥ 75, ml ≥ 77, intel ≥ 101).

**Table 4.1 — Ingestion and tenancy (suite: `ingest`).**

| Module | Cases |
|---|---|
| Shipper (`test_shipper`) | 7 |
| Writer and dedup (`test_writer`) | 14 |
| Normaliser (`test_normalizer`) | 7 |
| Ruleset (`test_ruleset`) | 7 |
| Schema (`test_schema`) | 2 |
| Tenant gate and tenants (`test_tenant_gate`, `test_tenants`) | 6 |
| Dead-letter, backfill, replay (`test_dead_letter`, `test_backfill_dead_letter_events`, `test_replay_unknown_tenant_dead_letters`) | 12 |
| Retry (`test_retry`) | 4 |
| Vulnerability shim (`test_vulnshim`) | 5 |
| **Total** | **64** |

**Table 4.2 — Correlation and detection weighting (suite: `correlate`).**

| Module | Cases |
|---|---|
| Correlator (`test_correlator`) | 17 |
| Consumer (`test_consumer`) | 10 |
| Incident closer (`test_closer`) | 8 |
| Campaigns (`test_campaigns`) | 8 |
| Sequences (`test_sequences`) | 9 |
| Fingerprint (`test_fingerprint`) | 9 |
| Rarity weighting (`test_rarity`) | 14 |
| **Total** | **75** |

**Table 4.3 — Threat intelligence (suite: `intel`).**

| Module | Cases |
|---|---|
| Matcher (`test_matcher`) | 6 |
| Feed list-gen (`test_feeds_listgen`) | 10 |
| MISP feeds (`test_misp_feeds`) | 10 |
| CDB normalise (`test_normalise_cdb`) | 6 |
| Rule order (`test_rule_order`) | 9 |
| CVE enrich (`test_cve_enrich`) | 8 |
| Hash lookup (`test_hashlookup`) | 6 |
| VirusTotal (`test_vt`) | 4 |
| MalwareBazaar (`test_malwarebazaar`) | 4 |
| Tor exit (`test_tor_exit`) | 3 |
| Key vault (`test_keyvault`) | 6 |
| Safe reload (`test_safe_reload`) | 7 |
| Paths (`test_paths`) | 5 |
| **Total** | **84** |

**Table 4.4 — Machine learning (suite: `ml`).**

| Module | Cases |
|---|---|
| Alert features (`test_alert_features`) | 7 |
| Features (`test_features`) | 6 |
| Labels (`test_labels`) | 8 |
| Evaluation protocol (`test_evaluate`) | 12 |
| Anomaly, Half-Space Trees (`test_hst`) | 5 |
| Drift (`test_drift`) | 7 |
| Incident classifier (`test_classifier`) | 4 |
| Online classifier (`test_online`) | 5 |
| Similar retrieval (`test_similar`) | 5 |
| Forecast (`test_forecast`) | 4 |
| Scorer (`test_scorer`) | 3 |
| Rules/ML parity (`test_parity`) | 2 |
| Recorder and replay (`test_recorder_replay`) | 9 |
| **Total** | **77** |

**Table 4.5 — SOAR (suite: `console`, SOAR modules).**

| Module | Cases |
|---|---|
| Worker and confidence gate (`test_soar_worker`) | 23 |
| Approvals and four-eyes (`test_soar_approvals`) | 15 |
| Notifier (`test_soar_notify`) | 9 |
| Earned autonomy (`test_soar_earned_autonomy`) | 6 |
| Console API (`test_soar_console_api`) | 6 |
| Actions (`test_soar_actions`) | 4 |
| Expiry and playbooks (`test_soar_expiry_playbooks`) | 4 |
| Metrics (`test_soar_metrics`) | 3 |
| **Total** | **70** |

**Table 4.6 — Console: authentication, RBAC, audit, and feature APIs (suite: `console`, non-SOAR).**

| Module | Cases |
|---|---|
| Authentication and lockout (`test_auth`) | 12 |
| Auth API (`test_auth_api`) | 7 |
| RBAC enumeration (`test_rbac_enumeration`) | 2 |
| Security (`test_security`) | 7 |
| Log redaction (`test_logging_redact`) | 4 |
| Audit chain (`test_audit`) | 7 |
| Incidents (`test_incidents`, `test_incidents_api`) | 18 |
| Investigation API (`test_investigation_api`) | 13 |
| Model assessment, similar, forecast, graph APIs | 23 |
| Alerts, agents, campaigns, attack-coverage, vulnerabilities, live APIs | 22 |
| Threat-intel console (`test_ti_console`, `test_ti_vt`, `test_ti_tor`) | 15 |
| CVE enrich, IP lookups, paid sources | 17 |
| Health, config, ML health, Kafka cert-expiry | 36 |
| **Total (non-SOAR console)** | **183** |

The console suite is the sum of Tables 4.5 and 4.6 (70 + 183 = 253 test functions).

Two access-control behaviours are evidenced by their automated tests rather than by screenshots,
because a screenshot cannot prove a server-side denial:

- **Viewer role (read-only).** `test_viewer_cannot_triage_gets_403`, `test_viewer_cannot_approve`,
  `test_settings_viewer_reads_but_cannot_change`, and `test_incident_graph_viewer_forbidden` assert
  that a viewer receives HTTP 403 on triage, approval, settings mutation, and graph actions while
  retaining read access.
- **Account lockout.** `test_lockout_per_account_across_different_ips`,
  `test_lockout_per_ip_across_different_accounts`, `test_no_lockout_below_threshold`, and
  `test_successful_attempts_do_not_count_toward_lockout` (in `test_auth.py`) assert lockout triggers
  per account and per source, only above threshold, and that successful logins do not count toward
  it.

The audit log's tamper-evidence is verified by re-walking the hash chain with the command-line
integrity tool; Figure 4.4 is its output on the lab database. There is no separate audit UI by
design (§3.2.9): response actions are reviewed in the SOAR action history and chain integrity is
checked with this tool.

![Figure 4.4 — Audit-chain verification](../r2/cli/audit-verify-chain.png)

## 4.3 Results and Discussion

### 4.3.1 Pipeline throughput

The throughput target (NFR-2) is to sustain the lab's event rate without unbounded consumer lag. The
measurement is the run-scoped throughput gate (`deploy/load/throughput_gate.sh`): it injects a
fixed-rate load at the **Kafka boundary** and drains it through the **writer → ClickHouse** and
**correlator → PostgreSQL** stages, asserting for each run that ClickHouse and PostgreSQL hold exactly
the delivered count (scoped by the run's own keys), with zero dead letters and no consumer restart.
This exercises the ingest-to-stores path (Kafka → writer/correlator → stores); it does **not** drive
the agent → analysisd → shipper front end, so the figure below is a Kafka-to-stores rate, not a
front-to-back end-to-end rate. The host is the quiet Ryzen 5 7600 (6 cores / 12 threads, ≈ 15.6 GiB)
of §4.1; each run replays the real anonymised corpus with realistic inter-arrival timing (`RETIME=1`)
for 120 s.

On a rate ramp the gate passes cleanly up to **1,000 events per second**: at 1,000/s all 120,000
delivered events land in both ClickHouse and PostgreSQL, the backlog drains in **4 s** with **0 dead
letters** and **0 within-run restarts**, the alert→ClickHouse-row latency is **p50 0.78 s / p95
1.46 s**, and PostgreSQL's OOM-relevant working set peaks at **196 / 448 MiB** (ClickHouse ≈ 1.3 /
2.0 GiB). The gate output for this run is reproduced in Appendix E. Above 1,000/s the pipeline stays
**lossless and duplicate-free** but no longer drains within the gate window, which is what pins the
clean sustained maximum: at 1,200/s one writer hit a transient Kafka coordinator error
(`NOT_COORDINATOR`) on an offset commit and was cleanly restarted, after which the uncommitted batch
was redelivered and ClickHouse's ReplacingMergeTree collapsed the duplicates back to exactly the
delivered 144,000 (verified by distinct event identity and by the matching 144,000 PostgreSQL
memberships); at 1,500/s ClickHouse kept up while the correlator fell about 1,000 behind at the sample
point and caught up to the full 180,000 roughly 8 s after the last event — lag, not loss.

The **sustained maximum at which the pipeline both keeps up and drains cleanly is therefore ≈ 1,000
events per second**, and the **binding stage is the correlator** (one PostgreSQL transaction per
alert); the writer/ClickHouse stage keeps up to at least 1,500/s. A per-day figure of **≈ 86 million
events per day** is an **extrapolation** from the sustained per-second rate, not a measured daily
total. This roughly doubles the project's earlier ≈ 500 events/s baseline (the raised PostgreSQL
memory budget and the correlator work account for the gain). The upstream front-end stages were not
isolated in this run — isolating them would mean stopping shared consumers on the live lab — so their
ceilings are carried from the project's earlier optimisation measurements and labelled as such:
shipper ≈ 10,000/s, analysisd ≈ 4,000/s per manager, and the threat-intelligence matcher ≈ 8,500
alerts/s at 77 MiB (OPTIMIZATION / THREAT\_INTEL notes, 2026-11), all comfortably above the
correlator-bound ceiling.

### 4.3.2 Detection behaviour: rules-only vs fingerprint-rarity

The headline detection comparison is between **rules-only** detection (the incident's maximum rule
level) and detection by the **fingerprint-rarity-featured** foundation model, measured on the current
harness. The closest existing evaluation with exactly these two arms is the foundation binary
evaluation (`shadowtracer_ml.evaluate run`), whose baseline arm is the rule-level score and whose
model arm is a logistic model over the foundation feature set (which includes the fingerprint-rarity
signal). It reports recall, precision, PR-AUC and false alerts per day for both arms and logs an
MLflow run; the threshold for each arm is chosen on the validation split (maximum F1), not against a
fixed false-alert budget. All data is **laboratory/synthetic** (a synthetic corpus and public
attack-telemetry replay); the numbers below are from MLflow run `160ff17b` over 391 labelled
incidents.

On the time-ordered fixed test set the final window contained only benign incidents (73 of 73), so
recall and PR-AUC are undefined there and the model was correctly **not promoted** — an honest
limitation of a small, time-split corpus rather than a model that was quietly kept. The fold that
actually contains attacks is the held-out **replay** source family (90 incidents, 89 attack): the
**rules-only** baseline already reaches **recall 1.00 at 0.09 false alerts per day** (PR-AUC 0.978),
while the **rarity-featured model** ranks marginally better by PR-AUC (**0.997**) but at its
validation-chosen threshold is more conservative (recall 0.43, 0 false alerts per day). Taken in
isolation (the `anomaly` evaluation over 301 warm-scored incidents, 19 attack), the fingerprint-rarity
signal is a **weak overall discriminator** (PR-AUC 0.16) next to the rule level (0.59), because most
rare patterns in this lab are benign; the two are comparable only within the replay family (≈ 0.90).
The reading is that on this lab/synthetic corpus **rules-only detection is already strong** and the
fingerprint-rarity signal adds ranking value chiefly within replay, which is why the machine-learning
layer stays advisory (§4.3.3).

This is why the superseded FYDP-1 figures of this kind (a recall near 0.900; rules ≈ 64 % vs
fingerprint ≈ 81 %; a false-alert reduction from ≈ 185 to ≈ 101 per day) are **not carried forward**:
they originate from the earlier, since-dropped 5.0.0 code base and its synthetic corpus and are **not
reproducible** on the current system (reported as dated FYDP-1-era figures in §4.3.7 only). The
separately proposed "17/50 → 39/50" behaviour detector was **not shipped** (it produced too many
false positives and the fingerprint-rarity signal already caught the same cases); it is reported as an
honest negative result (§4.3.7) and is **not** re-run.

### 4.3.3 Machine-learning evaluation

Every machine-learning component is advisory and experimental (NFR-6), evaluated with group-aware
(by incident) and time-aware splits to avoid leakage, and reported with its negative results. The
figures below are sourced from the project's machine-learning evaluation record.

**Table 4.7 — Machine-learning evaluation results (advisory, experimental).**

| Component | Result (source: ML evaluation record) | Honest note |
|---|---|---|
| Foundation classifier (first eval) | PR-AUC 0.992 vs baseline 0.981 — **not promoted** | An operating-system confound inflated it; correctly withheld from promotion. |
| Anomaly (Half-Space Trees) | PR-AUC 0.817 vs 0.814 / 0.804 baselines; Windows subset 0.915 | Small n on the Windows subset (n = 13); advisory only. |
| Incident classifier (gradient-boosted + SHAP) | group-CV PR-AUC 0.994 (optimistic) | **Collapses cross-source** — does not transfer between data sources; reported as such. |
| Online classifier (adaptive random forest) | prequential macro-F1 0.624 vs 0.304 (n = 32) | A learning-loop demonstration, not an accuracy claim. |
| Similar-incident retrieval | precision@5 0.282 vs 0.241 | Modest lift over the baseline; advisory ranking aid. |
| Investigation agent (local LLM) | p50 13.4 s / p95 14.8 s; 24/25 facts verified against cited evidence | Evidence-cited; one unverified fact out of 25 is reported, not hidden. |
| Recurrence forecast | 44.9 % hit at equal 1.5 h window (synthetic timing) | Synthetic timing only; an advisory hint. |

The model registry and its staging are shown in Figure 4.5. The `incident-risk-dummy` entry is the
**pipeline smoke-test model**, present to verify registry registration and stage-transition wiring
end-to-end; it is captioned as such and is not a predictive model (this is the chosen disposition —
it is retained, not deleted, for exactly this verification purpose).

![Figure 4.5 — MLflow model registry (incident-risk-dummy = pipeline smoke-test model)](../r2/r2-mlflow-registry.png)

The advisory signals as presented to the analyst on a closed, fully enriched incident (model
assessment with SHAP reasons, the online model, similar incidents, the relationship graph, and the
evidence-cited investigation) are shown in §4.3.5.

### 4.3.4 SOAR timing and automation

The SOAR timing metrics are computed from `soar_actions` and `incidents` timestamps and are defined
precisely as follows (identical to the implementation and to SOAR.md):

- **MTTD** — first alert → incident = `incidents.created_at − incidents.first_seen`;
- **incident → request** = `soar_actions.created_at − incidents.created_at`;
- **request → execute** = `soar_actions.executed_at − soar_actions.created_at` (on the auto path
  this is essentially the containment command time; on the human path it is dominated by the wait
  for an approver);
- **MTTC** — first alert → contained = `soar_actions.executed_at − incidents.first_seen`.

A single pooled mean conflates very different paths, so Table 4.8 reports each measure **split by
mode with `n`**. As with the machine-learning results (§4.3.3), these are **demonstration-scale, not
statistically meaningful**: the auto path (n = 4, including one repeat-offender block that
auto-executed with **no lab indicator**, below) and the human-approval path (n = 2) are a handful
of live lab runs on the test tenant, reported to show the *shape* of the two paths (auto skips the
approval wait) rather than as population statistics or steady-state operating figures. Shadow
actions never execute and so have no execution timing.

**Table 4.8 — SOAR timing by response mode (lab, test tenant).**

| Mode | n (executed) | MTTD (first alert→incident) | incident→request | request→execute | MTTC (first alert→contained) |
|---|---|---|---|---|---|
| Auto | 3 | 1.41 s | 14.00 s | 0.367 s (min 0.042, max 0.961) | **15.78 s** |
| Auto — repeat-offender block, no lab IOC | 1 | 1.05 s | 15.34 s | 0.15 s | **16.54 s** |
| Approval (human) | 2 | 2.15 s | 12.78 s | 1295.68 s (min 340.8, max 2250.5) | **1310.61 s** |
| Shadow | 1 | — (dry-run; never executed) | — | — | — |
| **Pooled (endpoint)** | 5 | — | — | mean 518.5 s | **533.7 s** |

This resolves the apparent inconsistency between the "0.04 s" headline and the endpoint's 533.7 s:
the **0.04 s is the minimum auto request→execute** (the block command itself), the **~2250 s is the
maximum human request→execute** (the approval wait), and **neither is an MTTC**. The auto path's MTTC
(≈ 16 s) is lower than the human path's (≈ 1311 s) by construction — it skips the approval wait —
and the pooled 533.7 s is simply the mean over all five executed actions, which is why it sits
between the modes and is reported split rather than pooled. Figure 4.6 is the live metrics response.

![Figure 4.6 — SOAR metrics response](../r2/cli/soar-metrics.png)

The automation, undo, and false-positive-action rates are computed over the same window; they are
reported from the metrics endpoint alongside Table 4.8. Over the lab window the automation rate and
undo rate are small-`n` lab observations and are labelled as such rather than presented as
steady-state operating statistics.

### 4.3.5 End-to-end response and the console

The full response motion was verified live against the test tenant (agent 064). The four-eyes
approval path, undo, the shadow→approval→auto promotion, the confidence gate holding weak evidence
to approval, a two-signal auto-execution, and the EICAR→YARA→quarantine→undo chain were each run
end-to-end; the live matrix and the bug found and fixed during verification (an auto-approved action
that was decided but never dispatched, since fixed so the worker and the human path share one
executor) are recorded in the SOAR build log. In the first two-signal auto run the second signal was a
**clearly labelled, test-tenant-only lab indicator** that was added for the demonstration and removed
afterward; it was **never added to any real feed**.

A second, stronger auto run was then exercised that **does not rely on any lab indicator**.
After one SSH brute-force block on the repeat source was **approved by a human** (four-eyes, by a
non-owner admin) and executed, the agent-side rule was cleared to simulate the block's expiry, and
the brute force was repeated from the same source. On the repeat, the confidence gate's second
counting signal was `prior_confirmed_offence` — a prior **human-approved, executed, non-reversed**
block on that same IP within the look-back window — alongside `rule_match`. With two genuine counting
signals the action auto-executed with **no approval and no threat-intel/IOC input** (block duration
escalated to 86 400 s as the fourth offence on that source), confirming the repeat-offender gate
signal: a source a human has already confirmed and blocked is auto-blocked on its next offence. This
is the `Auto — repeat-offender block, no lab IOC` row in Table 4.8 (MTTC 16.5 s). The whole motion is
audited; the agent-side block rule and the attacker's subsequent SSH time-outs were verified directly
on the agent during the block.

The indicator address `45.33.32.50` used in these demonstrations is **an address from a public range
used only inside the isolated lab network** — it is not the host used for the port-scan test, and no
external party is involved.

The console screens follow. The **open-incident example** (Figure 4.7, incident #496013) shows an
incident mid-triage. The **fully enriched closed incident** (Figure 4.8, incident #496005) shows
every analyst-facing panel populated on one incident: the model assessment with SHAP reasons, the
online model's score, similar incidents, the relationship graph, and the investigation evidence
pack with cited evidence identifiers.

![Figure 4.7 — Incident detail (open example, #496013)](../r2/r2-incident-detail.png)

![Figure 4.8 — Fully enriched closed incident (#496005)](../r2/r2-incident-enriched.png)

> **Note (Figure 4.8).** The host LLM-runtime binding was fixed and the investigation re-run on
> incident #496005; Figure 4.8 shows the resulting **live, evidence-cited summary** (model
> `gemma4:e4b`, 28.6 s, 3 288 tokens) with SUMMARY, TIMELINE, TECHNIQUES, NEXT STEPS, and CONFIDENCE
> sections, each citing evidence identifiers (`[E1]`–`[E3]`) drawn from the evidence pack (E1–E5).
> Every generated sentence was verified against the evidence (**0 unverified**), demonstrating the
> claim-verification step rather than an unchecked model narrative.

The remaining console screens are the SOAR workspace — approvals (Figure 4.9), action history
(Figure 4.10), playbooks (Figure 4.11), asset levels (Figure 4.12), and settings (Figure 4.13) — and
the advisory machine-learning panels and supporting views.

![Figure 4.9 — SOAR approvals: a pending block_ip request and the four-eyes refusal (the approver is the playbook owner)](../r2/r2-soar-approvals.png)

> **Note (Figure 4.9).** The approval request shown was **staged for this capture (seeded on the test
> tenant, then removed)** — a `requested` `block_ip` action on the `builtin-ti-malicious-ip` playbook;
> no attack was run to produce it. The **four-eyes refusal banner is the system's genuine response to
> an owner attempting approval**: the signed-in approver was made the owner of that playbook, so the
> API rejects the approval with "four-eyes: the approver cannot be the playbook owner" (`approvals.py`),
> which is the red banner in the figure. A human who is *not* the owner approves normally, as in the
> live run of §4.3.5.

![Figure 4.10 — SOAR action history](../r2/r2-soar-history.png)

![Figure 4.11 — SOAR playbooks (captured while demonstration promotion thresholds were set — see note)](../r2/r2-soar-playbooks.png)

> **Note (Figure 4.11).** This Playbooks screenshot was captured while **demonstration promotion
> thresholds** were in effect on the test tenant (precision 0.5 over 1 verdicted incident) rather than
> the product defaults (**precision 0.95 over 20 incidents**). The lowered thresholds were used only to
> exercise the shadow→approval→auto promotion within the lab window; they were **restored to the
> defaults after the demonstration, and the restore is recorded in the hash-chained audit log**
> (`soar.settings_updated`). Playbook promotions themselves are also audited (`promoted_by`,
> `promoted_from`).

![Figure 4.12 — SOAR asset levels](../r2/r2-soar-assets.png)

![Figure 4.13 — SOAR settings](../r2/r2-soar-settings.png)

![Figure 4.14 — Investigation agent (working evidence-cited summary)](../7.7-investigation.png)

### 4.3.6 Monitoring, intelligence, and coverage views

The remaining console views are shown here in their feature groups, each with the evidence it
provides.

**Monitoring.** The live view (Figure 4.15) is the analyst's at-a-glance operating picture: current
open incidents, the recent alert rate, and agent health for the tenant, refreshed as events arrive.
The agents view (Figure 4.16) lists each enrolled agent with its operating system, connection state,
and last-seen time, which is how an analyst confirms telemetry is actually flowing before trusting an
absence of alerts. The alerts view (Figure 4.17) is the raw normalised alert stream — rule id, level,
agent, and description — the layer beneath correlation, used to drill from an incident down to the
individual detections that formed it.

![Figure 4.15 — Live view](../r2/r2-live.png)

![Figure 4.16 — Agents](../r2/r2-agents.png)

> **Note (Figure 4.16).** The "59 agents, 2 active" count reflects the lab's history, not server
> outages: the inactive entries are **stale enrolments left by repeated lab resets** (agents
> re-registering under fresh keys after host rebuilds), not production servers that went offline. They
> are retained rather than deleted so the enrolment history stays intact; only two agents are actually
> reporting telemetry during the capture window.

![Figure 4.17 — Alerts](../r2/r2-alerts.png)

The incidents list (Figure 4.18) is the triage queue: correlated incidents with their state, triage
verdict, maximum rule level, and entity, filterable so an analyst can work the highest-severity open
items first. It is the entry point to the incident-detail views shown earlier (Figures 4.7–4.8).

![Figure 4.18 — Incidents list](../r2/r2-incidents.png)

**Threat intelligence.** The threat-intelligence view (Figure 4.19) shows indicator matches against
local observations with their source feed and match context, so an analyst can see why an incident was
weighted by intelligence. The threat-intelligence settings view (Figure 4.20) configures the feeds,
the retrospective-hunt bounds, and the external-lookup budget described in §3.2.6, keeping the
hash-only, non-blocking policy under explicit operator control.

![Figure 4.19 — Threat intelligence](../r2/r2-threat-intel.png)

![Figure 4.20 — Threat-intelligence settings](../r2/r2-ti-settings.png)

**Attack coverage and campaigns.** The attack library (Figure 4.21) catalogues the adversary
techniques exercised against the lab and links them to the detections they produced. The campaigns
view (Figure 4.22) groups related incidents into a single campaign so that a multi-stage intrusion is
reviewed as one narrative rather than as scattered alerts. The ATT&CK coverage view (Figure 4.23)
presents detection coverage as a MITRE ATT&CK matrix (§5.1.2), making visible which techniques are
and are not covered by the inherited and added detection content.

![Figure 4.21 — Attack library](../r2/r2-attack-library.png)

![Figure 4.22 — Campaigns](../r2/r2-campaigns.png)

![Figure 4.23 — ATT&CK coverage](../r2/r2-attack-coverage.png)

**Vulnerabilities and about.** The vulnerabilities view (Figure 4.24) is the per-host inventory
produced by the vulnerability-detector module through the columnar shim described in §4.1, listing
CVE identifiers and severities per agent. The about view (Figure 4.25) reports the build and version
information for the running console.

![Figure 4.24 — Vulnerabilities](../r2/r2-vulnerabilities.png)

![Figure 4.25 — About](../r2/r2-about.png)

### 4.3.7 Changes since FYDP-1

The delivered system meets and substantially extends the FYDP-1 objectives for detection,
intelligence, and response (notably the full SOAR subsystem), while some proposed machine-learning
techniques were replaced by simpler or better-performing alternatives and a small number of proposed
features were deliberately not built. Table 4.9 reconciles the proposal against the delivered system
item by item. The guiding principle is that every change is documented with its reason, and no
superseded figure is carried forward as if current.

**Table 4.9 — Reconciliation of the delivered system against the FYDP-1 proposal.**

| FYDP-1 proposal | Delivered system | Reason |
|---|---|---|
| River + Prophet "none used in the running product" | River **is** used (Half-Space Trees, ADWIN, adaptive random forest); Prophet **not** used (forecasting is a standard-library gap/IQR method) | River earned a place as advisory scorers; Prophet lost to a simpler method. |
| Deep-learning user-behaviour analytics "never built" | Still not built; replaced by the evidence-cited LLM investigation agent and the anomaly scorer | The LLM aid and anomaly scorer serve the triage need more honestly at this scale. |
| CIC-IDS-2017 → "own test data" | Own corpus **plus** public replay (Splunk / OTRF / EVTX / BOTSv3) **plus** recorded ART/Caldera runs; CIC-IDS-2017 not used | The dataset lacks login/user data; replay and recorded attack runs fit the detection content. |
| "Fully rebranded" | **Partial** — console rebranded; daemon/installer/path renames pending | Deep renames are gated on a Windows VM; rebrand is staged. |
| Automated response "only disables account" | **block_ip + disable_account + quarantine_file + collect_evidence** live; host/network isolation still plan-only | The SOAR subsystem built the full containment set bar Windows/network isolation. |
| recall 0.900 / 81 % fingerprint / FP-per-day | Current ML is experimental/not-promoted; those figures are from the dropped 5.0.0 repo and **not reproducible** | Presented as **superseded, dated** FYDP-1-era figures; the comparable metric is re-run on the current harness (§4.3.2). |
| 17/50 → 39/50 behaviour detector | **Not shipped** (too many false positives; fingerprint-rarity already caught the cases) | Kept as a reported negative result; **not** re-run. |
| Postgres-only storage | Postgres **+ ClickHouse + Kafka + Qdrant + MLflow-PG** | The pipeline grew into a proper data platform. |
| Slack/Discord/Telegram "planned" | **Done** (five notifier channels incl. email and webhook) | Built as the SOAR notifier. |
| CSV/PDF export + weekly emailed PDF | **Neither built** in the current 4.14.8 repo (no export route, no PDF library) | Dropped in the rebuild; reported as not built. |
| OSQuery pack | **No ShadowTracer pack**; the inherited Wazuh osquery wodle was installed and enabled in the lab for capability tests | A capability inherited from Wazuh, not an original contribution. |
| "5.0.0 base" | Base is **Wazuh 4.14.8** (fork point `f470ad7`) | See §4.3.7.1 on the base-version decision. |

#### 4.3.7.1 Base-version decision (4.14.8 over 5.0.0-alpha0)

The project forked Wazuh 4.14.8 rather than the 5.0.0-alpha0 line because, at the time of the fork,
the 5.0.0-alpha0 branch did not yet ship a real, usable ruleset and decoder set — the detection
content that is the main reason to build on Wazuh at all — whereas 4.14.8 did. Building on 4.14.8
therefore preserved the inherited detection capability the project depends on. This rationale is
recorded as the authoritative project decision in `DECISIONS.md` and `UPSTREAM.md` (see Appendix A).

## 4.4 Summary

The implemented system realises the functional and non-functional requirements of §3.1: a
tenant-isolated streaming pipeline with a columnar event store and a relational control plane; a
non-blocking, privacy-preserving threat-intelligence subsystem; a suite of advisory, honestly
evaluated machine-learning signals; a guarded SOAR subsystem verified end-to-end on the live lab;
and a role-based console with a tamper-evident audit log. The results are reported honestly: the
machine-learning negatives are stated, the SOAR timing is defined precisely and reported split by
mode, superseded figures from the earlier code base are not carried forward. The benchmarks were re-measured
under the current harness: the pipeline sustains **≈ 1,000 events per second** into both stores,
lossless and duplicate-free, with the correlator (one PostgreSQL transaction per alert) the binding
stage (§4.3.1); on the lab/synthetic corpus **rules-only detection already separates attacks strongly**
(recall 1.00 at 0.09 false alerts/day on the replay family) and the fingerprint-rarity signal adds
only marginal ranking value, which is why the machine-learning layer stays advisory (§4.3.2, MLflow run
`160ff17b`). The delivered system is reconciled against the FYDP-1 proposal item by item in §4.3.7.
