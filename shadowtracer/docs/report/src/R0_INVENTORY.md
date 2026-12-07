# R0 — Inventory, numbers, FYDP-1 reconciliation, outline, questions

**Status:** R0 approved with corrections (2026-12-06). This file is the source of truth the
rest of the report (R1 diagrams → R2 screenshots + re-runs → R3 draft → R4/R5/R6) builds on.
Verification base: the **current `main` (Wazuh 4.14.8 fork)** repo, re-checked 2026-12-06 — not
memory and not the old 5.0.0 repo.

Base facts (from the repo): ShadowTracer is a **Wazuh 4.14.8 fork** — fork point `v4.14.8`,
commit `f470ad7db717b18db7feeed568949643698f0f34`, forked 2026-09-29, marker tag
`st-base-4.14.8` ([UPSTREAM.md](../../../../UPSTREAM.md)). Product `VERSION` file says `1.0.0-dev`
but is wired to nothing ([VERSIONING.md](../../design/VERSIONING.md) §0). Stack images: Kafka
3.9.0, ClickHouse 24.8, Postgres 16-alpine, MLflow 3.18, Qdrant, Gemma 4 E4B via Ollama (host
GPU) — from [LICENSE_INVENTORY.md](../../design/LICENSE_INVENTORY.md).

---

## 0. Corrections applied at R0 review (2026-12-06)

The reviewer's seven corrections and how this document now handles each, with the current-repo
verification done to back them:

1. **FYDP-1 numbers are superseded, not "replaced".** The old recall 0.900 / 64% / 81% /
   185→101-per-day / 17/50→39/50 figures came from the dropped 5.0.0 repo + its synthetic corpus
   generator, so they are **not reproducible**. In §4.4 they are listed as **superseded, dated,
   with the reason**. In R2/R3 we instead re-run the **current** harness for comparable metrics
   (rules-only vs fingerprint-rarity: detection rate and false-alerts/day on the current
   corpus/replay data, each with an MLflow run id). The **17/50 → 39/50 behaviour detector is
   reported as dropped and is NOT re-run.**
2. **Every "FYDP-1"-sourced row re-verified against the current repo.** Results below. Features
   not present in 4.14.8 are now marked **not built** (CSV/PDF export, weekly emailed PDF, a
   ShadowTracer OSQuery query-pack).
3. **Rebase rationale.** Confirmed against [UPSTREAM.md](../../../../UPSTREAM.md) and
   [DECISIONS.md](../../DECISIONS.md): both record the fork point as **v4.14.8** (2026-09-29).
   **Neither documents a prior 5.0.0-alpha0 base or the reason for choosing 4.14.8 over it** — so
   the "5.0.0-alpha0 shipped no real ruleset/decoders" rationale is **not yet repo-sourced**
   (open item Q-A below: either we add it to UPSTREAM.md/DECISIONS as the authoritative record,
   or the report states it as a plain design decision — it must not be presented as documented
   fact until one of those is done). **Vuln-inventory shim, precisely:** the Wazuh **indexer
   (OpenSearch) component is NOT run**. The Wazuh **vulnerability-detector module *does* run** on
   the test manager; its `indexer-connector` is pointed (`deploy/lab/entrypoint-manager.sh`
   rewrites `<indexer>` to `vuln-shim:9200`) at a ShadowTracer service
   `shadowtracer/ingest/shadowtracer_ingest/vulnshim.py` that reimplements the OpenSearch request
   contract and writes the CVE inventory to **ClickHouse `vulnerability_states`**
   ([UPSTREAM.md Phase 6.6 row]; `deploy/lab/docker-compose.yml` `vuln-shim` service). The report
   must say "we replaced the indexer with a shim", **not** "we dropped the indexer".
4. **Throughput re-measured before quoting.** All ev/s figures are flagged ⚠ pending a fresh
   sustained-max run on a **quiet host with the CPU count and RAM stated**; any per-day number is
   labelled an **extrapolation**, not a measurement.
5. **Gantt/project plan uses ShadowTracer commits only** — after the fork point (`st-base-4.14.8`
   / 2026-09-29) and/or by our authors — never upstream OSSEC/Wazuh history.
6. **Standards (5.1) are additive:** Bangladeshi regulation **+** international frameworks
   (NIST/ISO/OWASP/STIX/CVSS…) **+** the OSS licence inventory (GPLv2 etc.).
7. **Title page:** author names/IDs to be pasted by the owner. The FYDP-1 cover spelling
   **"Repat" may be wrong — do not copy it**; use the pasted spelling.

Earlier R0 question answers now folded in: re-run ML evaluations (R2/R3, current harness);
authors/task-allocation pasted later (placeholders in R3); cost = lab-derived estimate (labelled)
+ sourced commercial ranges; standards additive (as #6).

---

## 1. Feature inventory (status · proof · live evidence)

Status key: **done** = shipped + tested + verified; **exp** = shipped but
experimental/not-promoted/advisory; **partial** = partly built; **plan** = designed, not built;
**not built** = claimed previously but absent from the current 4.14.8 repo.

| # | Feature | Status | Doc + commit source | Live evidence available |
|---|---|---|---|---|
| 1 | Wazuh 4.14.8 fork, own containers (manager/2 agents/console/DB) | done | UPSTREAM.md; LICENSE_INVENTORY §1 | running lab |
| 2 | Rebrand (console/About/GPLv2 notice done; **daemon names, Windows installer, `/var/ossec`→`/opt` pending**) | partial | UPSTREAM.md Phase 2 A–C; LICENSE_INVENTORY §5 | About page screenshot needed |
| 3 | Agents + analysisd + custom rules (TI rules + FIM→YARA rule 110200, injected by `entrypoint-manager.sh`; **count not a tracked file — enumerate from running manager**) + FIM + SCA | done | THREAT_INTEL §1.10; `deploy/lab/entrypoint-manager.sh` | Agents page (7.8-step2) |
| 3a | **OSQuery**: inherited Wazuh osquery **wodle** installed (osqueryd 5.23.1) + enabled in lab agent for Phase-1 capability tests; **no ShadowTracer-authored query pack** | done (inherited, not a ST pack) | `deploy/lab/agent-ubuntu.Dockerfile`; `deploy/lab/entrypoint-agent.sh`; inherited `0545-osquery_rules.xml` | Agents/capability test |
| 4 | Pipeline: shipper → Kafka (per-tenant topics, TLS/SASL/ACLs) → writer → ClickHouse | done | PHASE3_DATA_PLATFORM; DECISIONS "Kafka 24 partitions" | throughput gate output |
| 5 | Correlator → Postgres incidents (state in PG, not worker memory) | done | DECISIONS Phase 5A; SOAR §3 | Incidents page |
| 6 | Multi-tenancy / isolation (per-tenant topics + `tenant_key` scoping) | done | DECISIONS Phase 5.5 Item 1 (option A); FEATURE_PLAN §8 | cross-tenant 404 tests |
| 7 | Correlation, fingerprints, campaigns, attack library | done | PHASE5A_CORRELATION; specs/PHASE5A/B | 7.6 graphs |
| 8 | Threat intel: IOC store, OTX/MISP/abuse.ch/Spamhaus DROP/CERT Polska/CIRCL feeds, CDB lists, ti-matcher, retro-hunt | done | THREAT_INTEL §3.2–3.5 | 6.4 TI screenshots |
| 9 | VirusTotal (FIM + on-demand, cached/budgeted, hashes only) | done | THREAT_INTEL §3.4 | 6.4/6.5 screenshots |
| 10 | KEV/EPSS CVE enrichment + vuln inventory via **ShadowTracer shim** (`vulnshim.py` → ClickHouse `vulnerability_states`; Wazuh indexer **not run**, vulnerability-detector module **is** run) | done (with caveats) | UPSTREAM.md Phase 6.6; OPTIMIZATION D22/R11; `vulnshim.py` | 6.5/6.6 screenshots |
| 11 | File funnel: CIRCL known-good → YARA (agent, 1 EICAR rule) → MBZ/VT | done (WSL FIM caveat) | SOAR §14; LICENSE_INVENTORY §1 | 6.5 screenshots |
| 12 | ML 7.1 HalfSpaceTrees anomaly score | exp (advisory) | ML_FOUNDATION §13, §16 | 7.3-online |
| 13 | ML 7.2 ADWIN drift | exp (advisory) | ML_FOUNDATION §17 | — |
| 14 | ML 7.3 River ARF online classifier | exp | ML_FOUNDATION §20 | 7.3-online |
| 15 | ML 7.4 XGBoost + SHAP classifier | exp | ML_FOUNDATION §19 | 7.4-model-assessment |
| 16 | ML 7.5 Sentence-Transformers + Qdrant similar incidents | done (eval modest) | ML_FOUNDATION §18 | 7.5-similar |
| 17 | ML 7.6 NetworkX relationship graph | done | FEATURE_PLAN 7.6; commit 98476c8499 | 7.6 graphs |
| 18 | ML 7.7 LLM investigation agent (Gemma 4, read-only, cited) | done (advisory) | ML_FOUNDATION §21 | 7.7-investigation + samples |
| 19 | ML 7.8 recurrence forecasting (stdlib, **not Prophet**) | exp | ML_FOUNDATION §22 | 7.8-forecast |
| 20 | MLflow model lifecycle (register/stage/serve/rollback) | done | ML_FOUNDATION §7, §1 | MLflow registry screenshot needed |
| 21 | SOAR worker + block_ip + confidence gate + safety rails + audit | done (live) | SOAR §6, §14 | live block on agent 064 |
| 22 | SOAR disable_account / quarantine_file / collect_evidence | done (live) | SOAR §9, §14 | live VERIFY matrix |
| 23 | SOAR earned autonomy (shadow→approval→auto), four-eyes approvals, undo, timed expiry, repeat-offender, **prior_confirmed_offence** | done | SOAR §7–8, §12, §14; commit ad976e3d07 | live + worker tests |
| 24 | SOAR asset automation levels (full/approval/none) | done | SOAR §12 A1 | live |
| 25 | SOAR notifiers: email/webhook/Slack/Discord/Telegram | done | SOAR §10 | mock-server tests + opt-in real |
| 26 | SOAR metrics (MTTD/MTTC/automation/undo/FP-action) | done | SOAR §11, §14 | metrics endpoint |
| 27 | Console: auth, 3 roles, lockout, hash-chained audit, TLS (Caddy) | done | SOAR §4; DECISIONS Phase 4 | all pages |
| 28 | **CSV/PDF export** | **not built** | FYDP-1 claim only; **no backend export route and no PDF lib (reportlab/weasyprint/fpdf) in current repo** | — |
| 29 | **Weekly emailed PDF report** | **not built** | FYDP-1 claim only; **no code in backend/correlate, no PDF lib** | — |
| 30 | **Host/endpoint isolation (network isolation)** | plan | SOAR §1 (Windows netsh/route-null plan-only) | — |
| 31 | Demo mode (attacker box, scenario scripts, Live view) | done | DEMO_RUNBOOK | 7.8 step screenshots |
| 32 | On-prem deployment (single-tenant, air-gap, licence key) | plan | FEATURE_PLAN §8 | — |
| 33 | Sigma raw-event support | plan | design/PHASE5C_SIGMA; DECISIONS 5C | — |

## 2. Numbers inventory (quote only with a source)

| Metric | Value | Source | Status |
|---|---|---|---|
| End-to-end throughput | ~500 ev/s | THROUGHPUT_BASELINE §14; OPTIMIZATION hdr | ⚠ **re-measure on quiet host; state CPU/RAM; any /day = extrapolation** |
| Writer ceiling | ~3,300/s | THROUGHPUT_BASELINE; OPTIMIZATION hdr | ⚠ re-measure on quiet host (CPU/RAM) |
| Correlator | ~530–550/s (PG-bound) | OPTIMIZATION T1 | ⚠ re-measure on quiet host |
| analysisd per manager | ~4,000/s | OPTIMIZATION T3 | ⚠ re-measure on quiet host |
| Shipper | ~10,000/s | OPTIMIZATION T4 | ⚠ re-measure on quiet host |
| ti-matcher ceiling | ~8,500 alerts/s, 77 MiB | OPTIMIZATION T9; THREAT_INTEL §3.2 | ⚠ re-measure on quiet host |
| TI feed import counts | CERT Polska 126,149 domains; CIRCL 274,339; Spamhaus 1,762+90 CIDR; OTX 8,241 | THREAT_INTEL §3.3 | ok (2026-11-06 snapshot) |
| Retro-hunt bounds | 7 days, ≤5,000 IOCs, 20,000 events, 60 s | THREAT_INTEL §3.5 | ok |
| ML 7.0 first eval | PR-AUC 0.992 vs baseline 0.981; **not promoted** (OS confound) | ML_FOUNDATION §11 | ok (honest null) |
| ML 7.1 anomaly | PR-AUC 0.817 vs 0.814/0.804; Windows 0.915 (n=13) | ML_FOUNDATION §16 | ok (small n) |
| ML 7.4 XGBoost | group-CV PR-AUC 0.994 (optimistic); cross-source **collapses** | ML_FOUNDATION §19 | ok |
| ML 7.3 ARF prequential | macro-F1 0.624 vs 0.304 (n=32) | ML_FOUNDATION §20 | ok (loop demo, not accuracy) |
| ML 7.5 similar | precision@5 0.282 vs 0.241 | ML_FOUNDATION §18 | ok |
| ML 7.7 LLM | p50 13.4 s / p95 14.8 s; 24/25 facts verified; ~165 tok/s | ML_FOUNDATION §21 | ok |
| ML 7.8 forecast | 44.9% hit @ equal 1.5 h width (synthetic timing only) | ML_FOUNDATION §22 | ok (synthetic) |
| SOAR MTTC | auto **0.04 s** vs human ~2,250 s | SOAR §14 (2026-12-05) | ok |
| Memory budget | default profile 10,624 MiB; cap 13,824 | DEV_SETUP §memory | ok |
| SOAR worker mem | ~160 MB | SOAR §14 | ok |
| Test counts (run-ci minimums) | console 259, ingest 66, correlate 75, ml 77, intel 101 + ar-scripts | run-ci.sh | ⚠ **minimums, not actuals — fresh `run-ci.sh` on a quiet host needed** |
| **Rules-only vs fingerprint-rarity** detection rate + false-alerts/day | — | **to be produced R2/R3, current harness, with MLflow run ids** | ⚠ replaces the superseded FYDP-1 figures |
| FYDP-1 "recall 0.900", "rules 64% / fingerprint 81%", "185→101 FP/day" | (old 5.0.0 repo) | FYDP-1 report only | ⚠ **superseded & not reproducible** — report in §4.4 as dated FYDP-1-era figures only |
| FYDP-1 "17/50 → 39/50" behaviour detector | (old 5.0.0 repo) | FYDP-1 + ML_FOUNDATION §16 (BOTSv3 note) | ⚠ detector **dropped** — reported as a negative, **not re-run** |

## 3. FYDP-1 reconciliation (→ §4.4 "Changes since FYDP-1")

| FYDP-1 said | Final system actually | Explanation |
|---|---|---|
| River + Prophet "none used in the running product" | **River IS used** (HST, ADWIN, ARF); **Prophet still not used** (7.8 is stdlib gap-IQR) | River earned a place as advisory scorers; Prophet lost to a simpler method and stdlib forecasting |
| Deep-learning UBA "never built" | Still not built | Replaced by the LLM investigation agent (not UBA) + anomaly scorer |
| CIC-IDS-2017 → "own test data" | Own corpus **+ public replay** (Splunk/OTRF/EVTX/BOTSv3) **+ ART/Caldera**; CIC-IDS not used | Dataset lacks login/user data; replaced by replay + recorded attack runs |
| "fully rebranded" | **Partial** — console done; daemon/installer/path pending | Rebrand staged; deep renames gated on a Windows VM |
| Automated response "only disables account" | Now **block_ip + disable_account + quarantine + collect_evidence** live; **host/network isolation still plan-only** | SOAR (Phase 9) built the full containment set bar Windows/network isolation |
| recall 0.900 / 81% fingerprint / FP-per-day | Current ML is **experimental/not-promoted**; those figures are from the dropped 5.0.0 repo and **not reproducible** | Present as **superseded, dated** FYDP-1-era figures; re-run current rules-only vs fingerprint-rarity harness for the comparable metric |
| 17/50 → 39/50 behaviour detector | Detector **not shipped** (too many FPs; fingerprint already caught them) | Honest null result, kept as a reported negative; not re-run |
| Postgres-only storage | **Postgres + ClickHouse + Kafka + Qdrant + MLflow-PG** | Pipeline grew a proper data platform |
| Slack/Discord/Telegram "planned" | **Done** (5 channels incl. email/webhook) | SOAR notifier |
| CSV/PDF export + **weekly emailed PDF** | **Neither built** in the current 4.14.8 repo (no export route, no PDF library) | Dropped in the rebuild; report as not built |
| OSQuery pack | **No ShadowTracer pack**; inherited Wazuh osquery wodle installed + enabled in the lab for capability tests | Capability inherited from Wazuh, not an original contribution |
| "5.0.0 base" | Base is **Wazuh 4.14.8** (fork point `f470ad7`, 2026-09-29) | UPSTREAM.md/DECISIONS confirm 4.14.8 but **do not record the choose-4.14.8-over-5.0.0 rationale** — see open item Q-A |

## 4. Outline mapped to the template (+ figures/tables plan)

Template (xbkpdgkgjdhc.pdf) mandates: front matter (Title, Abstract, Acknowledgements,
Publication List, ToC, LoF, LoT) → **Ch1 Intro** (1.1–1.6, add 1.6 Organization) → **Ch2
Background** (2.1 Preliminaries, 2.2 Lit Review incl. Similar Apps + Related Research, 2.3 Gap,
2.4 Summary) → **Ch3 Design** (3.1 Requirements incl. Context Diagram + DFD L1 + UI, 3.2 Detailed
Methodology per subsystem with "alternatives considered → why we chose this", 3.3 Plan, 3.4 Task
Allocation, 3.5 Summary) → **Ch4 Impl & Results** (4.1 Env, 4.2 Testing, 4.3 Results, add 4.4
Changes-since-FYDP-1, 4.5 Summary) → **Ch5 Standards & Constraints** (5.1 Standards [Bangladeshi +
international + licensing], 5.2 Constraints 7 types, 5.3 Cost + alternate budget, 5.4 Complex Eng
Problem P1–P7/A1–A5, 5.5 Summary) → **Ch6 Conclusion** (6.1–6.3) → References (IEEE) → Appendices
A–E. **List of Abbreviations** added after LoT.

Planned figures (~28) and tables (~20): context diagram; DFD L1 + L2 per subsystem (TI, ML, SOAR,
correlation); layered architecture + deployment diagram; sequence diagrams (alert path,
correlation, TI+retro-hunt, file funnel/YARA, ML-at-close, similar retrieval, investigation agent
w/ injection boundary, forecasting, SOAR shadow→approval→auto decision flowchart); state machines
(incident lifecycle, SOAR action lifecycle); Postgres ER + ClickHouse tables; Kafka topic layout;
ML lifecycle; test pyramid; **Gantt built from ShadowTracer commits only** (after `st-base-4.14.8`
/ by our authors — never upstream history). Tables: FR/NFR, standards compliance, constraints,
cost + alternate, P1–P7, A1–A5, every results table above, licence inventory, evidence index.
Full numbered list produced in R1.

Existing screenshots in `docs/report/`: 6.4×6, 6.5×4, 6.6×1, 7.3–7.8, 9-soar.png (real
Approvals-tab capture, commit 9a6f68ecd4). **Missing / needed in R2:** login+lockout, Live view,
Alerts detail, ATT&CK coverage, Vulnerabilities, TI settings variants,
SOAR action-history/playbooks/asset-levels/settings/metrics, MLflow registry, audit log, About
page, and CLI/iptables/YARA/throughput-gate output crops.

## 5. Open items / questions

- **Q-A (blocks §1.x and §4.4 wording):** The 4.14.8-over-5.0.0-alpha0 rebase rationale ("5.0.0
  shipped no real ruleset/decoders") is **not in UPSTREAM.md or DECISIONS**. Do you want me to
  (a) add it to UPSTREAM.md/DECISIONS as the authoritative record (a small doc change, reported
  first), or (b) have the report state it as a plain design decision without a doc citation?
- **Title page:** author names + student IDs (owner to paste); do **not** copy FYDP-1's "Repat".
- **Task allocation (§3.4):** owner to paste; placeholder table in R3.
- **ML re-runs (§4.3/§4.4):** current rules-only vs fingerprint-rarity harness + any promotable
  ML eval — run in R2/R3 on a **quiet/healthy lab** (check ClickHouse + Postgres health first per
  the lab-OOM / sequential-suite constraints); each number carries its MLflow run id.
- **Throughput (§4.3):** fresh sustained-max run on a quiet host, CPU count + RAM stated; per-day
  figures labelled extrapolation.
