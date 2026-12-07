# Appendices

## Appendix A — Evidence index

Every quantitative claim in the report traces to a source. The throughput and detection benchmarks
were measured on the quiet host (§4.1); each carries its command, commit, and (for the
machine-learning comparison) its MLflow run id.

**Table A.1 — Evidence index.**

| Claim | Value | Source |
|---|---|---|
| Base-version decision (4.14.8 over 5.0.0-alpha0) | 5.0.0-alpha0 shipped no usable ruleset/decoders at fork date | `DECISIONS.md`; `UPSTREAM.md` "Fork point" |
| Lab host | Ryzen 5 7600 (6c/12t), ≈ 15.6 GiB RAM | live host, §4.1 |
| Memory budget (default profile) | ≈ 10,624 MiB; ceiling ≈ 13,824 MiB | DEV_SETUP (memory) |
| SOAR worker memory | ≈ 160 MB | SOAR build log |
| Ingest-to-stores throughput (Kafka→writer/correlator→stores) | Sustained max ≈ 1,000 ev/s, lossless and duplicate-free (drain 4 s, 0 dead letters); ≈ 86 M/day is an extrapolation | throughput gate (`deploy/load/throughput_gate.sh`, 1000/120/seed 42, RETIME=1), §4.3.1; commit `a629474abe` |
| Per-stage ceilings (writer/correlator from this run; shipper/analysis/matcher earlier) | writer ≥ 1,500/s, correlator ≈ 1,000–1,200/s (binding) — this run; shipper ≈ 10,000/s, analysisd ≈ 4,000/s per manager, ti-matcher ≈ 8,500/s @ 77 MiB — earlier notes | §4.3.1; OPTIMIZATION / THREAT\_INTEL notes, 2026-11 (earlier measurements, not re-run) |
| Rules-only vs fingerprint-rarity (detection rate, FP/day, PR-AUC) | replay fold: rules-only recall 1.00 @ 0.09 FP/day (PR-AUC 0.978), rarity-featured model PR-AUC 0.997; rarity alone PR-AUC 0.16 vs rule-level 0.59 overall (lab/synthetic) | §4.3.2; `shadowtracer_ml.evaluate run` / `anomaly`, MLflow run `160ff17b`; commit `a629474abe` |
| TI feed import counts | CERT Polska 126,149 domains; CIRCL 274,339; Spamhaus 1,762 + 90 CIDR; OTX 8,241 | THREAT_INTEL (2026-11-06 snapshot) |
| Retro-hunt bounds | 7 days, ≤ 5,000 IOCs, 20,000 events, 60 s | THREAT_INTEL |
| ML foundation first eval | PR-AUC 0.992 vs 0.981 (not promoted) | ML evaluation record |
| ML anomaly (HST) | PR-AUC 0.817 vs 0.814/0.804; Windows 0.915 (n=13) | ML evaluation record |
| ML incident classifier (XGBoost+SHAP) | group-CV PR-AUC 0.994 (optimistic; cross-source collapse) | ML evaluation record |
| ML online (ARF) | prequential macro-F1 0.624 vs 0.304 (n=32) | ML evaluation record |
| ML similar retrieval | precision@5 0.282 vs 0.241 | ML evaluation record |
| ML investigation (LLM) | p50 13.4 s / p95 14.8 s; 24/25 facts verified | ML evaluation record |
| ML forecast | 44.9 % hit @ 1.5 h window (synthetic timing) | ML evaluation record |
| SOAR timing by mode | Table 4.8 (auto MTTC 15.78 s, human 1310.61 s; pooled 533.7 s) | live metrics endpoint + per-mode aggregate, 2026-12-06 |
| Test suite floors | console 259, ingest 66, correlate 75, ml 77, intel 101 (+ AR scripts) | run-ci.sh (enforced floors; actuals confirmed on a fresh run) |
| Figure 4.9 (SOAR approval + four-eyes refusal) | Approval request staged for this capture (seeded, then removed); the four-eyes refusal banner is the system's genuine response to an owner attempting approval | §4.3.5 note; `approvals.py` |

## Appendix B — Figure and diagram index

Rendered design diagrams (at print resolution) and their chapter use:

**Table B.1 — Figure and diagram index.**

| Figure | File | Section |
|---|---|---|
| 3.1 System context | 01-context | §3.1.2 |
| 3.2 Data-flow (level 1) | 02-dfd-l1 | §3.1.3 |
| 3.3 Console navigation map | 28-ui-nav-map | §3.1.4 |
| 3.4 Component architecture | 05-architecture | §3.2.1 |
| 3.5 Laboratory deployment | 06-deployment | §3.2.2 |
| 3.6 Relational ER | 18-er-postgres | §3.2.3 |
| 3.7 ClickHouse tables | 19-clickhouse-tables | §3.2.3 |
| 3.8 Kafka topics | 20-kafka-topics | §3.2.3 |
| 3.9 Data-flow L2 (detection) | 24-dfd-l2-detection | §3.2.4 |
| 3.10 Sequence: alert path | 07-seq-alert-path | §3.2.4 |
| 3.11 Data-flow L2 (correlation) | 25-dfd-l2-correlation | §3.2.5 |
| 3.12 Sequence: correlation | 08-seq-correlation | §3.2.5 |
| 3.13 Data-flow L2 (threat intelligence) | 04-dfd-l2-ti | §3.2.6 |
| 3.14 Sequence: TI + retrospective hunt | 09-seq-ti-retrohunt | §3.2.6 |
| 3.15 ML lifecycle | 21-ml-lifecycle | §3.2.7 |
| 3.16 Data-flow L2 (machine learning) | 26-dfd-l2-ml | §3.2.7 |
| 3.17 Sequence: ML at incident close | 11-seq-ml-at-close | §3.2.7 |
| 3.18 Sequence: similar-incident retrieval | 12-seq-similar-retrieval | §3.2.7 |
| 3.19 Sequence: investigation agent | 13-seq-investigation-agent | §3.2.7 |
| 3.20 Sequence: recurrence forecasting | 14-seq-forecasting | §3.2.7 |
| 3.21 SOAR decision flow | 15-soar-decision-flow | §3.2.8 |
| 3.22 Sequence: file funnel / YARA | 10-seq-file-funnel-yara | §3.2.8 |
| 3.23 Incident lifecycle | 16-state-incident-lifecycle | §3.2.10 |
| 3.24 SOAR action lifecycle | 17-state-soar-action-lifecycle | §3.2.10 |
| 3.25 Project plan (Gantt) | 23-gantt | §3.3 |
| 4.1 Test pyramid | 22-test-pyramid | §4.2 |
| 4.2 Test plan (process) | 27-test-plan | §4.2 |

The Data-flow L2 (SOAR) diagram (`03-dfd-l2-soar`) is retained as a source and summarised by the SOAR
decision flow (Figure 3.21). The result screenshots (Figures 4.3–4.25) are listed in their feature
sections in Chapter 4.

**Honesty note.** The Gantt is built from ShadowTracer commits only (after the fork point
`st-base-4.14.8`, by the project's own authors); upstream Wazuh history is excluded.

## Appendix C — Licence inventory

Drawn from the project's licence-boundary inventory (`docs/design/LICENSE_INVENTORY.md`), generated
from the repository's real dependency trees (Python via `importlib.metadata`, npm via each
`package.json`), with the machine-learning and host components added from their published licences.
*Not legal advice.*

**Table C.1 — Platform base and services.**

| Component | Licence | Obligation honoured |
|---|---|---|
| Wazuh 4.14.8 (fork base: `src/`, `framework/`, `ruleset/`) | GPLv2 | Source availability, licence notices, compatible distribution; vendored SSLeay text retained |
| Apache Kafka 3.9.0 | Apache-2.0 | Attribution / NOTICE |
| ClickHouse 24.8 | Apache-2.0 | Attribution / NOTICE |
| PostgreSQL 16 | PostgreSQL License | Attribution |
| Qdrant | Apache-2.0 | Attribution / NOTICE |
| MLflow 3.18 | Apache-2.0 | Attribution / NOTICE |
| Caddy (TLS reverse proxy) | Apache-2.0 | Attribution / NOTICE |
| Ollama (host LLM runtime) | MIT | Attribution |
| Gemma 4 E4B (LLM weights; host-served, not bundled) | Apache-2.0 (Hugging Face model card `google/gemma-4-E4B`) | Compliance with Apache-2.0 |

**Table C.2 — Console (Python backend and React frontend).**

| Component | Licence | Note |
|---|---|---|
| FastAPI, Starlette, Uvicorn, Pydantic, SQLAlchemy, Alembic, PyJWT, httpx, … | MIT / BSD-3-Clause / Apache-2.0 | Permissive; full per-package list in `LICENSE_INVENTORY.md` §2 |
| psycopg2-binary | LGPL (with linking exception) | The one copyleft Python dependency; static `libpq` bundling flagged for legal review |
| React, Vite, Tailwind, TypeScript, Playwright (123 npm packages) | 101 MIT, 8 Apache-2.0, 3 ISC, 3 MPL-2.0, 2 MIT-0, plus BSD and CC0 | No GPL/AGPL anywhere in the npm tree |

**Table C.3 — Machine-learning and analysis libraries.**

| Component | Licence |
|---|---|
| XGBoost | Apache-2.0 |
| River (online ML) | BSD-3-Clause |
| SHAP | MIT |
| sentence-transformers | Apache-2.0 |
| NetworkX (relationship graph) | BSD-3-Clause |
| scikit-learn / NumPy / pandas | BSD-3-Clause |

**Table C.4 — File scanning and threat-intelligence sources.**

| Component | Licence | Note |
|---|---|---|
| YARA-X engine (VirusTotal) | BSD-3-Clause | Engine only |
| ShadowTracer YARA rule (one EICAR test rule) | GPLv2 (this repo) | No third-party rules bundled |
| TI feeds (CIRCL hashlookup, CISA KEV, FIRST EPSS, Tor exit list) | CC-BY / CC0 / open | Attribution shown per source (`LICENSE_INVENTORY.md` §3) |

No licence in either dependency tree blocks commercial self-hosting (no AGPL, no non-commercial
terms); the open obligations are attribution, GPLv2 source availability for the Wazuh base, and the
psycopg2 static-linking question — all recorded in `LICENSE_INVENTORY.md` §4.

## Appendix D — Cost comparison

**Table D.1 — Cost comparison: self-hosted ShadowTracer vs commercial SIEM/SOAR.**

| Cost component | ShadowTracer (self-hosted) | Commercial SIEM/SOAR |
|---|---|---|
| Software licensing | Zero (open-source) | Recurring, volume/endpoint-tied |
| Hardware | One commodity host (≈ Ryzen 5 / 16 GiB class) | Appliance or cloud spend, usually larger |
| Continuous integration | Zero (local `run-ci.sh`) | Varies |
| External processing / egress | Zero (hash-only lookups) | Often cloud-processed, egress + sovereignty cost |
| Staffing | Analyst time (unified workflow) | Analyst time + platform specialists |

The minimal deployable budget is a single commodity server with no software-licensing cost and
electricity as the main recurring expense. The commercial comparison is qualitative; licence pricing
is vendor- and contract-specific and not publicly fixed.

## Appendix E — Supporting material

**Access-control and lockout test index (§4.2).** Viewer: `test_viewer_cannot_triage_gets_403`,
`test_viewer_cannot_approve`, `test_settings_viewer_reads_but_cannot_change`,
`test_incident_graph_viewer_forbidden`. Lockout (`test_auth.py`):
`test_lockout_per_account_across_different_ips`, `test_lockout_per_ip_across_different_accounts`,
`test_no_lockout_below_threshold`, `test_successful_attempts_do_not_count_toward_lockout`. SOAR auto
dispatch: `test_soar_worker.py::test_auto_mode_with_two_signals_auto_executes`. SOAR metrics:
`test_soar_metrics.py`.

**CLI evidence (§4.2–§4.3).** `run-ci.sh` per-suite counts (Figure 4.3); audit-chain verification
(Figure 4.4); SOAR metrics response (Figure 4.6). Two further output-only crops are reproduced here:
the agent-side YARA match on a FIM-flagged EICAR test file (Appendix E.1), and the throughput-gate
output for the sustained-maximum run of §4.3.1 (Appendix E.2). The iptables DROP crop is omitted; a
live block is instead evidenced end-to-end in §4.3.5, where the agent-side block rule and the
attacker's subsequent SSH time-outs were verified directly on the agent during the block.

![Appendix E.1 — Agent-side YARA-X match on a FIM-flagged EICAR test file](../r2/cli/yara-eicar-match.png)

![Appendix E.2 — Throughput gate: sustained-maximum run at 1,000 events/s (run-scoped, lossless)](../r2/cli/throughput-gate.png)

**Task allocation.** The per-author task breakdown is given in §3.4.
