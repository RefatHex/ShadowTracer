# Chapter 3 — Project Design

This chapter presents the design of ShadowTracer. Section 3.1 states the requirements, the system
context with the level-1 data flow, and the user-interface design. Section 3.2 is the detailed
per-subsystem methodology, stating for each subsystem the design, the principal alternatives
considered, and the reason for the choice, with its data-flow and sequence diagrams. Section 3.3 is
the project plan, Section 3.4 the task allocation, and Section 3.5 the chapter summary. Throughout,
the figures are design diagrams rendered at print resolution.

## 3.1 Requirement Analysis

### 3.1.1 Functional and Nonfunctional Requirements

The functional requirements (FR) state what the platform must do; the non-functional requirements
(NFR) state the qualities it must hold while doing so.

**Table 3.1 — Functional requirements.**

| # | Requirement |
|---|---|
| FR-1 | Collect host and log telemetry from agents and ship it to the platform over an authenticated, encrypted channel. |
| FR-2 | Isolate tenants end-to-end: a tenant can neither read nor write another tenant's events, incidents, or configuration. |
| FR-3 | Normalise alerts into a common schema and persist them durably in the event store without loss under consumer slowness or restart. |
| FR-4 | Correlate related alerts into incidents and maintain each incident's state through its lifecycle. |
| FR-5 | Enrich incidents with multi-source threat intelligence: indicator matching, feed-driven indicators, retrospective hunting, and budgeted external reputation lookups. |
| FR-6 | Provide advisory machine-learning signals on incidents: anomaly, drift, classification with explanation, similar-incident retrieval, relationship graph, and an evidence-cited investigation summary. |
| FR-7 | Execute automated response actions (block address, disable account, quarantine file, collect evidence) on agents, behind a confidence gate and safety rails. |
| FR-8 | Support an earned-autonomy progression (shadow → approval → auto), four-eyes approval, timed expiry, and one-click undo for response actions. |
| FR-9 | Provide a role-based, tenant-scoped web console for monitoring, triage, intelligence, and response. |
| FR-10 | Record a tamper-evident (hash-chained) audit log of security-relevant actions and verify its integrity. |

**Table 3.2 — Non-functional requirements.**

| # | Requirement |
|---|---|
| NFR-1 | **Isolation of the hot path:** enrichment and scoring must run as side consumers and must never block ingestion. |
| NFR-2 | **Throughput:** sustain the lab's event rate without unbounded lag (measured in §4.3; per-day figures are extrapolations and labelled as such). |
| NFR-3 | **Safety:** no automated action on an allowlisted asset; rate and scope limits with a circuit breaker; a global kill switch; every action reversible or expiring. |
| NFR-4 | **Auditability:** every response action is attributable to an actor and recorded in a tamper-evident log. |
| NFR-5 | **Privacy / sovereignty:** sensitive data stays on-premises; external reputation lookups submit hashes only; the LLM is hosted locally. |
| NFR-6 | **Honesty of ML:** machine-learning outputs are advisory; no output silently suppresses or closes an incident; models are evaluated leakage-free and negative results are reported. |
| NFR-7 | **Self-hostability:** the platform runs on commodity hardware from open-source components under compatible licences. |

### 3.1.2 Context Diagram

Figure 3.1 shows the system context: the external actors (monitored hosts and their agents,
analysts and administrators at the console, external threat-intelligence feeds and reputation
services) and the ShadowTracer boundary. Telemetry flows inward from agents; enrichment flows inward
from feeds; analysts interact through the console; and response actions flow outward to agents. The
only data that leaves the boundary is a budgeted stream of file-hash reputation queries (NFR-5).

![Figure 3.1 — System context](../diagrams/out/01-context.png)

### 3.1.3 Data Flow Diagram Level 1

The data-flow decomposition refines the context into processes and stores. Figure 3.2 is the level-1
data-flow diagram: the shipper feeds a per-tenant streaming layer; a writer drains the stream into
the event store; a correlator turns alerts into incidents in the relational store; and side
consumers (threat-intelligence matcher, machine-learning scorer) read the stream and the incident
store without sitting on the ingest path (NFR-1). The level-2 data-flow of each subsystem appears
with that subsystem in §3.2.

![Figure 3.2 — Data-flow (level 1)](../diagrams/out/02-dfd-l1.png)

### 3.1.4 UI Design

The console is a single-page application served over TLS behind a reverse proxy, backed by the
console API. Navigation is organised around the analyst's workflow: a live view, agents, alerts,
incidents and incident detail, the threat-intelligence and attack-coverage views, vulnerabilities,
and the SOAR workspace (approvals, action history, playbooks, asset levels, and settings). Figure
3.3 is the navigation map. Three roles are enforced server-side and reflected in the UI:

- **admin** — full configuration, including SOAR settings and tenant configuration;
- **analyst** — triage, approve/refuse response actions, run enrichment and investigation;
- **viewer** — read-only; cannot triage, approve, or change settings.

Role enforcement is server-side (the UI merely reflects it); the viewer and lockout behaviours are
verified by the automated tests cited in §4.2 rather than asserted from the UI. The rendered console
screens appear with the results in Chapter 4.

![Figure 3.3 — Console navigation map](../diagrams/out/28-ui-nav-map.png)

## 3.2 Detailed Methodology and Design

For each subsystem this section states the design, the principal alternatives considered, and the
reason for each choice, so the chapter records the engineering rationale behind each decision and not
only its outcome. The architecture, deployment, and data model are given first, then each subsystem
with its level-2 data flow and sequence diagram.

### 3.2.1 Component architecture

Figure 3.4 shows the component architecture. The ingestion path is a pipeline of single-purpose
services connected by the streaming broker: the **shipper** authenticates and writes per-tenant
topics; the **writer** consumes and deduplicates into the columnar **event store**; the
**correlator** builds **incidents** in the relational store. Reading from the same stream and store,
independently, are the **threat-intelligence matcher**, the **machine-learning scorer**, and the
**SOAR worker**. The **console backend** serves the API the React front-end consumes, and the
**audit log** records security-relevant actions. Each component is independently deployable and
fails independently; a stalled side consumer degrades a feature, not ingestion (NFR-1).

![Figure 3.4 — Component architecture](../diagrams/out/05-architecture.png)

### 3.2.2 Deployment

Figure 3.5 shows the laboratory deployment: a single containerised host running the broker,
event store, relational store, model-tracking and vector services, the local LLM runtime, the
console behind a TLS reverse proxy, and the pipeline services, with agents on separate hosts. The
deployment topology is the one measured in §4.3; its host specification (CPU/RAM) is stated there so
that throughput figures are interpretable.

![Figure 3.5 — Laboratory deployment](../diagrams/out/06-deployment.png)

### 3.2.3 Data model

The platform uses three stores, each chosen for the shape of the data it holds (§2.1.3).

**Relational (PostgreSQL).** Incidents, their state transitions, SOAR actions and approvals, users,
roles, tenant settings, and the audit log — low-volume, highly relational, transactionally
consistent data. Figure 3.6 is the entity-relationship diagram.

![Figure 3.6 — Relational data model (PostgreSQL)](../diagrams/out/18-er-postgres.png)

**Columnar (ClickHouse).** The high-volume normalised event stream and derived state (e.g.
vulnerability states), using a deduplicating engine keyed on a stable event identity so that
at-least-once delivery does not duplicate events. Figure 3.7 shows the event tables.

![Figure 3.7 — Columnar event tables (ClickHouse)](../diagrams/out/19-clickhouse-tables.png)

**Streaming (Kafka).** Per-tenant topics with a fixed partition count for ordered, parallel
consumption and a per-tenant authorisation boundary. Figure 3.8 shows the topic layout.

![Figure 3.8 — Streaming topics (Kafka)](../diagrams/out/20-kafka-topics.png)

### 3.2.4 Ingestion and detection

**Design.** A per-tenant topic on a log-structured broker, with transport encryption,
authentication, and per-tenant authorisation; a stateless writer deduplicating into the columnar
store. Detection reuses the Wazuh decoders and ruleset, with an advisory fingerprint-rarity
weighting added downstream. Figure 3.9 is the level-2 data flow of the detection path and Figure 3.10
the alert-path sequence.

**Alternatives considered.** (a) *Direct writes from the shipper to the event store* — rejected
because a slow or unavailable store would then back-pressure or drop telemetry at the edge,
violating NFR-1 and NFR-3. (b) *A single shared topic with a tenant field* — rejected because it
provides no authorisation boundary between tenants (FR-2) and couples tenants' throughput. (c) *A
traditional message queue with per-message acknowledgement* — rejected because the retained,
replayable log is what lets a restarted consumer resume without loss and lets retrospective hunts
re-read history. The broker's at-least-once delivery is reconciled by the store's identity-keyed
deduplication.

![Figure 3.9 — Data-flow (level 2): detection](../diagrams/out/24-dfd-l2-detection.png)

![Figure 3.10 — Sequence: alert path](../diagrams/out/07-seq-alert-path.png)

### 3.2.5 Correlation

**Design.** A consumer that groups related alerts into incidents by entity and time window and
advances each incident through its lifecycle (§3.2.10), writing to the relational store. Figure 3.11
is the level-2 data flow and Figure 3.12 the correlation sequence.

**Alternatives considered.** (a) *Correlating inside the event store with analytical queries* —
rejected because incident state is relational and transactional, not analytical, and belongs with
the control plane (§3.2.3). (b) *A rules engine as a separate product* — rejected as unnecessary
coupling; correlation is tightly bound to the incident lifecycle the console and SOAR act on.

![Figure 3.11 — Data-flow (level 2): correlation](../diagrams/out/25-dfd-l2-correlation.png)

![Figure 3.12 — Sequence: correlation](../diagrams/out/08-seq-correlation.png)

### 3.2.6 Threat intelligence

**Design.** Manager-native indicator lists and feed-driven indicators matched by a non-blocking side
consumer; retrospective hunting on new indicators; budgeted external reputation lookups that submit
hashes only. Figure 3.13 is the level-2 data flow and Figure 3.14 the TI-plus-retrospective-hunt
sequence.

**Alternatives considered.** (a) *Synchronous reputation lookups in the detection path* — rejected
because it adds latency and an external failure dependency to ingestion (NFR-1) and leaks local
artefacts (NFR-5). (b) *Submitting raw indicators (addresses, filenames) to external services* —
rejected on privacy grounds; hashes preserve the ability to match known-bad files without disclosing
their contents or names. (c) *Matching only at ingest time* — rejected because indicators that
arrive after an event would then be missed; retrospective hunting re-scans recent history.

![Figure 3.13 — Data-flow (level 2): threat intelligence](../diagrams/out/04-dfd-l2-ti.png)

![Figure 3.14 — Sequence: threat intelligence and retrospective hunt](../diagrams/out/09-seq-ti-retrohunt.png)

### 3.2.7 Machine-learning services

All machine-learning components are advisory and experimental (NFR-6). Figure 3.15 shows the model
lifecycle (training, evaluation with group- and time-aware splits, tracked registration, staged
promotion, and advisory serving); Figure 3.16 is the level-2 data flow of the machine-learning
subsystem.

![Figure 3.15 — Machine-learning lifecycle](../diagrams/out/21-ml-lifecycle.png)

![Figure 3.16 — Data-flow (level 2): machine learning](../diagrams/out/26-dfd-l2-ml.png)

Each component's design and alternatives:

- **Streaming anomaly detection (Half-Space Trees).** Chosen for unlabelled, bounded-memory,
  online operation on a never-ending stream. *Alternative:* a batch model (e.g. Isolation Forest)
  retrained periodically — rejected because it cannot adapt online and adds a retraining pipeline
  for no advisory benefit.
- **Concept-drift detection (ADWIN).** Chosen to signal when a model may no longer be valid.
  *Alternative:* fixed-schedule retraining — rejected as blind to whether the stream actually
  changed.
- **Incident classification (gradient-boosted trees + SHAP).** Chosen for strong tabular
  performance with per-prediction explanations (FR-6). *Alternative:* a neural classifier —
  rejected as harder to explain and unjustified at this data scale. The evaluation uses group- and
  time-aware splits to avoid leakage (§2.1.5); §4 reports the honest result, including models that
  did not beat their baseline and cross-source collapse.
- **Online incident classification (adaptive random forest).** A streaming counterpart that updates
  as verdicts arrive, complementing the batch classifier.
- **Similar-incident retrieval (sentence embeddings + vector store).** Chosen so analysts see prior
  incidents resembling the current one. *Alternative:* keyword/full-text search — rejected because
  it misses semantically similar but lexically different incidents.
- **Relationship graph.** Entities and relations exposed as a graph to reveal shared infrastructure
  and movement that per-event views hide.
- **Investigation agent (locally hosted LLM, evidence-cited).** Chosen to produce a natural-language
  investigation that cites specific evidence identifiers, hosted locally so no data leaves the
  deployment (NFR-5). *Alternative:* a hosted LLM API — rejected on privacy/sovereignty grounds.
  Every claim is tied to a cited evidence id; the summary is advisory.
- **Recurrence forecasting.** A standard-library projection of whether a recurring pattern is likely
  to reappear. *Alternative:* a heavyweight time-series model — rejected as unjustified for an
  advisory hint at this scale.

The machine-learning sequences are shown in Figures 3.17–3.20: scoring at incident close, similar
-incident retrieval, the investigation agent with its injection boundary, and recurrence forecasting.

![Figure 3.17 — Sequence: machine-learning scoring at incident close](../diagrams/out/11-seq-ml-at-close.png)

![Figure 3.18 — Sequence: similar-incident retrieval](../diagrams/out/12-seq-similar-retrieval.png)

![Figure 3.19 — Sequence: investigation agent](../diagrams/out/13-seq-investigation-agent.png)

![Figure 3.20 — Sequence: recurrence forecasting](../diagrams/out/14-seq-forecasting.png)

### 3.2.8 SOAR

**Design.** A worker polls open incidents and, for each candidate action, evaluates a **multi-signal
confidence gate** (at least two independent signals from: rule match, threat-intel hit above a
threshold, known repeat offender, known-exploited vulnerability, prior confirmed offence), then
applies **layered safety rails** (kill switch, asset allowlist, provenance/anti-spoof checks, rate
and scope limits with a circuit breaker, timed expiry, idempotency). Actions progress through an
**earned-autonomy** ladder (shadow → approval → auto) per playbook and asset level, with **four-eyes
approval** (the approver must differ from any requester/owner), **timed expiry**, and **one-click
undo**. Figure 3.21 is the decision flow and Figure 3.22 the file-funnel / YARA sequence that feeds
quarantine actions.

**Alternatives considered.** (a) *A single-signal trigger* — rejected because one signal (especially
a lone model score or a lone rule) is too weak to justify autonomous action; the gate requires two
independent signals and never auto-acts on a model score alone (NFR-6). (b) *Irreversible actions* —
rejected; every action expires or can be undone (NFR-3). (c) *Immediate full autonomy* — rejected in
favour of earned autonomy, so a playbook must demonstrate itself in shadow and approval modes before
it acts unattended. (d) *Approval by anyone, including the requester* — rejected in favour of
four-eyes. A loop-proof **repeat-offender** signal escalates the response window for a returning
offender (1 h → 6 h → 24 h) without feeding its own output back as a fresh justification.

![Figure 3.21 — SOAR decision flow](../diagrams/out/15-soar-decision-flow.png)

![Figure 3.22 — Sequence: file funnel and YARA](../diagrams/out/10-seq-file-funnel-yara.png)

### 3.2.9 Console and audit

**Design.** A role-based, tenant-scoped API and SPA (§3.1.4) with a **hash-chained audit log**: each
audit record includes a hash of the previous record, so any tampering with history is detectable by
re-walking the chain, exposed through an integrity-verification command.

**Alternatives considered.** (a) *A plain append-only log* — rejected because it detects neither
deletion nor in-place edits. (b) *A full external write-once store* — rejected as disproportionate
for the project's scope; the hash chain gives tamper-evidence within the existing relational store.
There is no separate audit UI by design: response actions are reviewed through the SOAR action
history, and chain integrity is verified through the command-line tool (§4.2).

### 3.2.10 Incident and action lifecycles

Two state machines govern the system's dynamic behaviour. Figure 3.23 is the incident lifecycle,
from creation through triage to closure. Figure 3.24 is the SOAR action lifecycle:
`requested → approved / refused / shadow → executed / failed → expired / undone`, the state space the
safety rails operate over.

![Figure 3.23 — Incident lifecycle](../diagrams/out/16-state-incident-lifecycle.png)

![Figure 3.24 — SOAR action lifecycle](../diagrams/out/17-state-soar-action-lifecycle.png)

## 3.3 Project Plan

The project spans two trimesters. The first trimester (FYDP-1) produced the proposal, an initial
prototype on Wazuh 5.0.0, its evaluation, and the decision to rebase onto 4.14.8; it is recorded here
as Phase 0. The second trimester delivered the platform in nine phases (P1–P9), each building on the
previous one, from the fork on 30 September 2026 to the last build commit on 5 December 2026. All
phases and their dates are listed in Table 3.3; the Gantt chart in Figure 3.25 covers the
second-trimester commits after the fork point `st-base-4.14.8`.

**Table 3.3 — Project phases (Phase 0 and P1–P9).**

| Phase | Dates (2026) | Work |
|---|---|---|
| P0 — FYDP-1 (first trimester) | *{{FYDP1_DATES — first-trimester dates}}* | Proposal, an initial prototype on Wazuh 5.0.0, its evaluation, and the decision to rebase onto 4.14.8 (§4.3.7.1). |
| P1 — Fork and build images | 30 Sep – 1 Oct | Fork Wazuh 4.14.8 at `st-base-4.14.8` and build the container images. |
| P2 — Rebrand | 1 Oct | Rebrand the fork to ShadowTracer. |
| P3 — Data platform | 2 – 5 Oct | Stand up the streaming broker (Kafka) and the columnar event store (ClickHouse). |
| P4 — Console and multi-tenancy | 3 – 11 Oct | Build the web console, API, authentication/RBAC, and per-tenant isolation. |
| P5 — Correlation and incidents | 6 Oct – 4 Nov | Build the correlator, the relational incident store, and the incident lifecycle. |
| P6 — Threat intelligence | 5 – 18 Nov | Build indicator matching, feed ingestion, retrospective hunting, and budgeted reputation lookups. |
| P7 — Machine learning | 19 – 21 Nov | Build the advisory ML services and their leakage-free evaluation. |
| P8 — On-prem plan | 21 Nov | Design the on-premises deployment plan. |
| P9 — SOAR | 22 Nov – 5 Dec | Build the guarded response subsystem: confidence gate, safety rails, earned autonomy, approvals, and audit. |

Figure 3.25 is the project Gantt chart. It is built from ShadowTracer's own commits after the fork
point `st-base-4.14.8`; upstream Wazuh history is excluded, so the chart reflects the project's own
effort rather than the inherited code base.

![Figure 3.25 — Project plan (Gantt, ShadowTracer commits only)](../diagrams/out/23-gantt.png)

## 3.4 Task Allocation

The project was carried out by the team as a single unit, with all members contributing across the
subsystems described in §3.2. The per-member task breakdown is given below.

*{{TASK_ALLOCATION — owner to paste the per-author task breakdown.}}*

## 3.5 Summary

This chapter specified the functional and non-functional requirements, the system context and
level-1 data flow, and the user-interface design, then set out the detailed per-subsystem
methodology: architecture, deployment, and data model, followed by ingestion and detection,
correlation, threat intelligence, machine-learning services, SOAR, console and audit, and the
incident and action lifecycles, each with its level-2 data flow and sequence diagram and each stating
the alternatives considered and the reason for the choice. The project plan and task allocation
close the chapter. The implementation of this design, and its evaluation on the laboratory, are
reported in Chapter 4.
