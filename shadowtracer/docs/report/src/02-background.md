# Chapter 2 — Background

This chapter establishes the technical background the project builds on, surveys the platforms and
research most closely related to it, and identifies the gap in existing work that ShadowTracer is
designed to fill. Section 2.1 reviews the preliminary concepts the system draws on: security
monitoring and response, the Wazuh detection platform, streaming and columnar data infrastructure,
threat intelligence, and machine learning in security operations. Section 2.2 reviews the related
literature — similar applications and platforms, and the related research. Section 2.3 draws out the
gap this project addresses, and Section 2.4 summarises the chapter.

## 2.1 Preliminaries

### 2.1.1 Security monitoring and response

A **Security Information and Event Management (SIEM)** system is the core of a security operations
capability. It collects security-relevant events (host logs, authentication records, network
telemetry, endpoint detections) from across an estate, normalises them into a common schema,
correlates related events, and raises alerts that a human analyst can investigate. A SIEM earns its
value by correlating events across sources and over time rather than from any one event: a failed
login is noise, but a thousand failed logins from one source followed by a success is an incident. Classic SIEM practice distinguishes *collection* (agents and shippers), *normalisation*
(parsing heterogeneous logs into fields), *detection* (rules and signatures over the normalised
stream), and *presentation* (dashboards, search, and alerting for analysts) [1], [2].

A **Security Orchestration, Automation and Response (SOAR)** system extends monitoring into action.
Where a SIEM tells an analyst *what happened*, a SOAR system helps *do something about it* — block
a network address, disable a compromised account, isolate a suspicious file, or gather forensic
evidence — ideally under a codified policy expressed as *playbooks* [3]. The promise of SOAR is a
shorter time-to-containment: the window between an adversary's action and the defender's response
is where most damage is done, and automation can compress a response that would otherwise wait for
a human to be paged, log in, and act.

That promise carries a matching risk. Automated response acts on production systems; a false positive that
blocks a legitimate address, locks out a real user, or quarantines a needed file turns a security
tool into an availability incident. Mature treatments of automated response therefore emphasise
*guard-rails*: a confidence threshold before acting, an allowlist of assets that must never be
touched automatically, rate and scope limits so a misfiring rule cannot cascade, reversibility so
an action can be undone, and an audit trail so every action is attributable and reviewable [3],
[4]. A central design claim of this project, developed in Chapters 3 and 4, is that these
guard-rails are the precondition for responsible automated response.

The two standard performance measures for this pipeline are **mean time to detect (MTTD)** — how
long from an adversary's first observable action to an alert or incident — and **mean time to
respond / contain (MTTR / MTTC)** — how long from that first action to a containing response [1].
Both are only meaningful when their start and end points are stated precisely; §4.3 defines each
measure used in this report by its exact timestamps and reports it split by response mode, because
a single pooled figure conflates very different paths.

### 2.1.2 The Wazuh detection platform

ShadowTracer is built as a fork of **Wazuh 4.14.8**, an open-source security platform that descends
from the OSSEC host-based intrusion-detection system. Wazuh provides the components that are
expensive and error-prone to build from scratch and that are not the novel contribution of this
project: a cross-platform agent that collects host telemetry (log files, file-integrity monitoring,
system inventory, and the results of security policy checks), a manager that decodes and analyses
that telemetry against a large, community-maintained ruleset, and a native active-response
mechanism that can execute a script on an agent in reaction to a detection [5].

Three properties make Wazuh a suitable foundation. First, its ruleset and decoders represent years
of accumulated detection content across many log sources — reproducing this is not feasible within
a final-year project, and reusing it lets the project concentrate on correlation, intelligence,
machine learning, and guarded response. Second, it is licensed under GPLv2, so a fork can be built
and studied openly, with obligations the project discharges (Chapter 5). Third, its agent already
supports host-level active response, which the SOAR subsystem drives rather than re-implements.

The decision to fork Wazuh rather than consume it unchanged is examined in §3 and §4.3.7. In brief,
ShadowTracer replaces Wazuh's own indexing and alerting back-end with a purpose-built streaming
pipeline and a multi-tenant console, because the stock back-end (an OpenSearch-based indexer and a
single-tenant dashboard) does not meet the project's multi-tenancy, throughput-isolation, and
automated-response goals. The fork point and every subsequent divergence are recorded in the
project's upstream-tracking documentation and reconciled in §4.3.7; the report is explicit about what
is inherited from Wazuh and what is original, so that no inherited capability is claimed as a
contribution.

### 2.1.3 Streaming and columnar data infrastructure

A multi-tenant SIEM has a demanding data-path problem: it must accept a high, bursty rate of events
from many independent tenants, keep those tenants strictly isolated, never lose events to a slow
consumer, and still answer analyst queries over large event histories quickly. Two classes of
open-source infrastructure make this achievable without proprietary components.

**Log-structured streaming brokers**, exemplified by Apache Kafka, decouple producers from
consumers through a durable, partitioned, append-only log [6]. Events are written to per-topic
partitions and retained independently of whether any consumer has read them, so a temporarily slow
or failed consumer applies back-pressure to itself rather than to the ingest path. Partitioning
provides ordered, parallel consumption, and per-topic access control provides a natural tenant
boundary. ShadowTracer uses per-tenant topics with transport encryption, authentication, and
per-tenant authorisation so that one tenant can neither read nor write another's stream.

**Columnar event stores**, exemplified by ClickHouse, store data by column rather than by row, which
suits analytical queries that scan few columns over many rows and compresses security telemetry
heavily because columns are internally homogeneous [7]. ShadowTracer writes normalised events into
a columnar store using a deduplicating table engine keyed on a stable event identity, so that
at-least-once delivery from the broker does not produce duplicate events downstream — an important
property when the same event may be redelivered after a consumer restart.

The relational store (PostgreSQL) holds the comparatively low-volume, highly relational, strongly
consistent data — incidents, their state transitions, SOAR actions and approvals, users and roles,
and the audit log — where transactional guarantees and foreign-key integrity matter more than scan
throughput. This division of labour, a columnar store for the high-volume event stream and a
relational store for the incident and control plane, is a recurring pattern in modern security
data platforms and is the one ShadowTracer adopts.

### 2.1.4 Threat intelligence

Threat intelligence (TI) is the practice of enriching local observations with external knowledge
about known-bad indicators — addresses, file hashes, domains — and known vulnerabilities, so that
an event involving a previously observed adversary artefact is weighted accordingly. The practical
challenges of TI in an operational pipeline are well documented [8]: feeds vary in quality and
freshness; naive synchronous lookups against external services add latency and a failure dependency
to the detection hot path; privacy and data-sovereignty concerns arise when local artefacts are
sent to third-party reputation services; and indicators that arrive *after* an event has passed
must still be matched against history (retrospective hunting) to catch a compromise that was
invisible at the time.

ShadowTracer's TI subsystem is designed around these constraints: manager-native indicator lists
and feed-driven indicators are matched by a side consumer that never blocks ingestion; external
reputation lookups are budgeted and submit only hashes rather than raw artefacts, preserving
privacy; and a retrospective hunt re-scans recent history when new indicators arrive. The design
and its alternatives are detailed in §3.

### 2.1.5 Machine learning in security operations

Machine learning is applied to security operations for several distinct tasks, each with a mature
sub-literature and each with characteristic failure modes that a responsible system must confront
rather than paper over.

**Streaming anomaly detection** flags events or entities that deviate from a learned baseline.
Online algorithms such as Half-Space Trees operate on unlabelled streaming data with bounded memory
[9], which suits a SIEM where labels are scarce and the data never stops. The well-known difficulty
is the base-rate problem: on a stream dominated by benign activity, even a low false-positive *rate*
produces an unworkable number of false alerts, so anomaly scores are useful as an advisory signal
and a ranking aid, not as an autonomous alerting mechanism.

**Concept-drift detection** (e.g. ADWIN [10]) monitors whether the statistical properties of the
stream have shifted, which in a security context may indicate either a change in the monitored
environment or an evasion attempt, and which in all contexts signals that a trained model may no
longer be valid. Drift awareness is what separates a model that is maintained from one that silently
decays.

**Supervised incident classification** scores a correlated incident by its likelihood of being a
true, actionable attack, typically with gradient-boosted trees (e.g. XGBoost [11]) for tabular
features, paired with an explanation method such as SHAP [12] so that the score is accompanied by
the features that drove it. Explanation is essential in security, where an unexplained score is not
actionable and not auditable. The central methodological hazard is leakage: if evaluation splits are
not group-aware (by incident) and time-aware, a classifier can memorise artefacts of the data
generation rather than learn generalisable signal, reporting excellent but meaningless accuracy. A
related hazard is cross-source collapse, where a model trained on one data source fails to transfer
to another; §4 reports both an honest evaluation protocol and the negative results it surfaced.

**Semantic similarity retrieval** embeds incidents into a vector space with a sentence-transformer
model and retrieves nearest neighbours from a vector database [13], so an analyst sees prior
incidents resembling the one in front of them. **Graph analysis** over entities and their relations
(e.g. with NetworkX) exposes structure — shared infrastructure, lateral movement — that per-event
views miss. **Recurrence forecasting** projects whether a recurring pattern is likely to reappear.

**Large language models (LLMs)** are increasingly applied to incident triage and summarisation. The
opportunity is a natural-language investigation aid that reads the evidence and explains an incident
to an analyst; the hazard is hallucination, a fluent but unfounded narrative. ShadowTracer hosts the
LLM locally (so sensitive data never leaves the deployment) and constrains it to cite specific
evidence identifiers for every claim, with the investigation treated as an advisory aid rather than
an authority. The locally hosted, evidence-cited design directly targets the two objections —
privacy and hallucination — most often raised against LLMs in security [14].

One theme recurs across this literature and shapes the project's design stance: machine learning
in security products is frequently over-claimed, with headline accuracy figures that do not survive
leakage-free evaluation and with models positioned as autonomous deciders rather than advisors [15].
ShadowTracer treats every machine-learning component as advisory and experimental, evaluates each
with group- and time-aware splits, and reports negative results — unpromoted models and
cross-source collapse — rather than eliding them. No machine-learning output silently filters,
suppresses, or closes an incident.

## 2.2 Literature Review

### 2.2.1 Similar Applications

**Commercial SIEM/SOAR suites** — such as Splunk, IBM QRadar, Microsoft Sentinel, and Elastic
Security — are capable and mature, combining detection, search, and (in several cases) orchestrated
response. Their limitation for this project's target user is economic and operational rather than
technical: licensing is tied to event volume or endpoint count and the platforms assume dedicated
operators, which places a complete SIEM/SOAR capability out of reach for small and medium
organisations, academic departments, and teams in cost-sensitive regions [1], [2]. Several also
assume data leaves the organisation's control for cloud processing, which is unacceptable where
data sovereignty is a requirement.

**Open-source detection platforms** — Wazuh [5], Security Onion, and the Elastic open-source
tier — provide strong detection and visibility and are self-hostable, but they concentrate on
monitoring and stop short of safe, policy-driven automated response integrated with that detection.
Where response exists it is typically a fire-and-forget active-response script without the
confidence gating, earned-autonomy progression, four-eyes approval, reversibility, and audit that
make automation trustworthy.

**Open-source SOAR and case-management tools** — TheHive with the Cortex analyser engine, and
automation platforms such as Shuffle — provide playbook orchestration and case management, but as
separate products that must be integrated with a separate SIEM. This integration seam is itself a
source of latency, operational burden, and inconsistency between what was detected and what was
acted upon. None ships as a single, multi-tenant, self-hostable platform that unifies detection,
intelligence, machine-assisted triage, and *guarded* response.

### 2.2.2 Related Research

Machine-learning research for security operations (§2.1.5) is extensive but largely lives in papers
and standalone notebooks rather than in production-shaped, honestly evaluated components wired into
an operational console. ShadowTracer draws on established techniques in four research areas and
adapts them to that operational setting; the techniques and their use in this project are summarised
in Table 2.1.

**Streaming anomaly detection and concept drift.** Security telemetry is an evolving data stream, so
the project builds on streaming methods rather than batch models retrained offline. Streaming
Half-Space Trees [9] detect anomalies in constant time and memory using an ensemble of random trees
whose structure is fixed before any data is seen, which suits a continuously arriving alert stream.
Adaptive windowing (ADWIN) [10] detects distribution change by comparing the means of two adaptive
sub-windows under a Hoeffding bound, and Adaptive Random Forests [27] pair per-tree drift monitors
with background replacement trees to stay accurate as the stream drifts. These online estimators are
provided by the River library [28]. ShadowTracer uses Half-Space Trees for anomaly scoring, ADWIN
for drift signalling, and an Adaptive-Random-Forest online classifier, reporting each as advisory.

**Supervised classification and explainability.** For incident classification the project uses
gradient-boosted trees (XGBoost [11]), which are strong on the tabular, heterogeneous features that
alerts and incidents produce, with per-prediction attributions from SHAP [12] so that an analyst
sees which features drove a score rather than an opaque label. The project treats the well-known
risk that such models learn a dataset artefact rather than the attack as a first-order evaluation
concern (below).

**Semantic retrieval.** Similar-incident retrieval uses sentence embeddings in the style of
Sentence-BERT [13], which produce comparable fixed-length vectors for short texts so that past
incidents close to the current one can be found by cosine similarity in a vector store, supporting
analyst triage without a bespoke similarity model.

**Datasets, evaluation pitfalls, and operational framing.** A recurring finding in the literature is
that reported laboratory accuracy overstates operational usefulness. Arp *et al.* [15] catalogue the
common pitfalls — spatial and temporal data leakage, inappropriate baselines, and label
inaccuracy — in machine learning for security. These are not abstract: independent re-analyses of
the widely used CIC-IDS-2017 corpus found substantial labelling and flow-construction errors, with
more than a fifth of traffic relabelled after reconstruction [29], and showed that correcting them
changes reported detection performance materially [30]. Separately, the operational problem that
motivates triage automation is alert fatigue — analysts facing far more alerts than they can
examine, most of them benign — which automated provenance triage such as NoDoze [31] targets by
ranking alerts rather than closing them silently. The emerging use of large language models in the
SOC [14] promises to reduce this load but introduces failure modes not central to classical
ML — hallucination and prompt injection via attacker-controlled log content — which argues for
grounding outputs in cited evidence and keeping a human in the loop.

These findings shape ShadowTracer's design directly: group- and time-aware evaluation splits, honest
reporting of unpromoted models and cross-source collapse (§4.3.3), advisory-only machine-learning
outputs that never silently close an incident (NFR-6), and an evidence-cited, locally hosted LLM
investigation aid rather than an autonomous one.

**Table 2.1 — Related research areas and their use in ShadowTracer.**

| Research area | Representative work | Use in ShadowTracer |
|---|---|---|
| Streaming anomaly detection | Half-Space Trees [9] | Advisory anomaly score on the incident stream |
| Concept-drift detection | ADWIN [10] | Drift signalling on feature distributions |
| Online classification | Adaptive Random Forests [27], River [28] | Streaming incident classifier, updated online |
| Supervised classification | XGBoost [11] | Incident classifier on tabular alert/incident features |
| Model explainability | SHAP [12] | Per-prediction feature attributions shown to analysts |
| Semantic retrieval | Sentence-BERT [13] | Similar-incident retrieval by embedding similarity |
| Evaluation pitfalls | Arp *et al.* [15]; CIC-IDS-2017 critiques [29], [30] | Leakage-free, group-/time-aware evaluation; honest negatives |
| Alert fatigue / triage | NoDoze [31] | Motivates ranking and guarded automation, not silent closure |
| LLMs in the SOC | Gupta *et al.* [14] | Evidence-cited, locally hosted investigation aid with human-in-loop |

## 2.3 Gap Analysis

Synthesising the above, the gap ShadowTracer addresses is the absence of a single, affordable,
self-hostable platform that unifies, within one multi-tenant system:

- **high-throughput, tenant-isolated ingestion and detection** on open-source infrastructure, built
  on a mature detection platform rather than reinvented (§2.1.2–2.1.3);
- **multi-source, privacy-preserving, non-blocking threat intelligence** including retrospective
  hunting (§2.1.4);
- **advisory, honestly evaluated machine-learning assistance**, including a locally hosted,
  evidence-cited LLM investigation aid, with negative results reported (§2.1.5); and
- **guarded automated response** — confidence gating, layered safety rails, earned autonomy,
  four-eyes approval, timed expiry, undo, and a tamper-evident audit log (§2.1.1) — integrated with
  detection rather than bolted on as a separate product.

Each existing class of system supplies some of these and omits others: commercial suites supply
capability but not affordability or sovereignty; open-source detection platforms supply detection
but not guarded response; open-source SOAR tools supply orchestration but not integration or
multi-tenancy; and the machine-learning literature supplies techniques but not honestly evaluated,
operationally wired components. ShadowTracer's contribution is to combine all four in one coherent,
self-hostable system and to document honestly, against its own FYDP-1 proposal (§4.3.7), what was
delivered, what was changed, and why.

## 2.4 Summary

This chapter reviewed the concepts ShadowTracer builds on — SIEM and SOAR monitoring and response,
the Wazuh detection platform, streaming and columnar data infrastructure, threat intelligence, and
the machine-learning techniques used in security operations — together with their characteristic
failure modes. The literature review placed the project against commercial suites, open-source
detection platforms, open-source SOAR tools, and the machine-learning research for security
operations. The recurring gap is the absence of a single, affordable, self-hostable platform that
unifies tenant-isolated detection, privacy-preserving threat intelligence, honestly evaluated
machine-learning assistance, and guarded automated response. The design that addresses this gap is
presented in Chapter 3.

<!-- References cited in this chapter map to the IEEE reference list (compiled in the References
chapter): [1] SIEM practice; [2] log management/SOC operations; [3] SOAR / automated response
guard-rails; [4] incident response (NIST SP 800-61); [5] Wazuh documentation; [6] Kafka; [7]
ClickHouse; [8] threat-intelligence practice (NIST SP 800-150); [9] Half-Space Trees / streaming
anomaly detection; [10] ADWIN concept drift; [11] XGBoost; [12] SHAP; [13] Sentence-BERT /
vector retrieval; [14] LLMs for security operations; [15] survey of ML-in-security over-claiming.
Numbers are finalised in the References chapter during the R4 assembly pass. -->
