# Chapter 5 — Standards and Design Constraints

This chapter sets the project in its engineering context: the standards it conforms to or implements
(§5.1), the design constraints it operates under (§5.2), its cost compared with commercial
alternatives (§5.3), and its mapping to the attributes of a complex engineering problem (§5.4).

## 5.1 Compliance with the Standards

The standards relevant to ShadowTracer are grouped as software standards (the security frameworks the
software implements, the licensing it honours, and the national legal framework it supports),
hardware standards (the hardware baseline it commits to), and communication standards (the protocols
it speaks).

### 5.1.1 Software Standards

**International security frameworks.** ShadowTracer is designed around, and in several cases directly
implements, established international standards:

**Table 5.1 — International security frameworks implemented or supported.**

| Standard / framework | Role in ShadowTracer |
|---|---|
| ISO/IEC 27001 / 27002 (ISMS, controls) [16] | Supports the monitoring, incident-management, and access-control objectives of an ISMS. |
| NIST Cybersecurity Framework [17] | The detect and respond functions map directly to the SIEM and SOAR subsystems. |
| NIST SP 800-61 (incident handling) [4] | The incident lifecycle (§3.2.10) and response workflow follow its detection→containment→recovery model. |
| NIST SP 800-150 (threat-intel sharing) [8] | The threat-intelligence subsystem follows its guidance on indicator handling. |
| MITRE ATT&CK [18] | Detections and the attack-coverage view are organised by ATT&CK techniques. |
| CVE / CVSS / EPSS / CISA KEV [20], [21], [22] | The vulnerability subsystem consumes these identifiers and scores. |
| OWASP ASVS / Top 10 [23] | The console's authentication, access control, and input handling follow these verification standards. |

**Licensing standards.** ShadowTracer is a fork of Wazuh, licensed under **GPLv2**; the project
honours that licence (source availability, licence notices, and compatible distribution). Its other
components carry permissive or compatible licences — Apache 2.0 (Kafka, ClickHouse, Qdrant, MLflow),
the PostgreSQL licence, and MIT (React, FastAPI, Ollama) — alongside the Apache-2.0 licence of the
locally hosted LLM weights (Gemma 4). The complete licence inventory is given in Appendix C. Compliance with these licences is
itself a software engineering standard the project meets.

**Bangladeshi regulatory and data-protection framework.** As a platform that processes security
telemetry — which may contain personal and organisational data — a deployment in Bangladesh operates
under the national legal framework for information security and data protection. That framework has
changed substantially during the project and is stated here as of the submission date (December
2026):

- *Cyber-security law.* The Cyber Security Act, 2023 [24] (successor to the Digital Security Act,
  2018) was **repealed on 21 May 2025** and replaced by the Cyber Security Ordinance, 2025 (Ordinance
  No. 25 of 2025), which was subsequently enacted by Parliament as the Cyber Security Act, 2026
  (Act No. 81 of 2026, assented 10 April 2026) and amended in June 2026 [32]. The Information and Communication Technology Act, 2006 [25] remains in
  force. (The governing instrument as of submission is the 2026 Act as amended; its official English
  short title on the national law database is the *Cyber Security Act, 2026*, bdlaws act-1710.)
- *Data protection.* The Personal Data Protection Ordinance, 2025 (Ordinance No. 61 of 2025) [33] and
  the National Data Governance Ordinance, 2025 [34] were gazetted in November 2025. They establish
  citizens' ownership of their personal data, a consent requirement for collection and use, extra
  protection for sensitive categories (health, financial, genetic, biometric), and a national data
  management authority, with a compliance window running from gazette publication.
- *Financial-sector guidance.* For regulated financial institutions, the Bangladesh Bank Guideline on
  ICT Security, Version 4.0 (April 2023) [26] and the sector-wide Cyber Security Framework, Version
  1.0 (issued 29 March 2026; full implementation by 31 December 2026) [35] apply; the framework is
  built on the identify, protect, detect, respond, recover, and reporting functions.

ShadowTracer supports compliance with these rather than implementing them directly. Its on-premises,
self-hostable design keeps data within the operator's jurisdiction and control (data sovereignty);
its hash-only external lookups avoid disclosing local artefacts; its role-based access control and
tenant isolation support lawful, least-privilege data handling; and its tamper-evident audit log
supports the accountability and record-keeping this regulation expects. The operator remains the
data controller; the platform provides the technical means for lawful handling.

### 5.1.2 Hardware Standards

By design the platform imposes minimal hardware requirements, which is itself the standard it commits
to. ShadowTracer runs on **commodity x86-64 server hardware** with no proprietary appliance or
dedicated cryptographic hardware required; the evaluation host (§4.1) is a consumer Ryzen-class CPU
with roughly 16 GiB of RAM, establishing the commodity baseline. The one optional accelerator is a
**GPU for the locally hosted LLM** used by the investigation agent: it is recommended rather than
required. The lab host uses a consumer NVIDIA RTX 3060 Ti (8 GiB), on which the Gemma-class model
serves at roughly 165 tokens per second; the model also runs CPU-only, but slowly enough that the
investigation aid becomes impractical for interactive use. No other subsystem needs a GPU. Transport encryption
uses hardware AES acceleration (AES-NI) where the CPU provides it, and TPM- or HSM-backed key storage
is compatible where an operator requires it but is not mandated. Agents run on standard endpoint
hardware across operating systems, and the columnar event store's compression keeps the storage
footprint within a single commodity disk. Committing to commodity hardware is what makes the
economic, environmental, and sustainability constraints of §5.2 achievable.

### 5.1.3 Communication Standards

All communication follows established protocol standards:

**Table 5.2 — Communication protocol standards.**

| Standard / protocol | Role in ShadowTracer |
|---|---|
| TLS 1.2+ / modern cryptography | All transport is encrypted: agent→platform, broker traffic, and the console over HTTPS. |
| Syslog (RFC 5424) and common log formats | Ingestion normalises standard log formats into the common event schema. |
| Apache Kafka wire protocol [6] | The streaming layer uses the Kafka protocol for per-tenant topics. |
| HTTP/REST (console API) | The single-page console communicates with the backend over a REST API behind a reverse proxy. |
| STIX / TAXII [19] | The indicator model aligns with structured threat-intelligence representation and exchange. |

## 5.2 Design Constraints

The design operates under the following constraints, in the standard categories.

### 5.2.1 Economic Constraint

No per-event or per-endpoint licensing: the platform must run on commodity hardware with only
open-source components, and its continuous integration must incur no paid service (§4.2). This is the
project's founding constraint and shapes every build-versus-buy decision.

### 5.2.2 Environmental Constraint

The platform must run within a commodity hardware budget rather than demanding a large cluster. The
locally hosted model is sized for commodity hardware, and the columnar store's compression reduces
the storage footprint and therefore the energy and hardware cost of retention.

### 5.2.3 Ethical Constraint

Automated actions affect real users and systems; the design must not act on insufficient evidence,
must keep a human in the loop until autonomy is earned, and must report machine-learning performance
honestly, including negative results (NFR-6). Privacy is treated as an ethical constraint: local
artefacts are not disclosed to external services beyond budgeted hashes.

### 5.2.4 Health and Safety Constraint

In an operational-technology or safety-adjacent deployment, an erroneous automated containment is
itself a hazard. The safety rails (allowlist, scope and rate limits, circuit breaker, kill switch,
reversibility, and expiry) exist to bound that hazard (NFR-3).

### 5.2.5 Social Constraint

The platform targets organisations that cannot afford enterprise tooling, including those in
cost-sensitive regions. Accessibility of the console and clarity of advisory output are social
constraints on the design.

### 5.2.6 Political Constraint

Data must remain within the operator's jurisdiction and control. The self-hostable, on-premises
design and hash-only external lookups satisfy this data-sovereignty constraint (§5.1.1, NFR-5).

### 5.2.7 Sustainability

Building on a maintained upstream (Wazuh) with tracked divergence, reusing its detection content
rather than reinventing it, and keeping each component independently deployable are sustainability
constraints that keep the system maintainable beyond the project.

## 5.3 Cost Analysis

The dominant cost of a commercial SIEM/SOAR capability is recurring licensing, typically tied to
daily ingest volume or endpoint count, on top of the operational cost of dedicated staff. Published
pricing for enterprise SIEM platforms is volume-dependent and generally lands in the range of
thousands of US dollars per month for even modest sustained ingest, rising steeply with volume;
precise figures vary by vendor, contract, and region, and are not asserted as specific values here.

ShadowTracer's cost structure is different in kind:

**Table 5.3 — Cost structure compared with commercial SIEM/SOAR.**

| Cost component | ShadowTracer (self-hosted) | Commercial SIEM/SOAR |
|---|---|---|
| Software licensing | **Zero** (open-source components; §5.1.1) | Recurring, volume- or endpoint-tied |
| Hardware | One commodity host (the lab host, §4.1, is a consumer CPU with ≈ 16 GiB RAM) | On-prem appliance or cloud spend, usually larger |
| Continuous integration | **Zero** (local `run-ci.sh`; §4.2) | Varies |
| Data egress / sovereignty | **Zero** external processing (hash-only lookups) | Often cloud-processed, with egress and sovereignty cost |
| Staffing | Analyst time (shared across the platform's unified workflow) | Analyst time plus platform specialists |

The **alternate (minimal) budget** — the configuration a small organisation would actually deploy —
is a single commodity server running the full stack, with no licence cost and electricity as the
main recurring expense. The project's own development and evaluation incurred no software-licensing
or paid-CI cost by design. The quantitative lab hardware figure is consolidated in the cost table in
Appendix D; the commercial comparison is qualitative, as licence pricing is vendor- and
contract-specific rather than publicly fixed.

## 5.4 Complex Engineering Problem

The project exhibits the attributes of a complex engineering problem (P1–P7) and the range of
engineering activities (A1–A5). This section records each attribute and activity with a short
rationale tied to concrete work, and maps the knowledge profile (K1–K8) that underpins the depth
attribute P1.

### 5.4.1 Complex Problem Solving

**Table 5.4 — Complex-engineering-problem attributes (P1–P7).**

| Attribute | How ShadowTracer exhibits it |
|---|---|
| P1 — Depth of knowledge | Requires distributed systems, stream processing, databases, machine learning, applied cryptography, and security operations — no single sub-discipline suffices. |
| P2 — Conflicting requirements | Automation speed vs safety; throughput vs isolation; machine-learning usefulness vs honesty; richness vs self-hostability on commodity hardware. |
| P3 — Depth of analysis | No routine solution; it required leakage-free evaluation design, a multi-signal confidence gate, and a precise metric definition to state results correctly. |
| P4 — Familiarity of issues | Goes beyond standard, well-understood problems: guarded autonomy and honest ML evaluation are open problems, not textbook exercises. |
| P5 — Applicable codes/standards | Engages many standards simultaneously (§5.1): ISO 27001, NIST, MITRE ATT&CK, STIX/TAXII, OWASP, plus Bangladeshi regulation and open-source licences. |
| P6 — Stakeholder involvement | Serves analysts, administrators, viewers, and the regulated organisation, with conflicting needs (speed, control, auditability, cost). |
| P7 — Interdependence | Highly interdependent subsystems (ingestion, correlation, intelligence, ML, SOAR, console) that must compose without the hot path blocking (NFR-1). |

*P1 — Depth of knowledge.* The platform could not be built from one sub-discipline: the ingestion
path is a distributed-systems and stream-processing problem (Kafka, back-pressure, at-least-once
delivery with identity-keyed deduplication), the stores are a database problem (columnar vs relational modelling), the ML services are a
statistics and machine-learning problem, the transport and audit log are an applied-cryptography
problem, and the SOAR gate is a security-operations problem. The knowledge profile is mapped in Table
5.5.

*P2 — Conflicting requirements.* The core conflicts were resolved explicitly in §3.2: speed versus
safety (the confidence gate and earned-autonomy ladder), throughput versus isolation (side consumers
that never block the hot path, NFR-1), and ML usefulness versus honesty (advisory-only outputs,
NFR-6).

*P3 — Depth of analysis.* Stating the results correctly required non-routine analysis: group- and
time-aware evaluation splits to avoid leakage (§4.3.3), a precise definition of the response-time
metrics (MTTD/MTTC), and a multi-signal gate whose behaviour had to be reasoned about rather than
tuned by trial.

*P4 — Familiarity of issues.* Guarded autonomy (acting safely on imperfect evidence) and honest ML
evaluation in security are active research areas (§2.2.2), not settled textbook procedures; the
project had to design for them rather than apply a known recipe.

*P5 — Applicable codes and standards.* The design engages the full set of standards in §5.1
simultaneously — security frameworks, protocol standards, licensing, and national regulation — which
few single-discipline projects do.

*P6 — Stakeholder involvement.* The three console roles (admin, analyst, viewer) and the regulated
organisation have conflicting needs — response speed, operator control, auditability, and cost — that
the design balances through RBAC, four-eyes approval, and the audit log.

*P7 — Interdependence.* The six subsystems are tightly interdependent yet must compose without the
enrichment and scoring paths blocking ingestion (NFR-1), which drove the side-consumer architecture
of §3.2.1.

**Table 5.5 — Knowledge-profile mapping (K1–K8) underpinning P1.**

| Knowledge profile | Engagement in ShadowTracer |
|---|---|
| K1 — Natural sciences | Minor and indirect (thermal and power limits of the commodity host). |
| K2 — Mathematics and statistics | Probability and statistics for leakage-free ML evaluation (PR-AUC), the Hoeffding bound in ADWIN drift detection, and rarity weighting. |
| K3 — Engineering fundamentals | Distributed systems, databases, networking, and cryptography fundamentals. |
| K4 — Specialist engineering knowledge | SIEM/SOAR design, stream processing, applied ML for security, and threat intelligence. |
| K5 — Engineering design | The component architecture, data model, and SOAR safety design (§3.2). |
| K6 — Engineering practice (tools) | Kafka, ClickHouse, PostgreSQL, Qdrant, MLflow, Ollama, Docker, and the CI tooling. |
| K7 — Role of engineering in society | Data sovereignty, affordability for cost-sensitive organisations, and the safety of automated response. |
| K8 — Research-based knowledge | Streaming ML, concept drift, and LLM-in-SOC literature (§2.2.2). |

The breadth of this profile — substantive engagement across K2–K8, with no single area sufficient on
its own — is precisely what justifies the depth-of-knowledge attribute P1.

### 5.4.2 Engineering Activities

**Table 5.6 — Engineering activities (A1–A5).**

| Activity | How ShadowTracer exhibits it |
|---|---|
| A1 — Range of resources | Integrates many technologies and data sources (broker, columnar and relational stores, vector store, model registry, local LLM, agents, public TI feeds). |
| A2 — Level of interaction | Resolves conflicting technical and human requirements (the safety-vs-speed and usefulness-vs-honesty trade-offs). |
| A3 — Innovation | Applies guarded autonomy (earned-autonomy ladder, multi-signal gate, reversibility) and evidence-cited local-LLM investigation in an integrated, self-hostable platform. |
| A4 — Consequences for society/environment | Affects real systems and users through automated response; bounded by safety rails and sovereignty-preserving design. |
| A5 — Familiarity | Combines mature components in a configuration beyond standard practice, requiring judgement about what to reuse, replace, and build. |

*A1 — Range of resources.* The build integrates eight classes of technology — a broker, a columnar
store, a relational store, a vector store, a model registry, a local LLM runtime, agents, and public
threat-intelligence feeds — alongside the team's own time and the single lab host.

*A2 — Level of interaction.* The work required reconciling conflicting technical and human
requirements: the safety-versus-speed trade-off in SOAR and the usefulness-versus-honesty trade-off
in the ML services, each settled by an explicit design decision rather than a default.

*A3 — Innovation.* The novel combination is guarded autonomy — the earned-autonomy ladder,
multi-signal confidence gate, reversibility, and the loop-proof repeat-offender signal — together
with an evidence-cited, locally hosted LLM investigation aid, delivered in one self-hostable
platform.

*A4 — Consequences for society and environment.* Because automated response acts on real systems, the
design bounds its consequences with safety rails and sovereignty-preserving, commodity-hardware
operation, so the societal and environmental footprint is deliberate and limited.

*A5 — Familiarity.* The project combines mature components in a configuration beyond standard
practice, which demanded repeated engineering judgement about what to reuse (Wazuh detection
content), what to replace (the dropped 5.0.0 base), and what to build (the SOAR gate and ML
services).

## 5.5 Summary

ShadowTracer conforms to and in several cases implements international security standards, operates
within and supports Bangladesh's current regulatory and data-protection framework, and honours its
open-source licensing obligations. It is designed against explicit economic, environmental, ethical,
health-and-safety, social, political, and sustainability constraints, with an economic profile
different in kind from commercial alternatives: zero software-licensing cost on commodity hardware.
The project exhibits the full set of complex-engineering-problem attributes (P1–P7) and engineering
activities (A1–A5), underpinned by a broad knowledge profile (K1–K8).
