# Chapter 1 — Introduction

## 1.1 Project Overview

Security Information and Event Management (SIEM) systems collect security-relevant events from
across an organisation, normalise and correlate them, and raise alerts an analyst can act on.
Security Orchestration, Automation and Response (SOAR) systems extend this by executing response
actions — blocking an address, disabling an account, isolating a file — under policy. In practice
the two capabilities are rarely available together to organisations that cannot afford enterprise
tooling. Commercial SIEM/SOAR suites are licensed per event-volume or per endpoint and require
dedicated operators, which puts them out of reach for small and medium organisations, academic
departments, and teams in cost-sensitive regions. The capable open-source alternatives, by
contrast, concentrate on detection and visibility and stop short of safe, auditable automated
response; where they do act, they typically lack the guard-rails that make automation trustworthy
in production.

At the same time, two developments change what such a platform can reasonably offer. First,
high-throughput open-source data infrastructure (streaming brokers, columnar event stores) makes a
scalable multi-tenant pipeline achievable without proprietary components. Second, machine learning
and locally hostable large language models (LLMs) make it feasible to triage and explain incidents
on commodity hardware, without sending sensitive security data to a third-party service. The open
problem this project addresses is therefore the lack of an affordable, self-hostable platform that
unifies detection, threat-intelligence enrichment, machine-assisted triage, and *guarded* automated
response, while remaining honest about the limits of the machine-learning components it uses.

## 1.2 Motivation

The motivation for ShadowTracer is threefold. (i) **Cost and sovereignty:** an organisation should
be able to run a complete SIEM/SOAR stack on its own hardware, keeping event data and threat
intelligence on-premises, without per-event licensing. (ii) **Closing the loop safely:** detection
without response leaves the analyst to do the slow, error-prone containment work by hand; but naive
automation is dangerous, so response must be gated, reversible, and auditable. (iii) **Honest use of
AI:** machine learning is frequently over-claimed in security products. We were motivated to build
machine-learning features that *assist* an analyst — scoring, ranking, explaining — while never
silently filtering, suppressing, or auto-closing an incident, and to report their measured
performance, including negative results, truthfully.

## 1.3 Objectives

The objectives of the project are to:

1. Build a multi-tenant ingestion and detection pipeline that carries endpoint and log telemetry
   from agents to a durable event store and an incident store, with strict per-tenant isolation.
2. Correlate raw alerts into incidents and enrich them with multi-source threat intelligence,
   including indicator matching, retrospective hunting, and budgeted external reputation lookups.
3. Provide advisory machine-learning assistance — anomaly detection, drift monitoring, incident
   classification, similar-incident retrieval, a relationship graph, and an evidence-cited LLM
   investigation aid — and evaluate each component honestly, reporting experimental status and
   negative results.
4. Implement a SOAR subsystem that performs automated response behind a multi-signal confidence
   gate and layered safety rails, with an earned-autonomy progression from shadow mode to approval
   to full automation, four-eyes approval, timed expiry, and one-click undo.
5. Deliver a role-based, tenant-scoped web console with a tamper-evident (hash-chained) audit log.
6. Evaluate the platform on a controlled lab using synthetic data, public attack-telemetry replay,
   and recorded adversary-emulation runs, reporting throughput, detection behaviour, and
   mean-time-to-contain.

These objectives refine those stated in the FYDP-1 proposal. Chapter 4 (§4.3.7) reconciles the
delivered system against that proposal in detail; in brief, the detection, intelligence, and
response objectives were met and substantially extended (notably the full SOAR subsystem), while
some originally proposed machine-learning techniques were replaced by simpler or better-performing
alternatives, and a small number of proposed features were deliberately not built. These changes,
and their reasons, are documented rather than elided.

## 1.4 Methodology

The project follows a fork-and-extend engineering methodology. Rather than build a security platform
from nothing, we fork a mature open-source manager (Wazuh 4.14.8) and extend it with our own
streaming pipeline, data platform, threat-intelligence subsystem, machine-learning services, SOAR
subsystem, and web console, keeping tracked divergence from upstream so the base stays maintainable.
Delivery is phased: nine increments run from the fork and rebrand through the data platform, console
and multi-tenancy, correlation, threat intelligence, machine learning, the on-premises plan, and the
SOAR subsystem, each building on the last (the phase schedule and dates are given in §3.3). Every
increment is test-gated — a committed `run-ci.sh` enforces per-suite collected-case floors and the
unit, integration, and live/end-to-end layers run before a change is accepted (§4.2) — and validated
in a single-host containerised laboratory using a synthetic event corpus, public attack-telemetry
replay, and recorded adversary-emulation runs. All data used in this report is laboratory or
synthetic data and is labelled as such.

The scope is bounded accordingly. The platform itself, its pipeline and stores, intelligence, SOAR,
and console are in scope as built; machine-learning components are in scope as *advisory* features
and are reported as experimental. Production hardening at enterprise scale, a fully air-gapped
on-premises installer, host- and network-level endpoint isolation, and raw-event (non-alert)
detection content are design-stage work and are explicitly out of the scope of what is claimed as
built. The standards and constraints treated in Chapter 5 include applicable Bangladeshi regulation
alongside international security frameworks and the open-source licensing obligations the platform
inherits.

## 1.5 Project Outcome

The principal outcomes delivered by this project are:

- A per-tenant, access-controlled streaming pipeline (broker → columnar event store) with
  correlation into a relational incident store, designed so that enrichment and scoring run as
  side consumers that never block the ingestion hot path.
- A multi-source threat-intelligence subsystem combining manager-native indicator matching,
  feed-driven indicators, a non-blocking matcher, retrospective hunting, and budgeted, privacy-
  preserving reputation lookups (hashes only).
- A suite of advisory machine-learning services evaluated with group- and time-aware splits, with
  results — including unpromoted models and cross-source collapse — reported honestly.
- A guarded SOAR subsystem: a multi-signal confidence gate, layered safety rails, earned autonomy,
  four-eyes approval, timed expiry and undo, and a loop-proof repeat-offender signal.
- A role-based, tenant-scoped console with a tamper-evident hash-chained audit log.
- An honest engineering account, including a reconciliation of the delivered system against the
  FYDP-1 proposal and a full evidence trail for every quantitative claim (Appendix A).

## 1.6 Organization of the Report

The remainder of this report is organised as follows. **Chapter 2** reviews background concepts and
related work, and identifies the gap this project addresses. **Chapter 3** presents the system
design: requirements, context and data-flow diagrams, the user interface, and a per-subsystem
methodology that states the alternatives considered and the reason for each choice. **Chapter 4**
describes the implementation and results, including the evaluation environment, testing strategy,
measured results, and a dedicated reconciliation of changes since FYDP-1 (§4.3.7). **Chapter 5**
addresses engineering standards, design constraints, cost, and the complex-engineering-problem
mapping. **Chapter 6** concludes with a summary of outcomes, limitations, and future work.
Appendices provide the evidence index, licence inventory, and supporting material.
