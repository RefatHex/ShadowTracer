# Chapter 6 — Conclusion

## 6.1 Summary

ShadowTracer set out to close a specific gap: the absence of an affordable, self-hostable platform
that unifies detection, threat-intelligence enrichment, machine-assisted triage, and *guarded*
automated response, while remaining honest about the limits of its machine-learning components. The
delivered system meets that aim. It ingests endpoint and log telemetry through a per-tenant,
access-controlled streaming pipeline into a columnar event store, correlates alerts into incidents in
a relational control plane, and enriches those incidents with multi-source, privacy-preserving threat
intelligence including retrospective hunting. It layers advisory machine-learning signals — streaming
anomaly detection, drift monitoring, online and batch incident classification with explanations,
semantic similar-incident retrieval, a relationship graph, and an evidence-cited, locally hosted LLM
investigation aid — each evaluated with leakage-free splits and reported with its negative results. A
SOAR subsystem closes the loop with guarded automated response behind a multi-signal confidence gate
and layered safety rails, with an earned-autonomy progression, four-eyes approval, timed expiry, and
one-click undo, all driven through a role-based, tenant-scoped console backed by a tamper-evident
audit log. The response motion was verified end-to-end on the live lab, and the whole system is
backed by an automated test suite — nearly 600 tests across the ingestion, correlation,
intelligence, machine-learning, and console suites plus the active-response script self-checks,
enforced as a single local CI gate (`run-ci.sh`).

Two methodological commitments distinguish the work. First, every automated action is *guarded* —
gated on independent signals, bounded by safety rails, reversible, and auditable — so that the
automation is responsible and accountable, with speed secondary to safety. Second, every quantitative claim is honest: the
machine-learning negatives are reported rather than hidden, the SOAR timing metrics are defined by
their exact timestamps and reported split by response mode rather than as a misleading pooled figure
(§4.3), superseded figures from the earlier code base are not carried forward, and the delivered
system is reconciled against the FYDP-1 proposal item by item (§4.3.7).

## 6.2 Limitation

The work has real limitations, stated plainly. The evaluation is conducted on a single-host
laboratory with a synthetic corpus, public replay, and recorded adversary-emulation runs, not in a
production deployment at scale; the SOAR timing figures in particular are lab-scale observations with
small `n`. The machine-learning components are advisory and experimental: several did not beat their
baselines, the batch incident classifier collapses across data sources, and no model is positioned as
an autonomous decider. The rebrand from the upstream platform is partial (the console is rebranded;
daemon, installer, and path renames are pending a Windows VM). Several capabilities remain plan-only
or inherited rather than original — host- and network-level isolation and the Windows response
actions are not yet built, and the OSQuery capability is inherited from Wazuh rather than contributed.
A small number of originally proposed features (CSV/PDF export and a weekly emailed PDF) were
deliberately not built in the rebuild. The throughput and rules-vs-fingerprint detection figures are
taken from current-harness measurement rather than quoted from the superseded base.

## 6.3 Future Work

The natural next steps follow from the limitations. Production hardening and a multi-host deployment
would allow throughput and timing to be characterised at scale with meaningful sample sizes. The most
important of these is an **industrial proof-of-concept**: a supervised pilot in a real organisation's
security-operations centre, running ShadowTracer against live production telemetry alongside working
analysts, to validate detection quality, the SOAR safety rails, and the day-to-day operator workflow
under conditions a single-host lab cannot reproduce. Such a pilot would also yield the first
large-scale, real-world sample for the timing and detection metrics, and surface the integration work
— connectors to existing SIEM, ticketing, and identity systems, and a head-to-head benchmark against a
commercial SIEM/SOAR — that only a production environment makes concrete.
Completing the rebrand and building a fully air-gapped on-premises installer would make the platform
deployable by its target users without expert assembly. Host- and network-level endpoint isolation
and the Windows response actions would complete the containment set. On the machine-learning side,
larger and more diverse labelled data would allow the classifiers to be re-evaluated for genuine
cross-source generalisation, and the investigation agent's evidence-grounding could be extended with
automated faithfulness checks. Finally, moving detection content toward raw-event (non-alert)
analysis would broaden coverage beyond what the inherited ruleset already detects. Each of these is an
honest extension of a working system, not a prerequisite for the contribution this report documents.
