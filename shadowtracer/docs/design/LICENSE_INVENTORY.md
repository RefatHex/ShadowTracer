# Licence boundary inventory (Phase 5.5 Item 5)

**Not legal advice.** This is a factual inventory with source links, generated from
this repository's real dependency trees where possible. Every item flagged "**for a
lawyer**" is exactly that - a real question this doc cannot answer on its own.

## 1. Components and licences

| Component | Licence | Source |
|---|---|---|
| Forked Wazuh C code (`src/`, `framework/`, `ruleset/`, this repo's base) | **GPLv2** | `LICENSE` (repo root); confirmed header on `ruleset/rules/0015-ossec_rules.xml`: "Copyright (C) 2015, Wazuh Inc." |
| Wazuh ruleset (`ruleset/`) | **GPLv2** (same as above - part of the same distribution, not separately licensed) | same |
| OpenSSL/Eric Young crypto code vendored under `src/` | Original SSLeay licence (BSD-style, with an attribution clause) | header text found verbatim in `ruleset/rules/0015-ossec_rules.xml` while checking the ruleset's own licence - this is a vendored third-party licence text sitting *inside* a GPLv2-licensed file, not the ruleset's own licence. **Flag for a lawyer**: confirm this doesn't need its own separate NOTICE treatment. |
| **pySigma** | LGPL-2.1-only (per the project's own design-time note) | **Not yet a real dependency** - confirmed by grepping every `requirements.txt` in the repo for `sigma`/`pysigma`: zero matches. Phase 5C's Sigma work is design-only (`docs/design/PHASE5C_SIGMA.md`, "0 of 3,152 Sigma rules are lab-backed" per `docs/DECISIONS.md`). The obligation is **future, not current** - revisit this line the day pySigma actually lands in a `requirements.txt`. |
| **Sigma rules** (SigmaHQ) | Detection Rule License (DRL) 1.1 | **Not yet vendored** - `shadowtracer/yara/` and every rule-content directory in this repo contain only a `.gitkeep`; no `.yml` Sigma rule file exists anywhere in the tree (checked: `find . -iname '*sigma*rules*'` - zero). Same "future obligation" caveat as pySigma. DRL 1.1 requires attribution and has its own share-alike-style terms for modified rules - **flag for a lawyer** before shipping any actual SigmaHQ rule content, to confirm attribution/notice placement. |
| **YARA rules** (`shadowtracer/yara/shadowtracer.yar`) | **Same as this repo (GPLv2)** - authored by ShadowTracer, one rule (`ShadowTracer_EICAR_Test`, the harmless EICAR test string). | Shipped as of Phase 9 follow-up Part C (2026-12-05); distributed to agents via the Wazuh `shadowtracer-test` agent-group shared folder. **No third-party rules are bundled** - the set is kept to one rule because the group shared folder is synced to every agent in the group. Adding any **signature-base** (Nextron) rule later brings the **Detection Rule License (DRL) 1.1**, which requires attribution and has share-alike-style terms for modified rules - **flag for a lawyer** before vendoring any, and record the attribution here and in the rule file. YARA-X itself (the engine, per `docs/DECISIONS.md`'s "File scanning: YARA-X" decision) is BSD-3-Clause (VirusTotal's `yara-x`, verified from the repo LICENSE at install time in `agent-ubuntu.Dockerfile`). |
| **Kafka** (`apache/kafka:3.9.0` image) | Apache License 2.0 | Verified directly from the real running container: `docker exec shadowtracer-lab-kafka-1 cat /opt/kafka/LICENSE` -> `Apache License, Version 2.0`. |
| **ClickHouse** (`clickhouse/clickhouse-server:24.8`) | Apache License 2.0 | Well-established public fact (ClickHouse's own repository) - **not independently re-verified from inside this project's running container** (the image doesn't ship an easily-findable bundled LICENSE file at a standard path; only `/usr/share/common-licenses`, the generic Debian directory, was found). |
| **PostgreSQL** (`postgres:16-alpine`) | The PostgreSQL License (permissive, OSI-approved, similar in effect to MIT/BSD) | Well-established public fact - same caveat as ClickHouse: not found as a bundled file inside this project's minimal Alpine-based image. |
| **Gemma 4 E4B** (Phase 7.7 investigation LLM) | **Apache-2.0** | Model weights, served by Ollama on the host GPU - **NOT bundled in this repo** and never run inside a ShadowTracer container. Gemma **4** is released under Apache-2.0 (a change from Gemma 1–3, which used the custom *Gemma Terms of Use*). Verified from two official sources: the Hugging Face model card [`google/gemma-4-E4B`](https://huggingface.co/google/gemma-4-E4B) (and the `-it` variant) list `apache-2.0`, and Google's [AI Edge Gemma 4 docs](https://developers.google.com/edge/litert-lm/models/gemma-4) state Apache-2.0. (An earlier draft of this inventory wrongly carried over the Gemma 1–3 *Gemma Terms of Use*; corrected 2026-11-22.) |
| **Ollama** (host LLM server, Phase 7.7) | MIT | External server on the Windows host, reached over its OpenAI-compatible HTTP API - not bundled, not a Python/npm dependency of this repo. |
| **LangGraph / `openai` client** (Phase 7.7) | MIT / Apache-2.0 respectively | **NOT added as dependencies.** The investigation workflow is a small deterministic pipeline implemented directly with `httpx` (already inventoried in §2) against Ollama's native endpoint (or an external OpenAI-compatible one), to keep the 160m console-backend lean and avoid pulling `langchain-core`. If LangGraph or the `openai` client is adopted later, add it here and to `requirements.txt`. |
| **Python dependencies** (`shadowtracer/ingest`, `shadowtracer/correlate`, `shadowtracer/console/backend`) | See §2 | Generated from each venv's real installed packages via `importlib.metadata` (stdlib - no new tool added, nothing to license-verify) |
| **npm dependencies** (`shadowtracer/console/frontend`) | See §2 | Generated from the real installed `node_modules` tree by reading every package's own `package.json` `license` field directly (no SBOM tool added) |

**SBOM tool note**: no third-party SBOM/license-scanning tool was installed for this
inventory - both the Python and npm tables below were generated by reading each
language's own real, already-installed dependency metadata directly (`importlib.metadata`
for Python, `package.json` files for npm), which avoids the "verify the SBOM tool's own
licence" question entirely rather than answering it.

## 2. Python and npm dependency trees (real, generated)

**Python** - every unique package across all three venvs' real installed distributions
(66 install-slots across 3 venvs, deduplicated by name below; full per-venv version
noted where they differ):

| Package | Licence | Note |
|---|---|---|
| alembic | MIT | |
| annotated-types | MIT | |
| anyio | MIT | |
| argon2-cffi, argon2-cffi-bindings | MIT | |
| backports.zstd | PSF-2.0 | |
| certifi | MPL-2.0 | |
| cffi | MIT-0 | |
| click | BSD-3-Clause | |
| clickhouse-connect | Apache-2.0 | |
| confluent-kafka | Apache-2.0 | wraps **librdkafka**, BSD-2-Clause - a native dependency, not separately listed in Python package metadata; **flag for a lawyer** if a stricter audit than this item needs the native library enumerated too |
| cryptography | Apache-2.0 OR BSD-3-Clause | |
| fastapi | MIT | |
| greenlet | MIT AND PSF-2.0 | |
| h11, httpcore, httptools, httpx | MIT / BSD-3-Clause | |
| idna | BSD-3-Clause | |
| iniconfig | MIT | |
| lz4 | BSD | |
| Mako, MarkupSafe | MIT / BSD-3-Clause | |
| packaging | Apache-2.0 OR BSD-2-Clause | |
| pluggy | MIT | |
| **psycopg2-binary** | **LGPL** (with the project's own linking exception) | **The one copyleft Python dependency.** `psycopg2-binary` statically bundles `libpq` inside its wheel rather than linking it at runtime - LGPL's dynamic-linking allowance is the normal case this license was written for; a *statically bundled* copy is the one scenario LGPL compliance questions actually turn on. **Flag for a lawyer**: confirm whether psycopg2's own stated linking exception (it has one, bundled with the project) fully resolves this for a shipped product, or whether source-availability/relinking obligations still apply. |
| pycparser | BSD-3-Clause | |
| pydantic, pydantic-settings, pydantic_core | MIT | |
| Pygments | BSD-2-Clause | |
| PyJWT | MIT | |
| pytest | MIT | |
| python-dotenv | BSD-3-Clause | |
| PyYAML | MIT | |
| sniffio | MIT OR Apache-2.0 | |
| SQLAlchemy | MIT | |
| starlette | BSD-3-Clause | |
| typing-inspection, typing_extensions | MIT / PSF-2.0 | |
| urllib3 | MIT | |
| uvicorn, uvloop, watchfiles, websockets | BSD-3-Clause / Apache-2.0 / MIT | |

**npm** (`shadowtracer/console/frontend`, 123 real installed packages, deduplicated by
licence - full list is every `package.json` under `node_modules`):

| Licence | Count | Notable packages |
|---|---|---|
| MIT | 101 | react, vite, tailwindcss, vitest, typescript's own runtime deps, etc. |
| Apache-2.0 | 8 | `@playwright/test`, `playwright`, `playwright-core`, `typescript`, `aria-query`, `detect-libc`, `expect-type`, `xml-name-validator` |
| MIT-0 | 2 | `@csstools/color-helpers`, `@csstools/css-syntax-patches-for-csstree` |
| ISC | 3 | `graceful-fs`, `picocolors`, `saxes` |
| **MPL-2.0** | 3 | `lightningcss` (+ 2 platform-specific native builds) - weak, file-level copyleft (same family as `certifi`'s MPL-2.0 on the Python side). **Flag for a lawyer**: confirm MPL-2.0's file-level share-alike obligation is satisfied by using it as an unmodified build-time dependency (not redistributing a modified copy of its own source), which is the normal case here. |
| BSD-2-Clause | 2 | `entities`, `webidl-conversions` |
| BSD-3-Clause | 2 | `source-map-js`, `tough-cookie` |
| BlueOak-1.0.0 | 1 | `lru-cache` |
| CC0-1.0 | 1 | `mdn-data` |

No GPL/AGPL/other strong-copyleft licence appears anywhere in the npm tree.

## 3. How ShadowTracer's own code communicates with GPL code

**Confirmed by reading the code, not assumed**: zero direct imports. Grepped every
`.py` file under `shadowtracer/ingest`, `shadowtracer/correlate`, and
`shadowtracer/console/backend` for `import framework`/`from framework` (the GPLv2
Wazuh Python API) and for any `subprocess`/manager-API call (port 55000, Wazuh's REST
API) - zero matches in all three. The only two integration points are:

- **Files**: the shipper tails `alerts.json`/`archives.json`, plain text files the GPL
  manager writes - read-only, no linking, no shared process memory.
- **Network**: Kafka (`shadowtracer.events.raw`), a message queue both sides connect
  to as independent clients - again no linking.

This is the cleanest boundary available short of running on entirely separate
machines - it's a process/file/network boundary throughout, never a library-linking
one, which is the thing GPL's "derivative work" question actually turns on. **Still
flag for a lawyer**: this inventory states the technical boundary as found; whether
that boundary is sufficient to keep ShadowTracer's own console/ingest/correlate code
GPL-unencumbered is a legal conclusion this doc does not make.

## 4. Obligations when shipping (not legal conclusions - a checklist for one)

- **GPLv2 (Wazuh base)**: source availability for the GPL-covered parts (the forked
  `src/`/`framework/`/`ruleset/` code) to anyone who receives the binary - standard
  GPLv2 term, applies regardless of how ShadowTracer's own code is licensed, because
  of §1's SSLeay-in-a-GPL-file finding and the ruleset's own GPLv2 header.
- **LGPL (psycopg2-binary)**: see §2's flag - confirm the static-bundling question
  before shipping.
- **DRL 1.1 (Sigma rules, if/when vendored)**: attribution notice for SigmaHQ; check
  DRL 1.1's exact share-alike terms for any *modified* rule before shipping one.
- **MPL-2.0 (certifi, lightningcss)**: file-level share-alike only triggers on
  redistributing a *modified* copy of the MPL-covered file itself - not triggered by
  normal use as an unmodified dependency, per general MPL-2.0 practice; **still a
  lawyer question**, not asserted as fact here.
- **Attribution/NOTICE file**: this repo does not currently have a consolidated
  third-party NOTICE file enumerating every dependency's licence - shipping a binary
  distribution (not just source) typically expects one; not built here, flagged as a
  gap.
- **Nothing in this inventory found a licence that outright blocks shipping** a
  commercial product (no AGPL, no "no commercial use" terms anywhere in either
  dependency tree) - the real open questions are all about *how* obligations are met
  (attribution, source availability, the LGPL static-linking point), not *whether*
  shipping is possible at all.

## 5. Customer-facing attribution (Rebrand Pass C, Stage 1)

The console now shows a "Built on Wazuh open source (GPLv2)" notice with a link to
this fork's public source (`github.com/RefatHex/ShadowTracer`) on a new About page
(`shadowtracer/console/frontend/src/AboutPage.tsx`, linked from the nav bar) - the
customer-visible counterpart to this document's own GPLv2 source-availability
obligation (§4).

## 3. Phase 6.5 threat-intel sources (verified 2026-11-11, links below)

Each source's current terms were read before use (Phase 6.5 requirement). "Not legal advice."

| Source | Use | Licence / terms (verified 2026-11-11) | Attribution shown | Link |
|---|---|---|---|---|
| **CIRCL hashlookup** | Free default: known-good FIM hashes (NSRL etc.) | **CC-BY**, commercial use permitted; only acknowledgement required is a reference to the hashlookup page. No stated rate limit (we self-limit + 429 backoff). Bulk: `POST /bulk/md5`, `/bulk/sha1` | "known file (source: NSRL/…)" + a link to circl.lu/services/hashlookup | https://www.circl.lu/services/hashlookup/ |
| **CISA KEV** | Free default: vulnerability prioritisation | **CC0 1.0**; "you may use this data in any legal manner", commercial OK, no attribution required; must not imply CISA/DHS endorsement or use their logo/seal | "CISA KEV" tag (no logo/seal) | https://www.cisa.gov/sites/default/files/licenses/kev/license.txt · feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| **FIRST EPSS** | Free default: vulnerability prioritisation | Freely and openly accessible (FIRST). No explicit licence on the API page; FIRST © retained. Courtesy attribution: cite FIRST EPSS. API `GET https://api.first.org/data/v1/epss` | "EPSS <score> (pNN) — FIRST.org" | https://www.first.org/epss/ · https://api.first.org/data/v1/epss |
| **Tor exit list** | Free default: context tag only (not an alert) | Tor Project metrics data is **CC0** (all copyright/related rights waived); commercial OK | "Tor exit" tag | https://metrics.torproject.org/about.html · list: https://check.torproject.org/torbulkexitlist |
| **signature-base** (YARA) | Free default: local YARA-X scan rules | **DRL 1.1** (verified 2026-11-12): commercial use allowed, NO share-alike; attribution required - the author field must be kept and a match must retain author identification | rule name + author + tags shown on every match (DRL attribution) | https://github.com/Neo23x0/signature-base |
| **Yara-Rules/rules** (YARA) | Free default: local YARA-X scan rules | **GPL-2.0** (verified 2026-11-12): commercial use allowed; a distributed derivative must be GPL-2 with source - compatible, ShadowTracer is already GPLv2. Downloaded at runtime, not committed | rule name + author + tags on match | https://github.com/Yara-Rules/rules |
| **YARA-X** engine | Free default: local scanning | Apache-2.0 / MIT (VirusTotal yara-x) | n/a (engine) | https://github.com/VirusTotal/yara-x |

Paid/limited sources (Phase 6.5 B/C, **tenant-managed keys, off by default**): each tenant supplies
its **own** key and accepts that provider's terms; ShadowTracer ships no shared key and makes no call
to any of them for a tenant with no key set, so the commercial-use obligation rests with the tenant,
not the platform. Terms below checked 2026-11-12 (secondary sources where the provider's own terms
page was not reachable; "not legal advice").

| Source | Use in ShadowTracer | Terms (checked 2026-11-12) | Link |
|---|---|---|---|
| **VirusTotal** | Funnel verdict on a FIM hash (C) | Public API is non-commercial; commercial use needs a VT Enterprise/Premium licence. Tenant's own key + licence | https://www.virustotal.com/gui/ · https://docs.virustotal.com/ |
| **MalwareBazaar** (abuse.ch) | Funnel stage **before** VT: hash → known-malware verdict (C) | Free **Auth-Key** from auth.abuse.ch for non-commercial; commercial use may need a Spamhaus-managed subscription. Tenant's own Auth-Key + licence | https://bazaar.abuse.ch/api/ · https://abuse.ch/terms-of-use/ |
| **AbuseIPDB** | On-demand analyst IP reputation lookup (C) | Free plan **not** for commercial use; commercial needs a paid plan (Basic+). Free limit ~1,000 checks/day. Tenant's own key + plan | https://www.abuseipdb.com/legal · https://www.abuseipdb.com/api.html |
| **GreyNoise** | On-demand analyst IP context lookup (C) | Community API free, rate-limited (business-email key ≈ 50 lookups/week); commercial use governed by the GreyNoise EULA / a separate Data Licence. Tenant's own key + licence | https://docs.greynoise.io/docs/using-the-greynoise-community-api · https://www.greynoise.io/terms |

AbuseIPDB and GreyNoise are **analyst-initiated only** (a button on an IP in the incident view), never
an automatic background worker, so their quota is spent only on a deliberate click (same per-tenant
key/opt-in/budget/cache/audit as the other paid sources).
