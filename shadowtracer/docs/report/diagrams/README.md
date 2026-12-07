# Report diagrams (R1)

Editable **Mermaid** sources (`src/*.mmd`) for the FYDP report figures, rendered to
≥300 dpi PNG (`out/*.png`) with `mmdc`, reusing the Playwright Chromium already on this host.

## Render

```bash
npm install                 # once (puppeteer chromium download skipped; we reuse Playwright's)
./render.sh                 # all sources -> out/*.png at scale 4 (~360 dpi at 6.5in width)
./render.sh 02-dfd-l1       # just one
SCALE=6 ./render.sh 23-gantt  # bump DPI for a given figure
```

`render.sh` points puppeteer at `/home/refat/.cache/ms-playwright/chromium-1243/...` via
`puppeteer.json` (override with `CHROME=...`). Config/theme in `mermaid-config.json`.

## Figure index (source → report figure)

| Source | Figure role | Report chapter |
|---|---|---|
| 01-context | System context diagram | 3 (Design) |
| 02-dfd-l1 | Level-1 DFD | 3 |
| 03-dfd-l2-soar | Level-2 DFD — SOAR | 3 |
| 04-dfd-l2-ti | Level-2 DFD — threat intel | 3 |
| 05-architecture | Layered architecture | 3 |
| 06-deployment | Deployment (lab) | 3 |
| 07-seq-alert-path | Sequence — alert ingestion | 4 |
| 08-seq-correlation | Sequence — correlation to incident | 4 |
| 09-seq-ti-retrohunt | Sequence — TI match + retro-hunt | 4 |
| 10-seq-file-funnel-yara | Sequence — FIM→YARA→verdict | 4 |
| 11-seq-ml-at-close | Sequence — ML scoring at close | 4 |
| 12-seq-similar-retrieval | Sequence — similar incidents | 4 |
| 13-seq-investigation-agent | Sequence — LLM agent (injection boundary) | 4 |
| 14-seq-forecasting | Sequence — recurrence forecasting | 4 |
| 15-soar-decision-flow | SOAR gate→action flowchart | 4 |
| 16-state-incident-lifecycle | State machine — incident | 4 |
| 17-state-soar-action-lifecycle | State machine — SOAR action | 4 |
| 18-er-postgres | ER — Postgres principal tables | 3 |
| 19-clickhouse-tables | ClickHouse schema | 3 |
| 20-kafka-topics | Kafka topic layout | 3 |
| 21-ml-lifecycle | ML model lifecycle (MLflow) | 4 |
| 22-test-pyramid | Test strategy | 4 |
| 23-gantt | Project timeline (ShadowTracer commits only) | 3 |

## Notes / honesty

- Content is drawn from the current 4.14.8 repo (schema files, migrations, deploy configs,
  SOAR code, commit history), not memory. See `../src/R0_INVENTORY.md`.
- **Gantt (23)** uses ShadowTracer commits only (first commit per phase, 2026-09-30 →
  2026-12-06); phase bounds are approximate and commit-derived — not upstream OSSEC/Wazuh history.
- L2 DFDs are provided for the two store-heavy subsystems (SOAR, TI); ML and correlation are
  carried by their sequence diagrams (08, 11–14) to avoid duplicate figures. Add
  `src/0x-dfd-l2-ml.mmd` / `-correlation.mmd` if a separate L2 is wanted.
- This Mermaid build rejects `<br/>` inside sequence-diagram message/note text — keep sequence
  notes single-line.
