# Network Traffic Analysis & SOC Dashboard

A local, offline network-traffic-analysis and SOC triage workspace. Authorized
PCAP captures are processed with **Zeek** and **Suricata**, normalized into
provenance-preserving alert JSON, served by a loopback-only **FastAPI** service,
and explored through a **Flutter Web** dashboard with multi-capture selection.

> **Scope:** historical, offline analysis for a local graduation demonstration.
> This is not live monitoring, a production SOC, or an intrusion-prevention
> system. Alerts, beacon scores, provider matches, and heuristics are
> investigation leads — not confirmed attacks, compromise, C2, exfiltration, or
> malware execution.

---

## 1. Overview

This repository contains the full network-traffic-analysis project, not only the
dashboard frontend. It covers:

- an offline PCAP detection pipeline built on the project's Zeek and Suricata
  adapters;
- deterministic alert normalization and a provenance-preserving multi-capture
  combiner;
- a read-only FastAPI interface over the resulting alert dataset;
- a Flutter Web triage dashboard with capture scoping, filters, details,
  evidence, network aggregates, and CSV export;
- a companion Malware Intelligence workflow (bounded static inspection,
  optional MalwareBazaar metadata, telemetry correlation);
- supporting evidence manifests, reports, runbooks, schemas, and tests.

The verified demonstration release is a **155-alert dataset combined from two
distinct historical captures**. The dataset itself is an operator-generated
artifact kept **outside Git**; this repository ships the reproducible source,
schemas, tests, and documentation.

## 2. What the system does

| Stage | Implemented behavior |
|---|---|
| Capture intake | Reads an authorized PCAP from a local path. Captures are never committed; no PCAP upload endpoint exists. |
| Detection | Runs Zeek and Suricata offline, then reuses the project's adapters to normalize their output. Suricata file-store must be explicitly disabled. |
| Enrichment | Optionally merges ProjectDetector NET-001–NET-012 findings as a separate source, with evidence links. |
| Provenance | Records capture ID, capture SHA-256, analysis run ID, source kind/reference, license status, tool versions, and generation time. |
| Combination | Concatenates already-analyzed capture bundles without deduplication or cross-capture correlation; alert IDs stay positional over the full list. |
| Serving | FastAPI exposes alerts, details, stats, capture inventory, read-only network aggregates, and Malware Intelligence routes on loopback. |
| Dashboard | Flutter Web provides a capture selector, search/filter/sort/pagination, alert details and source event fields, network analysis drill-down, and CSV export. |
| Malware companion | Bounded local static parsing, optional metadata-only MalwareBazaar lookup, stored telemetry, and explicitly labeled heuristic associations. |
| Verification | Python and Flutter test suites, focused multi-capture tests, release checksums, and documented browser smoke checks. |

## 3. Architecture at a glance

```text
Authorized PCAP (read-only, outside Git)
  ├── Zeek ──────> Zeek adapter ─────┐
  └── Suricata ──> EVE adapter ──────┼──> capture alert bundle
                                     │
ProjectDetector NET-001–NET-012 ─────┘   (optional, separate source)

capture bundle A ─┐
capture bundle B ─┼──> combine_capture_alerts.py ──> combined alerts.json
                  │      (provenance preserved, no deduplication)
                  └──> FastAPI (loopback) ──> Flutter Web dashboard

Local file ──> bounded static-analysis CLI ──> local JSON store ──> API/UI
Observed hash ──> MalwareBazaar metadata lookup (backend key) ───> API/UI
```

Key boundaries:

- The pipeline is offline and read-only with respect to captures.
- The combined dataset preserves each alert's capture provenance.
- RITA 4.8.2 is **not** wired into the API or dashboard. Its preserved offline
  result for the baseline is documented separately (0.968 beacon-SNI score,
  58 connections, 0 generic beacons) and is not proof of C2.
- Malware telemetry is displayed only when supplied by an existing record. No
  sandbox execution is performed.

See [`docs/architecture.md`](docs/architecture.md),
[`docs/diagrams/architecture.mmd`](docs/diagrams/architecture.mmd), and
[`docs/diagrams/data-flow.mmd`](docs/diagrams/data-flow.mmd).

## 4. Verified dataset and provenance

The verified graduation dataset contains **155 alert rows** combined from two
distinct historical captures:

| Capture | Capture SHA-256 | Rows | Source split |
|---|---|---:|---|
| Baseline | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | 129 | 127 Suricata + 2 Zeek |
| Netmetria focused scenario | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | 26 | 22 Suricata + 4 Zeek |
| **Combined** | dataset SHA-256 `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f` | **155** | **149 Suricata + 6 Zeek** |

Combined severity distribution: **HIGH 1, MEDIUM 60, LOW 94**. The combined
dataset contains **0 ProjectDetector rows**.

Capture IDs are dataset keys and remain stable:

- `cap-baseline-a38267943a7bf3b0e` — 129 alerts
- `cap-netmetria-84e66539101bcf14` — 26 alerts

The 155-row file is an **operator-generated local artifact outside Git** at
`<release-root>/multi-capture-alerts-20261129-opencode/alerts.json`. Point
`UNIFIED_ALERTS_PATH` at it to run the verified demo. It is not bundled with the
repository.

### The 137-row artifact is historical, not a third capture

A separate phase-2 integration artifact (SHA-256
`9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab`) contains
**127 Suricata + 2 Zeek + 8 ProjectDetector** rows for **137 total**. It is
baseline-derived. The 129-row demo bundle (SHA-256
`926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`) is exactly
the Suricata + Zeek subset of that 137-row artifact. Therefore the 137 row count
is **not** a third capture, and it is **not** the 155-row dataset.

The Netmetria alert bundle used in the combination has SHA-256
`b31f51c43686d41eb59d6871f5a1cab1a91de5230e88616284df1654f84ff815`.

FormBook, Runner, and WebInvestigation remain historical investigations with
hash-verified PCAPs in the operator library; they are not loaded into the current
combined dataset. See [`docs/evidence_inventory.md`](docs/evidence_inventory.md)
and [`pcaps/README.md`](pcaps/README.md).

## 5. Repository layout

```text
api/                 FastAPI service, capture handling, network analysis, malware routes
frontend/            Flutter Web dashboard, models, services, widgets, tests
scripts/             Offline pipeline, adapters, combiner, detectors, simulations
schemas/             JSON schemas for alerts, findings, IOCs, and malware records
docs/                Architecture, API contract, runbooks, evidence and demo guides
docs/diagrams/       Mermaid architecture and data-flow diagrams
reports/             Historical investigations, QA, validation, and handover reports
evidence/            Published derived evidence tables and summaries (no raw PCAPs)
pcaps/               Capture manifest only; raw captures are intentionally absent
config/              Example configuration and a file-store-disabled Suricata sample
tests/               Python test suite, including focused multi-capture tests
requirements-*.txt   API and development dependency sets
```

## 6. Requirements

The checked environment used:

- Python 3.14.4 (3.11+ recommended)
- Flutter 3.50.1 / Dart 3.14.0
- Zeek 8.0.10
- Suricata 8.0.3
- TShark / capinfos 4.6.4 for inspection only (not a pipeline runtime dependency)

Install Zeek, Suricata, and an authorized Suricata configuration/ruleset
separately. Other versions may require validation.

## 7. Install

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.lock.txt
```

For the API only, `requirements-api.txt` is sufficient. Flutter dependencies are
installed from `frontend/`:

```bash
cd frontend
flutter pub get
```

## 8. Configure the backend

The API reads configuration from its process environment:

| Variable | Purpose |
|---|---|
| `UNIFIED_ALERTS_PATH` | Path to the alert dataset to serve. Required for a useful run. |
| `MALWARE_ANALYSIS_STORE_PATH` | Path to the local JSON analysis store. |
| `KALI_STATIC_ANALYSIS_ROOT` | Optional root for bounded static inspection of saved cases. |
| `MALWAREBAZAAR_AUTH_KEY` | Backend-only metadata lookup key; never expose to Flutter. |
| `MALWAREBAZAAR_ENV_FILE` | Optional path to a protected file containing the key. |

Keep datasets, stores, and credentials outside Git. If `config/api.env` does not
exist, collect the key through a hidden local prompt and set owner-only
permissions; never paste it into a shell command, source file, or chat.

```bash
if [ ! -e config/api.env ]; then
  umask 077
  read -r -s -p "MalwareBazaar Auth-Key (hidden): " MB_KEY
  printf '\n'
  printf 'MALWAREBAZAAR_AUTH_KEY=%s\n' "$MB_KEY" > config/api.env
  unset MB_KEY
  chmod 600 config/api.env
fi
stat -c '%a %n' config/api.env   # expected: 600 config/api.env
```

The service parses the file as data and never sources it. A missing key produces
the documented unavailable state; a provider match is third-party metadata, not a
verdict.

## 9. Run the local dashboard

Start the API on a free loopback port (8001 is the documented example, not an
application default):

```bash
export UNIFIED_ALERTS_PATH="/absolute/path/to/multi-capture-alerts-20261129-opencode/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/absolute/path/to/private-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

In another terminal, start the Flutter Web client with the matching API URL:

```bash
cd frontend
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8106 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
```

The compiled default API URL is `http://127.0.0.1:8000`, retained for
compatibility. Always pass a define that matches the running API. For a release:

```bash
flutter build web --release --output=build/release-candidate \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
python3 -m http.server 8106 --bind 127.0.0.1 --directory build/release-candidate
```

Check that a port is free before binding. Do not stop or replace a service you did
not start. Verify the API with:

```bash
curl http://127.0.0.1:8001/health
curl http://127.0.0.1:8001/api/captures
curl http://127.0.0.1:8001/api/stats
```

A missing or invalid alert file yields a degraded health state, not fabricated
counts. See [`docs/FINAL_DEMO_GUIDE.md`](docs/FINAL_DEMO_GUIDE.md) for the demo
sequence and [`docs/backend_api.md`](docs/backend_api.md) for route details.

## 10. Offline PCAP analysis workflow

Use a PCAP you are authorized to analyze and write to a **new or empty** output
directory outside the repository:

```bash
python scripts/run_offline_unified_pipeline.py \
  --pcap /absolute/path/to/authorized-capture.pcap \
  --out /absolute/path/to/new-output-directory \
  --zeek-bin /path/to/zeek \
  --suricata-bin /path/to/suricata \
  --suricata-config /path/to/suricata.yaml \
  --suricata-rules /path/to/suricata.rules \
  --command-timeout-seconds 900
```

The pipeline enforces an explicit Suricata file-store disablement preflight
before writing output. It does not fetch datasets, call MalwareBazaar, or
extract/execute transferred files. Optional flags stamp capture provenance:
`--capture-id`, `--capture-name`, `--analysis-run-id`,
`--capture-source-kind`, `--capture-source-reference`, and
`--capture-license-status`. Reference templates live in `config/` and are not
auto-loaded. See [`docs/project_runbook.md`](docs/project_runbook.md) and
[`docs/phase2_pcap_workflow.md`](docs/phase2_pcap_workflow.md).

## 11. Combine capture alert bundles

To build a multi-capture dataset from bundles that already carry root `captures`
metadata:

```bash
python scripts/combine_capture_alerts.py \
  --input /absolute/path/to/baseline/unified/alerts.json \
  --input /absolute/path/to/netmetria/unified/alerts.json \
  --out /absolute/path/to/new-combined-directory
```

Alternatively, pass `--manifest` with a JSON `captures` list. The combiner:

- refuses a non-empty output directory;
- rejects duplicate capture IDs;
- stamps capture provenance on every alert;
- sorts deterministically;
- writes `alerts.json`, `alerts.csv`, and `combine_manifest.json`;
- performs **no deduplication** and **no cross-capture correlation**.

The verified combined output is the 155-row file described in section 4.

## 12. API surface

All routes are read-only except the explicitly documented telemetry and
static-inspection POST routes.

| Route | Purpose |
|---|---|
| `GET /health` | API state and alert-file availability. |
| `GET /api/alerts` | Paginated list with `severity`, `source_tool`, `rule_id`, `src_ip`, `dst_ip`, `q`, and `capture_id` filters. |
| `GET /api/alerts/{alert_id}` | One alert; optional `capture_id` scopes the lookup. |
| `GET /api/captures` | Safe capture inventory with per-capture counts; never returns source paths. |
| `GET /api/captures/{capture_id}` | One capture summary. |
| `GET /api/captures/{capture_id}/stats` | Source, severity, and rule counts for one capture. |
| `GET /api/stats` | Total and grouped counts; optional `capture_id`. |
| `GET /api/network-analysis` | Read-only IP, protocol, hostname, pair, and rule aggregates from alert rows; optional `capture_id`. |
| `GET /api/malware/intel/{hash}` | Validated hash metadata lookup; no sample download. |
| `GET /api/malware/analyses` | List local analysis records. |
| `GET /api/malware/analyses/{analysis_id}` | Analysis record detail. |
| `GET /api/malware/samples/{sha256}` | Records associated with a SHA-256. |
| `GET /api/malware/analyses/{analysis_id}/events` | Stored telemetry events. |
| `GET /api/malware/analyses/{analysis_id}/findings` | Identifier matches, heuristic relationships, and static-candidate associations. |
| `POST /api/malware/analyses/{analysis_id}/events` | Validate and store a size-capped telemetry batch. |
| `POST /api/malware/analyses/{analysis_id}/kali-static` | Run a fixed allowlist of bounded static inspection tools against a saved case. |

Network-analysis counts are **alert-row counts**, not packet or connection
counts. Empty fields are omitted rather than defaulted. A legacy dataset without
capture metadata is exposed as one synthetic `default` capture. See
[`docs/backend_api.md`](docs/backend_api.md) for response shapes and error codes.

## 13. Testing and validation

Run the Python suite from the repository root:

```bash
python -m pytest -q
```

Run the focused multi-capture suite:

```bash
python -m pytest -q tests/test_multi_capture.py
```

Run Flutter checks from `frontend/`:

```bash
flutter analyze
flutter test
dart format --output=none --set-exit-if-changed lib test
```

Latest verified results:

- Python: **208 passed, 7 subtests passed**, one non-failing framework
  deprecation warning.
- Focused multi-capture tests: **9 passed**.
- Flutter: **59 passed**; `flutter analyze` clean; `dart format` reported
  **25 files, 0 changed**.
- Release integrity: 41 files verified against `SHA256SUMS`; the durable release
  served on loopback with a clean browser console.
- Browser pointer-level drag-select/clipboard paste remains **unverified** in the
  current harness; widget tests and explicit copy buttons remain in place.

See [`reports/CURRENT_VALIDATION_2026-11-29.md`](reports/CURRENT_VALIDATION_2026-11-29.md)
and [`reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md`](reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md).

## 14. Security, privacy, and limitations

- **Loopback only.** The API has no authentication, authorization, rate limiting,
  or multi-user controls. Never expose it to a LAN or the public internet.
- **No live monitoring.** Analysis is historical and offline.
- **No PCAP upload.** The supported workflow is CLI-based; there is no upload or
  asynchronous analysis job in the UI.
- **No sandbox execution.** Static inspection is bounded metadata parsing only.
  Kali WSL is not a malware sandbox and has network access.
- **No managed YARA ruleset, ssdeep, or signature verification.**
- **Keep artifacts out of Git.** PCAPs, malware samples, raw evidence, generated
  logs, analysis stores, builds, and credentials must remain local and ignored.
- **Alerts are not verdicts.** Dataset labels, engine alerts, beacon scores,
  provider matches, scenario names, and heuristic associations do not prove
  compromise, C2, exfiltration, attribution, or execution.
- **Provider data changes.** MalwareBazaar availability and responses are
  third-party and may differ over time.
- **Outstanding verification:** Kali guest tool inventory and no-egress
  isolation, raw RITA BSON/MongoDB access, and pointer-level browser clipboard
  behavior remain unresolved or unverified.

## 15. Documentation map

| Document | Contents |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | Implemented offline path, trust boundaries, and correlation limits. |
| [`docs/backend_api.md`](docs/backend_api.md) | API routes, response shapes, multi-capture behavior, and errors. |
| [`docs/FINAL_DEMO_GUIDE.md`](docs/FINAL_DEMO_GUIDE.md) | Demonstration sequence, talking points, and boundaries. |
| [`docs/evidence_inventory.md`](docs/evidence_inventory.md) | Capture inventory, hashes, RITA record, and missing-analysis matrix. |
| [`docs/project_runbook.md`](docs/project_runbook.md) | Operational setup, pipeline execution, and troubleshooting. |
| [`docs/phase2_pcap_workflow.md`](docs/phase2_pcap_workflow.md) | Phase-2 PCAP intake and analysis workflow. |
| [`docs/malware_analysis_integration.md`](docs/malware_analysis_integration.md) | Malware Intelligence design and correlation semantics. |
| [`docs/malwarebazaar_integration.md`](docs/malwarebazaar_integration.md) | Metadata-only provider integration and key handling. |
| [`docs/isolated_malware_lab.md`](docs/isolated_malware_lab.md) | Design-only isolation boundary; not shipped as a lab. |
| [`pcaps/README.md`](pcaps/README.md) | Capture manifest, hashes, and acquisition rules. |
| [`frontend/README.md`](frontend/README.md) | Flutter client setup and build notes. |
| [`reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md`](reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md) | Authoritative multi-capture handover and limitations. |
| [`reports/CURRENT_VALIDATION_2026-11-29.md`](reports/CURRENT_VALIDATION_2026-11-29.md) | Current-source verification results. |
| [`reports/FINAL_QA_REPORT.md`](reports/FINAL_QA_REPORT.md) | Historical QA record plus multi-capture addendum. |

## 16. Project status and responsible use

**Status:** ready for a local graduation demonstration with the documented
limitations. The verified release loads the 155-row two-capture dataset, supports
capture-scoped alert triage, network aggregates, and CSV export, and keeps the
legacy single-capture path backward-compatible.

This project is intended for authorized, educational, and defensive analysis
only. Handle captures and samples according to their licenses and your
organization's policy. Do not present tool output as proof of compromise, and
preserve provenance and uncertainty in every finding.

For the complete submission context, start with
[`reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md`](reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md).
