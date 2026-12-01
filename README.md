# Offline Network Traffic Analysis and SOC Dashboard

An individual academic project for offline network-traffic investigation. It
combines Zeek and Suricata results into a provenance-preserving alert dataset,
serves that dataset through a local FastAPI service, and provides a Flutter
dashboard and a separate Malware Intelligence workflow.

The project is intended for authorized, historical analysis and defensive
triage. An alert, heuristic, provider result, or periodic pattern is a lead to
review—not proof of malware execution, compromise, command and control (C2), or
exfiltration.

## Project authorship

This project was completed by one author. The repository does not claim a
five-member team, assigned team roles, or institutional approval of a
particular project classification. Follow the institution's own guidance for
any required submission forms.

## What is implemented

### Offline network-detection pipeline

[`scripts/run_offline_unified_pipeline.py`](scripts/run_offline_unified_pipeline.py)
accepts one authorized local PCAP and runs Zeek and Suricata in offline mode.
It adapts their outputs, optionally derives evidence-linked project findings
from Zeek logs and a local attributed-IOC document, and writes JSON/CSV alert
files and a run manifest to a local output directory.

The merge retains source records and their provenance. It does not deduplicate
cross-sensor alerts or establish causal correlation. Raw captures, engine logs,
and generated run output are not distributed with the repository.

### FastAPI and Flutter dashboard

The API reads an operator-selected `unified/alerts.json` and exposes health,
alert, detail, statistics, capture-inventory, and network-analysis routes.
The current Flutter dashboard calls health, alert-list, detail, and statistics
routes. It provides client-side search, source/severity/rule filters, sorting,
pagination, alert details, and CSV export.

The API has `/api/captures` and `/api/network-analysis` routes, but the current
Flutter dashboard does not call them. There is no capture selector or
network-analysis view in the current UI; do not present multi-capture UI
integration as implemented.

### Malware Intelligence

The separate local case workflow includes:

- A bounded, read-only static-analysis CLI for file metadata and printable
  strings; it does not execute or extract the input.
- A schema-validated local analysis store and API routes for cases, events,
  findings, and sample hashes.
- A Flutter view for local cases, static-analysis results, telemetry
  associations, and hash lookups.
- Optional MalwareBazaar hash-metadata lookup. It does not upload or download
  samples; a provider result is not a verdict.
- An optional UI/API action for allowlisted Kali WSL static-inspection tools.
  Kali WSL is network-connected and is not a malware sandbox. The Kali
  workspace and tool availability were not verified in this environment, so
  this action is not claimed as a validated demo capability.

There is no UI file-upload or analysis-job workflow, no sandbox orchestration,
and no live-monitoring pipeline. The API accepts telemetry events, but the
Flutter client does not submit them; an operator must use an external producer
or the documented API.

### Separate analysis paths

RITA is a separate offline analysis path over Zeek logs; it is not invoked by
the unified pipeline and is not displayed by the API/dashboard. The proposed
isolated malware lab is a design document, not a deployed sandbox.

## Architecture and workflow

- [Project architecture](docs/architecture.md)
- [Data-flow diagram](docs/diagrams/data-flow.mmd)
- [Individual project workflow](docs/project_workflow.md)
- [Project runbook](docs/project_runbook.md)
- [Final demo guide](docs/FINAL_DEMO_GUIDE.md)
- [Evidence inventory](docs/evidence_inventory.md)
- [Submission guide](reports/final_submission_guide.md)
- [Current project audit](reports/FINAL_PROJECT_AUDIT.md)

Historical reports may describe datasets and QA runs held outside Git. Treat
their counts and environment-specific results as dated evidence, not as the
current dataset or a guarantee that a demo service is running. Confirm the
configured data source and API response before presenting results.

## Local setup

Requirements depend on which component is used:

- Python 3.10 or later for the pipeline and API.
- Zeek and Suricata, including a locally configured ruleset, for a full
  pipeline run.
- Flutter/Dart for the dashboard.

Create a Python environment and install the repository's API and test
dependencies:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Run the Python tests:

```bash
python -m pytest -q
```

Run Flutter checks from `frontend/` in an environment with a working Flutter
SDK:

```bash
flutter pub get
flutter analyze
flutter test
```

## Run a new offline analysis

Use only a capture you are authorized to analyze. Keep the PCAP, Zeek logs,
Suricata output, and generated alert bundle outside public Git. Confirm the
tool/configuration paths for the local machine first:

```bash
python scripts/run_offline_unified_pipeline.py --help
python scripts/run_offline_unified_pipeline.py \
  --pcap /path/to/authorized-capture.pcap \
  --out /path/to/new-local-run
```

An explicit output directory must be absent or empty. The default is a unique
directory under the system temporary directory. Review the run manifest,
source counts, and limitations; zero alerts do not establish benign activity.

## Run the local API and dashboard

Point the API at a completed local run. Keep both services bound to loopback:

```bash
export UNIFIED_ALERTS_PATH="/path/to/new-local-run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/path/to/private-local-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
cd frontend
flutter pub get
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8080 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

Check `/health` and `/api/stats` and state the actual returned counts. The API
has no authentication; do not expose it to a LAN or public network. Keep
private stores, provider credentials, PCAPs, raw logs, and generated evidence
outside version control.

## Safe interpretation and known limitations

- This is offline historical analysis, not live monitoring.
- Similar alerts remain separate; the merge does not perform cross-sensor
  deduplication or causal event correlation.
- Project rules are heuristics with documented thresholds and limitations.
- Malware string candidates and telemetry associations are unverified or
  heuristic evidence, not validated indicators or attribution.
- MalwareBazaar metadata is optional and depends on a backend-only credential;
  no live provider success is claimed by this audit.
- Keep this unauthenticated API loopback-only.
- Do not execute suspicious files. Do not treat Kali WSL as an isolated
  environment.

Raw PCAPs, malware samples, credentials, raw Zeek/Suricata logs, runtime logs,
and caches must not be published.
