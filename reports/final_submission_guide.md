# Final Submission Guide

**Project:** NetSentry — Network Threat Detection & Malware Intelligence Platform

## Project overview

The project provides an offline network-traffic analysis workflow and a local
SOC analyst dashboard. An operator supplies a capture they are authorized to
analyze. Zeek and Suricata produce protocol logs and engine events; Python
adapters and project heuristics form a unified alert dataset; FastAPI exposes
the results to a Flutter Web dashboard. The workflow supports investigation
and evidence review. It does not by itself establish compromise, command and
control, execution, or exfiltration.

See [architecture](../docs/architecture.md), the
[backend API guide](../docs/backend_api.md), the
[project runbook](../docs/project_runbook.md), and the
[detection coverage matrix](detection_coverage_matrix.md) for implementation
details and operational limitations.

## Analysis and detection

The offline pipeline retains source attribution and evidence where available.
Zeek-log adapter findings are project-generated heuristics, not native Zeek
notices. Similar cross-sensor alerts are not automatically deduplicated and
temporal proximity is not proof of causality. Detection thresholds are triage
values rather than validated precision/recall measures.

The verified baseline bundle contains 129 alerts (127 Suricata and 2 Zeek).
The verified multi-capture output contains 155 alerts (149 Suricata and 6
Zeek), consisting of the 129 baseline rows and 26 rows from a second capture.
The 155-row output hash and count were reverified, and its baseline subset
matches the verified 129-alert bundle. The historical combine manifest has
only one input-hash entry because both source files were named `alerts.json`;
the 26-row source bundle was not found for an independent hash check. Its
historical source provenance is therefore incomplete. These generated data
files are outside this repository.

The local PCAPs, generated logs, and demo outputs are not part of a clean Git
checkout. Use only a capture with known authorization and provenance. The
project does not infer a publisher or dataset identity from a filename.

## Malware Intelligence and analysis boundaries

MalwareBazaar integration is metadata-only and requires a privately configured
`MALWAREBAZAAR_AUTH_KEY`. Provider matches are intelligence context, not proof
that a host is infected. Do not put keys in source, URLs, frontend settings, or
logs.

The offline static analyzer computes a hash and extracts bounded file metadata
and strings; it does not execute a sample or produce a malware verdict. The
API requires an explicitly configured local analysis store. This repository
does not claim that a real sample was analyzed or that dynamic sandbox
telemetry was collected for the historical demo. The isolated-lab design and
its restrictions are in [isolated malware lab](../docs/isolated_malware_lab.md).
The separately maintained malware-analysis workspace is not included here.

The API is an unauthenticated local MVP. Bind it to loopback for local use and
do not expose it to untrusted networks.

## Reproduce an offline analysis

Install the declared dependencies in a local virtual environment. Supply an
authorized capture and an output path that is new or empty. Tool paths and
rules are installation-specific; verify them on the target system first.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-api.txt
python scripts/run_offline_unified_pipeline.py \
  --pcap /path/to/authorized-capture.pcap \
  --out /path/to/new-output \
  --zeek-bin /opt/zeek/bin/zeek \
  --suricata-bin suricata \
  --suricata-config /etc/suricata/suricata.yaml \
  --suricata-rules /var/lib/suricata/rules/suricata.rules
```

Keep the input capture, raw engine logs, and generated outputs outside the
repository. Do not choose an existing evidence or output directory.

## Run the API locally

Set `UNIFIED_ALERTS_PATH` to an existing, reviewed local unified-alert JSON
file. Start the server on loopback:

```bash
export UNIFIED_ALERTS_PATH=/path/to/local/unified/alerts.json
.venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

In another shell, check the service and dataset:

```bash
curl -fsS http://127.0.0.1:8001/health
curl -fsS http://127.0.0.1:8001/api/stats
curl -fsS 'http://127.0.0.1:8001/api/alerts?page=1&page_size=500'
```

Configure `MALWARE_ANALYSIS_STORE_PATH` only to a protected local path outside
Git. Without it, analysis-store routes report that the store is unavailable.
Do not change or restart an already running API process just to follow this
example.

## Build Flutter Web

Use the Flutter SDK available on the target system. A previous Windows-native
QA report recorded successful formatting, analysis, tests, and a release
build, but those historical checks have not been independently repeated in
this publication. In PowerShell, from a local working copy of `frontend`:

```powershell
flutter pub get
flutter analyze
flutter test --reporter expanded
flutter build web --release `
  --dart-define=API_BASE_URL=http://127.0.0.1:8001 `
  --output '.\release-web-output'
```

Serve only the generated output on loopback, for example:

```powershell
py -3 -m http.server 8090 --bind 127.0.0.1 `
  --directory '.\release-web-output'
```

The Flutter SDK, installed tools, API data, and browser behavior are
environment-dependent.

## Validation record and limitations

The original verification notes are dated November 2026 and recorded historical
Python test runs (110 tests, later 114 tests, each with 7 subtests), Flutter
checks (22 tests, later 28 tests), schema validation, and browser checks.
Those are historical results from the earlier work and are not current
validation claims. The current integration pass separately ran the Python
suite with **205 passed, 1 warning, and 7 subtests passed**; Flutter was not
available from the WSL-mounted Windows SDK launcher in that pass. Refer to
[the autonomous integration release report](autonomous_integration_release_report.md)
for that pass's scope and limitations.

No PCAP pipeline or simulation is claimed to have been rerun as part of this
submission guide update. Historical capture provenance and any claimed metrics
should be checked against their original manifests before being used as new
results.
