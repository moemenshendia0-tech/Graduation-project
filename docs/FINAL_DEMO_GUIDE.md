# Local Demonstration Guide

## Demonstration boundary

This is a local, historical-analysis dashboard—not live monitoring. The
dashboard reads the alert dataset configured for the API process. No PCAP,
raw engine logs, or generated alert bundle is included in the repository.
Older reports describe datasets and browser runs stored outside Git; treat
those as dated historical records, not as the current service configuration.

The current Flutter dashboard displays alert statistics and alert records. It
does not call the backend's capture-inventory or network-analysis routes, so
there is no capture selector or network-analysis panel in the current UI.
Confirm the actual dataset through the API before describing its counts.

## Start a fresh local demo

Use only a PCAP authorized for analysis. Keep the input and all generated
output outside public Git. Confirm Zeek, Suricata, their configuration, and
their rules are available before running the pipeline:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python scripts/run_offline_unified_pipeline.py \
  --pcap /path/to/authorized-capture.pcap \
  --out /path/to/new-local-run
```

The explicit output directory must be absent or empty. Review the run
manifest and confirm its status is `complete`. A failed run preserves its
failure manifest and output for inspection.

Start the API from the repository root, pointing it at that run and a private
local analysis store:

```bash
export UNIFIED_ALERTS_PATH="/path/to/new-local-run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/path/to/private-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Check the service and record counts:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/api/stats
curl -fsS 'http://127.0.0.1:8000/api/alerts?page=1&page_size=5'
```

In a second terminal, start Flutter from `frontend/`:

```bash
cd frontend
flutter pub get
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8080 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

Both services must remain bound to loopback. The API has no authentication;
do not expose it to a LAN or public network. In the current WSL environment,
the Windows-mounted Flutter launcher fails because its shell support file has
CRLF line endings. Use a Flutter SDK supported by the environment rather than
editing SDK files.

## Suggested walkthrough

1. Show `/health` and `/api/stats`; state the configured dataset and returned
   counts, not a count copied from an older report.
2. Demonstrate dashboard search, source/severity/rule filters, sorting,
   pagination, alert details, and CSV export.
3. Explain that alert filtering and sorting occur client-side over records
   fetched from the API.
4. If using Malware Intelligence, show only cases actually present in the
   configured local store. Explain that file metadata and printable-string
   candidates are bounded static evidence, not a malware verdict.
5. Present MalwareBazaar results only if the current API request succeeds.
   The integration is metadata-only; missing credentials or a provider error
   must be shown as such.
6. The optional Kali static-inspection action requires a configured local
   analysis root and Kali WSL tools. Kali WSL is network-connected and is not
   a sandbox; do not demonstrate it as an isolated guest or execute samples.

## State limitations explicitly

- The API exposes capture-inventory and network-analysis routes, but the
  current Flutter dashboard does not consume them.
- There is no UI PCAP upload, file-analysis job, live-monitoring mode, or
  sandbox execution.
- The Flutter client reads telemetry and findings but does not submit
  telemetry events; event ingestion requires a separate producer.
- The merge retains source records and does not deduplicate cross-sensor
  alerts or establish causal correlation.
- RITA is a separate offline analysis path and is not surfaced by the API or
  dashboard.
- Kali WSL configuration and tool availability were not verified in this
  environment.
- An alert, periodic connection, provider match, or heuristic association does
  not by itself prove execution, compromise, C2, or exfiltration.

See [the project runbook](project_runbook.md),
[the QA report](../reports/FINAL_QA_REPORT.md), and
[the evidence inventory](evidence_inventory.md) for dated validation and
evidence limitations. Historical browser checks do not replace a fresh check
of the environment used for a presentation.
