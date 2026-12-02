# Local Demonstration Guide

## Demonstration boundary

This is a local, historical-analysis dashboard—not live monitoring. The
dashboard reads the alert dataset configured for the API process. No PCAP,
raw engine logs, or generated alert bundle is included in the repository.
Older reports describe datasets and browser runs stored outside Git; treat
those as dated historical records, not as the current service configuration.

The Flutter dashboard supports capture selection and capture-scoped
statistics, alert details, and network-analysis summaries when the configured
dataset contains capture metadata. A legacy single-dataset file remains
supported; in that case the selector is hidden. Confirm the configured data
and counts through the API before describing them.

The verified baseline has 129 alerts (127 Suricata, 2 Zeek). The verified
multi-capture output has 155 alerts (149 Suricata, 6 Zeek), split into 129
baseline rows and 26 rows from a second capture. The multi-capture output
hash and count were reverified, but its historical manifest contains only one
same-basename input hash; the 26-row source bundle was not found for an
independent hash check. Do not present its source provenance as complete.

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
2. If multiple captures are present, demonstrate the capture selector and
   explain that it scopes the displayed data. Then show search,
   source/severity/rule filters, sorting, pagination, alert details, and CSV
   export.
3. Explain that alert filtering and sorting occur client-side over records
   fetched from the API.
4. Use the network-analysis section only for the selected dataset/capture and
   explain that its aggregates are derived from alert rows, not independent
   packet-level proof.
5. If using Malware Intelligence, show only cases actually present in the
   configured local store. Explain that file metadata and printable-string
   candidates are bounded static evidence, not a malware verdict.
6. Present MalwareBazaar results only if the current API request succeeds.
   The integration is metadata-only; missing credentials or a provider error
   must be shown as such.
7. The optional Kali static-inspection action requires a configured analysis
   root, a matching case/file SHA-256, and the allowlisted tools in the local
   `kali-linux` WSL distro. The backend invokes that distro through `wsl.exe`;
   it does not connect over SSH to a separate Kali workspace. Verify the
   configured path and tools before demonstrating. Kali WSL has network access
   and is not a sandbox; do not execute samples.

## State limitations explicitly

- Capture selection and network-analysis summaries are available when the
  configured alert data supports them; these features do not add live
  monitoring or packet-level correlation.
- There is no UI PCAP upload, file-analysis job, live-monitoring mode, or
  sandbox execution.
- The Flutter client reads telemetry and findings but does not submit
  telemetry events; event ingestion requires a separate producer.
- The merge retains source records and does not deduplicate cross-sensor
  alerts or establish causal correlation.
- RITA is a separate offline analysis path and is not surfaced by the API or
  dashboard.
- Kali WSL configuration, workspace connectivity, and tool availability were
  not verified in this environment.
- An alert, periodic connection, provider match, or heuristic association does
  not by itself prove execution, compromise, C2, or exfiltration.

See [the project runbook](project_runbook.md),
[the QA report](../reports/FINAL_QA_REPORT.md), and
[the evidence inventory](evidence_inventory.md) for dated validation and
evidence limitations. Historical browser checks do not replace a fresh check
of the environment used for a presentation.
