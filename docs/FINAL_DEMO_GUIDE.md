# Final SOC Dashboard Demonstration Guide

> **Historical demonstration snapshot.** Ports, running services, and external paths in this guide were verified on the documented date only. Check current port availability and dataset hashes before use; do not stop or replace a service you did not start.

## 2026-11-29 multi-capture addendum (current graduation demo)

A later local demo was verified with API `http://127.0.0.1:8131` and a durable
Flutter Web release at `<durable-release-dir>`. It loads the 155-alert combined
bundle at `<release-root>/multi-capture-alerts-20261129-opencode/alerts.json`
(SHA-256 `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`).
The combined distribution is 149 Suricata + 6 Zeek, with HIGH 1, MEDIUM 60, LOW
94 alert records.
The dashboard shows a capture selector because the inventory contains two real
captures: baseline (129 alerts, capture SHA-256
`a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`) and
netmetria (26 alerts, capture SHA-256
`84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6`). Selecting
a capture scopes alerts, stats, network analysis, and detail lookups. Alert IDs
remain positional over all 155 rows. This replaces only the runtime claim that
the graduation demo is a single 129-alert view; the older 129/137 reconciliation
below remains valid provenance information.

Keep the API and web server on loopback. Do not stop any listener you did not
start. The browser workflow below still applies, except that the capture strip
is present and CSV exports include `capture_id`, `capture_sha256`, and
`analysis_run_id` columns when the source provides them.

## Demonstration boundary

This is a local historical PCAP-analysis dashboard, not live monitoring. Earlier in 2026-11-29 the documented and verified API was `http://127.0.0.1:8001`, using the 129-alert local dataset. A Windows-native Flutter Web release was served at `http://127.0.0.1:8114/` and configured for that API; the older `http://127.0.0.1:8106/` server serves an earlier build. Those are historical machine-specific records; the current graduation demo is the multi-capture addendum above. Do not stop or replace any running service just to follow this guide. The separate 137-alert artifact is not an independent capture and is not the current dashboard data source.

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

## Start a fresh local demo (only when no demo is already running)

Use a clean checkout and the local pipeline output you intend to inspect. Replace example paths with paths from your own machine. Keep generated outputs and the analysis store outside the repository. Check that ports are unused before starting; never replace an existing listener.

Backend terminal, from repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-api.txt
export UNIFIED_ALERTS_PATH="/absolute/path/to/run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/absolute/path/to/private-or-qa-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

Flutter terminal:

```bash
cd frontend
flutter pub get
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8106 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
```

For a release build, follow `docs/project_runbook.md` and use a new isolated output directory.

The recorded machine-specific alert source can be selected explicitly with a path from your own machine:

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

That file is outside Git. The legacy 129-alert bundle contains Suricata 127 and Zeek 2, no ProjectDetector source rows, and no explicit row-level evidence references. The current graduation bundle adds 26 Netmetria rows and loads 155 rows total (149 Suricata, 6 Zeek; HIGH 1, MEDIUM 60, LOW 94). The separate 137-alert artifact lives under a private phase2 integration directory outside Git; do not claim it is live in the dashboard unless a separate API/build is deliberately configured and verified. It contains Suricata 127, Zeek 2, and ProjectDetector 8 (NET-007 ×7, NET-009 ×1); NET-005 ×2 are Zeek alerts. The 129 bundle is exactly the 137 artifact filtered to its Suricata and Zeek records, so the two must not be described as independent captures. Capture filenames and SHA-256 hashes are in [`docs/evidence_inventory.md`](evidence_inventory.md). FormBook, Runner, and WebInvestigation are historical investigations and are not loaded into the current combined release.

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

1. Open the loopback dashboard and confirm the health state and total from the API. Say which bundle is configured: the current graduation demo displays 155 alerts; the earlier historical demo displayed 129.
2. Show the capture selector: All captures (155), Baseline (129), and Netmetria (26). Show source counts: current combined 149 Suricata and 6 Zeek; baseline legacy 127 Suricata and 2 Zeek. Explain that the 129 baseline bundle has no ProjectDetector rows. If discussing the separate 137 output, show its verified file/hash evidence; do not represent it as the browser's data.
3. Point at the pipeline strip and read the stage as labeled: `RITA · OFFLINE ANALYSIS`. It is an offline result, not a live or API-backed stage. RITA 4.8.2 produced a 0.968 beacon-SNI score for 58 connections on the preserved baseline analysis, with zero generic connection-level beacons. RITA is not integrated into the API or dashboard, and the 129-alert bundle was not processed by RITA. Details and provenance limits are in [`docs/evidence_inventory.md`](evidence_inventory.md).
4. Use search, source/severity/rule filters, sorting and pagination. Treat filter results as a triage view, not an incident verdict.
5. Open an alert detail. The dialog maps Timestamp, severity, rule/signature, source/destination, protocol, ports, category, producing engine, flow/connection fields and raw evidence only when the source row provides them; absent values read "Unavailable in source". Suricata rows also expose a "Source event fields" block parsed from the JSON evidence (signature ID, GID/revision, priority, action, flow ID, flow bytes, HTTP method/status). The 129 source rows lack explicit row-level references; the UI does not invent them.
6. The Activity panel buckets the returned alert timestamps (10-minute, hourly or daily depending on the window) and the "Dataset focus" card shows top source/destination/rule counts as observations, not traffic volume or verdicts.
7. Open Malware Intelligence and select a record marked `synthetic_fixture`. Do not describe this harmless generated parser fixture as real malware.
8. Explain the computed SHA-256, size, bounded PE/ELF metadata, printable-string candidates, byte offsets, and `sample/sha256/<hash>#byte-offset=<n>` evidence references. Candidates are unverified strings, not validated IOCs or detections.
9. Describe `indicator_matches` as exact normalized heuristic associations. They do not show that a file caused traffic or that records share a host/process.
10. Show dynamic telemetry only if returned by the API. The recorded synthetic case contained one synthetic DNS event. No sandbox execution was performed.
11. Show the MalwareBazaar result. A credentialed metadata-only lookup succeeded through the local API on 2026-11-29 (HTTP 200, provider match); if the running API has no key, show the documented unavailable state instead. Provider data may change, and a match is third-party metadata, not a verdict, so it must not hide local cases.
12. State the limits: no UI upload job, no malware execution/sandbox orchestration, no authentication, no live-monitoring mode, and Kali guest tool/no-egress verification remains blocked.

## Recorded QA evidence

The 2026-11-28 Edge run and screenshots are summarized in `reports/FINAL_QA_REPORT.md`, with images stored in a private evidence folder outside Git. The browser run verified Dashboard loading and the Malware Intelligence workflow/responsive states, but did not verify every Dashboard filter, sort, page, detail and CSV interaction in a browser. Do not overstate that coverage. The later 2026-11-29 Windows-native release at `http://127.0.0.1:8114/` was separately browser-verified for search, filters, sorting, pagination, alert details, and CSV export (129 data rows) with no console errors or failed requests; see `reports/FINAL_QA_REPORT.md`.

Tool alerts and ProjectDetector findings are observations to investigate. A provider match, scenario label, temporal similarity or heuristic association alone does not prove compromise, C2, execution or exfiltration.
