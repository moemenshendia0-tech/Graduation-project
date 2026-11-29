# Network Traffic Analysis & SOC Dashboard

This project processes authorized PCAPs offline with Zeek and Suricata, combines their adapter alerts with evidence-linked ProjectDetector findings, serves the resulting JSON through a local FastAPI service, and displays historical analysis in a Flutter Web dashboard. It is not live monitoring.

## Capabilities and boundaries

- Offline PCAP pipeline: Zeek + Suricata, existing adapters, ProjectDetector NET-001–NET-012, unified alert output, provenance manifest.
- PCAP intelligence builder: capture metadata/provenance and normalized observations that reuse the existing pipeline. No payload extraction and no file execution.
- FastAPI: alert list/details/stats, read-only network-analysis aggregates computed from the alert rows, and local Malware Intelligence metadata/telemetry routes. Bind to loopback; the MVP has no authentication.
- Flutter Web: Command Center overview, offline pipeline workflow strip, alert search/filters/sorting/pagination/details/evidence, CSV export, a Network Analysis section (source/destination IPs, protocol distribution, hostnames with field source, repeated pairs, and a suspicious-indicator/confirmed-finding split derived from the loaded alert rows, with drilldown to the filtered alert queue), Malware Intelligence single and batch hash lookup (up to 10 hashes, validated locally and requested one by one through the existing API route). Read-only content panels are inside a selection area so text can be selected and copied on web; interactive controls keep their tap handlers.
- RITA: an offline v4.8.2 result is preserved for the NetSupport baseline (0.968 beacon-SNI score, 58 connections, 0 generic beacons). The `RITA · OFFLINE ANALYSIS` workflow label is informational only, not a live stage or data source. There is no RITA API route or dashboard data source, and the 129-alert bundle was not processed by RITA. See [`docs/evidence_inventory.md`](docs/evidence_inventory.md).
- MalwareBazaar: backend-key-authenticated metadata-only lookup through the existing `/api/malware/intel/{file_hash}` route. The local API returned HTTP 200 with a provider match during the 2026-11-29 verification; provider responses can change. No sample download is performed.
- Static analysis: offline local-file CLI with bounded PE/ELF metadata parsing and explicitly unverified host candidates from printable strings. The API reports exact candidate-to-telemetry matches as heuristics. The UI displays saved cases and can request a bounded synchronous Kali WSL static inspection for a saved case; it does not upload or execute samples, and no asynchronous UI analysis job exists.

The checked environment used Flutter 3.50.1 / Dart 3.14.0, Python 3.14.4, Zeek 8.0.10, and Suricata 8.0.3. TShark/capinfos 4.6.4 were available for inspection; they are not runtime dependencies of the pipeline. Install OS tools and Suricata rules/configuration separately. Other versions may require validation.

The project keeps three related alert artifacts outside this repository. The 137-record integration artifact (SHA-256 `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab`) contains 127 Suricata, 2 Zeek, and 8 ProjectDetector records. The 129-record legacy bundle (SHA-256 `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`) is that artifact filtered to its Suricata and Zeek records. The current graduation demo uses a separate, operator-combined 155-alert dataset (SHA-256 `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`) built from the 129 baseline records and a distinct 26-record Netmetria bundle. The 155 rows are 149 Suricata + 6 Zeek, with severity HIGH 1, MEDIUM 60, LOW 94. These are alert records requiring review, not confirmed attacks, compromise, C2, exfiltration, or malware execution.

Supported capture provenance is limited to the two loaded captures: baseline (129 records, capture SHA-256 `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`) and Netmetria (26 records, capture SHA-256 `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6`). FormBook, Runner, and WebInvestigation remain historical investigations with hash-verified PCAPs in the operator capture library; they are not loaded into the current combined release dataset. Legacy 129-alert configurations remain compatible and expose a synthetic `default` capture.

## Clean environment setup

Python 3.11+ is recommended; install test and API dependencies in a virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.lock.txt
```

Run the test suite from the repository root:

```bash
python -m pytest -q
```

Install Flutter 3.50.1 or a compatible SDK separately. From `frontend/`:

```bash
flutter pub get
flutter analyze
flutter test
dart format --output=none --set-exit-if-changed lib test
```


### Backend configuration and local secrets

The API reads `UNIFIED_ALERTS_PATH`, `MALWARE_ANALYSIS_STORE_PATH`, and optional `KALI_STATIC_ANALYSIS_ROOT` from its process environment. Set them to authorized local paths; keep stores and generated data outside Git. The historical 129-alert source used for local verification is an operator-selected file outside the checkout (SHA-256 `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`); it is not bundled with the project. This 129 bundle is the Suricata + Zeek subset of the separate 137-record artifact described above; it is not an independent capture.

For MalwareBazaar, `MALWAREBAZAAR_AUTH_KEY` is backend-only. If `config/api.env` does not already exist, collect the key through a hidden local prompt; never type it in a shell command, save it in source, or send it through chat. From the repository root in Bash:

```bash
if [ ! -e config/api.env ]; then
  umask 077
  read -r -s -p "MalwareBazaar Auth-Key (hidden): " MB_KEY
  printf '\n'
  printf 'MALWAREBAZAAR_AUTH_KEY=%s\n' "$MB_KEY" > config/api.env
  unset MB_KEY
  chmod 600 config/api.env
fi
```

The service reads the protected file without logging its value. Alternatively, point `MALWAREBAZAAR_ENV_FILE` at another protected local file; the API reads it as data and never sources it. Verify permissions with `stat -c '%a %n' config/api.env` (expected `600`); do not print its contents. Then set data paths and start a loopback-only API, for example:

```bash
export UNIFIED_ALERTS_PATH=/path/to/historical/unified/alerts.json
export MALWARE_ANALYSIS_STORE_PATH=/path/to/private-store/analyses.json
# Optional: export KALI_STATIC_ANALYSIS_ROOT=/path/to/approved-static-analysis
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

If the API is already running, do not start a duplicate over it. For a new local run, use port 8001 when free; otherwise select an unused loopback port and pass the same API port to Flutter. Kali WSL static inspection uses a fixed tool/argument allowlist, bounded file size, output and timeouts, and does not execute or extract samples. Kali WSL has network access and is not a malware sandbox.

## Offline PCAP workflow

Install Zeek, Suricata, and an authorized local Suricata configuration/ruleset. Verify that Suricata file-store is explicitly disabled; the CLI now enforces this preflight before creating any output. Use a PCAP you are authorized to analyze and a new output path outside the repository:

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

The output directory must be new or empty. The pipeline reads the PCAP; it does not fetch datasets, call MalwareBazaar, or extract/execute transferred files. Reference templates are in `config/`; they are not auto-loaded. See [`docs/project_runbook.md`](docs/project_runbook.md) and [`docs/phase2_pcap_workflow.md`](docs/phase2_pcap_workflow.md).

To start the API against that run:

```bash
export UNIFIED_ALERTS_PATH="/absolute/path/to/new-output-directory/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/absolute/path/to/local-analysis-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

Start the Web dashboard from `frontend/` in another terminal. For the verified local 129-alert API, use port 8001; choose another unused frontend port if 8106 is occupied:

```bash
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8106 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
```

The Flutter app's compiled default is `http://127.0.0.1:8000`, retained for compatibility. The documented runs here override it with `--dart-define=API_BASE_URL=...`; if you omit the define, the app targets port 8000. Always pass the define that matches the running API.

For a release build, choose a new output directory and serve that directory on loopback:

```bash
flutter build web --release --output=build/release-candidate \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
python3 -m http.server 8106 --bind 127.0.0.1 --directory build/release-candidate
```

The documented development demo URL is `http://127.0.0.1:8106/`; if that port is occupied, use a free port and update the URL. Configure a browser-reachable API URL and matching CORS policy; do not put secrets in Flutter defines. Stop only services you started, using Ctrl+C in their terminal.

Historical release QA on 2026-11-29 used API `http://127.0.0.1:8001` and served a fresh Windows-native Flutter Web release at `http://127.0.0.1:8114/`. The browser verified the 129-alert historical dataset (search, source/severity/rule filters, sorting, pagination, alert details, and a 129-row CSV export) with no console errors or failed requests. The build and browser evidence were kept in an isolated QA workspace and are not included in Git. For the current-source closure, a fresh release was served on free loopback port 8124 against a current-source API on port 8011; all API requests returned 200 and the console was clean. Port 8114 remains occupied by the earlier build and was not stopped. The final graduation demo later used a durable multi-capture release with API base `http://127.0.0.1:8131` and a loopback web smoke server on `http://127.0.0.1:8132`; see [`docs/FINAL_DEMO_GUIDE.md`](docs/FINAL_DEMO_GUIDE.md) and [`reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md`](reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md). See [`reports/CURRENT_VALIDATION_2026-11-29.md`](reports/CURRENT_VALIDATION_2026-11-29.md) for exact status labels and boundaries.

Troubleshooting: check `curl http://127.0.0.1:8001/health` and `/api/stats`; confirm `UNIFIED_ALERTS_PATH` points to the intended bundle; build with the matching `API_BASE_URL`; and confirm the API's local CORS policy permits the dashboard origin. A missing or invalid alert file returns a degraded health response rather than fabricated counts.

## Security and limitations

- Keep API and dashboard on loopback. Authentication, authorization, rate limiting, and multi-user controls are not implemented. Telemetry batch writes are size-capped locally; this is not a network authentication boundary.
- Keep PCAPs, generated logs, alert bundles, local stores, caches, and builds outside Git.
- PCAP UI upload and async analysis jobs are deferred; the supported workflow is CLI-based.
- No sandbox execution is implemented. Dynamic telemetry is displayed only when supplied by an existing API record.
- YARA executable availability is not project integration; the project has no managed ruleset. ssdeep and digital-signature verification are not integrated.
- MalwareBazaar matches are third-party metadata, not proof of execution or compromise. A successful credentialed metadata lookup was observed from the local API on 2026-11-29. The key itself is local-only and is not included in this repository or release evidence.
- Dataset labels and tool alerts do not independently establish attribution, compromise, C2, or exfiltration. Preserve provenance and uncertainty.

See [`docs/backend_api.md`](docs/backend_api.md), [`docs/evidence_inventory.md`](docs/evidence_inventory.md), [`docs/malwarebazaar_integration.md`](docs/malwarebazaar_integration.md), [`docs/phase2_dataset_sources.md`](docs/phase2_dataset_sources.md), and [`reports/CURRENT_VALIDATION_2026-11-29.md`](reports/CURRENT_VALIDATION_2026-11-29.md).
