# Local FastAPI Service (MVP)

The service presents an operator-configured unified alert file and provides
local Malware Intelligence routes. It has no authentication. Bind it to
loopback only and do not expose it to a LAN or public network.

Python 3.10 or later is required. Install API and test dependencies from the
repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Set paths to local data outside the repository and start Uvicorn:

```bash
export UNIFIED_ALERTS_PATH="/path/to/local-run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/path/to/private-local-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

If `UNIFIED_ALERTS_PATH` is unset, the API uses `unified/alerts.json`
relative to its current working directory. The alert file is read per
request. `MALWARE_ANALYSIS_STORE_PATH` must be configured for case, sample,
event, finding, and optional Kali-static routes.

The CORS policy permits HTTP development origins on `localhost` and
`127.0.0.1`. CORS is not authentication. The API has no user or
authorization controls.

## Routes

### Network alerts

| Method and route | Purpose |
|---|---|
| `GET /health` | Service and alert-file availability. |
| `GET /api/alerts` | Paginated alerts. Supports `page`, `page_size` (maximum 500), `severity`, `source_tool`, `rule_id`, `src_ip`, `dst_ip`, `q`, and optional `capture_id`. |
| `GET /api/alerts/{alert_id}` | Retrieve a positional response ID, such as `alert-000001`; an optional `capture_id` scopes the lookup. IDs are added to responses, not written to the source file. |
| `GET /api/stats` | Total alerts and counts by severity, source tool, and rule ID; accepts optional `capture_id`. |
| `GET /api/captures` | Capture inventory and per-capture summary when the source bundle includes capture metadata. |
| `GET /api/network-analysis` | Derived analysis from alert rows; accepts optional `capture_id`. |

The current Flutter dashboard calls health, alert-list, detail, and statistics
routes. It does not call `/api/captures` or `/api/network-analysis`, so those
backend capabilities do not imply a capture selector or network-analysis
view in the current UI.

### Malware Intelligence

| Method and route | Purpose |
|---|---|
| `GET /api/malware/intel/{hash}` | Optional MalwareBazaar hash metadata lookup. Requires backend-only `MALWAREBAZAAR_AUTH_KEY`; no sample is uploaded or downloaded. |
| `GET /api/malware/analyses` | List cases from the configured local JSON store. |
| `GET /api/malware/analyses/{analysis_id}` | Retrieve one case. |
| `GET /api/malware/samples/{sha256}` | Find local cases associated with a SHA-256. |
| `GET /api/malware/analyses/{analysis_id}/events` | Read telemetry events stored in the case. |
| `GET /api/malware/analyses/{analysis_id}/findings` | Return alert/event relationships and static-indicator matches with their evidence limitations. |
| `POST /api/malware/analyses/{analysis_id}/events` | Add a bounded telemetry batch to an existing case. The Flutter client does not call this route; use a separately reviewed producer. |
| `POST /api/malware/analyses/{analysis_id}/kali-static` | Request allowlisted, bounded static inspection using a path relative to `KALI_STATIC_ANALYSIS_ROOT`. Requires a configured Kali WSL environment; Kali WSL is network-connected and is not a sandbox. |

The local static-analysis CLI is separate from the API:
[`scripts/analyze_local_malware_file.py`](../scripts/analyze_local_malware_file.py).
It reads an explicitly selected file without executing or extracting it and
writes to a local store. The web UI has no file-upload workflow.

## Example requests

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS 'http://127.0.0.1:8000/api/alerts?page=1&page_size=20&source_tool=Suricata'
curl -fsS 'http://127.0.0.1:8000/api/alerts?severity=high&rule_id=NET-005'
curl -fsS http://127.0.0.1:8000/api/alerts/alert-000001
curl -fsS http://127.0.0.1:8000/api/stats
curl -fsS http://127.0.0.1:8000/api/captures
```

Alert-file access or JSON validation failures return HTTP 503. Invalid or
unknown alert IDs return HTTP 404. Malware-store and provider errors have
separate error codes; callers must not interpret an unavailable response as a
no-match or an empty result.

## Tests

```bash
python -m pytest -q tests/test_alerts_api.py tests/test_malware_analysis_api.py
```

The API tests use FastAPI `TestClient` and `httpx`, which are included in
`requirements-api.txt`.
