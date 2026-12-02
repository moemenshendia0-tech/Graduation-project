# Final SOC Dashboard Multi-Capture Handover — 2026-11-29

> **Historical handover; not current UI status.** This report records a
> multi-capture dataset and QA run from 2026-11-29. A source audit on
> 2026-12-02 found that the tracked Flutter client in this
> `network-traffic-project` checkout does not call the backend capture-inventory
> or network-analysis routes and has no capture selector. The 155-row dataset
> is outside Git; its output hash and count have since been reverified, but its
> source-hash provenance is incomplete because the original manifest retained
> only one same-basename input hash and the 26-row source bundle was not found
> in the workspaces searched for independent rehashing. The capture-aware UI
> exists in the separate `soc-dashboard-main` checkout. Do not use the
> readiness verdict or final steps below as the current demo procedure. The
> backend capture routes remain implemented; use
> [`docs/FINAL_DEMO_GUIDE.md`](../docs/FINAL_DEMO_GUIDE.md) for the current
> source boundary.

## Final Verdict

**Ready for the local graduation demo with documented limitations.** The dashboard now loads one provenance-preserving 155-alert dataset from two genuinely distinct historical captures, with a capture selector that scopes alerts, stats, network analysis, and detail lookups. The legacy 129-alert path remains backward-compatible, and the 129-vs-137 difference is documented as a subset relationship, not as a second capture.

This is a local, unauthenticated, loopback-only, historical analysis demo. It is not live monitoring, a production deployment, or evidence of compromise, C2, exfiltration, or malware execution.

## PCAP Inventory

No PCAP was modified, copied into Git, or reanalyzed for this handover. Read-only `sha256sum`/`capinfos` checks found five substantive exercise/baseline captures and several simulation captures. No `.pcapng` file was found.

| Capture | Bytes | SHA-256 | Status in this release |
|---|---:|---|---|
| Baseline, found as `pcap.pcap` outside the protected repo and as `pcaps/baseline.pcap` inside the protected repo | 21,281,925 | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | Hash-verified; source of the 129-alert capture in the combined demo. The old `baseline.pcap` name is absent from the main checkout. |
| `2026-08-09-traffic-analysis-exercise.pcap` | 16,007,378 | `0ea6b597732a9ce6af9a7e3adff4512c9a91b4bce27184c8fdeb746f05cce170` | Present in the operator library; historical FormBook-related report only; no current verified unified alert bundle used here. |
| `2026-10-01-traffic-analysis-exercise.pcap` | 36,838,132 | `287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b` | Present in the operator library; historical executable-transfer report only; no current verified unified alert bundle used here. |
| `WebInvestigation.pcap` | 30,050,855 | `cf31ec09cf2ece5d0a55c750a0fee19af3ab34d4b7125c4781a56025e2721647` | Present in the operator library; historical web-attack report only; no current verified unified alert bundle used here. |
| `netmetria-focused-scenario.pcap` | 235,730 | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | Present in the operator library; tied by preserved phase2 manifest to the 26-alert bundle used in the combined demo. |

Historical simulation captures were also found read-only under the protected repository, including lab_sim (`12b9dc61…`), lab_beacon (`fe2208fd…`), s02_modeA_v2 (`4b0cde23…`), and s02_modeA_v6 (`2c512dd9…`). They are historical/QA material, not loaded captures, and were not reanalyzed. The protected repository's pre-existing dirty state was left unchanged. QA fixtures and invalid/negative PCAP files were identified but are not case captures.

Counts from different tools are not interchangeable: packets, TShark HTTP requests, Zeek rows/POSTs, Suricata alerts, RITA connections, and unified alert rows measure different things.

## Dataset Reconciliation

| Artifact | SHA-256 | Rows | Reconciled meaning |
|---|---|---:|---|
| Canonical demo bundle `<private-data-root>/unified/alerts.json` | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` | 129 | 127 Suricata + 2 Zeek; no ProjectDetector rows; this remained the legacy demo source and the baseline capture input. |
| Phase2 integration artifact `.../final-detection-integration-20261122T160830Z/unified/alerts.json` | `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab` | 137 | 127 Suricata + 2 Zeek + 8 ProjectDetector (`NET-007` ×7, `NET-009` ×1). The 129 file is the exact Suricata+Zeek subset of this artifact, so this is not a second capture. One 137 `NET-009` row has an empty `protocol`. |
| Netmetria phase2 bundle `.../netmetria-local-integration-20261122T141111Z/pipeline/unified/alerts.json` | `b31f51c43686d41eb59d6871f5a1cab1a91de5230e88616284df1654f84ff815` | 26 | 22 Suricata + 4 Zeek; tied to the distinct Netmetria PCAP hash above. |
| Combined graduation dataset `<release-root>/multi-capture-alerts-20261129-opencode/alerts.json` | `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f` | 155 | 129 baseline + 26 Netmetria; 149 Suricata + 6 Zeek; 0 unassigned rows; no absolute paths embedded in alerts. |

Capture IDs are dataset keys: `cap-baseline-a38267943a7bf3b0e` (129 rows) and `cap-netmetria-84e66539101bcf14` (26 rows). Alert IDs remain positional over the full combined list (`alert-000001`…`alert-000155`), so selecting a capture never renumbers rows. `/api/captures` reports safe provenance only and never returns source paths. Legacy datasets without `captures` metadata expose one synthetic `default` capture and keep the original UI unchanged.

## Implemented Changes

- Backend (`api/main.py`): added `load_dataset()` plus capture normalization/filtering/require helpers, capture-aware stats and summaries, a `capture_not_found` handler, `/api/captures`, `/api/captures/{capture_id}`, `/api/captures/{capture_id}/stats`, and `capture_id` filters on `/api/alerts`, `/api/stats`, `/api/network-analysis`, and `/api/alerts/{alert_id}`.
- Correlation (`api/malware_analysis.py`): direct alert/telemetry matches are rejected when both records carry differing non-empty `capture_id` values. Heuristic associations remain labeled as heuristics.
- Detection pipeline: `merge_detection_alerts.py` stamps optional capture provenance and CSV columns; `run_offline_unified_pipeline.py` generates capture/run metadata; `build_pcap_intelligence_dataset.py` strips provenance keys before legacy adapter comparison.
- New combiner (`scripts/combine_capture_alerts.py`): accepts repeated inputs or a local manifest, rejects duplicate IDs and non-empty output directories, stamps provenance, sorts deterministically, and writes `alerts.json`, `alerts.csv`, and `combine_manifest.json`.
- Frontend: added `CaptureInfo`/`CaptureInventory`, capture-aware API client methods and query parameters, `Alert` provenance fields, CSV provenance columns, alert-detail rows, and a selector strip that appears only for genuinely multi-capture inventories. Capture changes reset local filters and reload every capture-aware route.
- Tests and documentation: added focused Python and Flutter tests; updated `docs/backend_api.md`, `docs/project_runbook.md`, `docs/evidence_inventory.md`, `docs/FINAL_DEMO_GUIDE.md`, `reports/evidence_inventory.md`, `reports/CURRENT_VALIDATION_2026-11-29.md`, and `reports/FINAL_QA_REPORT.md`.

All changes are additive and preserve legacy behavior. There is no database, no request-controlled file path, no cross-capture correlation, and no new provider/network download path.

## Tests

- Python full suite: **208 passed, 1 non-failing Starlette/httpx deprecation warning, 7 subtests passed** in 5.02s.
- Focused capture suite (`tests/test_multi_capture.py`): **9 passed**, covering inventory counts without paths, global alert IDs, capture-scoped stats/network/detail, unknown captures, sanitized invalid metadata, merge annotation, manifest parsing, and deterministic combination.
- Flutter Windows-native QA: `flutter analyze --no-pub` → **No issues found**; `flutter test --no-pub` → **59 passed**; `dart format --output=none --set-exit-if-changed lib test` → **25 files, 0 changed**.
- Live API smoke on `127.0.0.1:8131`: `/health` 200; `/api/captures` reported 2 captures with counts 129 and 26 and 0 unassigned; filtered lists returned 129 and 26; combined list returned 155; capture-scoped stats and network analysis returned 26; correct-capture detail 200; wrong-capture detail 404 `alert_not_found`; unknown capture 404 `capture_not_found`; no absolute paths in responses.
- Durable release smoke on `127.0.0.1:8132`: `/` 200 (955 bytes), `/main.dart.js` 200 (3,054,967 bytes), and the JS contains exactly one `http://127.0.0.1:8131` base URL and no `http://127.0.0.1:8000` base URL.
- Release checksums: 41 files verified with `sha256sum -c SHA256SUMS`.
- Not verified in this harness: real drag-select/clipboard paste and pointer-level browser interactions. Widget tests and existing copy buttons remain in place.

## Release

- Durable Flutter Web release: `<release-root>/flutter-web-20261129T201235Z-multi-capture`.
- Release manifest: `RELEASE_MANIFEST.json`; checksums: `SHA256SUMS`.
- API: `http://127.0.0.1:8131`; web smoke server: `http://127.0.0.1:8132`. Both were newly started on checked-free loopback ports and are running for the demo. The foreground API and web smoke processes were terminated by the harness 1-hour timeout after their checks; detached loopback replacements were started on the same checked-free ports and rechecked. No pre-existing service was stopped or replaced.
- Windows Flutter could not write icon/shader files directly through the WSL UNC path, so compilation was staged in a Windows-native temporary directory and copied into the durable directory. The older 8124 build was not touched.
- `API_BASE_URL=http://127.0.0.1:8131` is public in web assets and contains no credentials. `config/api.env` contents were never read or printed.

## Remaining Limitations

- The API has no authentication and must stay loopback-bound.
- No live monitoring, PCAP upload job, sandbox execution, malware download/execution, or automatic verdict is implemented.
- RITA is not integrated into the API or UI; its 0.968 beacon-SNI score for 58 connections is a preserved offline investigation lead, not confirmed C2.
- Clipboard paste and pointer-level browser interactions remain unverified because CanvasKit text is not exposed to this harness; copy buttons are retained.
- Kali guest tool inventory/no-egress verification, raw RITA BSON/MongoDB access, and publication review of every historical evidence item remain outstanding.
- FormBook, Runner, and WebInvestigation PCAPs are present and hash-verified but have no current verified unified alert bundle in this release; they are not presented as loaded captures.
- Provider no-match is distinct from request failure and is not a clean verdict. Alerts, beacon scores, suspicious URIs, scenario labels, and heuristic associations do not prove compromise, C2, exfiltration, or execution.

## Git and Evidence Integrity

- Main repository HEAD stayed `dcd5c211d728eb7d7c16fed7f724ab3140ceb552` on `main` with upstream `origin/main`; final status has 61 entries (40 modified tracked, 21 untracked), 0 staged changes, and `git diff --check` clean.
- Protected repository HEAD stayed `9d8c4dd12e57d3d16c930d3ce66722cc013225fd`; final status has 57 entries, 0 staged changes, and its status hash matches the earlier read-only snapshot.
- Final state records are in `<release-root>/integrity-20261129T201235Z/`.
- Canonical evidence hashes remained unchanged: 129 `926cdfa5…`, 137 `9f212966…`, Netmetria bundle `b31f51c4…`, malware store `0dd2c251…`, combined dataset `00b207d4…`.
- The suspicious file `tatus --short --branch` is still present and untouched. `config/api.env` metadata is mode `600`, size `72`; contents were not accessed.
- No `git reset --hard`, clean, destructive checkout/restore, stage, commit, push, amend, rebase, or publication was performed. No PCAP, evidence file, sample, log, or historical artifact was modified or deleted.

## User’s Final Steps

1. Open `http://127.0.0.1:8132/` if the smoke server is still running. Otherwise, serve the durable release on a checked-free loopback port with `python3 -m http.server <port> --bind 127.0.0.1 --directory <release-root>/flutter-web-20261129T201235Z-multi-capture`. If the port changes, no rebuild is needed because the API URL is embedded, not the web port.
2. If the API on 8131 is not running, start it from the repository root with `export UNIFIED_ALERTS_PATH=<release-root>/multi-capture-alerts-20261129-opencode/alerts.json`, `export MALWARE_ANALYSIS_STORE_PATH=<private-data-root>/malware-analysis.json`, then `python -m uvicorn api.main:app --host 127.0.0.1 --port 8131`. Do not reveal or add credential values.
3. Verify `http://127.0.0.1:8131/health` and `/api/captures`; expect two captures with 129 and 26 alerts.
4. In the dashboard, use the capture selector to switch between All captures (155), Baseline HTTP capture (129), and Netmetria focused scenario (26). Reopen a detail and export CSV; capture columns appear when provenance is present.
5. Stop only services you started for this demo. Do not stop, restart, or replace listeners on 8000, 8001, 8111, 8114, 8106, or 8124.
6. For the demo narrative and limits, use `docs/FINAL_DEMO_GUIDE.md`, `docs/backend_api.md`, `docs/evidence_inventory.md`, and this report. State that findings are investigation leads only.
