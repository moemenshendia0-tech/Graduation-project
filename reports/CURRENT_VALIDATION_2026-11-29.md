# Current validation addendum — 2026-11-29

> **Source-status correction — 2026-12-02:** The multi-capture results below
> remain a dated record of the 2026-11-29 QA session, not a current capability
> claim. The tracked Flutter `ApiClient` and `DashboardScreen` in the present
> checkout do not call `/api/captures` or `/api/network-analysis` and contain
> no capture selector. The 155-row dataset is outside Git; its output hash and
> count were reverified on 2026-12-02, but its source-hash provenance is
> incomplete. The browser checks described later are not reproducible from
> this source tree as a multi-capture UI workflow.
> The backend routes remain available. Use `docs/FINAL_DEMO_GUIDE.md` and
> `reports/FINAL_PROJECT_AUDIT.md` for current status. The Flutter API client
> has also since been wired to the existing Kali-static POST route; this
> source change is not Flutter-validated in the current WSL environment.

This addendum records the current-source verification performed after the backend, frontend, and documentation review. It supersedes only the runtime claims that assume the already-running port 8001 service matches the source tree. Historical sections in `FINAL_QA_REPORT.md`, `FINAL_QA_REPORT.md`, and `project_status.md` remain dated records.

## Status summary

| Area | Status | Evidence / boundary |
|---|---|---|
| Backend source verification | **VERIFIED** | Current source served from an isolated loopback instance on port 8011: `/health` 200; `/api/stats` 129 alerts (Suricata 127, Zeek 2); `/api/network-analysis` 200 with `counting_basis=alert_rows` and `total_alerts=129`. The already-running port 8001 process was not touched. |
| Python test suite | **VERIFIED** | `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider -q` → 199 passed, 1 warning, 7 subtests passed. |
| Flutter static checks | **VERIFIED** | In a native temporary copy: `flutter analyze --no-pub` → no issues; `flutter test --no-pub` → 54 passed; `dart format --output=none --set-exit-if-changed lib test` → 24 files, 0 changed. |
| Flutter release build | **VERIFIED** | Windows-native `flutter build web --release --output=build/qa-release-20261129-opencode --dart-define=API_BASE_URL=http://127.0.0.1:8011` succeeded. The build stayed outside Git. |
| Browser load / API integration | **VERIFIED** | Fresh release served on an unused loopback port 8124. Browser requests to `/health`, `/api/stats`, `/api/alerts?page=1&page_size=500`, and `/api/network-analysis` all returned 200; browser console showed no errors. Ports 8000, 8001, and 8114 were left untouched. |
| Web text selection/copy | **IMPLEMENTED** | Widget tests assert `SelectionArea` on both main screens; browser DOM exposed Flutter's `flt-platform-view#flt-pv-0 > div.web-selectable-region-context-menu`, confirming the selection region is active at runtime. Existing `SelectableText` fields and explicit copy buttons remain in place. A real drag-plus-clipboard paste is **NOT VERIFIED** in this harness because the CanvasKit app does not expose its text in the accessibility/DOM tree. |
| Backend hardening fixes | **IMPLEMENTED** | Findings carry response-shaped `alert_id` values; telemetry batches are size-capped before storage; malware store paths reject symlinked ancestors; structured DNS `query` / `dns.query` evidence is recognized; the generic PCAP pipeline enforces explicit Suricata file-store disablement and records that state in the manifest; `server_keepalive.py` now binds loopback by default. |
| Frontend correctness fixes | **IMPLEMENTED** | Dashboard and Malware Intelligence content use `SelectionArea`; hostname drill-down is labeled as a global alert-field search; nullable network timestamps remain null and render `Unavailable in source` instead of an empty or invented value. |
| Exact UI labels | **VERIFIED** | Source and widget tests confirm `HISTORICAL PCAP · NOT LIVE` is absent, `RITA · OFFLINE ANALYSIS` is present as an informational offline label, alert details use `Unavailable in source`, and Network Analysis counts alert rows rather than connections. |
| Documentation consistency | **IMPLEMENTED** | Historical QA/demo/audit reports now carry supersession banners; port guidance is generic; RITA is explicitly not an API/UI data source; API notes cover findings `alert_id`, DNS evidence, telemetry size cap, and the pipeline file-store preflight. |
| Live port 8001 `/api/network-analysis` | **BLOCKED** | The existing user service on 8001 is stale and returns 404 for that route. Restarting it was not approved. Current-source behavior was verified on isolated port 8011 instead. |
| Port 8114 release QA | **BLOCKED** | Port 8114 remains occupied by the earlier user build and was not replaced. A fresh release was served and loaded on free loopback port 8124 instead. |
| Browser row/filter/drill-down interactions | **IMPLEMENTED** | Widget tests cover search, filters, sorting, pagination, row details, CSV export, network drill-down, error/empty states, and responsive layouts. No console errors or failed API requests were observed during browser load. Direct pointer-level browser assertions are **NOT VERIFIED** because the CanvasKit accessibility tree does not expose the app text. |
| Authentication / live monitoring / upload / async jobs | **NOT IMPLEMENTED** | Documented scope only: local loopback MVP with no auth, no live feed, no PCAP upload, and no asynchronous file-analysis jobs. |
| C2, compromise, exfiltration, or malware execution | **NOT IMPLEMENTED** | Tool alerts and third-party metadata are observations requiring review. No claim of confirmed compromise, command-and-control, exfiltration, or sample execution is made. |
| Direct browser clipboard verification / stale provider or external artifacts | **NOT VERIFIED** | Clipboard paste was not automated in this harness. Provider responses can change; historical external paths and machine-specific ports are environment records, not portable configuration. |

## Preservation and safety confirmation

- Main repository HEAD remained `dcd5c211d728eb7d7c16fed7f724ab3140ceb552`; no Git staging, commit, push, reset, clean, destructive checkout, or branch change was performed.
- `git diff --check` was clean after the edits.
- The active dataset `<private-data-root>/unified/alerts.json` remained SHA-256 `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`.
- No PCAP, evidence file, or protected repository file was modified, moved, or deleted. The protected repository's pre-existing dirty state was read only (57 status entries; HEAD `9d8c4dd12e57d3d16c930d3ce66722cc013225fd`) and left untouched.
- `config/api.env` was not read or printed; only its metadata was checked (mode 600, size 72 bytes). The accidental file `tatus --short --branch` was left untouched.
- No dependency was added or upgraded in the repository; Flutter QA used the existing native temporary copy. No existing user service was stopped. Temporary QA services were started only on free ports 8011 and 8124 and were stopped after verification.

## Multi-capture graduation execution — 2026-11-29

This later addendum supersedes only the runtime claim that the graduation demo
is a single 129-alert view. It adds two real capture contexts without changing
the legacy 129-alert file or the 129/137 provenance reconciliation above.

| Area | Status | Evidence / boundary |
|---|---|---|
| Real capture inventory | **VERIFIED** | Read-only hash checks found the baseline hash under `pcap.pcap` and in the protected repo's `pcaps/baseline.pcap`, plus distinct FormBook, Runner, WebInvestigation, and netmetria PCAPs in the operator library. Only baseline and netmetria have preserved alert bundles used here; no PCAP was modified or reanalyzed. |
| Combined dataset | **OUTPUT VERIFIED; SOURCE PROVENANCE PARTIAL** | The 155-row output hash is `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`. The baseline 129-row subset matches the verified 129-alert dataset. Its historical manifest has only one `inputs` entry (`alerts.json`, SHA-256 `b31f51c43686d41eb59d6871f5a1cab1a91de5230e88616284df1654f84ff815`) because both input files shared a basename. The 26-row Netmetria source bundle was not found in the workspaces searched, so its input-file hash cannot be independently rechecked. No absolute paths are embedded in alert rows. |
| Backend capture API | **VERIFIED** | New loopback API on `127.0.0.1:8131`: `/health` 200; `/api/captures` two captures with counts 129/26; filtered lists 129 and 26; combined list 155; capture-scoped stats and network analysis both 26; correct-capture detail 200; wrong-capture detail 404; unknown capture 404; no source paths returned. |
| Frontend capture UI | **VERIFIED** | Widget tests confirm the selector is hidden for legacy single-capture inventories, visible for two captures, and that selection plus detail loading send `capture_id`. `api_client_test.dart` verifies all capture-aware routes. CSV includes capture provenance columns only when present. |
| Python tests | **VERIFIED** | Full suite after all backend/script changes: **208 passed, 1 warning, 7 subtests passed**; focused multi-capture file: **9 passed**. |
| Flutter checks | **VERIFIED** | Windows-native `flutter analyze --no-pub` → no issues; `flutter test --no-pub` → **59 passed**; `dart format --output=none --set-exit-if-changed lib test` → 25 files, 0 changed. |
| Durable release | **VERIFIED** | Windows-native `flutter build web --release --dart-define=API_BASE_URL=http://127.0.0.1:8131` compiled into a native temp directory because direct WSL-UNC output fails on font/shader files, then copied to the new durable directory `<release-root>/flutter-web-20261129T201235Z-multi-capture`. `main.dart.js` contains the 8131 base URL and no 8000 base URL. `SHA256SUMS` and `RELEASE_MANIFEST.json` are present and checksum verification passed. The old 8124 build was not replaced. |
| Static release smoke | **VERIFIED** | New loopback server on `127.0.0.1:8132` served the durable release; no existing port was reused. Pointer-level browser interaction and clipboard paste remain **NOT VERIFIED** in this harness. |
| Integrity | **VERIFIED** | Main HEAD remained `dcd5c211d728eb7d7c16fed7f724ab3140ceb552`; no staged changes; protected HEAD remained `9d8c4dd12e57d3d16c930d3ce66722cc013225fd`. `config/api.env` contents were not read or printed, and no malware was downloaded or executed. |

### Current audit follow-up — 2026-12-02

The combiner in this checkout now keys future manifest input hashes by
validated `capture_id`; its regression test uses two directories containing
the same `alerts.json` basename and checks both input hashes and the output
hash. The full Python suite in this checkout passed **205 tests** (1 warning,
7 subtests); the focused multi-capture suite passed **9 tests**. The separate
`soc-dashboard-main` backend suite passed **208 tests**, and its Flutter
analysis reported no issues with **59 Flutter tests passed**. Those Flutter
results are for that separate dashboard checkout, not this checkout's later
Flutter changes. Actual-data API route checks used `TestClient`. A temporary
loopback-only API and Flutter web app were started from `soc-dashboard-main`;
the browser displayed `API connected` and the 129-alert summary. Both
temporary services were stopped after the check. The 129-alert dataset,
155-alert release, and malware store hashes remained unchanged.
