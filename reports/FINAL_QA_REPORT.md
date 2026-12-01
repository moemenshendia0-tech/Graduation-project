# Final QA Report — SOC Dashboard Gap Closure

> **Historical QA log.** Dated addenda supersede earlier sections. Paths, ports, hashes, and browser evidence below are environment-specific records, not portable repository configuration. Do not quote an earlier section as the current state without checking its date and the later addenda.
>
> **Current-source correction — 2026-12-02:** The tracked Flutter dashboard in
> this checkout does not call `/api/captures` or `/api/network-analysis` and
> has no capture selector. The 2026-11-29 multi-capture UI/release claims below
> were not revalidated against the present source and must be treated as
> historical. The current backend routes remain available. The optional
> Kali-static UI action had no corresponding Flutter API-client method in the
> current source; that client method and a focused test have now been added,
> but Flutter checks could not be run with the Windows-mounted SDK in WSL.

**Date:** 2026-11-28
**Repository:** `<repository>`
**Branch / HEAD:** `main` / `dcd5c211d728eb7d7c16fed7f724ab3140ceb552`
**Verdict:** **Ready for demonstration with documented limitations.** This is not production-ready and does not certify the complete evidence directory for publication.

## Scope and preservation

The repository was already dirty before this task. Existing tracked edits and untracked reports were preserved. This closure changed documentation only; no application source, configured data, or existing release output was intentionally changed. No pipeline, simulation, PCAP parser/builder, MalwareBazaar provider request, or malware handling was run. No Git staging, commit, push, reset, cleanup, or branch switch occurred.

Protected external file hashes were rechecked:

| File | Current size / mode | SHA-256 | Result |
|---|---:|---|---|
| `<private-data-root>/unified/alerts.json` | 132,833 bytes / 0644 | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` | 129 alerts, unchanged |
| `<private-data-root>/malware-analysis.json` | 50 bytes / 0644 | `0dd2c25100cf1dc685f2d69484682585d758a6c415b1d8934bf4983c24a1690f` | Empty original store, unchanged |

## Alert data reconciliation

| Artifact | SHA-256 | Count/source distribution | Result |
|---|---|---|---|
| Current demo data `<private-data-root>/unified/alerts.json` | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` | 129 = Suricata 127 + Zeek 2; ProjectDetector 0 | Current API returned this distribution. Rows have `evidence` summaries but no explicit `evidence_ref(s)`. |
| 137 integration artifact `<private-analysis-root>/phase2/final-detection-integration-20261122T160830Z/unified/alerts.json` | `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab` | 137 = Suricata 127 + Zeek 2 + ProjectDetector 8 | 146,435 bytes; 137 unique canonical JSON records. ProjectDetector: NET-007 ×7 and NET-009 ×1. Zeek NET-005 ×2. |
| Historical 129 subset `<private-analysis-root>/phase2/final-detection-integration-20261122T160830Z/historical/unified/alerts.json` | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` | 129 = Suricata 127 + Zeek 2 | Same SHA as current 129 file; rows exactly match the Suricata+Zeek subset of the 137 artifact. |

The live API/dashboard remained configured for the 129-alert file. ProjectDetector records from the separate 137 artifact were not shown in the browser.

ProjectDetector rule counts in the 137 artifact: NET-001 0, NET-002 0, NET-003 0, NET-004 0, NET-005 0, NET-006 0, NET-007 7, NET-008 0, NET-009 1, NET-010 0, NET-011 0, NET-012 0. The two NET-005 rows in the unified file are from Zeek.

## Live HTTP and service checks

The services were already running and were not restarted or reconfigured. Read-only HTTP checks from Windows returned:

- `GET http://127.0.0.1:8000/health` → 200, `status=ok`, `alerts_file_available=true`.
- `GET http://127.0.0.1:8000/api/stats` → 200, 129 total; Suricata 127, Zeek 2; severity high 1, medium 58, low 70.
- `GET http://127.0.0.1:8000/api/alerts?page=1&page_size=500` → 200, 129 returned.
- Source filters → Suricata 127; Zeek 2; ProjectDetector 0.
- Combined high-severity + Suricata → 1. Rule filter NET-005 → 2. Free-text search NET-005 → 2.
- `GET http://127.0.0.1:8000/api/alerts/alert-000001` → 200; original evidence summary preserved; no source-row reference was synthesized.
- `GET http://127.0.0.1:8111/` → 200.

A separate attempt to sum the records across every paginated API response returned no usable PowerShell values, so that specific row-sum is not claimed as independently verified. API and Flutter tests cover pagination logic.

## Browser verification and screenshots

The real-browser run is recorded in private historical QA notes outside Git. It used isolated headless Microsoft Edge 158.0.4370.45 with a fresh profile and the Windows-native release build `<isolated-qa-output>`, configured with `API_BASE_URL=http://127.0.0.1:8000`. The 31 checked source/dependency files matched the current Flutter source.

Browser-verified against the 129-alert API and a separate synthetic store: Dashboard loads; Malware Intelligence case list/detail; synthetic PE and ELF metadata; hash search; candidates, byte offsets and evidence references; heuristic associations; provider-unavailable state while local cases remain visible; loading/error/retry/empty states; vertical detail scrolling; and no horizontal overflow at 390×844, 768×1024 and 1440×960 on Malware Intelligence. The QA store contained two clearly marked synthetic records. No malware or external provider request was used.

Actual screenshots from that Edge session:

- Dashboard: `<isolated-qa-output>`
- Current-session Dashboard view showing the 129-alert totals and investigation pane at 1440×960: `<isolated-qa-output>`
- PE details/evidence: `<isolated-qa-output>`
- Heuristic associations: `<isolated-qa-output>`
- Hash search with provider unavailable: `<isolated-qa-output>`
- Mobile hash search: `<isolated-qa-output>`
- Loading/error/retry/empty screenshots are listed in the handoff report.
- Additional actual 1440×960 capture of the existing isolated Edge page showing the synthetic ELF details/empty states: `<isolated-qa-output>`. This supplemental capture is not evidence of alert-filter interactions.

The latest browser run did not exercise all Dashboard source/severity/combined filters, sorting, pagination controls, alert details/NET-009 evidence, or browser CSV download. API filters were checked and Flutter unit/widget/export tests passed, but neither substitutes for those browser actions. The Codex CUA runtime reported `failed to write kernel assets: The system cannot find the path specified`; the additional CDP attempt could capture the dashboard but later target selection failed before filter interactions, and is not counted as interaction QA.

Browser console evidence: one existing warning that `apple-mobile-web-app-capable` is deprecated. Expected error entries were the missing-key MalwareBazaar 503 and an intentionally injected failed request to verify retry. An initial empty-response test interception lacked CORS and was blocked; the harness was corrected with the dashboard origin header and the empty state rendered. No uncaught app exception or failed application asset load was observed on successful runs.

## API, static-analysis and security review

- `api/main.py` reads operator-configured alert/store paths; requests cannot specify arbitrary filesystem paths. File errors are sanitized. CORS is restricted to HTTP loopback origins. The API has no authentication/authorization; loopback binding is required.
- `api/malware_static.py` is a bounded local CLI parser (64 MiB input cap, PE/ELF metadata and bounded printable strings), not a full parser, upload service, execution sandbox or malware verdict.
- `api/malwarebazaar.py` validates MD5/SHA1/SHA256 and returned provider identifiers, uses finite timeouts, omits unknown/malformed optional metadata, maps sanitized upstream errors, and does not retry. Tests mock provider requests. Missing key was tested; credentialed live success was not.
- Direct UID/flow links require a non-empty ID, matching source tool and shared explicit source-log path. PID equality alone is not attribution. DNS/IP and static string equality are explicitly heuristic and retain evidence references; they do not prove same host, causality, execution or compromise. Reusing a relative log path across captures remains ambiguous because there is no typed capture namespace.
- ProjectDetector is integrated into the offline pipeline and has rule/pipeline tests. The active 129 bundle contains no ProjectDetector rows; the separate 137 artifact is file-verified but not live-dashboard-verified.
- Kali guest tool inventory, guest routes/DNS and no-egress are still unverified. No malware sample was transferred or executed.

No penetration test was performed. No sensitive/publication review of every item under the project evidence directory is claimed.

## Test and build results

Recorded on the current application source in the isolated QA run on 2026-11-28:

- Python full suite: **173 passed + 7 subtests**, with one non-failing Starlette/httpx deprecation warning.
- Flutter 3.50.1 / Dart 3.14.0: **41 tests passed**; `flutter analyze` no issues; format check 21 files with 0 changes.
- Flutter Web release build passed at `<isolated-qa-output>`, API 8000.
- Draft 2020-12 schema validation and `git diff --check` passed in the recorded QA run.

Recorded verification commands:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider -q
dart format --output=none --set-exit-if-changed lib test
flutter analyze --no-pub
flutter test --no-pub
flutter build web --release --output <isolated-qa-output> --dart-define=API_BASE_URL=http://127.0.0.1:8000
python3 -m http.server 8111 --bind 127.0.0.1 --directory <isolated-qa-output>
```

The API process command and environment are captured verbatim in the E2E section of private historical QA notes outside Git. Live GET checks used `Invoke-RestMethod` against the endpoints above; the initial 129 total and stats were also fetched as HTTP JSON.

After the substantive report/status additions, the complete Python suite was rerun with `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider -q`: **173 passed, 7 subtests passed**, with one existing non-failing Starlette/httpx deprecation warning. Four Draft 2020-12 schemas (`pcap_intelligence`, `malware_analysis`, `project_findings`, `project_iocs`) passed `Draft202012Validator.check_schema`. `git diff --check` passed again after the final wording/path-only documentation edits. Flutter source did not change; its 41-test/analyze/format/build results are the recorded isolated 2026-11-28 QA results and were not rerun. The live HTTP checks and external file hash checks above were run now. No pipeline, dataset builder, sample processing, or project code test fixture was executed for this closure.

## Remaining limitations

Full browser interaction coverage of Dashboard controls/export and credentialed MalwareBazaar success were unverified as of the 2026-11-28 snapshot; both were verified on 2026-11-29 (see the final closure addendum below). Browser rendering of the 137 ProjectDetector bundle remains outstanding. Authentication and production deployment controls are absent. UI upload, sandbox execution, verified Kali guest isolation, live monitoring, and automatic malware verdicts are not implemented. Historical and heuristic indicators are investigation leads only—not proof of compromise, C2, or exfiltration.

## Final gap-closure verification — 2026-11-28

### Fresh checks

- `.venv/bin/python -B -m pytest -p no:cacheprovider -q` — **173 passed, 7 subtests passed**, with one non-failing Starlette/httpx deprecation warning.
- All four schemas under `schemas/` passed `Draft202012Validator.check_schema`.
- The running loopback API returned `/health` 200 and `/api/stats` with 129 alerts: Suricata 127, Zeek 2. The API process has no MalwareBazaar credential; a syntactically valid synthetic SHA-256 request returned 503 without an external provider request. `/api/malware/analyses` returned two records, both classified `synthetic_fixture`.
- CORS for `http://127.0.0.1:8111` returned `Access-Control-Allow-Origin: http://127.0.0.1:8111`.
- 129 and 137 external bundle hashes remained as documented; the 137 alert file has 137 unique rows (127 Suricata, 2 Zeek, 8 ProjectDetector), and its engine-only subset equals the 129 alert file.
- All 33 non-generated Flutter source/configuration files compared against the isolated QA source copy matched, with no missing or mismatched files. The already-recorded 41 Flutter tests, analyze, 21-file format check, release build, and Malware Intelligence browser QA apply to that matching source and were not rerun.

### Browser verification boundary

No new interactive Dashboard browser run was completed in this check. Playwright and Selenium were not installed in the available Windows Python environment; the computer-use helper failed with `failed to write kernel assets: The system cannot find the path specified`, the Node computer-use kernel reported a reset before executing, and a new isolated Edge launch request was rejected by the execution policy. No new browser process or screenshot was produced. Earlier genuine Edge evidence remains linked from the 2026-11-28 handoff, but it does not cover all source/severity filters, sorting, pagination, detail evidence, and CSV export together, nor does it show the 137 bundle.

### Result

The implementation and automated validation support a local demonstration against the current 129-alert bundle and the two harmless synthetic analysis cases. Full Dashboard interaction verification against a browser and the separate 137 ProjectDetector bundle remains unverified. The API is unauthenticated and must remain bound to loopback. No malware sample was acquired, transferred, or executed; no project code, external alert bundle, or original analysis store was modified by this verification.

## Final project closure verification — 2026-11-29

This dated addendum supersedes older runtime and verification claims above where they conflict. Historical entries are preserved. Work stayed in `<repository>`; no Git publication operation was performed.

### Implemented and checked

- The final Command Center palette is present in the active Flutter theme: charcoal surfaces, lime brand accent, severity/source colors, and a top-right wine radial glow. A review found that the prior glow existed only on the HTML body while an opaque Flutter Scaffold painted over it. The Dashboard and Malware Intelligence Scaffolds now paint the gradient in Flutter. Lime buttons use the dark background color for readable text. Typography requests Space Grotesk and JetBrains Mono with local system fallbacks; font files are not bundled, so those named fonts appear only if installed on the user's system.
- Dashboard navigation, source/severity/rule filtering, selection/details, pagination, CSV, Threat Intelligence navigation, batch MalwareBazaar workflow, and Kali bounded static inspection remain implemented. No alert, metric, or backend contract was changed in this closure. (The historical PCAP/not-live marker described in earlier revisions was later removed; see the final addendum below.)
- The actual API at `127.0.0.1:8001` returned `/health` HTTP 200 (`status=ok`), `/api/stats` HTTP 200 with 129 alerts (Suricata 127, Zeek 2; high 1, medium 58, low 70), and `/api/alerts?page=1&page_size=500` HTTP 200 with 129 records and 129 distinct IDs.
- The historical bundle SHA-256 before/after checks: `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`. No alert file was written.
- Python full suite: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider -q` — **188 passed, 7 subtests passed**, one non-failing Starlette/httpx deprecation warning.
- Flutter QA used Windows Flutter 3.50.1 / Dart 3.14.0 against a source copy at `frontend/build/final-closure-qa-20261129T`. `flutter analyze --no-pub` — no issues; `flutter test --no-pub` — **47 passed** (recorded in the Windows QA copy; not re-executed in this WSL reconciliation); `dart format --output=none --set-exit-if-changed lib test` — 22 files, 0 changed.
- Four Draft 2020-12 schemas passed self-validation. `git diff --check` passed.

### Build and browser boundary

Two separate release attempts are recorded and must not be conflated.

**Earlier WSL-UNC build — failed (historical).** A release was attempted at `frontend/build/final-closure-qa-20261129T/release-web-final-20261129T` with:

```text
flutter build web --release --output=release-web-final-20261129T --dart-define=API_BASE_URL=http://127.0.0.1:8001
```

The build failed (exit 1) after 135.6 seconds. Windows Flutter, running through the WSL UNC path, could not create `assets/fonts/MaterialIcons-Regular.otf`; `impellerc` then failed to set access on the generated shader files with “The parameter is incorrect,” and the icon font subset step failed. That output directory is partial and is not a verified release. No ACL bypass was applied and no build from that attempt was copied outside the repository. This failure is superseded by the Windows-native build below.

**Later Windows-native build and browser QA — succeeded (2026-11-29).** A fresh release was built from a Windows-native source copy, served on loopback at `http://127.0.0.1:8114/`, and pointed at the API at `http://127.0.0.1:8001`. In a real browser it was verified against the 129-alert historical bundle:

- Totals: 129 alerts — Suricata 127, Zeek 2.
- Severity: 1 High, 58 Medium, 70 Low.
- Search, source/severity/rule filters, sorting, pagination, alert details, and CSV export worked.
- The exported CSV contained 129 data rows.
- No browser console errors and no failed network requests were observed.

The earlier `http://127.0.0.1:8106/` server still returns HTTP 200 but serves an earlier build; it is not the verified 2026-11-29 release. Browser evidence for the separate 137-alert integration artifact, and for any source revision after this build, is not claimed.

## Final defense upgrade re-execution — 2026-11-29 (Linux toolchain)

This addendum records work done after the Windows-native QA above and is distinct from it.

### Dashboard changes

- The `HISTORICAL PCAP · NOT LIVE` header badge and its dashed painter were removed with no replacement banner; historical context now lives only in documentation.
- The pipeline stage is relabeled `RITA · OFFLINE ANALYSIS` with a tooltip stating that the 0.968 beacon-SNI result for 58 connections is preserved, that RITA has no API/UI integration, and that the 129-alert bundle was not processed by RITA.
- Alert details now expose "Source event fields" parsed from Suricata JSON evidence (signature ID, GID/revision, priority, action, flow ID, flow bytes, HTTP method/status), rename the evidence section to "Raw evidence", and use "Unavailable in source" for absent values.
- The activity chart buckets returned timestamps adaptively (10-minute/hourly/daily) and the companion card is retitled "Dataset focus" with top source/destination/rule observations; both state that counts are not traffic volume or verdicts.

### Re-executed checks (Linux Flutter 3.50.1 / Dart 3.14.0 at `development/flutter`)

- `.venv/bin/python -m pytest -q`: **188 passed, 1 warning, 7 subtests passed** in 5.34s.
- `flutter analyze`: **No issues found**.
- `flutter test`: **47 tests passed**.
- `dart format --output=none --set-exit-if-changed lib test`: **22 files, 0 changed** after formatting the edited screen.
- `flutter build web --release --dart-define=API_BASE_URL=http://127.0.0.1:8001`: **succeeded**, output `frontend/build/web`; served on loopback port 8120 and `index.html` (200) plus `main.dart.js` (200) verified before the temporary server was stopped.
- `git diff --check`: clean after trimming a trailing blank line.
- Live API on `127.0.0.1:8001` (`/health`, `/api/stats`, `/api/alerts`, `/api/alerts/alert-000001`, filters, `q`, and 404) rechecked; 129 alerts, Suricata 127, Zeek 2, high 1 / medium 58 / low 70.

### Boundary

The final release build was rendered in headless Chrome at a 1440-pixel viewport against the live 129-alert API. The render showed 129 total alerts, Suricata 127 / Zeek 2 / ProjectDetector 0, the `RITA · OFFLINE ANALYSIS` stage with no historical banner, the adaptive 10-minute activity chart, and the "Dataset focus" observations (window 04:49–05:43 UTC; TCP 127; top rule 58). No horizontal overflow was visible at that width. Interactive dialog behavior in the browser was not automated this session; it is covered by widget tests (`alert row opens details from the detail endpoint` asserts "Raw evidence", "Source event fields", Flow ID 8899 and "Unavailable in source"). Console-error capture was not performed for this render, so it is not claimed.

### Malware analysis boundaries

The live metadata-only MalwareBazaar lookup was previously verified through the local API with HTTP 200 and a provider match; no sample was downloaded. A Kali static endpoint smoke check used only the harmless synthetic fixture and a QA-only store; it returned a partial result because tools/signatures are missing or intentionally not run. This does not establish a clean verdict or sandbox behavior. The API is unauthenticated and must remain loopback-only.

### Delivery status

**Implementation, automated tests, and browser QA: verified.** The Windows-native release served at `http://127.0.0.1:8114/` was browser-verified against the 129-alert bundle on 2026-11-29. Remaining limitations: the API is unauthenticated and loopback-only; the separate 137-alert artifact is not wired into the dashboard; automated Flutter tests were recorded in the Windows QA copy but were not re-executed during this WSL documentation reconciliation.

## Multi-capture graduation addendum — 2026-11-29

This addendum supersedes the single-dataset runtime statements above for the
graduation demo only. Historical browser evidence remains tied to the older
129-alert release.

- Two real captures were integrated additively from preserved alert bundles:
  baseline (129 alerts, PCAP SHA-256
  `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`) and
  netmetria (26 alerts, PCAP SHA-256
  `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6`). The
  combined file has 155 alerts and SHA-256
  `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`.
- Backend capture inventory, capture-scoped list/detail/stats/network routes,
  legacy fallback, sanitized errors, combiner, and malware capture guard are
  covered by tests. Full Python suite: **208 passed, 1 warning, 7 subtests
  passed**; focused capture file: **9 passed**.
- Flutter QA in a native Windows copy: analyze clean, **59 tests passed**, format
  check 25 files with 0 changed. Widget tests cover selector visibility,
  selection reload, capture-aware detail, API parameters, model parsing, and CSV
  provenance columns.
- Live loopback API smoke on 8131 verified 200/404 behavior and counts 129, 26,
  and 155 with no absolute paths in responses. A durable release was built with
  `API_BASE_URL=http://127.0.0.1:8131` and served from 8132; index and JS asset
  returned 200, and the JS contains the 8131 URL. Direct WSL-UNC building failed
  on font/shader files, so compilation was staged in a Windows-native temp
  directory and copied to the new durable release directory. No older build was
  replaced.
- Browser pointer-level interaction, clipboard paste, RITA integration, live
  monitoring, authentication, upload jobs, malware execution, and confirmed
  compromise/C2/exfiltration claims remain unverified or out of scope.
