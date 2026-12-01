# Project Status and Evidence Register

## SOC Dashboard audit addendum (2026-11-26)

The separate `soc-dashboard-main` checkout is on `main` at `dcd5c211d728eb7d7c16fed7f724ab3140ceb552`. Its external local UI dataset (outside Git) contains 129 records (127 Suricata, 2 Zeek) and has no explicit row-level evidence-reference fields; it contains no records whose `source_tool` is `ProjectDetector`. This does not negate the separate 137-alert pipeline results documented elsewhere in this repository; those refer to different artifacts. The data files remain outside Git.

The 2026-11-26 code audit fixed direct telemetry linking so blank or sentinel process, flow, and UID values cannot be treated as shared identifiers. DNS answer/destination links also require a non-empty value on both sides. Links remain record associations, not proof of causality. Later Python and isolated-copy Flutter results are recorded in `reports/FINAL_QA_REPORT.md` and `reports/CURRENT_VALIDATION_2026-11-29.md`. This addendum does not revise older dated status snapshots below.

### Telemetry hardening follow-up (2026-11-27)

The follow-up review tightened the prior correlation behavior: PID-only links are disabled because host/PID-namespace/process-lifetime metadata is not typed in the current telemetry schema. UID/flow links now require matching non-empty identifiers, matching `source_tool`, and an explicit common source-log path. Missing context suppresses the link. The schema has no typed capture ID, so reused relative source paths can still be ambiguous; use unique source paths and do not treat a returned link as confirmed attribution. DNS answer/destination IP equality is returned as `heuristic_indicator_match` only for valid IP values and network-connection events; it is not evidence of DNS causation or process attribution. Focused tests passed (55) and the full Python suite passed (168); later suite totals are recorded in `reports/FINAL_QA_REPORT.md`.

### Static analysis workflow follow-up (2026-11-28)

The local static-analysis CLI now emits bounded, normalized URL-host/domain/IP string candidates under `static_analysis.results.static_intelligence`. Each is explicitly `unverified_static_candidate` with `unassessed` confidence and a byte-offset locator tied to the computed sample SHA-256. These are not findings or observed network IOCs. The findings API provides exact normalized equality matches against a limited allowlist of telemetry fields as separate heuristic associations; it does not infer causality. The Malware Intelligence case detail view displays candidates and the empty-candidate state. The CLI remains the only file-analysis entry point; there is no UI upload or analysis-job API. YARA and fuzzy hashing remain unintegrated.

### Final defense upgrade (2026-11-29)

- Live loopback API rechecked: `/health` 200; `/api/stats` 129 alerts (Suricata 127, Zeek 2; high 1, medium 58, low 70); detail, filters, free-text search and 404 error behavior verified. The 129-alert source remains unchanged.
- Dashboard refinements: unsupported `HISTORICAL PCAP · NOT LIVE` badge removed with no replacement; pipeline stage relabeled `RITA · OFFLINE ANALYSIS`; alert details expose parsed Suricata source-event fields and use "Unavailable in source"; activity chart uses adaptive time buckets and the companion card is "Dataset focus".
- RITA status: a preserved offline RITA 4.8.2 result exists (0.968 beacon-SNI, 58 connections, 0 generic beacons) but there is no API/UI integration and the 129-alert bundle was not processed by RITA. MongoDB was not reachable during this review; preserved BSON dumps are the evidence. See `docs/evidence_inventory.md`.
- Verification re-executed: Python 188 passed + 7 subtests; Flutter 47 tests passed; `flutter analyze` clean; formatting clean; release web build succeeded. See `reports/FINAL_QA_REPORT.md`.

### Current-source hardening addendum (2026-11-29)

The latest closure verified current source rather than the stale long-running port 8001 service. Python is now 199 passed + 7 subtests; Flutter is 54 tests passed, `flutter analyze` clean, and formatting clean. A fresh native release loaded against a current-source loopback API on port 8011 with no console errors or failed API requests; port 8001/8114 services were not modified. Backend hardening covered findings `alert_id`, telemetry batch limits, store symlink ancestors, structured DNS evidence, pipeline file-store preflight, and loopback-default keepalive. Frontend hardening covered web selection regions, hostname-drill-down label precision, and nullable network timestamps. See `reports/CURRENT_VALIDATION_2026-11-29.md` for VERIFIED / IMPLEMENTED / PARTIALLY IMPLEMENTED / BLOCKED / NOT IMPLEMENTED / NOT VERIFIED status labels and preserved-state confirmation.

### Final multi-capture graduation state (2026-11-29)

The completed local demo uses a 155-alert combined dataset with two distinct
capture IDs: baseline (129 records; 127 Suricata + 2 Zeek) and Netmetria (26
records; 22 Suricata + 4 Zeek). Combined sources are 149 Suricata + 6 Zeek with
severity HIGH 1, MEDIUM 60, LOW 94. The 129-record legacy bundle remains
supported and is the Suricata+Zeek subset of the separate 137-record artifact;
neither the 137 artifact nor FormBook, Runner, or WebInvestigation captures are
loaded into the combined release. All rows are alert records for investigation,
not confirmed attacks. See `reports/FINAL_MULTI_CAPTURE_HANDOVER_2026-11-29.md`
for provenance, verification results, and limits.

## 1. Purpose

This document records the verified state of the Network Traffic Analysis
& C2/Exfiltration Detection project. The Flutter Web blocker is resolved as
recorded in Section 14 below; the final publication phase is tracked separately
and raw evidence remains outside Git.

It distinguishes observed evidence from interpretations and from work
that has not yet been verified as complete.

## 2. Repository State

- Git branch at the 2026-11-21 review: `feature/unified-detection-pipeline` (one commit ahead of `origin/feature/unified-detection-pipeline`). The repository also has pre-existing tracked modifications and untracked work; see `reports/FINALIZATION_REPORT.md` for the captured inventory.
- Remote: origin
- Canonical report directory: reports/
- The former duplicate incident report was moved to an external review archive.
- The archived report is preserved; the canonical report is reports/incident_report.md.
- The evidence/ directory contains local, currently untracked analysis artifacts.
- Raw PCAP files are excluded from Git by .gitignore.

## 3. Verified Analysis Environment

- TShark: 4.6.4
- Zeek: 8.0.10
- Suricata: 8.0.3
- suricata-update: 1.3.7
- RITA 4.8.2: available at `$HOME/tools/rita-v4.8.2/rita`; baseline Zeek 8.0.10 logs were imported into `soc_baseline_zeek810_20261027`. `show-beacons-sni` returned a score of 0.968 for source `10.11.26.183` and SNI `194.180.191.64` (58 connections). The executable is invoked by explicit path; PATH availability is not assumed.
- MongoDB: reachable and verified on 2026-11-04 through the existing `rita-mongo` container; direct queries at that time confirmed the stored baseline `beaconSNI` result. As of the 2026-11-29 evidence review no MongoDB server was reachable, so the preserved `beaconSNI`/`uconn` BSON dumps are the queried evidence (0.968 score, 58 connections). The earlier outage affected the original partial lab Beacon run; that dataset has not been re-imported or analyzed.
- NetworkMiner: not found in PATH during this review.
- Wireshark GUI: not found in the current Ubuntu PATH; this does not establish
  whether it is installed on the Windows host.

## 4. Baseline Capture

- Local evidence path: `pcaps/baseline.pcap` (intended to remain local and excluded from Git)
- Recorded SHA-256 reference: `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`
- Capture format: pcap
- Encapsulation: Ethernet
- Packet count (TShark): 26,922
- Capture start: 2024-11-26 04:49:38 UTC (06:49:38 +02:00 local display)
- Capture end: 2024-11-26 05:43:58 UTC (07:43:58 +02:00 local display)
- TShark HTTP request filter count in the existing record: 74

The local file exists and its SHA-256 matches the recorded reference. It is intentionally excluded from Git publication.
## 5. Observed NetSupport-like Traffic

The current incident report and supporting artifacts document:

- Internal host: 10.11.26.183
- External destination: 194.180.191.64:443
- HTTP URI observed: /fakeurl.htm
- User-Agent observed: NetSupport Manager/1.3
- 58 HTTP POST requests were reported in the existing analysis.
- Suricata generated NetSupport remote-access and HTTP POST alerts.
- Repeated timing was reported in the existing timeline analysis.

These observations are suspicious and warrant investigation. They do not,
on their own, prove unauthorized access, malware infection, command execution,
or data exfiltration.

## 6. Additional TLS Observations

The existing evidence records TLS connections from 10.11.26.183 to
193.42.38.139:443 with SNI modandcrackedapk.com.

- Eight distinct TCP stream IDs were returned by the reviewed SNI filter.
- No HTTP requests matching the modandcrackedapk hostname or URI were returned
  by the reviewed HTTP filter.
- The file evidence/modandcrackedapk_http.tsv is empty.

The empty HTTP file must not be interpreted as proof that no application data
was exchanged. TLS payload content is encrypted in the capture, and the reason
for the empty export has not yet been established.

The existing report also documents TLS observations involving classicgrand.com.
Those observations require the same cautious interpretation.

## 7. Evidence Quality Notes

- evidence/pcap_sha256.txt records the verified hash using the
  repository-relative path pcaps/baseline.pcap; the hash matches
  the current repository PCAP.
- evidence/modandcrackedapk_http.tsv is zero bytes. The current review found no matching HTTP requests for this domain; TLS SNI and DNS observations exist. Document the export filter/source command before regenerating it.
- evidence/stream77.txt and evidence/stream77_full.txt were verified
  identical by SHA-256. Both copies are preserved pending a documented decision
  about which file should be canonical.
- evidence/ contains untracked artifacts. The former report/ directory was
  archived after its duplicate report was moved; verify Git status before staging.
- Existing evidence files have not yet undergone a complete content and
  publication-safety review.
- A keyword search for common credential terms returned no matches. This is
  not a guarantee that the artifacts contain no sensitive information.

## 8. Verified Work and Outstanding Items

Verified completed work:
- Core analysis tools were available and used for the reviewed PCAP investigations.
- Baseline Zeek logs were imported into RITA 4.8.2, and the SNI beacon result was recorded.
- A benign local lab simulation was executed and documented.
- A controlled Beacon simulation was partially completed: 87 requests/connections were captured and analyzed with Zeek; RITA analysis of this partial dataset has not been performed. MongoDB was restored later, but the partial dataset has not been re-imported or assessed; its duration is below the configured multi-hour thresholds.
- Detector validation was performed on reviewed captures; this does not represent comprehensive validation of every detection scenario.

Outstanding work:
- Re-import and assess the partial Beacon dataset using the restored MongoDB backend, while documenting that its 87-connection capture is shorter than RITA's configured multi-hour analysis thresholds.
- Perform endpoint/process correlation for the suspicious PCAP findings where endpoint evidence is unavailable.
- Validate DNS tunneling detection with a documented, reproducible test and supporting artifacts.
- Validate controlled data-exfiltration detection with a documented, reproducible test and supporting artifacts.
- Complete cross-tool correlation and review all reports and evidence for publication.
- Do not describe the lab Beacon simulation as real C2, or the benign HTTP transfer as successful malicious exfiltration.

## 9. Next Actions

1. Complete final QA of the project status, evidence inventory, detection coverage matrix, README, and runbook.
2. Review evidence provenance and compare duplicate files without deleting preserved copies.
3. Preserve and re-verify PCAP hashes if captures are moved or replaced.
4. Explain or regenerate the empty HTTP export only after identifying its intended filter and source command.
5. Verify report-to-PCAP mapping and source evidence for each investigation.
6. Reassess the partial Beacon dataset with RITA only after a MongoDB backend is reachable again; the preserved BSON dumps remain the evidence in the meantime. Do not claim a complete Beacon result unless the configured duration requirements and supporting evidence are satisfied.
7. Complete endpoint correlation and the outstanding DNS tunneling and data-exfiltration validation.
8. Review files for sensitive content and accidental inclusion of PCAPs, executables, or large generated logs before publication.
9. Review the final Git diff before any future staging, commit, or push.

## 10. Assessment Standard

For each finding, record the source PCAP and hash, the tool and relevant
filter or rule, the observed result, the interpretation, and the limitations.
An alert or periodic connection is an indicator for investigation, not proof
of compromise or exfiltration.

## 11. Additional Investigation: runner_ilove.exe

A separate investigation report has been prepared for the
`2026-10-01-traffic-analysis-exercise.pcap` capture.

- Dedicated report: `reports/incident_runner_ilove.md`
- IOC list: `reports/runner_ilove_iocs.csv`
- Evidence checklist: `reports/runner_ilove_evidence_checklist.md`
- Observed transfer: HTTP 200 from `107.175.82.242:9000`, URI
  `/wilow/runner_ilove.exe`, response body `1,646,592` bytes.
- Extracted sample SHA-256:
  `b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061`
- Threat-intelligence correlation is documented in the dedicated report.
- The later connection to `195.63.128.106:443` remains under investigation.

### Status and limitations

The packet evidence supports documenting the executable transfer and
prioritizing defensive investigation. It does not independently prove that
the executable ran, that the host was compromised, that the later connection
was initiated by the executable, or that data was exfiltrated.

The following remain outstanding until supported by recorded results:
- Correlate the later connection with endpoint and process telemetry.
- Review the IOC list against the environment and trusted current sources.
- Resolve the provenance of the empty `evidence/modandcrackedapk_http.tsv`.
- Review all proposed Git changes for sensitive information and accidental
  inclusion of PCAPs, executables, or large generated analysis logs.
- Review the reports and staged diff before any commit or push.

## 12. Reviewed Investigation Reports

The following reports and their evidence have been reviewed at different levels of completeness:

- `reports/incident_report.md`: NetSupport-like repeated HTTP POST activity and remote-administration-related alerts; suspicious, but not proof of compromise or exfiltration.
- `reports/formbook_investigation_report.md`: FormBook-related HTTP traffic from `172.16.8.49` (113 POST requests plus GET check-ins) to 15 destination groups, with 18 `FormBook CnC Checkin (GET) M5` Suricata alerts; execution, data theft and exfiltration are not established.
- `reports/incident_runner_ilove.md`: suspicious executable download documented with HTTP response details and extracted sample SHA-256; execution and causal linkage to later traffic remain unconfirmed.
- `reports/incident_webinvestigation.md`: draft investigation of SQL injection, directory enumeration, login, and PHP upload indicators; successful execution, compromise, callback, and exfiltration remain unconfirmed.
- `reports/incident_netmetria.md`: draft investigation of SMB enumeration and file-write observations; service creation/start, lateral movement, C2, and exfiltration are not established.
- `reports/incident_lab_simulation.md`: benign local lab simulation report.
- `reports/scenario_02_beaconing.md`: controlled Beacon simulation report; partial run only.

## 13. Simulation and Validation Boundaries

- The benign lab simulation generated DNS and HTTP activity in a controlled local environment. Its observed outputs and limitations are documented in `reports/incident_lab_simulation.md`.
- The controlled Beacon simulation produced 87 periodic HTTP GET requests/connections at approximately 60-second intervals. This is a scripted lab behavior, not evidence of real-world C2.
- RITA analysis of the partial Beacon dataset was not completed during the original run because MongoDB was unavailable. MongoDB has since been restored, but the partial dataset still requires a separate import and assessment; the baseline SNI result is not a result for the lab simulation. The successful baseline RITA import and SNI result must not be confused with a completed RITA analysis of the Beacon dataset.
- DNS tunneling, real malicious C2, successful data exfiltration, and execution of suspicious downloaded files remain unconfirmed unless separately supported by evidence.

## 14. Flutter Web and Browser QA Update (2026-11-21)

Historical 2026-11-21 QA: the native Windows copy passed Flutter analysis, 12 Flutter tests, release build, and browser checks against 129 alerts (see `reports/FINALIZATION_REPORT.md`, Section 14). This result predates the current Malware Intelligence source and is superseded by the source-matched 2026-11-28 QA record below, which reports 41 Flutter tests.

The earlier UNC shader-output failure is resolved by using a native Windows filesystem for the Flutter QA copy. The PCAP, 129-alert generated dataset, raw engine logs, and build output remain local and are excluded from publication. This update does not constitute a complete review or clearance of the entire `evidence/` directory; report and evidence provenance/content review remains a publication task.

### Kali VM readiness review (2026-11-27)

The existing VirtualBox Kali VM uses Internal Network LabNet, has no shared folders or snapshots, and its snapshot folder is on C: with about 4.38 GiB free. After owner approval, clipboard and drag-and-drop were disabled and the VM was booted once to the Kali desktop. It remains running: the ACPI power-button request did not shut it down. Guest Properties report Kali 6.12.25-amd64 and Guest Additions 7.0.20_Debian; installed tools and no-egress isolation remain unverified. No sample was acquired or analyzed. Details are preserved in private QA notes outside Git; see `docs/isolated_malware_lab.md` for the supported workflow.


## Final gap-closure update - 2026-11-28

**Delivery verdict: Ready for demonstration with documented limitations.** The local demo is historical PCAP analysis, not live monitoring. Current read-only HTTP checks against the already-running local API on `127.0.0.1:8000` returned `/health` 200 and 129 alert records (Suricata 127, Zeek 2; ProjectDetector 0); the dashboard web server on `127.0.0.1:8111` returned HTTP 200. Existing isolated Edge browser evidence verifies the Malware Intelligence flow with two harmless `synthetic_fixture` records, candidate/hash/evidence rendering, heuristic-only association labeling, missing-provider-key behavior, loading/error/retry/empty states, and no horizontal overflow at 390x844, 768x1024, and 1440x960. It does not establish that the browser dashboard rendered the separate 137-alert bundle or ProjectDetector results.

The 137-alert file was independently verified read-only in its private phase2 integration directory (outside Git), SHA-256 `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab`: Suricata 127, Zeek 2, ProjectDetector 8 (NET-007 x7, NET-009 x1). The two NET-005 alerts are Zeek records. All 137 rows are unique by canonical JSON; the engine-only subset exactly matches the 129-row historical bundle. The running API remains pointed at the separate 129-alert file. See `reports/FINAL_QA_REPORT.md`, `reports/requirement_traceability_matrix.md`, and `docs/FINAL_DEMO_GUIDE.md` for evidence and boundaries.

No application or backend changes were needed for this closure. After the substantive report additions, the Python suite was rerun: 173 passed plus 7 subtests, with one existing deprecation warning; all four Draft 2020-12 schemas passed self-validation, and `git diff --check` passed after final path/wording-only documentation edits. Flutter's 41 tests, analyze, format, release build, and browser QA are recorded from the 2026-11-28 isolated QA run and were not repeated because Flutter source did not change. MalwareBazaar live credentialed success remained unverified in this 2026-11-28 snapshot (no key configured then); a credentialed metadata-only lookup succeeded on 2026-11-29. No sample execution or sandbox is implemented; Kali guest tool inventory/no-egress remains blocked. The API is unauthenticated and must stay loopback-only. Existing external alert and analysis-store hashes were rechecked and remained unchanged.

### Final gap-closure verification — 2026-11-28

The full Python suite was run again with cache and bytecode writes disabled: **173 passed, 7 subtests passed**, with one non-failing Starlette/httpx deprecation warning. All four JSON Schemas passed Draft 2020-12 self-validation. The current API at `127.0.0.1:8000` returned health 200 and 129 alerts (Suricata 127, Zeek 2, ProjectDetector 0); loopback CORS for the served origin `http://127.0.0.1:8111` returned the matching allow-origin header. A valid synthetic hash lookup returned 503 because the running API process has no MalwareBazaar key; no provider request was sent. Its analysis list returned two `synthetic_fixture` cases.

All 33 non-generated Flutter source/configuration files matched the isolated QA copy; the recorded 41 Flutter tests, analyze, format, release build, and Malware Intelligence browser checks therefore remain applicable. A new dashboard-control browser run was not possible in this session: Playwright/Selenium were absent, the computer-use helper failed to initialize, and the isolated Edge launch request was rejected by the execution policy. Prior screenshots remain documented in the overnight handoff, but do not cover all Dashboard source/severity filters, sorting, pagination, alert detail, and CSV export together. The 137-alert artifact is still separate from the live 129-alert API.

### Final closure verification (2026-11-29)

This update supersedes earlier readiness claims where they conflict, while keeping the historical entries intact. Final charcoal/lime theme constants are wired into the Flutter app; the radial glow was moved from an HTML-only background to an actual Flutter page background because the opaque Scaffold hid the HTML glow. Lime button text contrast was adjusted. Font families are set to Space Grotesk and JetBrains Mono with local fallbacks, but font files are not bundled.

Fresh checks: Python full suite **188 passed + 7 subtests** (one non-failing Starlette/httpx deprecation warning), reconfirmed on 2026-11-29; Flutter 3.50.1 / Dart 3.14.0 QA copy at `frontend/build/final-closure-qa-20261129T`: analyze clean, **47 tests passed (recorded in the Windows QA copy; not re-executed in the 2026-11-29 WSL documentation reconciliation)**, format 22 files with no changes. All four JSON schemas passed Draft 2020-12 validation; `git diff --check` passed.

The existing API on `127.0.0.1:8001` returned health 200 and 129 alerts (Suricata 127, Zeek 2; high 1, medium 58, low 70). The historical alert file hash remained `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`. No evidence file or API service was changed. A credentialed, metadata-only MalwareBazaar lookup through the local API returned HTTP 200 with a provider match on 2026-11-29; the key stayed backend-only and was not placed in Flutter or the repository. Earlier "unverified/no-key" statements describe the 2026-11-28 snapshot and are superseded.

Two release attempts are recorded and differ. **Earlier WSL-UNC build — failed (historical):** `frontend/build/final-closure-qa-20261129T/release-web-final-20261129T` failed with exit 1 because Windows SDK ACL operations failed on the WSL UNC output for `MaterialIcons-Regular.otf` and shader files; icon font subsetting then failed. That directory is partial and is not a release.

**Later Windows-native build and browser QA — succeeded (2026-11-29):** a fresh release built from a Windows-native source copy was served on loopback at `http://127.0.0.1:8114/` and pointed at the API at `http://127.0.0.1:8001`. In a real browser it showed 129 alerts (Suricata 127, Zeek 2; 1 High, 58 Medium, 70 Low) and verified search, source/severity/rule filters, sorting, pagination, alert details, and CSV export with 129 data rows, with no console errors or failed requests. The `127.0.0.1:8106` server still returns HTTP 200 but serves an earlier build; it is not the verified release. Browser evidence for the separate 137-alert artifact is not claimed. See `reports/FINAL_QA_REPORT.md` for commands and details.
