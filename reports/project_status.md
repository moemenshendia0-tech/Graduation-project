# Project Status and Evidence Register

> **Current-source status — 2026-12-02:** Sections below are dated historical
> evidence and must not be used as the current Git, browser, or demo status.
> The current source audit is in
> [`FINAL_PROJECT_AUDIT.md`](FINAL_PROJECT_AUDIT.md). In particular, the
> current Flutter dashboard does not consume backend capture-inventory or
> network-analysis routes, despite historical QA reports describing a
> multi-capture selector. The source and test corrections are recorded in the
> current audit; prior evidence and local artifacts remain preserved.

## 1. Purpose

This document records the verified state of the Network Traffic Analysis
project. The Flutter Web blocker is resolved as recorded in Section 14 below;
publication and full evidence review remain pending as of that dated section.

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
- MongoDB: reachable and verified on 2026-11-04 through the existing `rita-mongo` container. Direct queries confirmed the stored baseline `beaconSNI` result. The earlier outage affected the original partial lab Beacon run; that dataset has not been re-imported or analyzed.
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
6. Reassess the partial Beacon dataset with RITA now that MongoDB is available; do not claim a complete Beacon result unless the configured duration requirements and supporting evidence are satisfied.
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

The Flutter Web release build and browser integration checks have been completed in the native Windows QA copy. `flutter analyze` reported no issues, all 12 Flutter tests passed, and `flutter build web --release --dart-define=API_BASE_URL=http://127.0.0.1:8000` succeeded. In a real browser, the dashboard was verified against FastAPI and the local 129-alert dataset: search, combined filters, sorting, pagination, alert details, and backend-unavailable/retry recovery were exercised. See `reports/FINALIZATION_REPORT.md` Section 14 for observed results. These checks were not rerun during this documentation update.

The earlier UNC shader-output failure is resolved by using a native Windows filesystem for the Flutter QA copy. The PCAP, 129-alert generated dataset, raw engine logs, and build output remain local and are excluded from publication. This update does not constitute a complete review or clearance of the entire `evidence/` directory; report and evidence provenance/content review remains a publication task.

## 15. Detection Engineering and Isolated Lab Addendum (2026-11-22)

This addendum records work added after the historical 129-alert baseline. The actual branch is `feature/malware-intelligence`; HEAD is the merged `9d8c4dd` commit. Existing local Codex work remains unstaged and includes the Phase 1/2 changes described in the current Git status. No existing evidence, captures, or generated outputs were modified during this addendum.

The committed NET-001 through NET-006 Zeek-log heuristics remain in
`scripts/detect_network_anomalies.py`. New NET-007 through NET-012 project
findings are generated separately by `scripts/detect_project_findings.py` and
merged alongside the original adapter alerts. They carry
`source_tool=ProjectDetector`, `alert_origin=project_generated`, rule IDs,
evidence references, and related-event records. Existing Zeek-log heuristic
records keep `source_tool=Zeek` but are identified as project-generated;
Suricata records are marked as engine alerts. This separation avoids
describing the two existing NET-005 heuristics as native Zeek notices. The
existing 129-alert bundle under `analysis/final-demo-run-20261121/` has not
been replaced or regenerated and does not contain the new NET-007 through
NET-012 findings.

Saved Zeek logs were evaluated read-only in memory with the new rules. The
controlled benign lab produced NET-007 and NET-008 candidates; the DNS
complexity result is a known false-positive mode, and the port-sweep finding
matches the simulation's intended Nmap activity. The August and October saved
exercise logs produced file/network timeline candidates, but their source
PCAPs were not found in the current local PCAP inventory. Therefore these
results are log-level regression checks, not independent capture provenance
or detection-quality validation. See `reports/detection_coverage_matrix.md`
for exact per-log rule counts and limits.

Python verification: `.venv/bin/python -m pytest -q` passed 98 tests and 7
subtests, with one Starlette/httpx deprecation warning. Focused detector,
adapter, and pipeline tests passed 16/16. Flutter `test` passed all 12 tests,
and `flutter analyze` reported no issues after model/detail support was added
for alert origin, evidence references, and related events. Flutter release
build and browser integration were not rerun after those dashboard source
changes; the prior QA-copy results apply to the earlier source state only.

The proposed isolated malware lab architecture is documented in
`docs/isolated_malware_lab.md`. It is a design only: no sample downloads,
sample execution, dynamic analysis, or automated VM isolation controls are
implemented. MalwareBazaar remains metadata-only.

## 16. Final Completion and Runtime Verification (2026-11-25)

The latest local bundle at `$HOME/malware-lab-data/phase2/final-detection-integration-20261122T160830Z/unified/alerts.json` was verified with 137 alerts: Suricata 127, Zeek-log adapter 2, and ProjectDetector 8. Total rule counts are NET-005 2 (Zeek-log adapter), NET-007 7 (ProjectDetector), and NET-009 1 (ProjectDetector). Severity counts are high 1, medium 59, low 77. This local bundle is distinct from the earlier 129-alert output, which remains historical and was not overwritten. No PCAP pipeline or simulation was rerun for this verification.

The API already running on port 8001 returned HTTP 200 from `/health`, `/api/stats`, `/api/alerts`, and `/openapi.json`; CORS preflight for `http://127.0.0.1:8090` also returned HTTP 200 with that exact origin allowed. The live malware analysis list returned HTTP 503 because `MALWARE_ANALYSIS_STORE_PATH` is unset in the process. MalwareBazaar metadata lookup returned its sanitized `malwarebazaar_auth_required` response because the key is not configured; no live upstream request was made. The running process binds `0.0.0.0:8001` inside WSL and is unauthenticated. Windows showed a forwarded `127.0.0.1:8001` listener, but external LAN reachability was not verified; use loopback binding for a local demo.

The current Flutter `lib`, `test`, and `web` sources and dependency files matched the existing Windows QA source. A new isolated QA scratch copy passed Dart formatting (18 files, zero changes), Flutter analysis (no issues), all 22 Flutter tests, and a Flutter 3.50.1 Web release build targeting API port 8001. The exact new build was served on loopback port 8091 and checked in a browser: it showed the connected state, all 137 alerts, source and severity totals, and two results for a `NET-005` search. Alert details rendered. Malware Intelligence navigation rendered the unavailable/retry state due to the missing store.

## 16. Malware Intelligence Completion QA (2026-11-25)

The latest Malware Intelligence changes passed Flutter formatting (19 files, zero changes), `flutter analyze`, and all 28 Flutter tests using Flutter 3.50.1 / Dart 3.14.0 in an isolated Windows-native scratch copy. A release build configured with `API_BASE_URL=http://127.0.0.1:8001` succeeded and was served at `http://127.0.0.1:8092/`. In Chrome, the dashboard showed 137 alerts with the expected source/severity totals; Malware Intelligence displayed the hash lookup, missing MalwareBazaar key setup guidance, and the missing analysis-store state.

The running API on port 8001 was not restarted or reconfigured. Its health endpoint remained HTTP 200, while the existing process still lacks `MALWAREBAZAAR_AUTH_KEY` and `MALWARE_ANALYSIS_STORE_PATH`; therefore metadata lookup and local case listing are not activated in that process. No external MalwareBazaar request or real sample analysis was performed. Python tests passed (114 tests and 7 subtests), all four Draft 2020-12 schemas self-validated, Python source compilation passed, and OpenAPI advertises the typed MalwareBazaar response envelope. Start a separate API process with the documented environment variables only after the owner obtains the key and chooses to activate the configuration.

Python verification passed 110 tests and 7 subtests with one Starlette/httpx deprecation warning. All four Draft 2020-12 schemas self-validated, and AST parsing found no syntax errors in 31 API/script/test Python files. The eight ProjectDetector records have non-empty row-level `evidence_refs`; all 129 carried-forward historical records have evidence text but no top-level `evidence_refs` array. The API exposes those source evidence fields in its alert responses.

VirtualBox inspection found one powered-off Kali VM on an internal network, with no snapshots. Bidirectional clipboard and drag-and-drop and USB are enabled; therefore the VM does not pass the sample-isolation gate. No sample was downloaded or executed, and no static or dynamic analysis of a real sample was performed in this completion pass. The report and checklist are in `reports/final_submission_guide.md` and `reports/demo_checklist.md`. This task did not review the entire `evidence/` directory for public release.
