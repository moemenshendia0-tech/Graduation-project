# Dashboard and Pipeline Integration Verification

**Verification date:** 2026-12-02  
**Scope:** Read-only integration check of the local Dashboard against the
verified 129-alert offline pipeline output. The pipeline was not rerun.

## Dataset provenance

The path from the previous report,
`/tmp/offline-unified-pipeline-kvyp8ud7/unified/alerts.json`, does not exist in
this environment. The verified local output used instead was:

`/home/moemen/projects/soc-migration/network-traffic-project/analysis/final-demo-run-20261121-v3/unified/alerts.json`

- SHA-256: `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`
- Size: 132,833 bytes
- Alerts: 129 total — 127 Suricata and 2 Zeek
- Run manifest status: `complete`
- Input PCAP: `pcaps/baseline.pcap`
- PCAP SHA-256: `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`

The configured Dashboard data file at
`/home/moemen/DEPI/SOC-Dashboard/data/unified/alerts.json` has the same
132,833-byte size and SHA-256. No alert JSON, PCAP, or generated output was
modified.

## Runtime configuration

The API is running on loopback at `http://127.0.0.1:8001` with
`UNIFIED_ALERTS_PATH` set to the pipeline output above and
`MALWARE_ANALYSIS_STORE_PATH` set to the existing local store
`/home/moemen/DEPI/SOC-Dashboard/data/malware-analysis.json`. No Malware
Intelligence endpoints were called.

The existing Flutter Web build is served at `http://127.0.0.1:18080/`. Its
compiled API URL is `http://127.0.0.1:8001`; this was confirmed from the
generated bundle. The source client's default API URL is port 8000. The build
was not rebuilt, and the API was started on its configured port rather than
overwriting generated build files. Both services are bound to loopback.

## Verification results

| Check | Result |
|---|---|
| `GET /health` | HTTP 200; `status=ok`, alert file available |
| `GET /api/alerts?page=1&page_size=20` | HTTP 200; 20 records, total 129 |
| `GET /api/alerts?page=7&page_size=20` | HTTP 200; 9 records, 7 total pages |
| Filter `source_tool=Suricata` | 127 records |
| Filter `source_tool=Zeek` | 2 records |
| Filter `severity=high` | 1 record |
| Filter `rule_id=NET-005` | 2 records |
| Alert detail for `alert-000001` | HTTP 200; same ID and Suricata source |
| `/api/stats` | Total 129; sources Suricata 127 / Zeek 2; severity high 1 / medium 58 / low 70 |
| `/api/network-analysis` | HTTP 200; aggregate scope total 129 |
| `/api/captures` | One `default` legacy-dataset entry with 129 alerts |
| Dashboard page | HTTP 200; rendered view showed API connected, 129 total, 127 Suricata, 2 Zeek, severity totals, and a populated alert queue |

The legacy file has no explicit per-alert capture IDs. The API's default
legacy capture is a compatibility wrapper; `unassigned_alert_count=129`
continues to reflect the missing explicit assignments. This dataset does not
exercise multi-capture selection. The separate 155-alert output remains a
different historical release with incomplete provenance for the 26-alert
input, as documented in the [submission guide](final_submission_guide.md).

## Tests and changes

No application source or data was changed, so the Python/Flutter test suites
were not rerun. API-level integration assertions were executed directly
against the running service. An initial assertion expected a legacy file to
produce no capture entry; the API correctly returned its default legacy
capture. The assertion was corrected to check that entry's ID and 129-alert
summary; the corrected checks passed. No product test failure was observed.

The only documentation changes for this verification are this report and the
dated baseline-session clarification in
[`docs/FINAL_DEMO_GUIDE.md`](../docs/FINAL_DEMO_GUIDE.md). No files were
staged, committed, or pushed.

## Limitations

- The Flutter build is an existing generated artifact and was not rebuilt or
  analyzed during this session.
- The browser view confirmed rendering and displayed totals; filters,
  pagination, and detail retrieval were validated through the API, not by
  completing a browser click-through of every control.
- The multi-capture dataset was not loaded in this session.
- This is historical PCAP analysis, not live monitoring. An alert is an
  investigation lead, not proof of compromise, C2, exfiltration, or causality.
