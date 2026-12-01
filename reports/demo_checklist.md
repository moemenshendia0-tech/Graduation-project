# SOC Dashboard Demo Checklist (5–7 minutes)

## Before the presentation

- Use the reviewed local data only: `$HOME/malware-lab-data/phase2/final-detection-integration-20261122T160830Z/unified/alerts.json`.
- Confirm the API points to that file and is bound to loopback (`127.0.0.1`). The API has no authentication.
- Confirm `/health` is `ok` and `/api/stats` reports 137 alerts.
- Open the verified Flutter Web release, configured with `API_BASE_URL=http://127.0.0.1:8001`.
- Do not open or transfer a malware sample. The current VM did not pass isolation review.

## Walkthrough

1. **Dashboard and dataset context — 45 seconds.** Show the connected status and the banner that this is historical imported-PCAP analysis, not live monitoring. State the dataset total is 137.
2. **Source and severity distribution — 45 seconds.** Show 127 Suricata, 2 Zeek-log adapter findings, and 8 ProjectDetector findings; severity totals are 1 high, 59 medium, and 77 low.
3. **Find a rule result — 60 seconds.** Search `NET-005`. The queue should return two Zeek-log heuristic records. Explain these are project-generated findings over Zeek logs, not native Zeek notices and not proof of DNS tunneling.
4. **Inspect evidence — 60 seconds.** Open a result and show source, rule, confidence, timestamp, available network fields, and evidence text. Note that the 129 carried-forward historical records lack a top-level `evidence_refs` array; the ProjectDetector records provide explicit row references.
5. **Explain detection limits — 45 seconds.** Point out that signatures, thresholds, indicator matches, and temporal relations are triage evidence. They do not alone prove compromise, C2, execution, exfiltration, or causality.
6. **Malware Intelligence — 60 seconds.** Open the page and show the honest current unavailable state. The live API has no configured analysis store; no genuine sample/static analysis/dynamic run is represented. Describe the documented metadata-only MalwareBazaar lookup and offline static workflow without requesting a real key or sample.
7. **Close with reproducibility and safety — 45 seconds.** Refer to the runbook for offline pipeline setup. Explain that authorized PCAPs, raw Zeek/Suricata logs, and generated datasets are local external inputs/outputs, not included in a clean Git checkout.

## Expected demonstration state

- Dashboard loads and reports connected.
- 137 total alerts; source totals 127 / 2 / 8; severity totals 1 / 59 / 77.
- Searching `NET-005` shows two records; opening a record shows its detail panel.
- Malware Intelligence navigation works and reports unavailable because the current analysis store is not configured. Do not present this state as a loaded real sample or telemetry result.

If any expected count differs, do not substitute an older bundle silently. Check `UNIFIED_ALERTS_PATH`, API health, and `/api/stats` before continuing.
