# NetSentry Demo Checklist (5–7 minutes)

## Before the presentation

- Select the reviewed local baseline dataset (129 alerts) or multi-capture
  output (155 alerts). Set `UNIFIED_ALERTS_PATH` to its actual local path;
  neither generated file is included in Git.
- Confirm the API points to the selected file and is bound to loopback
  (`127.0.0.1`). The API has no authentication.
- Confirm `/health` is `ok` and read the actual totals from `/api/stats`.
- If using the 155-alert output, explain that the output hash/count were
  verified but the original manifest has incomplete source-hash provenance.
- Open the Flutter dashboard build configured for the API port you started.
  Do not assume that a historical release or server is still available.
- Do not open or transfer a malware sample. Kali/SSH availability and
  isolation are not verified for this presentation.

## Walkthrough

1. **Dashboard and dataset context — 45 seconds.** Show the connected status and explain that this is historical offline analysis, not live monitoring. State the dataset total returned by the API.
2. **Capture scope — 45 seconds.** If the configured output includes multiple captures, select the baseline (129 rows) and the second capture (26 rows), then return to the combined view (155 rows). The selector is hidden for a legacy single-dataset file.
3. **Source and severity distribution — 45 seconds.** For the baseline, the verified source split is 127 Suricata and 2 Zeek. For the combined output, it is 149 Suricata and 6 Zeek. Do not present the historical 26-row source hash as independently verified.
4. **Inspect and analyze — 60 seconds.** Demonstrate alert search/filters, details, and the network-analysis summary. Explain that aggregate results are leads derived from alert rows, not proof of malicious activity or causality.
5. **Explain detection limits — 45 seconds.** Signatures, thresholds, indicator matches, and periodicity are triage evidence; they do not alone prove compromise, C2, execution, exfiltration, or causality.
6. **Malware Intelligence — 60 seconds.** Show only cases actually present in the configured local store. If none are available, state that plainly. Describe static parsing as non-executing and MalwareBazaar as optional metadata-only lookup.
7. **Close with reproducibility and safety — 45 seconds.** Refer to the runbook for offline pipeline setup. Explain that authorized PCAPs, raw Zeek/Suricata logs, and generated datasets are local inputs/outputs, not included in a clean Git checkout.

## Expected demonstration state

- Dashboard loads and reports connected.
- Baseline: 129 alerts, 127 Suricata and 2 Zeek. Multi-capture output:
  155 alerts, 149 Suricata and 6 Zeek.
- When capture metadata is available, capture-scoped lists, statistics,
  details, and network-analysis summaries should agree with the selected
  capture. Check the actual API response before presenting counts.
- Malware Intelligence availability depends on the configured local store and
  provider settings; do not assume cases or provider matches exist.

If any expected count differs, do not substitute another bundle silently.
Check `UNIFIED_ALERTS_PATH`, API health, and `/api/stats` before continuing.
