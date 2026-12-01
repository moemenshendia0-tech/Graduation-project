# Phase 2 Integration Test Evaluation

**Scope:** This is a historical, read-only comparison recorded in November 2026. The original bundle directories are external to this repository and were not available for independent revalidation during publication. Neither pipeline was rerun for this update. Values below are preserved from the earlier evaluation, not asserted as newly verified. Tool alerts are observations for review; they are not proof of compromise, command and control (C2), or exfiltration.

## Capture and pipeline comparison

| Measure | Baseline integration | Local NetMetria-named scenario |
|---|---:|---:|
| Saved output (historical local bundle; not included) | `baseline-integration-20261121T231620Z` | `netmetria-local-integration-20261122T141111Z` |
| Input SHA-256 | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` |
| Provenance | Unknown | Unknown; not identified as the public NetMetria candidate |
| Packets / capture duration | 26,922 / 3,259.651349 seconds (54m 19.651349s) | 1,592 / 718.951618 seconds (11m 58.951618s) |
| Capture time range (UTC) | 2024-11-26 04:49:38.458138–05:43:58.109487 | 2026-09-02 14:06:00.103816–14:17:59.055434 |
| Zeek / Suricata | 8.0.10 / 8.0.3 | 8.0.10 / 8.0.3 |
| Pipeline status | Complete | Complete |
| Adapter alerts: Zeek + Suricata = unified | 2 + 127 = 129 | 4 + 22 = 26 |
| Normalized observations | 865: 738 `observed_fact`, 127 `tool_alert` | 577: 551 `observed_fact`, 26 `tool_alert` |
| Normalized observation sources | 738 Zeek, 127 Suricata EVE | 555 Zeek (551 facts + 4 alerts), 22 Suricata |
| Evidence-reference coverage | 0/865; no observations contain `evidence_ref` | 577/577; 0 duplicate references |
| Validation against current JSON Schema | Failed: 865 validation errors, one missing required `evidence_ref` per observation | Passed: 0 validation errors |
| MalwareBazaar enrichment | 0 | 0 |

The adapter union in each saved pipeline output matches its `unified/alerts.json`. For the local scenario bundle, normalized tool-alert records also match the adapter union exactly once. The baseline normalized record does not: it contains only the 127 Suricata alerts and omits the two Zeek adapter alerts.

## Baseline pre-fix state and later regression check

The saved baseline `pcap_intelligence.json` is the **pre-fix artifact**. It has 865 observations, no row-level evidence references, and only the 127 Suricata alert observations. Its own saved pipeline outputs contain 2 Zeek adapter alerts, 127 Suricata adapter alerts, and 129 unified alerts.

After the focused implementation fix, a separate **in-memory regression check** against those saved outputs verified that all 129 source-tagged adapter alerts (2 Zeek + 127 Suricata) were represented exactly once and matched the unified alert list. This check did not write or regenerate the baseline record. The baseline saved JSON therefore remains pre-fix and fails validation under the current schema; do not treat the in-memory result as validation of that saved file.

## Parser and runtime notes

Both Suricata adapter manifests report 0 malformed EVE lines, 0 invalid-shape records, and 0 invalid optional fields. Selected Zeek connection, DNS, HTTP, SSL, and file logs had no malformed-width rows in the recorded checks. `notice.log` was absent in both outputs, so no Zeek notice observations were generated. Other Zeek logs present in the bundles are not part of the builder's selected normalized observation set.

Both Suricata runtime logs contain three warning lines: failure to create `/var/lib/suricata/cache/sgh` for Hyperscan caching, the Suricata command socket already being in use, and the follow-on inability to create that socket. These did not prevent either recorded pipeline from completing. Each log also reports 53,249 rules loaded, with zero failed or skipped. No Suricata `filestore` directory was produced.

## Interpretation and limits

The baseline and local-scenario tool alerts remain leads requiring analyst review. In the local-scenario output, Suricata reported repeated low-severity `ET INFO Microsoft Connection Test` matches; Zeek emitted repeated-DNS and periodic-connection candidates. These labels alone do not establish malicious activity, compromise, or C2. The local capture's provenance remains unknown, and its hash differs from the previously identified public NetMetria candidate hash; no publisher attribution is made.

This evaluation inspected existing manifests, normalized records, adapters, and logs only. It did not rerun either pipeline, alter either output bundle, or modify either input PCAP.
