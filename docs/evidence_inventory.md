# Evidence Inventory, RITA Record, and Analysis Gaps

This document records the captures, tool coverage, preserved RITA results, and
missing analysis stages used by the SOC dashboard. It is written with relative
paths and environment placeholders so it can be published safely. Captures are
not bundled with the repository.

**Current-source note (2026-12-02):** Dataset hashes and counts below are
preserved historical evidence from dated local runs; they do not establish the
data currently configured in an API process. The tracked Flutter dashboard
does not call the capture-inventory or network-analysis routes, so the
historical 155-row combined bundle is not a current multi-capture UI demo.
See [`FINAL_DEMO_GUIDE.md`](FINAL_DEMO_GUIDE.md) for the current interface
boundary.

## 1. Capture inventory

`<analysis-root>` is the local analysis workspace that contains `pcaps/`,
`zeek/`, `suricata/`, `analysis/`, and `reports/`. The exercise captures are
kept in an operator-controlled local library outside Git (`<capture-library>`).

| Capture | Bytes | SHA-256 | Role |
|---|---:|---|---|
| `baseline.pcap` | 21,281,925 | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | NetSupport-like baseline; source of the 129-alert dashboard bundle |
| `2026-08-09-traffic-analysis-exercise.pcap` | 16,007,378 | `0ea6b597732a9ce6af9a7e3adff4512c9a91b4bce27184c8fdeb746f05cce170` | FormBook-related HTTP exercise |
| `2026-10-01-traffic-analysis-exercise.pcap` | 36,838,132 | `287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b` | Executable-download exercise |
| `WebInvestigation.pcap` | 30,050,855 | `cf31ec09cf2ece5d0a55c750a0fee19af3ab34d4b7125c4781a56025e2721647` | Web attack / enumeration exercise |
| `netmetria-focused-scenario.pcap` | 235,730 | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | SMB reconnaissance scenario |

Simulation captures:

| Capture | Bytes | SHA-256 |
|---|---:|---|
| `simulations/lab_sim/lab_sim_20261103_232117/capture.pcap` | 5,458,546 | `12b9dc61ca65cd902c00758d72ea54cdc437844d8d90393204b4e6e65a554de3` |
| `simulations/lab_beacon/lab_beacon_20261102_211623/capture.pcap` | 299,082 | `fe2208fd964c61823aa2aeaf8559c610662f0d954a8315bcd3a593dd13f4d124` |
| `simulations/beaconing/s02_modeA_v6.pcap` | 64,553 | `2c512dd9c5a95a2c14e67fd47b5b0660b6ae8dc77fc30c1196858e4121df59f7` |
| `simulations/beaconing/s02_modeA_v2.pcap` | 23,655 | `4b0cde2358d38ef5ebaa82b0da7a31304ba5d57e209fbbcd2394df28a3fba197` |

The 129-alert dashboard bundle is the Suricata + Zeek subset of the separate
137-alert integration artifact; they are not independent captures.

| Bundle | Records | SHA-256 |
|---|---:|---|
| 137-record integration artifact | 127 Suricata, 2 Zeek, 8 ProjectDetector | `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab` |
| 129-record demo bundle | 127 Suricata, 2 Zeek | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` |

### Verified two-capture alert bundle (2026-11-29)

The graduation demo uses a new combined dataset, not a new PCAP analysis. It is
built from two already preserved alert bundles with different source PCAP
hashes. The local release file is
`<release-root>/multi-capture-alerts-20261129-opencode/alerts.json`
(SHA-256 `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`,
155 alerts). The combined rows are 149 Suricata + 6 Zeek, with severity HIGH 1,
MEDIUM 60, LOW 94. These are alert records requiring review, not confirmed
attacks.

| Capture ID | Source bundle SHA-256 | Tied PCAP SHA-256 | Rows | Status |
|---|---|---|---:|---|
| `cap-baseline-a38267943a7bf3b0e` | `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187` | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | 129 | Hash-verified historical baseline; the file was found under another filename, not at the old `baseline.pcap` path |
| `cap-netmetria-84e66539101bcf14` | `b31f51c43686d41eb59d6871f5a1cab1a91de5230e88616284df1654f84ff815` | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | 26 | Hash-verified distinct capture; its alert bundle was produced by the preserved phase2 netmetria integration |

The 137-alert integration artifact remains baseline-derived and is not one of
these two captures. FormBook, Runner, and WebInvestigation PCAPs were found and
hash-verified in the operator capture library but have no verified current
unified alert bundle in this release; they are not presented as loaded captures.
Read-only simulation captures remain historical/QA material and were not
reanalyzed.

## 2. Tool coverage matrix

| Capture | TShark | Zeek | Suricata | RITA | Primary reports |
|---|---|---|---|---|---|
| `baseline.pcap` | Yes | Yes (`zeek/baseline`, `zeek/baseline_zeek810_20261027`) | Yes (`suricata/baseline/`) | Yes (datasets below) | `reports/evidence_inventory.md`, `rita/analysis.md` |
| 2026-08-09 exercise | Yes | Yes (`analysis/batch/2026-08-09-traffic-analysis-exercise/zeek`) | Yes (41 `fast.log` alerts) | No | `reports/formbook_investigation_report.md` |
| 2026-10-01 exercise | Yes | Yes (`analysis/batch/2026-10-01-traffic-analysis-exercise/zeek`) | Yes (9 alerts) | No | `reports/incident_runner_ilove.md` |
| WebInvestigation | Yes | Yes (`analysis/batch/WebInvestigation/zeek`) | Yes; 0 default-config alerts, 210 with adjusted HOME_NET recorded | No | `reports/incident_webinvestigation.md` |
| netmetria | Yes | Yes (`analysis/batch/netmetria-focused-scenario/zeek`) | Yes (22 alerts) | No | `reports/incident_netmetria.md` |
| lab_sim | Yes | Yes | Yes | No | Run-directory manifest |
| lab_beacon (partial) | — | Yes (87 connections, 87 `GET /`) | Not run in this artifact | Import attempted; database unreachable | `reports/scenario_02_beaconing.md` |
| s02 beaconing runs | — | Yes | — | Yes; outputs not all preserved | `reports/scenario_02_beaconing.md` |

## 3. RITA record (v4.8.2)

RITA 4.8.2 was executed offline on the NetSupport baseline. It is not wired
into the dashboard API or UI, and the 129-alert bundle was not processed by
RITA.

### Preserved datasets

| Dataset | Import time (UTC) | Import source | Result evidence |
|---|---|---|---|
| `rita_netsupport` | 2026-10-09 22:21 | guest-side `zeek-logs` | MongoDB dump: `beacon` 0 objects; `beaconSNI` 1 object |
| `zeek-test` | 2026-10-09 13:32 | same guest-side logs | Second MongoDB dump with the same stored hashes and beaconSNI row |
| `soc_wsl_test` | 2026-10-11 10:47 | local `zeek-logs` | Command history only; no preserved dataset dump |
| `soc_baseline_zeek810_20261027` | 2026-10-27 10:14 | `zeek/baseline_zeek810_20261027` | Command history only; row documented, not dump-verified |
| `s02_modeA*`, `s02_modeB_v1`, `lab_smoke_classify_v2` | 2026-10-27 to 2026-10-29 | synthetic captures | Import logs; no dataset dumps |

### Verified beacon-SNI result

Decoded from the preserved `rita_netsupport` dump:

- Source `10.11.26.183` → destination/SNI field `194.180.191.64`
- 58 connections; 921,162 total bytes; 15,882 average bytes
- Overall score **0.968**; temporal 1.000; data-size 0.915; histogram 0.957;
  duration 1.000
- Most frequent interval **60 seconds** (44 occurrences)
- Generic `beacon` collection: **0 objects** (no `show-beacons` result)
- `uconn` cross-check: 2 connections, 22,350 bytes, 3,091.0053 seconds,
  tuple `443:tcp:http`

The destination carried HTTP over TCP/443 in the source traffic. The field is
named `fqdn`, but the value is an IP literal; this is not proof of a valid TLS
SNI hostname.

### Provenance limitation

The two early dumps store identical MD5 values for their four imported Zeek
files. Those values differ from the current local `zeek-logs` copy even though
the byte lengths match. The guest-side import source and the local copy are
therefore not byte-for-byte verified. The matching result across two dumps is
not independent evidence from two separate captures.

### Synthetic results

- `s02_modeA_v2` (loopback): RITA import succeeded but reported no internal
  host; `show-beacons` and `show-beacons-sni` returned no rows. The limitation
  was the test design, not a detection failure.
- `s02_modeA_v6` (non-loopback, 35 connections at 10 s): the scenario report
  states a 1.0 `show-beacons` score, but the raw output row was not preserved
  in the available artifacts. Treat the score as a documented claim, not
  independently artifact-verified.
- `lab_beacon_20261102_211623`: Zeek recorded 87 connections and 87 `GET /`
  responses with a 60.000 s mean interval. RITA import failed because no
  database was reachable; no score is claimed.

## 4. Missing-analysis matrix

| Missing item | Scope | Impact |
|---|---|---|
| RITA analysis | Four external exercise PCAPs | RITA results apply only to the baseline; do not claim project-wide beacon coverage |
| Persisted RITA outputs | `soc_wsl_test`, `soc_baseline_zeek810_20261027`, most `s02_*` datasets | Only command history remains; live MongoDB is not available |
| Raw `show-beacons` row | `s02_modeA_v6` | The 1.0 score is prose-only |
| RITA score | Partial lab beacon | Dataset is below configured multi-hour thresholds and was never imported successfully |
| Endpoint correlation | All captures | Network findings are not tied to process execution or host telemetry |

## 5. Reproducible commands

```bash
# Inventory datasets (requires a reachable MongoDB)
<rita-bin> --config <rita-config> list

# Re-run views against a preserved dataset
<rita-bin> --config <rita-config> show-beacons <dataset>
<rita-bin> --config <rita-config> show-beacons-sni <dataset>

# Import a Zeek log directory into a new dataset
<rita-bin> --config <rita-config> import <zeek-log-directory> <new-dataset>
```

Do not re-import over an existing dataset. Keep RITA configuration, MongoDB
data, and dumps outside Git.

## 6. Interpretation limits

- A beacon score, periodic interval, provider match, or signature alert is an
  observation for investigation, not proof of compromise, C2, execution, or
  exfiltration.
- Tool counts differ: TShark and Zeek may report different HTTP request totals;
  quote the tool with each number.
- The dashboard displays imported alert rows only. It does not display live
  traffic, RITA scores, or endpoint telemetry unless a saved case supplies it.
## 7. Static-analysis tooling check (2026-11-29)

This is a tool-availability and behavior check on harmless synthetic fixtures, not
malware analysis. Two byte-sized fixtures were generated outside the repository from
the models in `tests/test_malware_static.py` (a minimal PE32 `MZ`/`PE` header plus the
literal `HELLO_SAFE_FIXTURE`, and a minimal ELF64 header). No sample was downloaded,
executed, or extracted from a capture.

Available in the Ubuntu WSL environment at the time of this check: `file`, `strings`,
`readelf`, `objdump`, `yara` 4.5.5, `clamscan`, and `binwalk`. Unavailable:
`exiftool`, `capa`, and `ssdeep`. Earlier Kali WSL inventory found none of these in
that separate distribution; the two environments must not be conflated.

Observed results:

- `file`: PE fixture reported as PE32 Intel i386; ELF fixture as ELF 64-bit LSB
  executable, x86-64.
- `strings -n 4`: returned `HELLO_SAFE_FIXTURE` from the PE fixture.
- `readelf -h`: parsed the ELF64 header (class ELF64, machine x86-64, type EXEC).
- `objdump -f`: parsed the PE fixture as `pei-i386`.
- `yara` with a one-rule ad-hoc file (`$a = "HELLO_SAFE_FIXTURE"`): matched both
  fixtures. This is not a project YARA ruleset and implies no malware detection.
- `clamscan`: both fixtures returned `OK`; the local virus database warned that it
  was older than seven days, so this is not a current-signature result.
- `binwalk`: identified the PE fixture at offset 0 as a Microsoft portable executable.
- The project's own offline analyzer recorded SHA-256
  `8378ce23de1b37cd7864fd91ff2f767c500aa89365bb808e76bee104eb12c694`, 394 bytes,
  type "PE executable candidate", PE32 with zero sections and no imports, the
  `HELLO_SAFE_FIXTURE` string, and status `complete`.

Limits: no real sample is available from the reviewed PCAPs because the pipeline does
not extract payloads. These results demonstrate tool invocation and parsing only; they
do not classify, attribute, or prove anything malicious.
