# PCAP inputs — manifest

Raw packet captures are intentionally **not** stored in this repository. `.gitignore`
excludes `*.pcap`, `*.pcapng`, and the contents of this directory; only this manifest
and `.gitkeep` are tracked. Keep captures in an authorized location outside the
checkout.

Hashes below are recorded values copied from existing project evidence
(`evidence/pcap_sha256.txt`, `reports/evidence_inventory.md`). "Not in repo" means the
capture is not present in this checkout. A local capture must not be attributed to a
publisher without cryptographic or publisher evidence.

## Locally analyzed captures

| Filename | SHA-256 | Evidence | Notes |
|---|---|---|---|
| `baseline.pcap` | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` | `evidence/pcap_sha256.txt`, `reports/evidence_inventory.md` | NetSupport-like baseline. Not in repo. Publisher attribution unverified; matches the Nemotodes 2024-11-26 scenario only by timestamp/network details. |
| `2026-08-09-traffic-analysis-exercise.pcap` | `0ea6b597732a9ce6af9a7e3adff4512c9a91b4bce27184c8fdeb746f05cce170` | `reports/evidence_inventory.md`, `reports/formbook_investigation_report.md` | FormBook-related HTTP. Not in repo. Publisher page: malware-traffic-analysis.net (2026-08-09). |
| `2026-10-01-traffic-analysis-exercise.pcap` | `287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b` | `reports/evidence_inventory.md`, `reports/incident_runner_ilove.md` | Executable-download traffic. Not in repo. Publisher page: malware-traffic-analysis.net (2026-10-01). |
| `WebInvestigation.pcap` | `cf31ec09cf2ece5d0a55c750a0fee19af3ab34d4b7125c4781a56025e2721647` | `reports/evidence_inventory.md`, `docs/webinvestigation_sqli_runbook.md` | SQL injection and directory enumeration. Not in repo. Local source: `<operator-capture-library>/WebInvestigation.pcap`. |
| `netmetria-focused-scenario.pcap` | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | `reports/evidence_inventory.md`, `reports/incident_netmetria.md` | SMB lateral-movement pattern. Not in repo. Source not documented. |

## Generated simulation captures (not datasets)

These are benign, locally generated captures used to validate the pipeline. They are
not malware evidence.

| Capture | SHA-256 | Evidence |
|---|---|---|
| `simulations/lab_sim/` (run capture) | `12b9dc61ca65cd902c00758d72ea54cdc437844d8d90393204b4e6e65a554de3` | `reports/evidence_inventory.md`, `reports/incident_lab_simulation.md` |
| `simulations/lab_beacon/lab_beacon_20261102_211623/capture.pcap` | `fe2208fd964c61823aa2aeaf8559c610662f0d954a8315bcd3a593dd13f4d124` | `reports/evidence_inventory.md`, `rita/analysis.md`, `reports/scenario_02_beaconing.md` |

## Publisher sources reviewed for Phase 2 (not acquired)

Source list and sizes come from [`docs/phase2_dataset_sources.md`](../docs/phase2_dataset_sources.md).
No file was downloaded, so no local SHA-256 is recorded for these. Do not download
mixed archives that contain malware binaries.

- First to Last (2026-08-09) — <https://www.malware-traffic-analysis.net/2026/08/09/index.html>; password-protected archive listed at 12,792,967 bytes; PCAP-only access and contents unverified.
- Natureforce (2026-10-01) — <https://malware-traffic-analysis.net/2026/10/01/index.html>; archive listed at 33,137,313 bytes.
- Nemotodes (2024-11-26) — <https://www.malware-traffic-analysis.net/2024/11/26/index.html>; password-protected ZIP listed at 19,664,067 bytes.
- CTU-13 — <https://www.stratosphereips.org/datasets-ctu13>.
- IoT-23 — <https://www.stratosphereips.org/datasets-iot23>.
- CyberDefenders network-forensics challenges — <https://cyberdefenders.org/blueteam-ctf-challenges/?categories=network-forensics&content=free>.

## Acquisition and recording procedure

1. Confirm authorization, license/terms, and permitted use before obtaining a capture.
2. Prefer a PCAP-only artifact; do not download mixed archives that include executables.
3. Store the capture outside the repository in an operator-controlled directory.
4. Record `sha256sum <file>`, size, source URL/publisher, acquisition date, and license here.
5. Never commit the capture; update only this manifest.
6. Keep the source-capture hash separate from any extracted-file hash.
7. If publisher provenance is not cryptographic, record `source_verification: unverified`.