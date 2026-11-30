# Project Architecture

## Implemented offline path

```text
Authorized PCAP (read-only)
       ├── Zeek ──> Zeek adapter ─────┐
       ├── Suricata ─> EVE adapter ────┼─> unified alert JSON ─> FastAPI ─> Flutter Web
       └── capture metadata builder    │
                                       └─> ProjectDetector evidence-linked findings

Local file ─> bounded static-analysis CLI ─> schema-validated local JSON store ─> API/UI
MalwareBazaar hash metadata lookup ─────────────────────────────────────────────> API/UI
```

The pipeline reuses the project's Zeek/Suricata adapters and merge code. The PCAP intelligence builder wraps that pipeline to capture provenance, metadata, and normalized observations; it does not create a second alert engine. ProjectDetector findings are distinct from native engine alerts.

## Multi-capture serving path

The verified graduation dataset combines two already-analyzed capture bundles
without re-reading either PCAP: a 129-row baseline bundle (127 Suricata + 2
Zeek) and a 26-row Netmetria bundle (22 Suricata + 4 Zeek). The result is a
155-row dataset (149 Suricata + 6 Zeek; severity HIGH 1, MEDIUM 60, LOW 94; 0
ProjectDetector rows) with capture provenance on every row. `combine_capture_alerts.py`
concatenates rather than deduplicates, so alert IDs remain positional over the
full list and the API can filter by `capture_id` without renumbering.

This combined 155-row dataset is an operator-generated local artifact outside
Git. It is not the historical 137-row integration artifact: that artifact is
baseline-derived (127 Suricata + 2 Zeek + 8 ProjectDetector) and is neither a
third capture nor a data source for the 155-row release. The older 129-row file
is exactly the Suricata + Zeek subset of the 137-row artifact. FormBook, Runner,
and WebInvestigation remain historical investigations and are not loaded.

RITA is not part of this path. A RITA 4.8.2 offline result is preserved separately for the NetSupport baseline (0.968 beacon-SNI score, 58 connections, 0 generic beacons); there is no RITA API route or dashboard data source, and the 129-alert bundle was not processed by RITA. The dashboard's `RITA · OFFLINE ANALYSIS` label is informational only. See [`docs/evidence_inventory.md`](evidence_inventory.md).

## Evidence and trust boundaries

- Captures are read-only inputs. The pipeline runs offline and the builder does not extract payloads or transferred files.
- Each record retains its source and evidence reference when available. Capture provenance and publisher labels are recorded separately from observed facts and analyst assessments.
- Engine alerts are rule/tool observations. A publisher scenario label or provider hash match does not prove compromise, execution, C2, or exfiltration.
- The FastAPI MVP serves operator-configured JSON paths and has no authentication. Bind only to loopback.
- The Flutter app uses compile-time `API_BASE_URL`; it does not receive provider credentials.
- Local static metadata parsing is CLI-based. No API upload/job route, live sandbox, curated YARA rules integration, ssdeep, or signature verification is implemented.
- **Direct identifier match:** A non-empty UID or flow ID may link an alert and telemetry event only when `source_tool` and an explicit source-log path also match. The path is taken from the existing source/evidence-reference fields; if it is missing or differs, no direct link is returned. The schema has no typed capture ID, so reusing an identical relative path across captures can still be ambiguous; use unique source paths. This is a record-level identifier match, not proof of causality or attribution.
- **PID limitation:** PID/`process_id` equality is not used to create a relationship. The current telemetry model has generic event data but no typed host, PID namespace, or process-lifetime fields. A PID match alone cannot identify the same process across hosts or time.
- **Heuristic association:** A syntactically valid DNS answer IP equal to an observed `network_connection` destination IP is returned as `heuristic_indicator_match`; empty, sentinel, and non-IP values are ignored. It does not establish a shared host, query-to-connection link, time relationship, causality, or process attribution.
- **Static candidate association:** Exact normalized equality between an `unverified_static_candidate` and an allowlisted DNS, connection, HTTP, or TLS field is returned separately as `indicator_matches`. Both evidence references are retained. It is a heuristic indicator association; it does not prove the file generated the traffic or establish same-host, temporal, process, causality, or compromise relationships.
- **Evidence and attribution:** Returned references identify the source records that were compared. This supports review of the observed values; it does not by itself confirm a relationship between the events. Confirmed process attribution requires independent host/process evidence, which is not represented in the current correlation schema. Timestamp proximity alone is not used.

The isolated malware lab document is design-only. No malware execution environment is part of the shipped workflow. See the Mermaid diagrams in `docs/diagrams/`.

## Malware lab readiness boundary

The local static-analysis CLI is an offline metadata parser and is not controlled by the API. Any operator-managed VirtualBox guest is separate from the integrated Kali WSL static-inspection route and is not represented as an analysis worker or sandbox. Guest tool inventory and no-egress isolation have not been verified; do not introduce samples into such a guest until both are verified.
