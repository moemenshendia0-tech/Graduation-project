# Project Architecture

## Implemented offline network path

The offline pipeline runs Zeek and Suricata independently on one authorized
PCAP. Zeek logs feed the Zeek adapter and optional project rules; Suricata EVE
records feed its adapter. The merge retains source provenance and writes
candidate-alert JSON/CSV plus a run manifest.

```mermaid
flowchart LR
  capture["Authorized local PCAP"]
  capture --> zeek["Zeek"]
  capture --> suricata["Suricata"]
  zeek --> zeekLogs["Zeek logs"]
  zeekLogs --> zeekAdapter["Zeek alert adapter"]
  zeekLogs --> projectRules["Optional project rules"]
  suricata --> eve["Suricata EVE"]
  eve --> suricataAdapter["Suricata adapter"]
  zeekAdapter --> merge["Provenance-preserving merge"]
  projectRules --> merge
  suricataAdapter --> merge
  merge --> bundle["Local unified alerts JSON/CSV"]
  bundle --> api["FastAPI"]
  api --> dashboard["Flutter dashboard"]
  zeekLogs -. "separate workflow" .-> rita["RITA offline analysis"]
```

The merge does not deduplicate similar cross-sensor alerts or infer causality.
RITA is separate and is not invoked by the unified pipeline or served by the
dashboard. Raw captures, engine logs, and generated results remain local.

## Dashboard and backend boundary

The dashboard calls `/health`, `/api/captures`, `/api/alerts`,
`/api/alerts/{alert_id}`, `/api/stats`, and `/api/network-analysis`. When
capture metadata is present, selection scopes alert pages, statistics, detail
lookups, and network-analysis summaries. Legacy datasets without capture
metadata remain supported and do not show a capture selector. Search,
source/severity/rule filtering, sorting, pagination, and CSV export are
performed in the client.

## Malware Intelligence boundary

The local static-analysis CLI reads a selected file without executing or
extracting it and writes a schema-validated record to a local JSON store.
Separately supplied telemetry can be normalized and ingested through the API.
The Flutter view reads local analysis cases, events, findings, and sample-hash
matches; it can also request a bounded Kali WSL static inspection. The UI does
not upload samples or submit telemetry events.

MalwareBazaar is an optional hash-metadata provider. It does not receive or
return sample files. A backend-only key is required for provider access.

The Kali WSL endpoint uses an operator-configured root and a fixed tool
allowlist through the local `wsl.exe -d kali-linux` invocation; it does not use
SSH or automatically connect a separate Kali workspace. Kali WSL has network
access and is not isolated. Its guest workspace and installed tools were not
verified in this environment. An API route is not evidence of remote Kali
connectivity, a malware sandbox, or a completed static-analysis run.

## Proposed lab versus deployed system

The proposed isolated virtual laboratory is documented in
[`isolated_malware_lab.md`](isolated_malware_lab.md). It is a design only.
Dynamic sample execution, sandbox orchestration, live monitoring, and a
web-based PCAP-upload workflow are not implemented.

See the [architecture diagram](diagrams/architecture.mmd) and
[data-flow diagram](diagrams/data-flow.mmd) for the corresponding boundaries.
