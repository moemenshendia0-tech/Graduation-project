# Project Architecture

## Network Traffic Analysis & C2/Exfiltration Detection

The offline path runs Zeek and Suricata independently against the same PCAP. Their adapter outputs remain distinct. A separate project rule layer may add evidence-linked findings from Zeek logs. RITA remains a separate analysis path. The merge preserves records and labels their origin; it does not deduplicate similar cross-sensor records or infer causal correlation.

```text
                         PCAP
              ┌──────────┼──────────┐
              ▼          ▼          ▼
       Wireshark/      Zeek      Suricata
        TShark          │           │
                        ▼           ▼
                 Zeek adapter   EVE adapter
                      │             │
                      │             │
               Project findings    │
                    (optional)     │
                      └─────┬───────┘
                            ▼
                    Candidate-alert merge
                              ▼
                       FastAPI → Flutter

              RITA ← Zeek logs (separate analysis)
              Analyst review → IOCs → report
```

## Laboratory Environment

The proposed isolated virtual laboratory is documented in
[`isolated_malware_lab.md`](isolated_malware_lab.md). It is a design only;
dynamic sample analysis and sample execution are not implemented. The lab
uses separate guests for Kali, REMnux, Windows PE, Linux ELF, and a
non-routing Zeek/Suricata sensor on an isolated internal/host-only switch.

```text
                 Isolated Lab Network
                         │
          ┌──────────────┼──────────────┐
          │              │              │
          ▼              ▼              ▼
      Kali Linux       REMnux       Windows PE VM
          │              │              │
          ├──────────────┼──────────────┤
          │              │              │
      Linux ELF VM  Simulated services  Zeek/Suricata sensor
```

## Analysis Flow

1. Obtain a PCAP or generate controlled network traffic.
2. Analyze packets using Wireshark/TShark.
3. Process the traffic with Zeek.
4. Analyze Zeek logs.
5. Process traffic with Suricata.
6. Analyze IDS alerts.
7. Use RITA for beaconing analysis.
8. Compare findings from all tools and correlate only when shared evidence supports the link.
9. Extract IOCs.
10. Map relevant behavior to MITRE ATT&CK.
11. Produce the final investigation report.
