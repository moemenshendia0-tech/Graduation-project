# Final Static Analysis Report

**Assessment date:** 2026-12-01

**Subject:** `samples/synthetic/safe_elf_demo`

**Assessment type:** Read-only static analysis
**Execution status:** The sample was never executed.

## Executive summary

The subject is a locally built, synthetic ELF fixture. Its recorded C source
contains a global integer, an eight-byte array, a small addition function, and
`main`; the recovered symbols and imports are consistent with that source and
an ordinary dynamically linked Linux executable. This assessment did not
identify evidence of malicious behavior, but the small scope and static-only
method do not establish that a file is safe in general. No suitable local YARA
rules were found, so no YARA scan was run.

## Observations

| Area | Observed evidence | Evidence |
|---|---|---|
| Integrity | File size is 15,976 bytes. SHA-256 is `224b5e9fc27fe9f6dc55b9f0ddcda5ed8ce6967077d6d8816795e0a21bcbd279`. The matching source SHA-256 is `0be4fd4475ade2d44978be8d0a72ad73f46d6f7be9fd8c6dfd4f29f3eecbc379`. | Environment inventory and hashes (Kali: `evidence/static_analysis/00_environment_inventory_hashes.txt`); sample hash record (Kali: `hashes/safe_elf_demo.sha256`). |
| ELF identity | ELF64, little-endian, x86-64, `ET_DYN` PIE; entry point `0x1040`; 14 program headers and 30 sections; build ID `14e692c3e13c2315c31d12309b4e5e6f5d28ea3b`. | ELF header (Kali: `evidence/static_analysis/01_readelf_header.txt`); program headers (Kali: `evidence/static_analysis/02_readelf_program_headers.txt`); ELF notes/build ID (Kali: `evidence/static_analysis/08_readelf_notes.txt`). |
| Loading and dependencies | Dynamically linked with interpreter `/lib64/ld-linux-x86-64.so.2`; `libc.so.6` is the recorded needed library. No RPATH or RUNPATH entry was observed. | Environment inventory (Kali: `evidence/static_analysis/00_environment_inventory_hashes.txt`); dynamic section (Kali: `evidence/static_analysis/04_readelf_dynamic.txt`); linked libraries (Kali: `evidence/static_analysis/16_rabin2_libs.txt`). |
| Symbols and strings | The unstripped symbol table includes `safe_demo_counter`, `safe_demo_blob`, `safe_demo_function`, and `main`. Captured strings include these names, ordinary C runtime/linker strings, and the GCC version. No network endpoint or command-and-control indicator was identified in the captured strings. | Symbol tables (Kali: `evidence/static_analysis/05_readelf_symbols.txt`); captured strings (Kali: `evidence/static_analysis/11_strings_ascii.txt`); source and tool details (Kali: `evidence/static_analysis/00_environment_inventory_hashes.txt`). |
| ELF hardening indicators | NX is enabled, PIE is enabled, and RELRO is partial. The captured checksec/rabin2 results report no stack canary. These are build properties, not evidence of maliciousness. | checksec output (Kali: `evidence/static_analysis/17_checksec.txt`); rabin2 information (Kali: `evidence/static_analysis/14_rabin2_info.txt`). |
| YARA | The recorded local search found `/usr/share/windows-resources/mimikatz/kiwi_passwords.yar`, a Mimikatz/Windows-oriented ruleset. It was judged unsuitable for this ELF fixture; no YARA scan was run. | YARA rule search (Kali: `evidence/static_analysis/18_yara_rule_search.txt`); YARA review/status (Kali: `evidence/static_analysis/19_yara_scan.txt`). |
| pyelftools | A structured JSON summary was generated with pyelftools 0.33. It records the ELF header, program headers, sections, dynamic tags, and symbol tables. Its sample hash agrees with the recorded SHA-256. | Environment/tool versions (Kali: `evidence/static_analysis/00_environment_inventory_hashes.txt`); structured summary (Kali: `evidence/static_analysis/20_pyelftools_summary.json`). |

The historical transfer record identifies the primary evidence as Kali-only
under `<Kali-workspace>/evidence/static_analysis/`, with the structured
summary at `evidence/static_analysis/20_pyelftools_summary.json` relative to
that workspace. It also records older outputs under `metadata/` and the
Kali-only file `<Kali-workspace>/reports/safe_elf_demo_static_report.txt`.
That file is not present in this repository; no repository link is provided.
The raw evidence files were not transferred here. The current Kali workspace
contents could not be rechecked during the latest SSH attempt.

## Interpretation

The observed ELF metadata and symbols are consistent with the supplied small C
fixture and an ordinary GCC-built Linux PIE. The captured imports and strings
provide no affirmative indication of networking or command-and-control
behavior. A lack of such indicators in this limited inspection is not proof
that a binary is benign. The absence of a canary and partial RELRO describe
hardening choices and do not by themselves indicate compromise.

## Limitations

- This was static inspection only; the sample was never run or otherwise
  executed.
- No dynamic behavior, filesystem or process effects, or network activity were
  tested. A prior Kali-only report at
  `<Kali-workspace>/reports/safe_elf_demo_static_report.txt`, under “GUEST
  ENVIRONMENT (read-only checks),” records that network access was
  isolated/disconnected during that earlier static pass. That file is not
  included in this repository, and the historical statement is not a claim
  about the current environment.
- No suitable local YARA rules were identified, and therefore there is no YARA
  match/no-match result. Rules were not downloaded.
- No external reputation or threat-intelligence lookup was performed.
- Strings and static metadata can be incomplete or misleading. This assessment
  makes no claim of infection, C2, or host compromise.

## Handling and integrity

The historical transfer record states that the original source, ELF, prior
evidence, and `hashes/workspace_sha256_manifest.txt` were retained in the Kali
workspace, and that the original workspace manifest was verified before the
new deliverables were created. Current access was unavailable, so those
locations and the original-manifest result were not independently rechecked.
The Kali final manifest is recorded as
`hashes/final_deliverables_sha256_manifest.txt`; it does not replace the
original manifest. The repository manifest at
`reports/static_analysis/final_deliverables_sha256_manifest.txt` covers only
the four transferred Markdown documents.
