# Evidence Inventory

## Subject and integrity

**Evidence storage:** The subject, source code, captured tool outputs, metadata, and original hash records listed below remain in the separate Kali workspace. They are not included in the main Git repository. Only the four Markdown deliverables and their repository-specific SHA-256 manifest were transferred.


| Item | Location | Recorded details |
|---|---|---|
| Synthetic ELF fixture | `samples/synthetic/safe_elf_demo` | 15,976 bytes; SHA-256 `224b5e9fc27fe9f6dc55b9f0ddcda5ed8ce6967077d6d8816795e0a21bcbd279`. Never executed. |
| C source | `samples/synthetic/safe_elf_demo.c` | 199 bytes; SHA-256 `0be4fd4475ade2d44978be8d0a72ad73f46d6f7be9fd8c6dfd4f29f3eecbc379`. |

## Captured static-analysis evidence

All files below are retained under `evidence/static_analysis/` in the Kali workspace.

| File | Contents |
|---|---|
| `00_environment_inventory_hashes.txt` | Recorded environment, tools, package state, sample hashes, file identification, source, and initial inventory. |
| `01_readelf_header.txt` | ELF header. |
| `02_readelf_program_headers.txt` | Program headers and segment mapping. |
| `03_readelf_sections.txt` | Section headers. |
| `04_readelf_dynamic.txt` | Dynamic section and tags. |
| `05_readelf_symbols.txt` | Full and dynamic symbol tables. |
| `06_readelf_dynsym.txt` | Dynamic symbol table. |
| `07_readelf_relocations.txt` | Relocation entries. |
| `08_readelf_notes.txt` | ELF notes and build ID. |
| `09_objdump_file.txt` | Object file identification. |
| `10_objdump_private_headers.txt` | Program headers, dynamic section, and version references. |
| `11_strings_ascii.txt` | Printable strings. |
| `12_nm_dynamic.txt` | Dynamic symbols. |
| `13_nm_symbols.txt` | Defined symbols and addresses. |
| `14_rabin2_info.txt` | Binary information and security indicators. |
| `15_rabin2_strings.txt` | Extracted strings with offsets and sections. |
| `16_rabin2_libs.txt` | Linked libraries. |
| `17_checksec.txt` | ELF hardening indicators. |
| `18_yara_rule_search.txt` | Output of the local YARA rule-file search. |
| `19_yara_scan.txt` | Suitability review; records that no scan was run because no suitable local ruleset was found. |
| `20_pyelftools_summary.json` | Structured header, program-header, section, dynamic-tag, and symbol summary generated with pyelftools 0.33. |

## Earlier metadata and reports

- `metadata/safe_elf_demo.*` contains the pre-existing `file`, `readelf`,
  `objdump`, `nm`, `rabin2`, `size`, header, section, note, and program-header
  outputs.
- `extracted_strings/safe_elf_demo.strings.txt` contains the pre-existing
  strings output.
- `reports/safe_elf_demo_static_report.txt` is the pre-existing static report.
- `reports/safe_elf_demo_static_report.txtclear` is a pre-existing 55-byte
  file noted by the earlier report. It was left untouched.
- `hashes/safe_elf_demo.sha256` and
  `hashes/workspace_sha256_manifest.txt` are the original hash records. The
  original workspace manifest was verified before new files were created and
  was not replaced.

## Final deliverables and integrity records

- `reports/static_analysis/final_static_analysis_report.md` in the main repository summarizes observations,
  interpretation, and limitations.
- `docs/static_analysis_runbook.md` in the main repository documents the safe static workflow.
- `docs/static_analysis_demo_walkthrough.md` in the main repository provides a presentation sequence.
- Kali's `hashes/final_deliverables_sha256_manifest.txt` hashes the Kali workspace deliverables and remains in Kali.
- The main repository's `reports/static_analysis/final_deliverables_sha256_manifest.txt` hashes the four transferred Markdown documents. It is a separate manifest and does not replace either Kali manifest.
