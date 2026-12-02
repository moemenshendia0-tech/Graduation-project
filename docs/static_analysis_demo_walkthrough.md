# Static Analysis Demo Walkthrough

**Evidence location:** The sample and evidence files used in this walkthrough remain in a separate Kali workspace and are not included in the main repository. If that workspace is available to the presenter, open the referenced files there; the repository contains this walkthrough and the final report only.

**Suggested duration:** 5–7 minutes

**Safety:** Keep the demonstration static. Do not execute the ELF.

## 1. Establish scope and integrity

Show `samples/synthetic/safe_elf_demo.c` and explain that the source is a small
fixture containing a global counter, a byte array, a simple function, and
`main`. Show the subject's SHA-256 from
`evidence/static_analysis/00_environment_inventory_hashes.txt` and explain
that matching hashes identify the reviewed file; they do not prove safety.

## 2. Identify the ELF

Use the captured `file` and `readelf` evidence rather than running the subject.
The `file` output is in
`00_environment_inventory_hashes.txt` (Kali: `evidence/static_analysis/00_environment_inventory_hashes.txt`)
under `FILE` (also available in
`safe_elf_demo.file.txt` (Kali: `metadata/safe_elf_demo.file.txt`)). Point out ELF64,
little-endian x86-64, PIE (`ET_DYN`), the interpreter, 14 program headers, and
30 sections. The program and section details are retained in
`01_readelf_header.txt` (Kali: `evidence/static_analysis/01_readelf_header.txt`),
`02_readelf_program_headers.txt` (Kali: `evidence/static_analysis/02_readelf_program_headers.txt`),
and `03_readelf_sections.txt` (Kali: `evidence/static_analysis/03_readelf_sections.txt`).

## 3. Review imports and symbols

Use `04_readelf_dynamic.txt`, `05_readelf_symbols.txt`, and
`16_rabin2_libs.txt` to show the recorded `libc.so.6` dependency and the
fixture-specific symbols. Explain that these observations are consistent with
the supplied source but do not by themselves prove benignness.

## 4. Discuss strings and hardening

Show `11_strings_ascii.txt` for the printable strings and `17_checksec.txt`
for the captured PIE, NX, partial RELRO, and no-canary results. Describe these
as static observations, not proof of intent or compromise. No C2 or network
indicator was identified in the captured strings; that is a limited negative
observation, not a guarantee.

## 5. Explain YARA and the structured output

Show `19_yara_scan.txt`: the local search found a Mimikatz/Windows-focused
rule file, which was unsuitable for this synthetic ELF, so no scan was run.
Clarify that this is not a YARA clean bill of health. Then show
`20_pyelftools_summary.json` as a structured view of the ELF headers,
segments, sections, dynamic tags, and symbols.

## 6. Close with limitations

Emphasize that the sample was never executed, no dynamic behavior was tested,
and no external reputation lookup was performed. The assessment makes no
claim of infection, C2, or compromise. Finish by pointing to
`reports/static_analysis/final_static_analysis_report.md` in the main repository and its repository-specific manifest at `reports/static_analysis/final_deliverables_sha256_manifest.txt`. The separate Kali workspace manifest remains at `hashes/final_deliverables_sha256_manifest.txt` on Kali.
