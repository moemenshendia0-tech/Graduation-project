# Kali Static Analysis Integration Report

**Date:** 2026-12-02
**Repository:** `network-traffic-project`
**Scope:** Read-only Kali access check, local integration review, and safe
transfer readiness. No commit or push was requested or performed.

> **Chronology and current status:** Sections 1–8 record the first access
> attempt, before the later transfer recorded in Section 9; their “not
> accessed/not transferred” statements describe that earlier point and are
> superseded by Section 9 as a historical transfer record. Section 9 does not
> establish current Kali availability. The latest connection attempt, using
> the specified Windows SSH configuration and endpoint, is recorded in
> Section 10 and was refused. Hashes in Section 9 are historical transfer-time
> source/destination values as previously recorded; Section 10 separately
> records current repository destination hashes. A current Kali source or
> original Kali manifest check was not possible.

## 1. Kali accessibility and SSH diagnosis

**Initial attempt; superseded as to later transfer by Section 9.**

The WSL `~/.ssh/config` does not exist. I obtained the Windows profile with
`cmd.exe /c echo %USERPROFILE%`, converted the config path with `wslpath -u`,
and read only the `Host kali` block's `HostName` and `Port` values. They are
`127.0.0.1` and `2222`; other directives, including identity-related
settings, were not printed.

The first WSL check used the unconfigured alias:

```text
ssh -o BatchMode=yes -o ConnectTimeout=8 kali ...
ssh: Could not resolve hostname kali: Name or service not known
exit status: 255
```

Using the existing Windows SSH config, the requested batch-mode connection
was then attempted:

```text
ssh -F /mnt/c/Users/<WindowsUser>/.ssh/config \
  -o BatchMode=yes -o ConnectTimeout=8 kali ...
ssh: connect to host 127.0.0.1 port 2222: Connection refused
exit status: 255
```

The Windows config was successfully selected, but no SSH connection or
authentication was established; the local loopback port refused the
connection. The separate Kali workspace could not be confirmed or inspected.
Remote operations stopped. No SSH/VM configuration,
VirtualBox setting, shared folder, or clipboard setting was changed.

## 2. Source files discovered

At the initial access attempt, no files could be inspected. Section 9
subsequently records four text deliverables as transferred. The source
manifest was not copied into the repository, and its current contents remain
unverified. The expected Kali files are:

- `reports/final_static_analysis_report.md`
- `docs/static_analysis_runbook.md`
- `reports/evidence_inventory.md`
- `docs/demo_walkthrough.md`
- `hashes/final_deliverables_sha256_manifest.txt`

The main repository already contains synthetic-analysis source and test
evidence:

- `api/malware_static.py` and `scripts/analyze_local_malware_file.py` implement
  bounded local file metadata/string analysis.
- `tests/test_malware_static.py` constructs harmless synthetic PE/ELF byte
  fixtures in temporary test paths.
- `tests/test_kali_static.py` uses a harmless temporary byte fixture and mocks
  the WSL/tool invocation; it does not demonstrate a live Kali connection.
- `docs/evidence_inventory.md` records a dated tool check using harmless
  synthetic fixtures and explicitly limits what that evidence establishes.

These are local project sources, not deliverables found in the separate Kali
workspace. No executable or sample was transferred.

## 3. Transfer and SHA-256 verification

**Initial attempt status; superseded by the later historical transfer record
in Section 9.** No remote SHA-256 values could be obtained during the first
attempt.

Before transfer, the proposed local destinations were checked and all were
absent:

- `reports/static_analysis/final_static_analysis_report.md`
- `reports/static_analysis/evidence_inventory.md`
- `docs/static_analysis_runbook.md`
- `docs/static_analysis_demo_walkthrough.md`
- `reports/static_analysis/final_deliverables_sha256_manifest.txt`

These destinations were absent at that initial inspection. Section 9 records
their later creation and transfer. The current repository manifest is checked
separately from the Kali source manifest.

## 4. Existing integration points

- [`api/kali_static.py`](../api/kali_static.py) requires
  `KALI_STATIC_ANALYSIS_ROOT`, constrains the requested file to that root,
  rejects symlink/non-regular/empty/oversized inputs, checks the case's
  SHA-256 before and after, and invokes a fixed tool allowlist with time and
  output limits. The sample is not executed, extracted, uploaded, or
  downloaded.
- [`api/main.py`](../api/main.py) exposes
  `POST /api/malware/analyses/{analysis_id}/kali-static`, rejects extra
  request fields, persists tool results, and filters path/verdict fields from
  the response.
- [`frontend/lib/services/api_client.dart`](../frontend/lib/services/api_client.dart)
  posts a relative path and refreshes the case. The Malware Intelligence UI
  does not itself connect to a remote host.
- The backend invokes the local `kali-linux` WSL distribution through
  `wsl.exe -d kali-linux`. It does **not** use `ssh kali` or automatically
  connect to the separate Kali workspace. An API endpoint does not prove that
  a separate remote workspace is reachable or integrated.
- Local static parsing is distinct from MalwareBazaar: the parser examines
  file metadata and bounded strings; MalwareBazaar is an optional hash
  metadata lookup and does not receive a sample.

No source or test gap was identified that should be changed without the
unavailable Kali deliverables. The existing documentation was clarified to
distinguish the local WSL invocation from SSH access and to state the manual
prerequisites. No remote integration success is claimed.

## 5. Tests and validation

Attempted:

```text
python3 -m pytest -q tests/test_kali_static.py tests/test_malware_static.py
```

Result: **blocked during collection** because the active system Python lacks
`fastapi` and `pydantic`. No dependencies were installed or upgraded.

The existing tests cover the mocked API request/response path, strict request
validation, hash mismatch rejection, path/symlink/size validation, output and
timeout bounds, synthetic PE/ELF parsing, and non-execution claims. Since the
test runner could not import project dependencies, these checks were not
re-run in this session and are not claimed as newly passing.

Documentation links and `git diff --check` were checked after the report was
written: relative links passed in seven updated documents and
`git diff --check` passed. The untracked report is not included in the output
of `git diff --stat`; its path is recorded in the exact Git changes below.

## 6. Manual steps and blockers

At the initial attempt, the `kali` alias did not resolve in WSL. Later
historical access and transfer are recorded in Section 9. The latest attempt
is currently blocked by connection refusal, as recorded in Section 10. Do not
change VM or SSH configuration as part of this report. If the existing
endpoint becomes available:

1. Re-run a read-only `ssh kali` check and inspect only the five expected text
   deliverables.
2. Record source SHA-256 values and review the manifest contents before
   copying. Stop if it exposes secrets, sensitive paths, or proposes excluded
   files.
3. Copy only those text files into a unique temporary transfer directory.
   Recalculate hashes locally and compare each against the source values.
4. Compare each destination before installation. If an existing destination
   differs, preserve it and stop for review; do not overwrite it.
5. Keep executables, samples, VM images, captures, logs, caches, and temporary
   artifacts out of Git.
6. Configure/verify the local WSL root, selected file hash, `kali-linux`
   distro, and tool availability before claiming an API-backed run. The SSH
   workspace and this local WSL invocation are separate mechanisms.

Example commands for later use, **not executed in this session**:

```bash
# Run from the main repository root only after the existing endpoint accepts
# connections. Substitute the Windows account name in this config path.
set -eu
ssh_config=/mnt/c/Users/WINDOWS_USER/.ssh/config
source_root=/path/to/Kali-workspace
transfer_root="$HOME/kali-static-transfer-$(date +%Y%m%d-%H%M%S)"
mkdir "$transfer_root"

# Record source hashes before transfer.
for rel in \
  reports/final_static_analysis_report.md \
  docs/static_analysis_runbook.md \
  reports/evidence_inventory.md \
  docs/demo_walkthrough.md \
  hashes/final_deliverables_sha256_manifest.txt
do
  ssh -F "$ssh_config" -o BatchMode=yes -o ConnectTimeout=8 \
    kali sha256sum -- "$source_root/$rel"
done

# Copy only the allowlisted text files into the fresh transfer directory.
for rel in \
  reports/final_static_analysis_report.md \
  docs/static_analysis_runbook.md \
  reports/evidence_inventory.md \
  docs/demo_walkthrough.md \
  hashes/final_deliverables_sha256_manifest.txt
do
  mkdir -p "$transfer_root/$(dirname "$rel")"
  scp -F "$ssh_config" -p "kali:$source_root/$rel" "$transfer_root/$rel"
done

# Recheck each source after transfer and compare its hash with the local copy.
for rel in \
  reports/final_static_analysis_report.md \
  docs/static_analysis_runbook.md \
  reports/evidence_inventory.md \
  docs/demo_walkthrough.md \
  hashes/final_deliverables_sha256_manifest.txt
do
  ssh -F "$ssh_config" -o BatchMode=yes -o ConnectTimeout=8 \
    kali sha256sum -- "$source_root/$rel"
  sha256sum "$transfer_root/$rel"
done

# Review the manifest and compare source/destination before any installation.
# This helper installs only when the destination does not exist. A conflict
# causes a failure rather than overwriting the existing file.
copy_if_absent() {
  src=$1
  dest=$2
  if [ -e "$dest" ]; then
    if cmp -s "$src" "$dest"; then
      printf 'Already identical: %s\n' "$dest"
    else
      printf 'Conflict; preserved existing destination: %s\n' "$dest" >&2
      return 1
    fi
  else
    install -D -m 0644 "$src" "$dest"
  fi
}

copy_if_absent "$transfer_root/reports/final_static_analysis_report.md" \
  reports/static_analysis/final_static_analysis_report.md
copy_if_absent "$transfer_root/reports/evidence_inventory.md" \
  reports/static_analysis/evidence_inventory.md
copy_if_absent "$transfer_root/docs/static_analysis_runbook.md" \
  docs/static_analysis_runbook.md
copy_if_absent "$transfer_root/docs/demo_walkthrough.md" \
  docs/static_analysis_demo_walkthrough.md
copy_if_absent "$transfer_root/hashes/final_deliverables_sha256_manifest.txt" \
  reports/static_analysis/final_deliverables_sha256_manifest.txt
```

The manifest review and source/destination hash comparison remain mandatory;
the example does not authorize copying excluded content.

## 7. Exact Git changes

Changed documentation:

- `README.md`
- `docs/architecture.md`
- `docs/project_workflow.md`
- `docs/FINAL_DEMO_GUIDE.md`
- `docs/evidence_inventory.md`
- `docs/malware_analysis_integration.md`
- `reports/KALI_STATIC_INTEGRATION_REPORT.md` (this report)

No API implementation or test source was changed. No files were staged,
committed, or pushed. Four pre-existing local Zeek evidence directories remain
untracked and untouched.

## 8. Safety confirmation

At the initial access-check stage, the Kali workspace was not reached and no
files were read or transferred. Section 9 records a later historical transfer.
Across the documented work, no Kali files were written, deleted, or renamed,
and VirtualBox/shared-device settings were not changed. No password, token,
private key, executable, sample, raw capture, or runtime log was added to Git.

---

## 9. Final SSH access and transfer outcome — 2026-12-02

This section supersedes the earlier no-access/no-transfer state in Sections 2,
3, 6, and 8. It records the later successful access and transfer as reported
at that time, not as evidence of present-day SSH availability.

### SSH access

The initial WSL SSH alias attempt failed because the alias was not configured
in WSL. The first attempt through the Windows SSH configuration also received
Connection refused.

The historical transfer record states that access was subsequently
established through the existing Windows OpenSSH configuration. A read-only
remote check was reported to have confirmed:

- Host: `kali`
- User: Kali account (username omitted from this public report)
- Workspace: the Kali analysis workspace (machine-specific path omitted)

No VM, SSH, VirtualBox, clipboard, or shared-folder settings were changed.

### Files transferred

Four Markdown deliverables were copied from the Kali workspace into the
main repository. The destination files were absent before installation.

| Kali source | Main repository destination |
|---|---|
| `reports/final_static_analysis_report.md` | `reports/static_analysis/final_static_analysis_report.md` |
| `docs/static_analysis_runbook.md` | `docs/static_analysis_runbook.md` |
| `reports/evidence_inventory.md` | `reports/static_analysis/evidence_inventory.md` |
| `docs/demo_walkthrough.md` | `docs/static_analysis_demo_walkthrough.md` |

The following source hashes and matching destination hashes were reported at
transfer time. They are preserved historical values, not newly checked Kali
hashes:

| Deliverable | Historical source SHA-256 | Historical destination SHA-256 (reported) |
|---|---|---|
| Final static analysis report | `626a27c8fe7e56ca2789798c47671c91717c8b2e62cd27a5ea5fbe39660c1ce5` | `626a27c8fe7e56ca2789798c47671c91717c8b2e62cd27a5ea5fbe39660c1ce5` |
| Static analysis runbook | `dcbcae8703d5af523535be1487e89c9ed85fedf4fe8753c63d3d02d10197df68` | `dcbcae8703d5af523535be1487e89c9ed85fedf4fe8753c63d3d02d10197df68` |
| Evidence inventory | `15f913d8aa6daf7f87553e42dc9b729e9164e14b21552c7d9e930a0b12efda35` | `15f913d8aa6daf7f87553e42dc9b729e9164e14b21552c7d9e930a0b12efda35` |
| Demo walkthrough | `282e0ed961662d15ef17caaf765d1b099d5aa7e354a846374ca4077ef287a930` | `282e0ed961662d15ef17caaf765d1b099d5aa7e354a846374ca4077ef287a930` |

A repository-specific manifest was generated at
`reports/static_analysis/final_deliverables_sha256_manifest.txt`.
The historical record says its `sha256sum -c` verification returned `OK` for
all four files. The current repository manifest was independently checked
again in Section 10.

The original Kali manifest was not copied as the repository manifest.
The repository manifest covers only the four transferred Markdown files.

### Excluded content

The ELF fixture, its C source, raw tool outputs, metadata, extracted strings,
original Kali hashes, PCAPs, executables, and runtime logs were not transferred
as part of this Markdown-only integration.

The transfer record states that the Kali workspace retained the original
sample and raw evidence. The evidence inventory and runbook document the
reported Kali-side relative locations and limitations; the current remote
workspace was not available to re-verify those claims.

### Validation and remaining limitations

- All four transferred Markdown files passed repository-manifest verification.
- The earlier `git diff --check` completed without reported whitespace errors.
- The earlier pytest attempt was blocked during collection because the active
  system Python lacked `fastapi` and `pydantic`. No dependencies were installed.
- No live API-backed Kali analysis run is claimed by this transfer.
- The local `kali-linux` WSL invocation and the separate SSH workspace are
  distinct mechanisms and must be configured and verified independently.

### Git status and publication

The four deliverables and this report have not been staged, committed, or pushed.
Other modified and untracked project files remain untouched and require separate
review before publication.

No executable, sample, PCAP, raw runtime log, credential, or private key was
added as part of this Markdown transfer.

## 10. Current repository verification and latest SSH attempt — 2026-12-02

The specified command was retried using the existing Windows SSH config and
the explicit endpoint:

```text
ssh -F "$WINDOWS_SSH_CONFIG" -p 2222 \
  -o BatchMode=yes -o ConnectTimeout=8 "$KALI_USER@127.0.0.1" ...
ssh: connect to host 127.0.0.1 port 2222: Connection refused
exit status: 255
```

No remote command ran. Current Kali source hashes and the Kali
`hashes/final_deliverables_sha256_manifest.txt` could not be verified. The
historical source hashes above must not be presented as a current remote verification. The
historical transfer record is evidence that the deliverables were reported as
copied from Kali and hash-compared at that time; it does not verify the
present-day Kali workspace or its original manifest.

The current local destination hashes, recalculated after the documentation
path normalization, are:

| Repository destination | Current local SHA-256 |
|---|---|
| `reports/static_analysis/final_static_analysis_report.md` | `08bf2f3b17b66ea0773bf444fc64418a7f3660f6f8226a418eb06e4c73af6954` |
| `docs/static_analysis_runbook.md` | `449aa45d23a2328caac32a6f656d5b671dd65a1c8926fed430022d405a7de3a3` |
| `reports/static_analysis/evidence_inventory.md` | `94619089d44a69517f61383296635d13678583dd7c28eef9855d7f2c930ab7d7` |
| `docs/static_analysis_demo_walkthrough.md` | `972bc39b2b70a6e51c0c158957169aa5a39d515015b00f6596bdf0e36946dc5e` |

These are destination hashes only, not current Kali source hashes. The local
repository manifest was checked from the repository root and returned `OK`
for all four listed files. It contains only these four deliverables. The
historical hashes in Section 9 match the preserved local pre-fix snapshot
copies, but this does not independently prove that the snapshots or historical
hashes match the current Kali workspace.

No files were staged, committed, or pushed for this verification. This
connection failure does not invalidate the historical transfer record, but it
prevents a present-day source/manifest verification.
