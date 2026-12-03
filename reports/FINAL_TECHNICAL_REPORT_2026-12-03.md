# NetSentry Final Technical Report

**Date:** 2026-12-03
**Repository:** `/home/moemen/projects/soc-dashboard-main`
**Delivery state:** Verified local graduation demonstration package
**Git state:** branch `main`; this report is part of the final delivery commit
pushed normally to `origin/main` (see §10)

This report is the technical companion to the short
[professor demonstration guide](../docs/FINAL_DEMO_GUIDE.md). It records what
was implemented, what was actually executed, what remains unverified, and the
exact evidence paths and hashes.

---

## 1. Delivered state

The running local demonstration is:

| Item | Value |
|---|---|
| Dashboard | `http://127.0.0.1:8132/` |
| API | `http://127.0.0.1:8131/` |
| Alerts | **155** |
| Sources | Suricata 149, Zeek 6 |
| Severity | High 1, Medium 60, Low 94 |
| Captures | Baseline 129, Netmetria 26 |
| Flutter release | `flutter-web-20261203T023314Z-rita` |
| Dataset | `multi-capture-alerts-20261129-opencode/alerts.json` |
| Launcher | `scripts/start_demo.sh` |
| Stopper | `scripts/stop_demo.sh` |

The pre-existing legacy services on `127.0.0.1:8001` (API) and
`0.0.0.0:18080` (web) were not started, stopped, or changed during this work.
They were not listening when checked; the verified 155-alert pair on 8131/8132
is independent of them.

The Flutter Web release was **rebuilt** on 2026-12-03 from the current source
after the pipeline label change to `RITA`. The new bundle embeds
`http://127.0.0.1:8131`, contains the `RITA` label and not the old
`RITA · OFFLINE ANALYSIS` text, and its own `SHA256SUMS` verifies **41/41 OK**.
The previous 2026-11-29 release directory was not modified and still verifies
**41/41 OK**.

---

## 2. Dataset provenance

### 2.1 Verified 155-alert output

`/home/moemen/soc-dashboard-releases/multi-capture-alerts-20261129-opencode/alerts.json`

- SHA-256: `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`
- 155 alerts = 129 baseline + 26 Netmetria
- 149 Suricata + 6 Zeek
- 1 high, 60 medium, 94 low

Capture inventory as returned by the API:

| Capture | Alerts | Capture SHA-256 |
|---|---:|---|
| `cap-baseline-a38267943a7bf3b0e` — Baseline HTTP capture | 129 (127 Suricata, 2 Zeek) | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` |
| `cap-netmetria-84e66539101bcf14` — Netmetria focused scenario | 26 (22 Suricata, 4 Zeek) | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` |

### 2.2 Provenance limitation that must be stated

The combined output hash, row count, capture IDs, per-capture counts, and
per-capture SHA-256 values are verified. The **26-row Netmetria source bundle
was not found** in the workspaces searched, so its input-file hash cannot be
independently rechecked. The historical combine manifest recorded only one
input-hash entry because both inputs were named `alerts.json`. This limitation
is unchanged and must not be presented as complete provenance.

The dataset lives outside Git by design. No alert JSON, PCAP, or generated
output was modified or committed.

---

## 3. Dashboard and API verification

A scripted read-only check against the running service passed **37/37**
assertions. Highlights:

- `/health` → 200, `status=ok`
- `/api/stats` → 155 total, source and severity counts as above
- `/api/captures` → 2 captures with the expected counts and hashes; no absolute
  paths leaked
- `/api/alerts` → 155 rows, positional IDs `alert-000001` … `alert-000155`,
  unique across the combined list, capture IDs preserved
- Pagination `page=2&page_size=50` → 50 rows
- Capture-scoped stats: baseline 129, Netmetria 26
- Filters: `severity=high` → 1; `source_tool=Zeek` → 6; Netmetria Zeek → 4
- Alert detail `alert-000001` → 200; wrong-capture detail → 404; unknown
  capture → 404
- Network analysis scope: 155 global, 129 baseline, 26 Netmetria;
  `counting_basis=alert_rows`
- Malware routes: list/detail/sample/events/findings all returned 200
- Release integrity: `sha256sum -c SHA256SUMS` → 41/41 OK
- `main.dart.js` embeds only `http://127.0.0.1:8131`; no `:8000` or `:8001`

### 3.1 Real browser verification

The release was opened in the in-app Chromium browser at
`http://127.0.0.1:8132/`:

- Title `Network Traffic SOC Dashboard`
- `API connected`
- Capture selector: `All captures · 155 alerts`
- `TOTAL ALERTS 155 HIGH 1 MEDIUM 60 LOW 94`
- `SOURCES SURI 149 ZEEK 6 PROJECT 0`
- Alert queue: `155 matching of 155 total alerts`, `1 / 8`
- No console errors
- Network log showed successful calls to `/health`, `/api/captures`,
  `/api/stats`, `/api/alerts`, and `/api/network-analysis` on port 8131
- Malware Intelligence → Analysis records listed the demo case
- The case opened and displayed ELF metadata, string candidates, limitations,
  and the full Kali tool result panel
- The UI's **Run static inspection** action posted to the Kali route, received
  HTTP 200 after about 21 seconds, and refreshed the panel with the completed
  results

---

## 4. Kali / static-analysis work

### 4.1 What is implemented

- `api/kali_static.py`: bounded, read-only inspection through
  `wsl.exe -d kali-linux` with a fixed tool allowlist. It:
  - accepts only a relative path under `KALI_STATIC_ANALYSIS_ROOT`
  - rejects absolute paths, `..`, backslashes, NUL, and symlinks
  - rejects files outside 1 byte – 64 MiB
  - verifies the expected SHA-256 before and after inspection
  - enforces a 12-second per-tool timeout and a 24 KiB output cap
  - runs without a shell, strips credential-like environment variables, and
    never extracts or executes the sample
  - reports limitations and an explicit execution policy
  - supports an **optional** reviewed YARA rule directory via
    `KALI_YARA_RULES_DIR`: only regular, non-symlinked `.yar`/`.yara` files,
    total size ≤ 1 MiB, no empty files. YARA is invoked with those explicit
    files through the same timeout, output cap, and hash checks. No rules are
    bundled; with nothing configured the tool reports `not_run`.
- `POST /api/malware/analyses/{analysis_id}/kali-static`: persists the Kali
  result inside the analysis record and returns the updated case.
- Flutter Malware Intelligence: displays the Kali tool statuses, versions, and
  limitations, and exposes the relative-path inspection action.
- Tests: `tests/test_kali_static.py` and `tests/test_malware_static.py`
  cover the allowlist, path safety, hash mismatch, output limits, timeouts,
  ClamAV-unavailable handling, YARA configured/not-configured/invalid paths,
  endpoint persistence, and rejection of extra path fields.
- `tests/fixtures/yara/integration_test.yar` is an explicitly **test-only**
  rule for the synthetic fixture. It is not enabled by default and must not be
  used as a production detection rule.

### 4.2 Historical recorded evidence (still external)

The previously collected Kali evidence and the synthetic `safe_elf_demo`
remain in a separate Kali workspace, not in this repository:

- `reports/static_analysis/final_static_analysis_report.md`
- `reports/static_analysis/evidence_inventory.md`
- `docs/static_analysis_runbook.md`
- `docs/static_analysis_demo_walkthrough.md`
- `reports/KALI_STATIC_INTEGRATION_REPORT.md`

The repository-side deliverables manifest
`reports/static_analysis/final_deliverables_sha256_manifest.txt` verifies
**4/4 OK**. The raw evidence files and the original sample are not present in
Git or in the searched workspaces, so the historical raw outputs cannot be
rehashed here. The historical sample SHA-256
`224b5e9fc27fe9f6dc55b9f0ddcda5ed8ce6967077d6d8816795e0a21bcbd279`
is a recorded value only; it was not re-observed in this session.

### 4.3 Live re-verification on 2026-12-03

A new, clearly labelled **harmless** ELF was compiled solely to exercise the
integration. It is **not** the historical `safe_elf_demo`, is **not**
malware, and was never executed.

Demo data (outside Git, durable, accessible to both Ubuntu and Kali):

`/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203/`

| File | SHA-256 |
|---|---|
| `samples/netsentry_benign_fixture.c` | `68c86c14b71da3770d1de9b75f201504e503ff9de0c32dd7291de421923e442c` |
| `samples/netsentry_benign_fixture.elf` | `d909f8d1b002942b0d0cf3df762cd7b8ed06bb4d027138060477c9a3032ce913` |
| `analyses.json` (final state) | `651ffb0a13e6ea1f1a65c9a0d205a99589fed99f92cd53bf7e687e47eb0c58f1` |

The local parser created case `demo-benign-elf-20261203`:
ELF64 x86-64, 16,080 bytes, `ELF executable candidate`, label
`synthetic_fixture`. The Kali endpoint then returned HTTP 200 and this tool
state:

| Tool | Status | Recorded version |
|---|---|---|
| `file` | complete | file-5.47 |
| `strings` | complete | GNU strings 2.47 |
| `readelf` | complete | GNU readelf 2.47 |
| `objdump` | complete | GNU objdump 2.47 |
| `exiftool` | complete | 13.55 |
| `yara` | **not_run** | 4.5.8 (no reviewed rule set) |
| `ssdeep` | complete | 2.14.1 |
| `clamscan` | **unavailable** | ClamAV 1.4.6 (no local signature database) |
| `capa` | **unavailable** | not installed |
| `binwalk` | complete | Binwalk 2.4.3 |

The overall result is honestly `partial` because YARA was not run and
ClamAV/capa were unavailable. The sample hash was identical before and after
inspection. No sample execution, extraction, upload, or provider lookup
occurred during the static inspection.

**YARA integration check (2026-12-03):** to prove the optional reviewed-rule
path works without shipping production rules, an isolated API instance was
started on a temporary port with `KALI_YARA_RULES_DIR` pointing at a copy of
`tests/fixtures/yara/integration_test.yar` and a copy of the demo store. The
Kali route returned HTTP 200, YARA reported `complete` with a match for the
test-only rule, the sample hash was unchanged, and the execution policy still
read "prohibited and not performed". The demo store itself was not modified.
With no rule directory configured the tool correctly reports `not_run`; an
invalid configured directory is reported as `unavailable` without aborting the
other tools. There is still **no bundled reviewed production ruleset**, so
YARA remains "not run / no rules" for the default demo.

**Cold-start note:** on the first Kali invocation after the distribution had
been stopped, `file` was reported unavailable while later tools succeeded.
Re-running after a warm-up produced the complete result above.
`scripts/start_demo.sh` performs a non-fatal warm-up for this reason.

**Environment difference:** the current Kali WSL does not expose `pyelftools`,
`rabin2`, `checksec`, or `capa`, even though the historical report recorded
`pyelftools 0.33` and `checksec 2.6.0-2` at collection time. This is recorded
as an environment difference, not treated as if those tools were available
now.

### 4.4 What this does not establish

- No real malware was analysed. The fixture is synthetic and benign.
- No dynamic analysis, execution, sandbox detonation, or behavioural verdict
  was performed.
- No external reputation lookup was performed as part of the Kali static
  inspection; the separate metadata-only MalwareBazaar check is described in
  section 4.5.
- The optional Kali **SSH/VM** path was not used. The endpoint invokes the
  local `kali-linux` WSL distribution; it does not connect to a separate Kali
  workspace over SSH.
- Kali WSL is network-connected and is not an isolated sandbox.
- Tool output is descriptive evidence, not proof of maliciousness, C2, or
  compromise.

### 4.5 MalwareBazaar provider lookup (live metadata-only check)

The MalwareBazaar integration (`api/malwarebazaar.py`) was verified end to end
on 2026-12-03 using metadata-only hash lookups. No sample was downloaded,
uploaded, or executed, and the credential was never printed.

| Input | HTTP | Provider result |
|---|---|---|
| Synthetic fixture hash (not public) | 200 | `hash_not_found` |
| Documented Runner ILove SHA-256 `b789adce…ad35061` | 200 | `ok` / `found` with signature, file name/size/type, tags, imphash/tlsh/ssdeep, and intelligence counts |

Mocked tests cover success, not-found, missing key, rejected key, timeout,
network failure, HTTP 429, and malformed responses. A provider match is external
context only; it is not local malware analysis, execution evidence, or proof of
compromise. The key lives in the ignored, owner-only `config/api.env`; it
appears in neither Flutter nor source control.

### 4.6 ClamAV and capa status

- **ClamAV 1.4.6** is installed, but `/var/lib/clamav` contains only
  `freshclam.dat` — **no signature database**. `clamscan` therefore reports
  unavailable. No `freshclam` download or package change was performed.
- **capa** (and `rabin2`, `checksec`, `gcc`) is **not installed** in the current
  Kali WSL. It is reported unavailable; nothing was installed from an
  unreviewed source.

---

## 5. Reliable startup

### 5.1 One-command launch

From a fresh terminal:

```bash
cd /home/moemen/projects/soc-dashboard-main
./scripts/start_demo.sh
```

The launcher:

1. verifies `.venv`, the dataset hash, the Flutter release, and the demo store;
2. refuses to replace any listener it did not start;
3. warms the Kali WSL distribution (non-fatal);
4. starts Uvicorn on `127.0.0.1:8131` with the 155-alert dataset and the demo
   store;
5. starts a loopback static server for the verified release on
   `127.0.0.1:8132`;
6. waits for `/health`, confirms the API reports 155 alerts, and confirms the
   dashboard responds;
7. records PIDs and logs under `~/soc-dashboard-run/<timestamp>/` and points
   `~/soc-dashboard-run/latest` at that run.

Stop only those recorded services:

```bash
./scripts/stop_demo.sh
```

The stopper checks the recorded PID's command line before sending a signal. It
does not use `pkill`, does not touch ports 8001/18080, and does not delete
logs.

### 5.2 Overrides

All paths are environment-overridable:

| Variable | Purpose |
|---|---|
| `UNIFIED_ALERTS_PATH` | Alert dataset |
| `EXPECTED_DATASET_SHA` | Required dataset hash |
| `NETSENTRY_WEB_ROOT` | Flutter release directory |
| `MALWARE_ANALYSIS_STORE_PATH` | Local Malware Intelligence store |
| `KALI_STATIC_ANALYSIS_ROOT` | Root for relative Kali sample paths |
| `KALI_STATIC_WORKDIR` | Working directory for the WSL invocation |
| `NETSENTRY_DEMO_DATA` | Base directory for the demo store and fixture |
| `NETSENTRY_RUNTIME_DIR` | PID/log directory |
| `NETSENTRY_PYTHON` | Python interpreter |
| `API_PORT` / `WEB_PORT` | Loopback ports |

### 5.3 Manual fallback

```bash
cd /home/moemen/projects/soc-dashboard-main
UNIFIED_ALERTS_PATH=/home/moemen/soc-dashboard-releases/multi-capture-alerts-20261129-opencode/alerts.json \
MALWARE_ANALYSIS_STORE_PATH=/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203/analyses.json \
KALI_STATIC_ANALYSIS_ROOT=/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203/samples \
KALI_STATIC_WORKDIR=/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203 \
.venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 8131
```

In a second terminal:

```bash
python3 -m http.server 8132 --bind 127.0.0.1 \
  --directory /home/moemen/soc-dashboard-releases/flutter-web-20261203T023314Z-rita
```

---

## 6. Tests and checks actually run

| Check | Result |
|---|---|
| Targeted Kali/static pytest (`test_kali_static.py`, `test_malware_static.py`) | **25 passed**, 1 warning |
| Full Python suite | **210 passed**, 1 warning, 7 subtests passed |
| `bash -n scripts/start_demo.sh scripts/stop_demo.sh` | OK |
| Live API/data/Kali scripted checks | **37/37 passed** |
| Browser UI + Malware Intelligence + Kali action | Verified; no console errors |
| New release `sha256sum -c SHA256SUMS` | **41/41 OK** |
| Previous release `sha256sum -c SHA256SUMS` | **41/41 OK** (untouched) |
| Static-analysis deliverables manifest | **4/4 OK** |
| Flutter `analyze` | **No issues found** |
| Flutter `test` | **59 passed** |
| Flutter `dart format --set-exit-if-changed` | **25 files, 0 changed** |
| Browser UI on the new release | `RITA` label, offline tooltip, 155/129/26 switching, Network analysis, Malware Intelligence; no console errors |
| Documentation relative links | **32/32 resolved** |
| `git diff --check` | Clean |

The Python warning is the pre-existing Starlette/httpx deprecation warning.

---

## 7. Status categories

### Implemented and exercised

- 155-alert multi-capture API and dashboard
- Capture selector, capture-scoped stats, alerts, details, network analysis
- Filters, pagination, search, sorting, CSV provenance columns
- Local Malware Intelligence parser and store
- Kali WSL static-inspection endpoint, allowlist, hash checks, limits
- Optional reviewed YARA rule-directory scanning (verified with a test-only rule)
- Malware Intelligence display of Kali results
- Fresh-terminal launcher and stopper
- MalwareBazaar metadata-only hash lookup, live-verified (no sample transfer)

### Implemented, not fully validated

- Kali static endpoint across different WSL distributions, tool sets, and
  filesystems. It was exercised with the local `kali-linux` distribution and
  a `/mnt/c`-accessible root.
- Historical static-analysis evidence. The repository-side manifest verifies,
  but the original sample and raw Kali evidence are external and were not
  rehashed here.
- YARA across a real, reviewed production ruleset. The integration path is
  verified, but no reviewed production rules are bundled or configured.
- ClamAV scanning (no signature database) and capa analysis (not installed).

### Documentation-only / not available

- SSH connectivity to a separate Kali VM/workspace
- Dynamic malware execution, sandboxing, or automated verdicts
- Live packet capture or browser-based PCAP upload
- Cross-sensor deduplication or causal correlation
- RITA API/UI integration (RITA was run offline previously; it is not served)
- Authentication for the API

---

## 8. Honest limitations

- The 26-row Netmetria input hash remains unverifiable; its source bundle was
  not found.
- The 155-alert dataset is outside Git; only hashes and counts are recorded.
- The current Kali WSL tool set differs from the historical recorded set.
- ClamAV has no local signature database and capa is not installed, so both are
  reported unavailable; neither was installed or refreshed during hardening.
- No reviewed production YARA ruleset is bundled. The optional rule-directory
  path was verified only with an explicitly test-only rule.
- The Kali route requires a Windows-accessible sample root and a warm WSL
  distribution when the API runs inside WSL; the launcher handles the warm-up.
- A Kali inspection takes roughly 20 seconds because the allowlist is invoked
  sequentially.
- No real malware, execution, C2, compromise, or exfiltration is claimed.
- The API has no authentication and must stay on loopback.

---

## 9. Files added or changed in this delivery

Added:

- `scripts/start_demo.sh`
- `scripts/stop_demo.sh`
- `tests/fixtures/yara/integration_test.yar` (test-only rule)
- `reports/FINAL_TECHNICAL_REPORT_2026-12-03.md` (this file)

Updated during hardening:

- `api/kali_static.py` — optional reviewed YARA rule-directory support
- `tests/test_kali_static.py` — YARA configured/not-configured/invalid tests
- `scripts/start_demo.sh` — also waits for the dashboard to respond
- `docs/FINAL_DEMO_GUIDE.md` — corrected provider/YARA wording and paths
- `docs/static_analysis_runbook.md` — documented the optional rule directory
- `docs/malware_analysis_integration.md` — YARA/ssdeep status wording
- `docs/architecture.md`, `docs/backend_api.md` — YARA/capa wording
- `README.md` — YARA capability and portable paths

Updated for the final release (2026-12-03):

- `frontend/lib/screens/dashboard_screen.dart` — pipeline label changed to `RITA`; offline caution tooltip preserved
- `frontend/test/dashboard_screen_test.dart` — expectations updated to the `RITA` label
- `scripts/start_demo.sh` — default web root switched to the new verified release
- `docs/architecture.md` — verified Kali WSL integration and RITA offline wording
- `docs/FINAL_DEMO_GUIDE.md` — release reference updated
- `reports/FINAL_TECHNICAL_REPORT_2026-12-03.md` — release and Git-state records updated

External, not in Git:

- `/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203/` — benign
  fixture, source, demo store, README, hash manifest
- `/home/moemen/soc-dashboard-run/` — runtime PIDs and logs
- `/home/moemen/soc-dashboard-releases/flutter-web-20261203T023314Z-rita/` —
  new verified Flutter Web release (`SHA256SUMS` 41/41 OK)
- `/home/moemen/soc-dashboard-releases/flutter-web-20261129T201235Z-multi-capture/`
  — previous release, preserved unchanged (`SHA256SUMS` 41/41 OK)
- `/home/moemen/project-backups/final-delivery-20261202T222234Z/` — backups of
  the previous README and demo guide
- `/home/moemen/project-backups/hardening-20261202T224158Z/` — pre-edit backups
  of every file changed during hardening, with `SHA256SUMS`
- `/home/moemen/project-backups/release-final-20261203T022907Z/` — pre-edit
  backups for the final label/release change, with `SHA256SUMS`

No alert JSON, PCAP, dataset, backup, or evidence file was modified by this
delivery. The previous Flutter release directory was not modified; a new release
was built alongside it.

---

## 10. Git state

- Branch `main`; this report is part of the final delivery commit.
- The final delivery commit was pushed normally (non-force) to the existing
  `origin/main`.
- Local `main` and `origin/main` were verified identical after the push.
- No reset, clean, rebase, force push, amend, or remote change was performed.
- The configured remote remains
  `https://github.com/moemenshendia0-tech/Graduation-project.git`. The GitHub
  repository was renamed to `NetSentry`; the existing URL continues to resolve
  to the same repository through GitHub's redirect and was left unchanged.
- Pre-existing untracked files that were not part of this delivery (older
  reports and two junk files) remain untouched and were not staged.
- Two pre-existing junk files (`-files --others --exclude-standard`,
  `tatus --short --branch`) remain untouched.

The second repository, `soc-migration/network-traffic-project`, was inspected
read-only. It remains at HEAD `77c09a5de6dec38c5f7ba7f2d69f028d25b2d9e9`,
ahead of `origin/main` by 4 commits, with no tracked modifications. It was not
merged, modified, staged, or pushed.
