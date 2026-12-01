# Final Project Audit and Demo Readiness

**Audit date:** 2026-12-02
**Project branch at audit start:** `feature/malware-intelligence`
**Audit scope:** current tracked source and documentation, local integration
boundaries, preserved work, and safe publication.

This report supersedes current-state claims in older README, workflow, demo,
validation, and handover documents. Dated results remain historical evidence;
they are not assumed to describe the current checkout or an available runtime.

## Executive assessment

The repository is a single-author, offline network-analysis project with a
local FastAPI service, Flutter dashboard, and separate Malware Intelligence
workflow. It is suitable for a **loopback-only historical-analysis
demonstration**, provided a local alert bundle and analysis store are supplied.
It is not a production SOC service, live-monitoring platform, or isolated
malware-analysis sandbox.

The source audit corrected two Flutter compile-time integration gaps:

1. The Malware Intelligence screen called a Kali-static API-client method
   that did not exist. The client now POSTs a relative path to the configured
   static-inspection route, then refreshes the case; focused tests cover the
   request shape and blank-path rejection.
2. CSV export referenced capture-provenance properties absent from the alert
   model. Optional capture ID, capture SHA-256, and analysis-run ID fields are
   now parsed and searchable. Existing CSV tests verify their serialization.

The most important presentation boundary is that the backend implements
capture inventory and network-analysis routes, but the current Flutter
dashboard does not call those routes and has no capture selector or
network-analysis panel. Older 155-alert multi-capture reports are retained as
dated QA records, not represented as the current UI.

## Individual-project representation

- The current [README](../README.md) identifies this as completed by one
  author and makes no claim of five team members, assigned roles, or
  institutional approval.
- The inaccurate former `docs/team-workflow.md` was retired and replaced by
  an individual [project workflow](../docs/project_workflow.md).
- No claim is made about how the institution formally classifies or approves
  the project. Follow its official submission requirements.
- Historical Git commits and ignored README backups were preserved; history
  was not rewritten. Four ignored README backup copies were left untouched.

## Implemented integrations and boundaries

| Component | Current source evidence | Boundary / verification |
|---|---|---|
| Offline network pipeline | `scripts/run_offline_unified_pipeline.py` runs Zeek and Suricata independently, adapts their outputs, optionally runs project rules on Zeek logs, and merges source-labeled candidate alerts. | The merge does not deduplicate cross-sensor records or establish causal correlation. This audit ran unit tests, not the pipeline on a PCAP. |
| Backend alert API | `api/main.py` exposes health, alerts/detail, stats, capture inventory, and network-analysis routes over an operator-selected JSON bundle. | Capture-aware backend routes are implemented; their presence does not mean the Flutter UI consumes them. |
| Current dashboard | `frontend/lib/screens/dashboard_screen.dart` calls health, alert list, stats, and detail routes. It filters/sorts/paginates fetched alerts, displays details, and exports CSV. | No current call to `/api/captures` or `/api/network-analysis`; no multi-capture selector. No fresh browser session against a live API was run. |
| CSV provenance | `frontend/lib/services/alerts_csv.dart` serializes optional `capture_id`, `capture_sha256`, and `analysis_run_id`. The `Alert` model now parses these fields. | Provenance can be exported when present in source rows; this does not add capture selection or filtering to the UI. |
| Local static analysis | `scripts/analyze_local_malware_file.py` and `api/malware_static.py` perform bounded, non-executing file metadata/string analysis and save a local case. | No UI file-upload or analysis-job route. No sample was opened, executed, extracted, or transferred during this audit. |
| Malware Intelligence UI/API | The UI reads analysis cases, events, findings, local SHA-256 matches, and optional provider metadata; the Kali-static action now has a tested API-client POST and refresh path. | The UI does not submit telemetry events. Event ingestion needs a separate producer. The Kali root/tools/guest isolation were not verified; Kali WSL is network-connected and is not a sandbox. |
| MalwareBazaar | Optional hash metadata lookup with backend-only credentials; no sample download/upload in this workflow. | No live provider request or credentialed success was performed in this audit. |
| RITA | Separate offline analysis over Zeek logs. | Not invoked by the unified pipeline and not surfaced by the API/dashboard. |
| Malware lab | [`docs/isolated_malware_lab.md`](../docs/isolated_malware_lab.md) describes a proposed lab. | A design document, not a deployed sandbox or verified execution environment. |

The [architecture](../docs/architecture.md), [data-flow
diagram](../docs/diagrams/data-flow.mmd), [backend API
reference](../docs/backend_api.md), and [demo
guide](../docs/FINAL_DEMO_GUIDE.md) now reflect these boundaries.

## Historical demo and QA reconciliation

- Dated reports document separate 129-, 137-, and 155-row alert bundles held
  outside Git. Their counts and hashes are preserved as historical evidence.
- The 2026-11-29 multi-capture handover claims a dashboard capture selector.
  The current tracked Flutter client and dashboard screen do not implement
  those calls or controls. That report now carries a prominent supersession
  notice; its older dataset/release was not available for revalidation.
- Current reports no longer tell an evaluator to expect a capture selector.
  The API may still return capture inventory when a configured bundle
  contains capture metadata.
- A prior local browser run is not a fresh browser verification of this
  checkout. This audit built the Flutter web release and ran widget/API-client
  tests, but did not start an API server or browser.
- No tracked editable slide deck or presentation file was found in the
  reviewed workspace. The Mermaid architecture/data-flow source and evaluator
  documentation were updated instead.

## Preserved work and parallel checkouts

- The named stash
  `autonomous-recovery-preserve-local-work-20261201` remains unchanged.
  Its source modules and tests have corresponding implementations in the
  current tree; the only stash untracked-tree path not present in current
  `HEAD` was generated Flutter metadata (`frontend/.metadata`). No missing
  functional module was identified that required restoring from the stash.
- The external pre-merge backup archive and Git bundle remain outside the
  repository and were not altered.
- A separate older checkout of this repository remains at commit
  `2cca26cd3521b4227684ac755d7a92f125d01057`. It contains three untracked
  audit/Kali/handoff reports and a stray filename. That checkout was not
  edited, copied over, or staged. Its reports include useful dated environment
  observations but also machine-specific paths and claims inconsistent with
  the current tracked UI; the portable integration findings are summarized
  here instead.
- The separate Kali analysis workspace referenced by earlier notes was not
  accessible in this Ubuntu WSL environment. No files were guessed, copied,
  or imported.

If a source-only handoff is later needed, select an unused destination and
create an archive from the **committed** tree with an explicit allowlist such
as:

```bash
git archive --format=tar.gz \
  --output=/path/to/new-approved-source-docs.tar.gz HEAD \
  README.md \
  docs/architecture.md \
  docs/backend_api.md \
  docs/project_workflow.md \
  docs/FINAL_DEMO_GUIDE.md \
  docs/diagrams/architecture.mmd \
  docs/diagrams/data-flow.mmd \
  api/kali_static.py \
  api/main.py \
  api/malware_analysis.py \
  api/malware_static.py \
  scripts/analyze_local_malware_file.py \
  tests/test_malware_analysis_api.py \
  tests/test_malware_static.py
```

Do not add `pcaps/`, `simulations/`, `zeek/`, `suricata/`, `evidence/`,
`analysis/`, runtime logs, samples, credential/configuration files, caches, or
backup directories. No archive was created during this audit.

## Validation performed

| Check | Result |
|---|---|
| Full Python suite | **205 passed, 7 subtests passed**, one non-failing Starlette/httpx deprecation warning. |
| Flutter widget/API-client suite | **42 tests passed** using Flutter 3.50.1 / Dart 3.14.0 from an isolated Windows-local copy of the current frontend. |
| Flutter analyzer | **No issues found.** |
| Dart formatting | **25 files checked, 0 changes.** |
| Flutter Web release | **Succeeded** in the isolated Windows-local copy with `API_BASE_URL=http://127.0.0.1:8000`; generated `index.html` and `main.dart.js` were checked and the configured API URL was present. |
| `git diff --check` | Passed before publication. |
| Live API/browser integration | Not run. Widget and mock-client tests are not browser-level verification. |
| Real PCAP, RITA, MalwareBazaar provider, or Kali analysis | Not run. |

The default WSL Flutter shell launcher fails because its Windows SDK support
script has CRLF line endings. Validation used the installed Windows SDK from a
temporary local-drive source copy; no Flutter SDK files or repository
dependency manifests were changed. The temporary validation copy was removed
after checks.

## Data safety and remaining limitations

- Preserved untracked Zeek evidence remains local and unstaged:
  `simulations/lab_sim/lab_sim_20261103_232117/zeek/`,
  `zeek-test/`, `zeek/baseline/`, and
  `zeek/baseline_zeek810_20261027/`.
- All PCAP/PCAPNG files, raw Zeek/Suricata logs, runtime/client/server logs,
  analysis outputs, samples, local environment files, credentials, caches,
  ignored backups, the stash, and external backup were excluded from staging
  and left untouched.
- The local API has no authentication and must remain loopback-only.
- No live monitoring, UI file upload, sandbox orchestration, confirmed
  malware verdict, or causal cross-sensor correlation is provided.
- Current local data availability and a fresh browser session remain
  presentation prerequisites. Use an authorized local dataset and verify its
  `/health` and `/api/stats` responses before stating counts.

## Publication record

This report is part of the current documentation changes. The implementation
and documentation commit hash and final remote branch verification are
recorded in the final response and Git history. Only reviewed documentation
and source/test files were published; no raw or generated evidence was
included.
