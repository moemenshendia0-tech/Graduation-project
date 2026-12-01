# Network Traffic SOC Dashboard

A read-only Flutter Web dashboard for the unified detection API. It shows candidate alerts for investigation; severity and confidence are separate fields, and neither indicates confirmed compromise.

## Run locally

The app expects the FastAPI service at http://127.0.0.1:8000 by default. Override it at build/run time with `API_BASE_URL`. Run Flutter commands from this directory on a local filesystem supported by the installed Flutter SDK. A Windows Flutter SDK may fail to write shader outputs when the project is accessed through a WSL UNC path; use a local Windows checkout/copy or a Linux filesystem instead. Release build output is generated under `build/web/` and should remain untracked.

With Flutter installed and available on `PATH`, install packages, run the development server, or create a release build:

```sh
flutter pub get
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8080 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8000
flutter build web --release \
  --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

For `flutter run`, open http://127.0.0.1:8080 in a browser while the command remains running. For the release build, serve `build/web/` with a static web server. Start FastAPI separately and ensure the configured API URL is reachable from the browser. Replace the `API_BASE_URL` value when the API is hosted elsewhere.

## Tests and checks

Run these from `frontend/` with the installed Flutter SDK:

```sh
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test
flutter build web --release --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

The only runtime package dependency used by the app is `http`; `material_ui` is also declared in `pubspec.yaml` and supplies Material shader assets. Flutter SDK test and lint packages are development dependencies. On 2026-11-21, `dart format --output=none --set-exit-if-changed lib test` reported 10 files and 0 changes, `flutter analyze` reported no issues, all 12 Flutter tests passed, and the release build succeeded in the native Windows QA copy. Browser integration against the live API and 129-alert dataset verified search, combined filters, sorting, pagination, alert details, and backend error/retry recovery. On 2026-11-22, the model and detail screen were extended for alert origin, detection engine, evidence references, related events, and the `ProjectDetector` source filter. After those source changes, formatting reported 10 files and 0 changes, Flutter analysis reported no issues, and all 12 Flutter tests passed. The release build and browser integration were not rerun for this updated source; the earlier build/browser results apply to the prior source state. The earlier UNC `impellerc` failure was resolved by building from a native Windows filesystem.

## API usage

The client reads /health, /api/stats, /api/alerts, and /api/alerts/{alert_id}. Alert evidence remains available as a string; structured evidence references and related events are displayed separately when present. Alert IDs come from the backend response and remain response-only identifiers.

## Malware Intelligence

The Malware Intelligence page accepts an MD5, SHA-1, or SHA-256 and requests metadata from `GET /api/malware/intel/{hash}`. It distinguishes an unknown hash from an API failure and presents only provider-returned allowlisted metadata. It never downloads a sample. For a SHA-256, it also checks the local analysis store and can open an existing case with static results, telemetry, related findings, and evidence references. Static analysis remains an offline CLI workflow; the API and Flutter UI do not accept filesystem paths or start parsing jobs. Keep `MALWAREBAZAAR_AUTH_KEY` on the backend only and configure `MALWARE_ANALYSIS_STORE_PATH` to a protected file outside the repository. A missing key or store produces a specific setup message.

### Current QA addendum (2026-11-25)

The current Flutter source was verified with Flutter 3.50.1 / Dart 3.14.0 in an isolated Windows-native scratch copy. The current run's formatter, analyzer, tests, release build, and browser checks are recorded in `reports/final_submission_guide.md`; this addendum supersedes the earlier 2026-11-21 and 2026-11-22 Flutter counts above. The existing API process was not restarted. Without its configured Malware Analysis store and MalwareBazaar key, the live screen displays unavailable/setup states rather than sample data.
