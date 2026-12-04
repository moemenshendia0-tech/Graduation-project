#!/usr/bin/env bash
# NetSentry local demo launcher.
#
# Starts the verified 155-alert API and the verified Flutter Web release on
# loopback. It refuses to replace any listener it did not start, verifies the
# configured dataset hash, and records logs/PIDs under a runtime directory.
#
# All paths can be overridden with environment variables; the defaults below
# are the verified local release used for the graduation demonstration.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

API_HOST=${API_HOST:-127.0.0.1}
API_PORT=${API_PORT:-8131}
WEB_HOST=${WEB_HOST:-127.0.0.1}
WEB_PORT=${WEB_PORT:-8132}

DATASET=${UNIFIED_ALERTS_PATH:-/home/moemen/soc-dashboard-releases/multi-capture-alerts-20261129-opencode/alerts.json}
EXPECTED_DATASET_SHA=${EXPECTED_DATASET_SHA:-00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f}
EXPECTED_ALERTS=${EXPECTED_ALERTS:-155}
WEB_ROOT=${NETSENTRY_WEB_ROOT:-/home/moemen/soc-dashboard-releases/flutter-web-20261204T014424Z-alert-identifiers}

DEMO_DATA=${NETSENTRY_DEMO_DATA:-/mnt/c/Users/start/AppData/Local/soc-dashboard-demo-20261203}
STORE=${MALWARE_ANALYSIS_STORE_PATH:-$DEMO_DATA/analyses.json}
KALI_ROOT=${KALI_STATIC_ANALYSIS_ROOT:-$DEMO_DATA/samples}
KALI_WORKDIR=${KALI_STATIC_WORKDIR:-$DEMO_DATA}

RUNTIME_DIR=${NETSENTRY_RUNTIME_DIR:-$HOME/soc-dashboard-run}
PYTHON=${NETSENTRY_PYTHON:-$REPO_ROOT/.venv/bin/python}
WEB_PYTHON=${NETSENTRY_WEB_PYTHON:-python3}

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

API_PID=""
WEB_PID=""
cleanup_on_error() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    [ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null || true
    [ -n "$API_PID" ] && kill "$API_PID" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup_on_error EXIT

port_in_use() {
  ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1$"
}

listener_pid() {
  ss -ltnp 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" {print $0}' \
    | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -n 1
}

echo "NetSentry demo launcher"
echo "  repository : $REPO_ROOT"
echo "  dataset    : $DATASET"
echo "  web root   : $WEB_ROOT"
echo "  demo store : $STORE"
echo "  Kali root  : $KALI_ROOT"
echo

[ -x "$PYTHON" ] || fail "Python environment not found at $PYTHON. Create .venv and install requirements-api.txt/requirements-dev.txt."
[ -f "$DATASET" ] || fail "Dataset not found: $DATASET"
[ -f "$WEB_ROOT/index.html" ] || fail "Flutter release not found: $WEB_ROOT/index.html"
[ -f "$WEB_ROOT/main.dart.js" ] || fail "Flutter release bundle missing: $WEB_ROOT/main.dart.js"
[ -f "$STORE" ] || fail "Malware demo store not found: $STORE"

ACTUAL_SHA=$(sha256sum "$DATASET" | awk '{print $1}')
[ "$ACTUAL_SHA" = "$EXPECTED_DATASET_SHA" ] || fail "Dataset SHA-256 mismatch: expected $EXPECTED_DATASET_SHA, got $ACTUAL_SHA"

mkdir -p "$RUNTIME_DIR"
LATEST="$RUNTIME_DIR/latest"

already_running() {
  local api_pid web_pid
  api_pid=$(cat "$LATEST/api.pid" 2>/dev/null || true)
  web_pid=$(cat "$LATEST/web.pid" 2>/dev/null || true)
  [ -n "$api_pid" ] && [ -n "$web_pid" ] || return 1
  kill -0 "$api_pid" 2>/dev/null || return 1
  kill -0 "$web_pid" 2>/dev/null || return 1
  curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1 || return 1
  curl -fsS "http://$WEB_HOST:$WEB_PORT/" >/dev/null 2>&1 || return 1
  return 0
}

if port_in_use "$API_PORT" || port_in_use "$WEB_PORT"; then
  if already_running; then
    echo "The recorded demo services are already running:"
    echo "  Dashboard: http://$WEB_HOST:$WEB_PORT/"
    echo "  API      : http://$API_HOST:$API_PORT/"
    echo "  Runtime  : $LATEST"
    exit 0
  fi
  fail "Port $API_PORT or $WEB_PORT is already in use by an unrecorded process (API pid=$(listener_pid "$API_PORT" || true), web pid=$(listener_pid "$WEB_PORT" || true)). Refusing to stop or replace it."
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
RUN_DIR="$RUNTIME_DIR/$STAMP"
mkdir -p "$RUN_DIR"

# Warm the Kali WSL distribution so the first tool invocation is not lost to a
# cold-start error. Failure is non-fatal: the optional Kali action will simply
# report unavailable tools.
if [ -d "$KALI_ROOT" ] && command -v wsl.exe >/dev/null 2>&1; then
  ( cd "$KALI_WORKDIR" && wsl.exe -d kali-linux -- /usr/bin/true >/dev/null 2>&1 ) \
    || echo "Note: Kali WSL warm-up did not succeed; the optional Kali action may report unavailable tools."
fi

echo "Starting API on $API_HOST:$API_PORT ..."
UNIFIED_ALERTS_PATH="$DATASET" \
MALWARE_ANALYSIS_STORE_PATH="$STORE" \
KALI_STATIC_ANALYSIS_ROOT="$KALI_ROOT" \
KALI_STATIC_WORKDIR="$KALI_WORKDIR" \
nohup "$PYTHON" -m uvicorn api.main:app --host "$API_HOST" --port "$API_PORT" \
  >"$RUN_DIR/api.log" 2>&1 &
API_PID=$!
echo "$API_PID" >"$RUN_DIR/api.pid"

API_READY=0
for _ in $(seq 1 60); do
  if curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1; then
    API_READY=1
    break
  fi
  if ! kill -0 "$API_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
if [ "$API_READY" -ne 1 ]; then
  echo "API log:" >&2
  tail -n 30 "$RUN_DIR/api.log" >&2 || true
  fail "API did not become healthy on http://$API_HOST:$API_PORT"
fi

TOTAL=$("$PYTHON" - "$API_HOST" "$API_PORT" <<'PY'
import json, sys, urllib.request
host, port = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(f"http://{host}:{port}/api/stats", timeout=10) as response:
    print(json.load(response)["stats"]["total_alerts"])
PY
)
[ "$TOTAL" = "$EXPECTED_ALERTS" ] || fail "API reports $TOTAL alerts, expected $EXPECTED_ALERTS"

echo "Starting dashboard on $WEB_HOST:$WEB_PORT ..."
nohup "$WEB_PYTHON" -m http.server "$WEB_PORT" --bind "$WEB_HOST" --directory "$WEB_ROOT" \
  >"$RUN_DIR/web.log" 2>&1 &
WEB_PID=$!
echo "$WEB_PID" >"$RUN_DIR/web.pid"

WEB_READY=0
for _ in $(seq 1 40); do
  if curl -fsS "http://$WEB_HOST:$WEB_PORT/" >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  if ! kill -0 "$WEB_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
if [ "$WEB_READY" -ne 1 ]; then
  echo "Web log:" >&2
  tail -n 30 "$RUN_DIR/web.log" >&2 || true
  kill "$API_PID" 2>/dev/null || true
  fail "Dashboard did not become available on http://$WEB_HOST:$WEB_PORT"
fi

ln -sfn "$RUN_DIR" "$LATEST"

echo
echo "NetSentry is running."
echo "  Dashboard : http://$WEB_HOST:$WEB_PORT/"
echo "  API       : http://$API_HOST:$API_PORT/"
echo "  Alerts    : $TOTAL"
echo "  Dataset   : $ACTUAL_SHA"
echo "  Runtime   : $RUN_DIR"
echo "  Stop      : $SCRIPT_DIR/stop_demo.sh"
