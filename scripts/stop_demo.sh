#!/usr/bin/env bash
# Stop only the NetSentry demo services recorded by scripts/start_demo.sh.
# It never stops an unrecorded listener and never deletes logs or evidence.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUNTIME_DIR=${NETSENTRY_RUNTIME_DIR:-$HOME/soc-dashboard-run}
LATEST="$RUNTIME_DIR/latest"

if [ ! -d "$LATEST" ]; then
  echo "No recorded NetSentry runtime found under $RUNTIME_DIR."
  exit 0
fi

stop_one() {
  local name=$1 pid_file=$2 expected=$3
  if [ ! -f "$pid_file" ]; then
    echo "$name: no PID file recorded; nothing to do."
    return 0
  fi
  local pid
  pid=$(cat "$pid_file")
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "$name: recorded PID $pid is not running."
    return 0
  fi
  if ! tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -Fq -- "$expected"; then
    echo "$name: PID $pid does not match the recorded process; refusing to stop it." >&2
    return 1
  fi
  echo "$name: stopping PID $pid ..."
  kill "$pid"
  for _ in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || { echo "$name: stopped."; return 0; }
    sleep 0.25
  done
  echo "$name: PID $pid did not exit; leaving it running." >&2
  return 1
}

status=0
stop_one "API" "$LATEST/api.pid" "uvicorn api.main:app" || status=1
stop_one "Dashboard" "$LATEST/web.pid" "http.server" || status=1

if [ "$status" -eq 0 ]; then
  echo "Logs remain under $LATEST."
fi

exit "$status"
