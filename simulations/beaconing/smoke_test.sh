#!/usr/bin/env bash
set -Eeuo pipefail

for command in sudo tcpdump capinfos tshark python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Required command is unavailable: %s\n' "$command" >&2
        exit 1
    fi
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
umask 077
OUTPUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/network-traffic-smoke.XXXXXX")"
CAPTURE_FILE="$OUTPUT_DIR/smoke.pcap"
TCPDUMP_LOG="$OUTPUT_DIR/tcpdump.log"
CAPTURE_PID=""

stop_capture() {
    local wait_status=0
    if [[ -z "$CAPTURE_PID" ]]; then
        return 0
    fi

    if ! sudo -A kill -INT "$CAPTURE_PID"; then
        printf 'Could not stop tcpdump process %s; inspect it before continuing\n' "$CAPTURE_PID" >&2
        return 1
    fi
    if wait "$CAPTURE_PID"; then
        :
    else
        wait_status=$?
        if (( wait_status != 130 )); then
            printf 'tcpdump exited with status %s\n' "$wait_status" >&2
            return "$wait_status"
        fi
    fi
    CAPTURE_PID=""
}

cleanup() {
    local original_status=$?
    trap - EXIT
    if ! stop_capture; then
        original_status=1
    fi
    exit "$original_status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sudo -A tcpdump -U -i lo -w "$CAPTURE_FILE" \
    'host 203.0.113.5 and port 8000' 2>"$TCPDUMP_LOG" &
CAPTURE_PID=$!
sleep 2
if ! sudo -A kill -0 "$CAPTURE_PID" 2>/dev/null; then
    wait "$CAPTURE_PID" || true
    CAPTURE_PID=""
    printf 'tcpdump did not remain running; see %s\n' "$TCPDUMP_LOG" >&2
    exit 1
fi

python3 "$SCRIPT_DIR/smoke_client.py"
sleep 2
stop_capture

printf 'Capture and tcpdump output are retained locally under: %s\n' "$OUTPUT_DIR"
printf '== tcpdump output ==\n'
cat "$TCPDUMP_LOG"
printf '== capture summary ==\n'
capinfos -c "$CAPTURE_FILE"
printf '== SYN packets ==\n'
tshark -r "$CAPTURE_FILE" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' \
    -T fields -e ip.src -e ip.dst -e tcp.dstport
