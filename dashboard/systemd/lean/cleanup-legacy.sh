#!/bin/bash
# v0.9.135-lean — legacy-installation cleanup.
#
# WHY (audit finding, deployment agent): hosts upgraded from the v0.9.104-era
# install path may STILL have both of these running ALONGSIDE the Go stack:
#
#   1. /etc/cron.d/bpftune-history — a Python renderer re-parsing the full
#      CSV history every 5 minutes (the exact workload the Go collector
#      replaced), and
#   2. a legacy Python HTTP server bound to port 8080 — which ALSO means
#      the Go collector may be failing to bind and crash-looping, or the
#      Python server is double-serving the dashboard with stale data.
#
# Double data-processing = the "it's using lots of CPU AGAIN" symptom on
# upgraded fleet nodes even when the Go collector itself is healthy.
#
# This script detects and disables BOTH (idempotent, safe to re-run, keeps
# a timestamped backup). It does NOT touch the Go collector or its units.

set -u

backup_dir=/var/backups/bpftune-lean-cleanup
mkdir -p "$backup_dir"
stamp=$(date +%Y%m%d-%H%M%S)
changed=0

# --- 1. Legacy cron renderer ----------------------------------------------
CRON=/etc/cron.d/bpftune-history
if [ -f "$CRON" ]; then
    cp -a "$CRON" "$backup_dir/bpftune-history.cron.$stamp"
    rm -f "$CRON"
    echo "DISABLED legacy cron renderer: $CRON (backup: $backup_dir/bpftune-history.cron.$stamp)"
    changed=1
fi

# --- 2. Legacy Python HTTP server on 8080 ---------------------------------
# Identify a non-systemd python process serving 8080 (the Go collector is
# a binary named bpftune-collector-go).
LEGACY_PID=$(ss -ltnp 2>/dev/null | awk '$4 ~ /:8080$/ {print $NF}' \
    | grep -oP 'pid=\K[0-9]+' | head -1)
if [ -n "${LEGACY_PID:-}" ]; then
    CMD=$(tr '\0' ' ' < "/proc/$LEGACY_PID/cmdline" 2>/dev/null || true)
    case "$CMD" in
        *python*)
            kill "$LEGACY_PID"
            echo "STOPPED legacy python dashboard (pid $LEGACY_PID: $CMD)"
            echo "If it was started by a unit/service, also disable that: grep -rl 8080 /etc/systemd/system/"
            changed=1
            ;;
        *bpftune-collector-go*|*)
            echo "Port 8080 is held by: $CMD — not the legacy python server, leaving it alone."
            ;;
    esac
fi

# --- 3. Reclaim the 256MB trace ring if an old collector set it -----------
TRACE_BUF=/sys/kernel/debug/tracing/buffer_size_kb
if [ -r "$TRACE_BUF" ]; then
    KB=$(cat "$TRACE_BUF" 2>/dev/null || echo 0)
    if [ "${KB:-0}" -gt 16384 ]; then
        echo 16384 > "$TRACE_BUF" 2>/dev/null \
            && echo "Trace ring buffer reclaimed: ${KB}KB -> 16384KB (was a 256MB-era setting)" \
            || echo "NOTE: could not shrink trace buffer (need root)"
        changed=1
    fi
fi

[ "$changed" -eq 0 ] && echo "Nothing to clean — no legacy artifacts found."
echo "Done. Restart the collector to pick up the lean drop-ins:"
echo "  systemctl daemon-reload && systemctl restart bpftune-collector-go bpftune-met-trace"
