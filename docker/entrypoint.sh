#!/usr/bin/env bash
# keXDR container roles.  Every role reads and writes under $KEXDR_DATA (/data):
#   logs/            collector output, YYYY-MM-DD/audit_HH.json
#   hippocampus.db   Ledger, Tombstones, communities filed for review, alerts, verdicts
#   report/          interactive graph report
#   verdicts.jsonl   one line per triaged community
set -Eeuo pipefail
D="${KEXDR_DATA:-/data}"
APP=/opt/kexdr
mkdir -p "$D/logs" "$D/report"
log() { printf '[%s] %s\n' "$1" "$2" >&2; }

# the host's package-owned paths and JIT allowlist, written by kexdr-up.sh
if [ -z "${KEXDR_PACKAGE_PATHS:-}" ] && [ -s "$D/package_paths.txt" ]; then
  export KEXDR_PACKAGE_PATHS="$D/package_paths.txt"
fi
if [ -z "${KEXDR_JIT_ALLOWLIST:-}" ] && [ -s "$D/jit_allowlist.txt" ]; then
  export KEXDR_JIT_ALLOWLIST="$D/jit_allowlist.txt"
fi

role="${1:-help}"; shift || true
case "$role" in
probe)
  # tracefs (tracepoints) and debugfs, if the container does not have them yet
  [ -d /sys/kernel/tracing/events ] || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
  [ -d /sys/kernel/debug/tracing ] || mount -t debugfs nodev /sys/kernel/debug 2>/dev/null || true
  ulimit -l unlimited 2>/dev/null || true
  kr="$(uname -r)"
  if [ -z "${BCC_KERNEL_SOURCE:-}" ] && [ ! -e "/lib/modules/$kr/build" ]; then
    log probe "no kernel headers for $kr: install linux-headers-$kr on the HOST (mounted from /lib/modules and /usr/src)"
    exit 1
  fi
  cg="${KEXDR_CGROUP:-}"
  if [ -z "$cg" ]; then
    for d in /sys/fs/cgroup /sys/fs/cgroup/unified; do
      [ "$(stat -fc %T "$d" 2>/dev/null)" = "cgroup2fs" ] && { cg="$d"; break; }
    done
  fi
  args=(-o "$D/logs" --heartbeat-interval "${KEXDR_HEARTBEAT_INTERVAL_S:-30}")
  if [ -n "$cg" ]; then args+=(--cgroup "$cg"); else
    log probe "no cgroup v2 mount: sockets cannot be bound, running syscall-only"; args+=(--no-kappa); fi
  [ -n "${KEXDR_JIT_ALLOWLIST:-}" ] && args+=(--jit-allowlist "$KEXDR_JIT_ALLOWLIST")
  [ "${KEXDR_NO_DEGRADED_LEG:-0}" = "1" ] && args+=(--no-degraded-leg)
  exec python3 "$APP/ebpf_probe.py" "${args[@]}" "$@"
  ;;
orchestrator)
  args=(--db "$D/hippocampus.db" --ingest "$D/logs/*/*.json" --watch --no-serve
        --report "$D/report/report.html")
  [ -n "${KEXDR_HOST_IP:-}" ] && args+=(--host-ip "$KEXDR_HOST_IP")
  exec python3 "$APP/kexdr_mcp.py" "${args[@]}" "$@"
  ;;
triage)
  : "${KEXDR_LLM_ENDPOINT:?set KEXDR_LLM_ENDPOINT (OpenAI-compatible URL, e.g. http://127.0.0.1:11434/v1)}"
  : "${KEXDR_LLM_MODEL:?set KEXDR_LLM_MODEL}"
  until [ -f "$D/hippocampus.db" ]; do log triage "waiting for the orchestrator's store"; sleep 10; done
  iv="${KEXDR_TRIAGE_INTERVAL_S:-60}"
  # --watch 0 would run one pass and exit, and the container would restart in a loop
  case "$iv" in ''|*[!0-9.]*|0|0.0) log triage "KEXDR_TRIAGE_INTERVAL_S=$iv is not a positive number; using 60"; iv=60 ;; esac
  exec python3 "$APP/kexdr_triage.py" --db "$D/hippocampus.db" --in-place \
       --watch "$iv" \
       --endpoint "$KEXDR_LLM_ENDPOINT" --model "$KEXDR_LLM_MODEL" \
       --tool-mode "${KEXDR_LLM_TOOL_MODE:-native}" --out "$D/verdicts.jsonl" "$@"
  ;;
dashboard)
  exec python3 "$APP/kexdr_dashboard.py" --db "$D/hippocampus.db" --logs "$D/logs" \
       --report "$D/report/report.html" \
       --bind "${KEXDR_DASHBOARD_BIND:-127.0.0.1}" --port "${KEXDR_DASHBOARD_PORT:-8080}" "$@"
  ;;
selftest)
  exec "$APP/run_kexdr.sh" selftest
  ;;
shell)
  exec bash "$@"
  ;;
*)
  echo "roles: probe | orchestrator | triage | dashboard | selftest | shell" >&2
  [ "$role" = "help" ] || exit 2
  ;;
esac
