#!/usr/bin/env bash
# One command: check the host, build the image, start the eBPF probe, the orchestrator,
# real-time AI triage and the live dashboard.
#   sudo ./kexdr-up.sh                  # model from .env (default: local ollama)
#   sudo ./kexdr-up.sh --llm vllm       # local vLLM on an NVIDIA GPU
#   sudo ./kexdr-up.sh --llm external   # your own OpenAI-compatible endpoint (.env)
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [ -t 2 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else R='' G='' Y='' B='' N=''; fi
info() { printf '%s\n' "${B}[keXDR]${N} $*" >&2; }
ok()   { printf '%s\n' "  ${G}OK${N}   $*" >&2; }
warn() { printf '%s\n' "  ${Y}WARN${N} $*" >&2; }
die()  { printf '%s\n' "${R}[keXDR] $*${N}" >&2; exit 1; }

LLM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --llm) LLM="${2:-}"; shift 2 ;;
    --llm=*) LLM="${1#--llm=}"; shift ;;
    -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

command -v docker >/dev/null || die "docker is not installed"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
docker info >/dev/null 2>&1 || die "the docker daemon is not running (or this user may not use it: try sudo)"

[ "$(id -u)" -eq 0 ] || die "run as root (the probe loads eBPF programs): sudo $0"

[ -f .env ] || { cp .env.example .env; info "created .env from .env.example (edit it to change the model)"; }
# .env is read the way docker compose reads it, not sourced: a value such as a webhook
# URL with "&" in it would otherwise run as a shell command
envget() { sed -n "s/^$1=//p" .env | tail -n 1 | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' \
             -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"; }
# set KEY=VALUE in .env: replace the line, or add it if the line was removed
envset() {
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env
  else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
LLM="${LLM:-$(envget KEXDR_LLM_MODE)}"
LLM="${LLM:-ollama}"
case "$LLM" in
  ollama)   envset KEXDR_LLM_ENDPOINT http://127.0.0.1:11434/v1 ;;
  vllm)     envset KEXDR_LLM_ENDPOINT http://127.0.0.1:8000/v1 ;;
  external) [ -n "$(envget KEXDR_LLM_ENDPOINT)" ] || die "set KEXDR_LLM_ENDPOINT in .env" ;;
  *) die "--llm must be ollama, vllm or external" ;;
esac
envset KEXDR_LLM_MODE "$LLM"
KEXDR_DATA_DIR="$(envget KEXDR_DATA_DIR)"
KEXDR_LLM_MODEL="$(envget KEXDR_LLM_MODEL)"
KEXDR_LLM_ENDPOINT="$(envget KEXDR_LLM_ENDPOINT)"
KEXDR_DASHBOARD_BIND="$(envget KEXDR_DASHBOARD_BIND)"
KEXDR_DASHBOARD_PORT="$(envget KEXDR_DASHBOARD_PORT)"

info "host preflight ($(uname -sr))"
kr="$(uname -r)"; v="${kr%%-*}"; ma="${v%%.*}"; mi="${v#*.}"; mi="${mi%%.*}"
if [ "$ma" -lt 5 ] || { [ "$ma" -eq 5 ] && [ "$mi" -lt 8 ]; }; then die "kernel $kr < 5.8 is not supported"; fi
if [ "$ma" -lt 5 ] || { [ "$ma" -eq 5 ] && [ "$mi" -lt 11 ]; }; then warn "kernel < 5.11: sockets cannot be bound (syscall-only)"; fi
if [ "$ma" -gt 6 ] || { [ "$ma" -eq 6 ] && [ "$mi" -gt 8 ]; }; then warn "kernel $kr is newer than the tested range 5.8-6.8"; fi
[ -r /sys/kernel/btf/vmlinux ] && ok "kernel BTF" || warn "no kernel BTF: the probe will run syscall-only"
if [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ] || \
   [ "$(stat -fc %T /sys/fs/cgroup/unified 2>/dev/null)" = cgroup2fs ]; then ok "cgroup v2"
else warn "no cgroup v2: the probe will run syscall-only"; fi
if [ ! -e "/lib/modules/$kr/build" ]; then
  if command -v apt-get >/dev/null; then
    info "installing kernel headers for $kr on the host (BCC compiles against them)"
    apt-get update -q >/dev/null && apt-get install -y -q "linux-headers-$kr" >/dev/null \
      || die "could not install linux-headers-$kr; install the headers of the running kernel"
  elif command -v dnf >/dev/null; then
    dnf install -y -q "kernel-devel-$kr" || die "could not install kernel-devel-$kr"
  else
    die "kernel headers for $kr are missing at /lib/modules/$kr/build"
  fi
fi
ok "kernel headers for $kr"

KEXDR_DATA_DIR="${KEXDR_DATA_DIR:-./data}"
mkdir -p "$KEXDR_DATA_DIR"
case "$(realpath "$KEXDR_DATA_DIR")" in
  /|/root|/home|/etc|/usr|/var|/opt|/bin|/sbin|/lib|/lib64|/boot|/tmp|/srv|/mnt)
    die "KEXDR_DATA_DIR=$KEXDR_DATA_DIR is a system directory; use a directory of its own" ;;
esac
chmod 700 "$KEXDR_DATA_DIR"   # logs hold the host users' command lines

# package-owned paths of the HOST (common keys, Sec. 5); the containers cannot read the
# host's package database themselves
pkg="$KEXDR_DATA_DIR/package_paths.txt"
if command -v dpkg-query >/dev/null; then
  cat /var/lib/dpkg/info/*.list 2>/dev/null | sort -u > "$pkg.tmp" && mv "$pkg.tmp" "$pkg"
elif command -v rpm >/dev/null; then
  rpm -qal 2>/dev/null | sort -u > "$pkg.tmp" && mv "$pkg.tmp" "$pkg"
fi
[ -s "$pkg" ] && ok "package-owned paths: $(wc -l < "$pkg")" || warn "no package database found: package-owned paths are not excluded from recall"

# JIT runtimes of the HOST and of its running containers: their W+X memory raises no
# injection signal (scripts/jit_allowlist.py; your own entries: config/jit_allowlist.txt)
jit="$KEXDR_DATA_DIR/jit_allowlist.txt"
jit_before="$(cat "$jit" 2>/dev/null || true)"
if command -v python3 >/dev/null && python3 scripts/jit_allowlist.py "$jit" 2>"$KEXDR_DATA_DIR/jit_allowlist.log"; then
  ok "JIT allowlist: $(grep -c '^sha256:' "$jit") binaries (details: $KEXDR_DATA_DIR/jit_allowlist.log)"
else
  warn "no JIT allowlist (python3 missing or the scan failed): W+X memory of JIT runtimes raises the memory signal"
fi

profile=()
[ "$LLM" = ollama ] && profile=(--profile ollama)
[ "$LLM" = vllm ] && profile=(--profile vllm)

info "building the image and starting the services"
docker compose "${profile[@]}" up -d --build
# a running probe reads the JIT allowlist at start: give it the new one
if [ -n "$jit_before" ] && [ "$jit_before" != "$(cat "$jit" 2>/dev/null || true)" ]; then
  info "JIT allowlist changed: restarting the probe"
  docker compose restart probe >/dev/null
fi

info "waiting for the probe to load its eBPF programs"
for _ in $(seq 1 90); do
  out="$(docker compose logs --no-color probe 2>/dev/null || true)"
  if grep -q "Monitoring active" <<<"$out"; then break; fi
  if ! docker compose ps --status running --services 2>/dev/null | grep -qx probe; then
    docker compose logs --no-color --tail 25 probe >&2 || true
    docker compose stop probe >/dev/null 2>&1 || true    # no restart loop
    die "the probe could not start (see above); the other services keep running.  Fix the cause, then: sudo $0"
  fi
  sleep 2
done
out="$(docker compose logs --no-color probe 2>/dev/null || true)"
if grep -q "SYSCALL-ONLY" <<<"$out"; then warn "probe running SYSCALL-ONLY (no socket binding); see: docker compose logs probe"
elif grep -q "Monitoring active" <<<"$out"; then ok "probe running with socket binding"
else warn "the probe has not reported ready yet; see: docker compose logs -f probe"; fi

cat >&2 <<EOF

${B}keXDR is running.${N}
  live dashboard   http://${KEXDR_DASHBOARD_BIND:-127.0.0.1}:${KEXDR_DASHBOARD_PORT:-8080}/
  alert stream     docker compose logs -f triage | grep ALERT
  graph report     ${KEXDR_DATA_DIR:-./data}/report/report.html (rewritten every 5 min)
  model            $LLM: ${KEXDR_LLM_MODEL:-?} at ${KEXDR_LLM_ENDPOINT:-?}
  stop             sudo ./kexdr-down.sh
Candidates reach the model once their community closes (30 min without a new edge).
EOF
