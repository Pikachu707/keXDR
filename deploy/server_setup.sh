#!/usr/bin/env bash
# Runs ON THE LINUX SERVER (as root).
#
#   bash server_setup.sh prepare
#       Docker, the keXDR package, and an SSH key used only for the tunnel to the GPU
#       pod.  Prints the public key as a line "TUNNEL_PUBKEY=...".
#   bash server_setup.sh up GPU_HOST GPU_PORT GPU_USER MODEL CONTEXT_TOKENS LLM_PORT
#       Tunnel service to the pod's vLLM, .env, then the whole keXDR stack.
#   bash server_setup.sh status
#   bash server_setup.sh update      new keXDR code only (.env, data, tunnel kept)
set -Eeuo pipefail

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'
info() { echo "${B}[server]${N} $*"; }
ok()   { echo "  ${G}OK${N}   $*"; }
warn() { echo "  ${Y}WARN${N} $*"; }
die()  { echo "  ${R}FAIL${N} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
APP=/opt/kexdr
KEY=/root/.ssh/kexdr_tunnel
UNIT=/etc/systemd/system/kexdr-llm-tunnel.service

unpack() {
  info "keXDR package -> $APP"
  [ -f /root/keXDR-artifact.zip ] || die "/root/keXDR-artifact.zip missing"
  mkdir -p "$APP"
  rm -rf /tmp/kexdr_unpack && mkdir /tmp/kexdr_unpack
  unzip -q -o /root/keXDR-artifact.zip -d /tmp/kexdr_unpack
  # keep .env and data from an earlier deployment
  cp -a /tmp/kexdr_unpack/keXDR/. "$APP/"
  rm -rf /tmp/kexdr_unpack
  ok "unpacked"
}

update() {   # new code only: .env, data and the tunnel stay as they are
  [ -f "$APP/.env" ] || die "$APP/.env missing: run the full deployment first"
  unpack
  info "rebuilding the image and restarting the services that changed"
  cd "$APP" && ./kexdr-up.sh --llm external
}

prepare() {
  info "host checks"
  kr="$(uname -r)"; echo "  kernel $kr"
  [ -r /sys/kernel/btf/vmlinux ] && ok "kernel BTF" || warn "no kernel BTF: collector will run syscall-only"
  [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ] && ok "cgroup v2" \
    || warn "no cgroup v2: collector will run syscall-only"
  if grep -qa 'docker\|lxc\|kubepods' /proc/1/cgroup 2>/dev/null || [ -f /.dockerenv ]; then
    die "this looks like a container, not a VM: eBPF needs a full kernel"
  fi
  cap="$(awk '/CapEff/{print $2}' /proc/self/status)"
  # CAP_SYS_ADMIN (21) is required; CAP_PERFMON (38) and CAP_BPF (39) exist on kernels >= 5.8
  (( (0x$cap >> 21) & 1 )) || die "no CAP_SYS_ADMIN (CapEff=$cap): eBPF cannot be loaded here"
  ok "capabilities (CapEff=$cap)"

  info "Docker"
  if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    if command -v apt-get >/dev/null; then
      apt-get update -q >/dev/null
      apt-get install -y -q ca-certificates curl unzip >/dev/null
      curl -fsSL https://get.docker.com | sh >/dev/null
    else
      curl -fsSL https://get.docker.com | sh >/dev/null
    fi
  fi
  systemctl enable --now docker >/dev/null 2>&1 || true
  docker compose version >/dev/null 2>&1 || die "docker compose plugin missing"
  ok "$(docker --version)"
  command -v unzip >/dev/null || { apt-get install -y -q unzip >/dev/null 2>&1 || dnf install -y -q unzip; }

  unpack

  info "tunnel key"
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C "kexdr-tunnel@$(hostname)" -f "$KEY"
  echo "TUNNEL_PUBKEY=$(cat "$KEY.pub")"
}

up() {
  local GH="$1" GP="$2" GU="$3" MODEL="$4" CTX="$5" LP="$6"
  command -v ssh >/dev/null || apt-get install -y -q openssh-client >/dev/null

  info "tunnel service: 127.0.0.1:$LP -> $GH:$GP (vLLM on the pod)"
  ss -ltn "sport = :$LP" 2>/dev/null | grep -q LISTEN && ! systemctl is-active -q kexdr-llm-tunnel \
    && die "port $LP is already in use on this server; set LLM_PORT in deploy.conf"
  cat > "$UNIT" <<EOF
[Unit]
Description=keXDR: SSH tunnel to the vLLM server on the GPU pod
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/ssh -N -i $KEY -p $GP \\
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \\
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/kexdr_known_hosts \\
  -L 127.0.0.1:$LP:127.0.0.1:$LP $GU@$GH
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable -q kexdr-llm-tunnel
  systemctl restart kexdr-llm-tunnel
  sleep 4
  systemctl is-active -q kexdr-llm-tunnel && ok "tunnel up" \
    || { journalctl -u kexdr-llm-tunnel -n 15 --no-pager; die "tunnel failed (see above)"; }
  if curl -sf "http://127.0.0.1:$LP/v1/models" >/dev/null; then ok "model answers through the tunnel"
  else warn "model not answering yet (the pod may still be downloading or loading it); triage retries every round"; fi

  info ".env"
  cd "$APP"
  [ -f .env ] || cp .env.example .env
  setenv() { if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
  setenv KEXDR_LLM_MODE external
  setenv KEXDR_LLM_ENDPOINT "http://127.0.0.1:$LP/v1"
  setenv KEXDR_LLM_MODEL "$MODEL"
  setenv KEXDR_LLM_CONTEXT_TOKENS "$CTX"
  setenv KEXDR_LLM_TOOL_MODE native
  setenv KEXDR_DASHBOARD_BIND 127.0.0.1
  ok "model $MODEL at http://127.0.0.1:$LP/v1"

  info "starting keXDR"
  ./kexdr-up.sh --llm external
}

status() {
  systemctl is-active -q kexdr-llm-tunnel && ok "tunnel active" || warn "tunnel not active"
  lp="$(sed -n 's|^KEXDR_LLM_ENDPOINT=http://127.0.0.1:\([0-9]*\)/v1|\1|p' "$APP/.env" 2>/dev/null)"
  curl -sf "http://127.0.0.1:${lp:-8000}/v1/models" >/dev/null && ok "model reachable" || warn "model not reachable"
  cd "$APP" && docker compose ps
  docker compose logs --no-color probe 2>/dev/null | grep -E "Monitoring active|SYSCALL-ONLY" | tail -n 1 || true
  echo "  triage, last 10 min:"
  docker compose logs --no-color --since 10m triage 2>/dev/null | tail -n 5 || true
}

case "${1:-}" in
  prepare) prepare ;;
  up)      shift; [ $# -eq 6 ] || die "usage: $0 up GPU_HOST GPU_PORT GPU_USER MODEL CONTEXT LLM_PORT"; up "$@" ;;
  status)  status ;;
  update)  update ;;
  *) die "usage: $0 prepare | up ... | status | update" ;;
esac
