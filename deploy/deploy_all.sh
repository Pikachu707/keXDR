#!/usr/bin/env bash
# Run ON YOUR MAC (or any machine that can SSH to both hosts).
#
#   ./deploy_all.sh            deploy everything (settings in deploy.conf)
#   ./deploy_all.sh status     state of the model, the tunnel and the keXDR services
#   ./deploy_all.sh dashboard  open an SSH tunnel to the dashboard: http://127.0.0.1:8080/
#   ./deploy_all.sh alerts     follow the live alert stream
#   ./deploy_all.sh stop       stop keXDR on the server and vLLM on the pod
#   ./deploy_all.sh update     install new keXDR code on the server (keeps settings and data)
#
# Your private key never leaves this machine.  The server gets its own key, which the
# pod accepts only for forwarding to 127.0.0.1:LLM_PORT (no shell, no other ports).
set -Eeuo pipefail
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"          # the keXDR repository this folder sits in
if [ ! -f deploy.conf ]; then
  cp deploy.conf.example deploy.conf
  echo "created deploy/deploy.conf: fill in GPU_HOST and SRV_HOST (and ports, keys), then run again" >&2
  exit 1
fi
# shellcheck source=deploy.conf.example
. ./deploy.conf
for v in GPU_HOST GPU_PORT GPU_USER GPU_KEY SRV_HOST SRV_PORT SRV_USER SRV_KEY LLM_PORT; do
  [ -n "${!v:-}" ] || { echo "deploy.conf: $v is empty" >&2; exit 1; }
done

B=$'\e[1m'; G=$'\e[32m'; R=$'\e[31m'; N=$'\e[0m'
step() { echo; echo "${B}==> $*${N}"; }
die()  { echo "${R}FAIL${N} $*" >&2; exit 1; }

GPU_KEY="${GPU_KEY/#\~/$HOME}"; SRV_KEY="${SRV_KEY/#\~/$HOME}"
SSHO=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ConnectTimeout=15)
gpu()  { ssh "${SSHO[@]}" -i "$GPU_KEY" -p "$GPU_PORT" "$GPU_USER@$GPU_HOST" "$@"; }
srv()  { ssh "${SSHO[@]}" -i "$SRV_KEY" -p "$SRV_PORT" "$SRV_USER@$SRV_HOST" "$@"; }
gpu_cp() { scp "${SSHO[@]}" -i "$GPU_KEY" -P "$GPU_PORT" "$@" "$GPU_USER@$GPU_HOST:/root/"; }
srv_cp() { scp "${SSHO[@]}" -i "$SRV_KEY" -P "$SRV_PORT" "$@" "$SRV_USER@$SRV_HOST:/root/"; }

# keXDR-artifact.zip: this repository without deploy/, data, .env or caches
build_package() {
  [ -f "$ROOT/kexdr_mcp.py" ] || die "run this from keXDR/deploy (no kexdr_mcp.py in $ROOT)"
  PKGDIR="$(mktemp -d)"; mkdir "$PKGDIR/keXDR"
  (cd "$ROOT" && tar --exclude ./deploy --exclude ./.git --exclude ./data --exclude ./kexdr_run --exclude ./.env \
      --exclude '__pycache__' --exclude '.ruff_cache' --exclude '*.db' --exclude '*.db-*' \
      --exclude 'verdicts*.jsonl*' -cf - .) | (cd "$PKGDIR/keXDR" && tar -xf -)
  (cd "$PKGDIR" && zip -qr keXDR-artifact.zip keXDR) || die "zip failed"
  PKG="$PKGDIR/keXDR-artifact.zip"
  trap 'rm -rf "$PKGDIR"' EXIT
}

open_dashboard() {  # open_dashboard REMOTE_PORT LOCAL_PORT
  local RPORT="$1" LP="$2"
  if nc -z 127.0.0.1 "$LP" 2>/dev/null; then
    die "local port $LP is already in use (an earlier tunnel?); close it or set DASH_LOCAL_PORT=<another port>"
  fi
  ssh "${SSHO[@]}" -i "$SRV_KEY" -p "$SRV_PORT" -N -o ExitOnForwardFailure=yes \
    -L "$LP:127.0.0.1:$RPORT" "$SRV_USER@$SRV_HOST" &
  TPID=$!
  trap 'kill $TPID 2>/dev/null' INT TERM EXIT
  for _ in $(seq 1 30); do nc -z 127.0.0.1 "$LP" 2>/dev/null && break; sleep 0.5; done
  nc -z 127.0.0.1 "$LP" 2>/dev/null || die "the tunnel did not come up"
  URL="http://127.0.0.1:$LP/"
  echo "dashboard: $URL   (keep this window open; Ctrl-C closes the tunnel)"
  if command -v open >/dev/null; then open "$URL"; elif command -v xdg-open >/dev/null; then xdg-open "$URL" >/dev/null 2>&1; fi
  wait "$TPID"
  exit 0
}

case "${1:-deploy}" in
  status)
    step "GPU pod";  gpu "bash /root/gpu_setup.sh status"
    step "server";   srv "bash /root/server_setup.sh status"
    exit 0 ;;
  dashboard)
    open_dashboard 8080 "${DASH_LOCAL_PORT:-8080}" ;;
  update)
    build_package
    step "server: new keXDR code (settings, data and the model are kept)"
    srv_cp "$PKG" server_setup.sh
    srv "bash /root/server_setup.sh update"
    exit 0 ;;
  alerts)
    exec ssh "${SSHO[@]}" -i "$SRV_KEY" -p "$SRV_PORT" -t "$SRV_USER@$SRV_HOST" \
      "cd /opt/kexdr && docker compose logs -f --no-color triage | grep --line-buffered ALERT" ;;
  stop)
    step "server"; srv "cd /opt/kexdr && ./kexdr-down.sh; systemctl stop kexdr-llm-tunnel" || true
    step "GPU pod"; gpu "bash /root/gpu_setup.sh stop" || true
    exit 0 ;;
  deploy) ;;
  *) die "usage: $0 [deploy|status|dashboard|alerts|stop|update]" ;;
esac

build_package
[ -f "$GPU_KEY" ] || die "GPU_KEY $GPU_KEY not found"
[ -f "$SRV_KEY" ] || die "SRV_KEY $SRV_KEY not found"

step "1/5 check SSH to both hosts"
gpu true && echo "  GPU pod $GPU_HOST:$GPU_PORT ok" || die "cannot SSH to the GPU pod"
srv true && echo "  server  $SRV_HOST:$SRV_PORT ok" || die "cannot SSH to the server"

step "2/5 GPU pod: install vLLM and start the model"
gpu_cp gpu_setup.sh
out="$(gpu "bash /root/gpu_setup.sh '$MODEL' '$CONTEXT_TOKENS' '$LLM_PORT'" | tee /dev/stderr)"
SEL="$(sed -n 's/^MODEL_SELECTED=//p' <<<"$out" | tail -n1)"
[ -n "$SEL" ] || die "the pod did not report the model it started"

step "3/5 server: Docker, keXDR package, tunnel key"
srv_cp "$PKG" server_setup.sh
out="$(srv "bash /root/server_setup.sh prepare" | tee /dev/stderr)"
PUB="$(sed -n 's/^TUNNEL_PUBKEY=//p' <<<"$out" | tail -n1)"
[ -n "$PUB" ] || die "the server did not report its tunnel key"

step "4/5 GPU pod: accept the server's tunnel key (forwarding to 127.0.0.1:$LLM_PORT only)"
ENTRY="restrict,port-forwarding,permitopen=\"127.0.0.1:$LLM_PORT\" $PUB"
gpu "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && \
     grep -qF '$PUB' ~/.ssh/authorized_keys || echo '$ENTRY' >> ~/.ssh/authorized_keys"
echo "  done"

step "5/5 server: tunnel, .env, start keXDR"
srv "bash /root/server_setup.sh up '$GPU_HOST' '$GPU_PORT' '$GPU_USER' '$SEL' '$CONTEXT_TOKENS' '$LLM_PORT'"

cat <<EOF

${G}${B}Deployed.${N}
  model        $SEL on the GPU pod (first start downloads the weights; check: ./deploy_all.sh status)
  dashboard    ./deploy_all.sh dashboard   then open http://127.0.0.1:8080/
  alerts       ./deploy_all.sh alerts
  stop         ./deploy_all.sh stop
Rule alerts appear at once; model verdicts follow once a community closes (30 min without a new edge).
If the pod restarts, run ./deploy_all.sh again (vLLM and the pod's authorized_keys are not kept).
EOF
