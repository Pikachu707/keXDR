#!/usr/bin/env bash
# Runs ON THE GPU POD.  Installs vLLM in its own environment and serves the model on
# 127.0.0.1:$LLM_PORT (reachable only through the SSH tunnel from the server).
#
#   bash gpu_setup.sh [MODEL] [CONTEXT_TOKENS] [LLM_PORT]
#   bash gpu_setup.sh status        # is vLLM up?  last log lines
#   bash gpu_setup.sh stop
set -Eeuo pipefail

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'
info() { echo "${B}[gpu]${N} $*"; }
ok()   { echo "  ${G}OK${N}   $*"; }
warn() { echo "  ${Y}WARN${N} $*"; }
die()  { echo "  ${R}FAIL${N} $*" >&2; exit 1; }

# /workspace is RunPod's persistent volume; fall back to /root elsewhere
BASE=/workspace; [ -d "$BASE" ] && [ -w "$BASE" ] || BASE=/root
VENV="$BASE/kexdr-vllm"
export HF_HOME="$BASE/hf"
LOG="$BASE/vllm.log"
PIDF="$BASE/vllm.pid"
CONF="$BASE/vllm.conf"

running() { [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }

case "${1:-}" in
  status)
    if running; then ok "vLLM running (pid $(cat "$PIDF"))"; else warn "vLLM not running"; fi
    [ -f "$CONF" ] && cat "$CONF"
    port="$(sed -n 's/^PORT=//p' "$CONF" 2>/dev/null || echo 8000)"
    curl -sf "http://127.0.0.1:${port:-8000}/v1/models" >/dev/null && ok "API answers on 127.0.0.1:${port:-8000}" \
      || warn "API not answering yet (still downloading or loading?)"
    [ -f "$LOG" ] && tail -n 15 "$LOG"
    exit 0 ;;
  stop)
    if running; then kill "$(cat "$PIDF")"; ok "stopped"; else warn "not running"; fi
    exit 0 ;;
esac

MODEL="${1:-auto}"; CTX="${2:-32768}"; PORT="${3:-8000}"

info "GPU and disk"
command -v nvidia-smi >/dev/null || die "nvidia-smi not found: this is not a GPU machine"
nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | sed 's/^/  /'
mkdir -p "$HF_HOME"
free_gb=$(( $(df -Pk "$HF_HOME" | awk 'NR==2{print $4}') / 1024 / 1024 ))
ok "free disk at $HF_HOME: ${free_gb} GB"

if [ "$MODEL" = auto ]; then
  if [ "$free_gb" -ge 80 ]; then MODEL=Qwen/Qwen2.5-32B-Instruct
  elif [ "$free_gb" -ge 25 ]; then MODEL=Qwen/Qwen2.5-32B-Instruct-AWQ
    warn "less than 80 GB free: using the 4-bit AWQ model (about 20 GB)"
  else die "only ${free_gb} GB free at $HF_HOME; enlarge the pod's volume (>= 25 GB)"; fi
fi
ok "model: $MODEL  (context $CTX tokens, port $PORT)"

info "vLLM environment at $VENV"
if [ ! -x "$VENV/bin/vllm" ]; then
  command -v uv >/dev/null || python3 -m pip install -q -U uv || die "could not install uv"
  UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
  "$UV" venv -q --python 3.12 "$VENV" 2>/dev/null || "$UV" venv -q "$VENV"
  "$UV" pip install -q --python "$VENV/bin/python" vllm || die "pip install vllm failed"
fi
ok "vllm $("$VENV/bin/python" -c 'import vllm; print(vllm.__version__)')"

if running; then
  info "stopping the previous vLLM (pid $(cat "$PIDF"))"
  kill "$(cat "$PIDF")" || true; sleep 5
fi

info "starting vLLM (log: $LOG)"
EXTRA=()
[ "$MODEL" = Qwen/Qwen2.5-32B-Instruct ] && EXTRA+=(--gpu-memory-utilization 0.95)
setsid nohup "$VENV/bin/vllm" serve "$MODEL" \
  --host 127.0.0.1 --port "$PORT" \
  --served-model-name "$MODEL" \
  --max-model-len "$CTX" \
  --enable-auto-tool-choice --tool-call-parser hermes \
  "${EXTRA[@]}" > "$LOG" 2>&1 < /dev/null &
echo $! > "$PIDF"
printf 'MODEL=%s\nCTX=%s\nPORT=%s\n' "$MODEL" "$CTX" "$PORT" > "$CONF"
ok "vLLM started (pid $(cat "$PIDF")); the first start downloads the weights"
echo "MODEL_SELECTED=$MODEL"
