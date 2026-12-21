#!/usr/bin/env bash
# Stop keXDR.  The probe detaches its programs on SIGTERM; the orchestrator files the
# processes still alive into Hippocampus.  Data stay in the data directory (KEXDR_DATA_DIR
# in .env, ./data by default); delete it by hand if you no longer need it.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker info >/dev/null 2>&1 || { echo "cannot reach the docker daemon: sudo $0" >&2; exit 1; }
docker compose --profile ollama --profile vllm down
echo "[keXDR] stopped; data kept in the data directory" >&2
