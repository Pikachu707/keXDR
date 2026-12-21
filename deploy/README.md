# Two-machine deployment

| Machine | Role |
|---|---|
| GPU machine (for example a RunPod pod with an A100 80 GB) | Runs the model with vLLM, listening only on its own `127.0.0.1:8000` |
| Linux server (VM or bare metal) | eBPF collector, orchestrator, real-time triage and dashboard, in Docker |

The server reaches the model through an SSH tunnel. The tunnel uses a key the server
generates for this purpose only; the GPU machine accepts that key for forwarding to
`127.0.0.1:8000` and nothing else (no shell, no other ports). Your private keys stay on
your own computer.

Run every command below on your computer (macOS or Linux), in this folder.

## Deploy

1. `cp deploy.conf.example deploy.conf` and fill in the addresses, ports and SSH keys of
   both machines, and the model. `deploy.conf` is listed in `.gitignore`, so your
   addresses are never committed.
2. Run:

```bash
./deploy_all.sh
```

The script:
1. checks that it can SSH to both machines;
2. installs vLLM on the GPU machine and starts the model in the background
   (Qwen2.5-32B-Instruct with at least 80 GB of free disk, otherwise its AWQ version);
3. packages the keXDR repository one level up, copies it to the server, installs Docker
   and creates the tunnel key;
4. adds the tunnel key to the GPU machine, restricted to port forwarding;
5. sets up the tunnel on the server (a systemd service that reconnects on its own),
   writes `.env` and starts keXDR.

## Everyday use

```bash
./deploy_all.sh status      # model, tunnel and services
./deploy_all.sh dashboard   # opens a tunnel and the dashboard (http://127.0.0.1:8080/)
./deploy_all.sh alerts      # follow the alert stream
./deploy_all.sh update      # install changed keXDR code; settings, data and model stay
./deploy_all.sh stop        # stop keXDR on the server and vLLM on the GPU machine
```

If local port 8080 is taken: `DASH_LOCAL_PORT=9090 ./deploy_all.sh dashboard`.

## Notes

- **First start.** The GPU machine downloads the model weights first (about 65 GB for
  the 32B model). Triage waits until the model answers; rule alerts do not need the
  model and appear at once.
- **When verdicts appear.** A community is reviewed once it has been quiet for 30 min,
  or after 6 h if it never goes quiet, so model verdicts lag behind rule alerts. To see
  them sooner while testing, shorten these times in `/opt/kexdr/.env` on the server
  (see *When a community reaches the model* in the main README).
- **Context too long.** If the model rejects a conversation as too long, triage packs a
  smaller excerpt and retries on its own.
- **GPU machine restarts.** A RunPod pod loses the vLLM process and the
  `authorized_keys` entry when it restarts: run `./deploy_all.sh` again. Data and `.env`
  on the server are kept.
- **The server must be a VM or bare metal.** A container cannot load eBPF programs; the
  script checks this first.
- **The dashboard** listens only on the server itself; reach it with
  `./deploy_all.sh dashboard`.
