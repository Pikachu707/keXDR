# keXDR

Real-time detection for Linux hosts. An eBPF collector ties every network flow to the
process that owns it, an orchestrator builds a provenance graph and remembers processes
after they exit, and a language model reviews each group of related activity and
raises alerts. A read-only dashboard shows the result live.

```
eBPF probe ──> hourly JSON logs ──> orchestrator ──> communities ──> triage (LLM) ──> alerts
 (kernel)       data/logs/           graph, memory,    filed when      verdict per        stdout,
                                     rules, Leiden     they go quiet   community          webhook,
                                                                                          dashboard
```

The model can only add alerts. It reads the graph through read-only tools, and a
benign verdict never removes a rule alert unless you turn suppression on.

![The dashboard: a botnet dropper that only memory of exited processes brought back](docs/images/case_recall.png)

*One case from [Example: two days, replayed](#example-two-days-replayed).*

## Contents

| Path | What it is |
|---|---|
| `ebpf_probe.py` | Collector. eBPF programs built at start-up by BCC. Writes `data/logs/YYYY-MM-DD/audit_HH.json` (UTC) and a heartbeat every 30 s. |
| `kexdr_mcp.py` | Orchestrator: provenance graph, *Hippocampus* (SQLite memory of exited processes), rule marks, Leiden communities, packing, the verdict rule, and the read-only MCP server the model uses. |
| `kexdr_triage.py` | Real-time triage: sends each filed community to the model, records verdicts, prints and forwards alerts. |
| `kexdr_dashboard.py` | Read-only live dashboard. |
| `docker/`, `docker-compose.yml`, `kexdr-up.sh`, `kexdr-down.sh`, `.env.example` | Docker deployment on one host. |
| `deploy/` | Deployment across two machines: the collector on a Linux server, the model on a separate GPU machine, driven from your laptop. |
| `run_kexdr.sh` | The same pipeline without Docker, and the self-test. |
| `triage_prompts/` | System and user prompts and the tool schemas offered to the model. |
| `config/` | The rule set (`rules.json`), and the formats of the rule file and the JIT allowlist (`*.example.*`). |
| `scripts/` | `build_atomic_rules.py`, which builds `config/rules.json`, and the list of everyday commands it uses to drop noisy rules; `jit_allowlist.py`, which writes the JIT allowlist of a host. |
| `assets/` | Two pinned JavaScript libraries used by the graph file the orchestrator writes. |
| `docs/images/` | Dashboard screenshots used in this README. |
| `docs/TETHER-15_Dataset_Description_and_Ground_Truth.pdf` | Description and ground truth of TETHER-15, a dataset of 15 real-world Linux intrusions recorded with this collector. |

## Requirements

**The monitored host**
- Linux kernel 5.8 to 6.8, on a VM or bare metal. A container cannot load eBPF
  programs, so container hosting such as RunPod pods or most CPU "pods" will not work
  for the collector.
- Root.
- Kernel BTF (`/sys/kernel/btf/vmlinux`), kernel 5.11 or later and cgroup v2 for
  socket-level attribution. Without them the collector runs in syscall-only mode.
- Headers of the running kernel. `kexdr-up.sh` installs them with apt or dnf if they
  are missing.
- Docker with the compose plugin (Option A or B), or Python 3.10+ with BCC (Option C).

**The model**
- Any OpenAI-compatible chat endpoint with tool calling: vLLM, ollama, or a hosted API.
- A context of 32k tokens or more is recommended. Qwen2.5-32B-Instruct on one
  80 GB GPU works well; Qwen2.5-7B-Instruct with ollama runs on a CPU, more slowly and
  less accurately.

## Option A: everything on one host (Docker)

```bash
sudo ./kexdr-up.sh                  # model from .env (default: local ollama, qwen2.5:7b-instruct)
sudo ./kexdr-up.sh --llm vllm       # local vLLM on an NVIDIA GPU (VLLM_MODEL in .env)
sudo ./kexdr-up.sh --llm external   # your own endpoint: KEXDR_LLM_ENDPOINT, KEXDR_LLM_MODEL in .env
sudo ./kexdr-down.sh                # stop; data stay in ./data
```

`kexdr-up.sh` checks the kernel, BTF and cgroup v2, installs missing kernel headers,
copies `.env.example` to `.env` on first start, builds one image and starts:

| Service | Role |
|---|---|
| `probe` | eBPF collector. Privileged, with the host's PID, network and cgroup namespaces. |
| `orchestrator` | Rebuilds the graph and its communities every 5 min. Files communities for review in `data/hippocampus.db` and rewrites the graph file `data/report/report.html`. |
| `triage` | Every 60 s, sends each filed community without a verdict to the model. |
| `dashboard` | Live view on `http://127.0.0.1:8080/`. |
| `ollama` / `vllm` | Optional local model server, started by `--llm`. |

Check that it is running:

```bash
docker compose ps
docker compose logs probe | grep "Monitoring active"   # "EXACT" means flows are bound to processes
docker compose logs -f triage                          # verdicts and alerts as they happen
```

Open the dashboard from your own machine through an SSH tunnel:

```bash
ssh -N -L 8080:127.0.0.1:8080 root@your-server    # then open http://127.0.0.1:8080/
```

## Option B: collector on a server, model on a GPU machine (`deploy/`)

Use this when the GPU machine cannot run eBPF, for example a RunPod pod. The model
runs with vLLM on the GPU machine; the server reaches it through an SSH tunnel that is
restricted to the model port. Everything is driven from your laptop (macOS or Linux).

1. `cp deploy/deploy.conf.example deploy/deploy.conf` and fill in the addresses,
   ports and SSH keys of both machines, and the model (`MODEL=auto` picks
   Qwen2.5-32B-Instruct on 80 GB, otherwise its AWQ version). `deploy.conf` is listed
   in `.gitignore`, so your addresses stay out of the repository.
2. Deploy:

```bash
cd deploy
./deploy_all.sh             # vLLM on the GPU machine, Docker + keXDR + tunnel on the server
./deploy_all.sh status      # model, tunnel and the four services
./deploy_all.sh dashboard   # opens a tunnel and the dashboard in your browser
./deploy_all.sh alerts      # follow the alert stream
./deploy_all.sh update      # install changed keXDR code; settings, data and model stay
./deploy_all.sh stop        # stop keXDR on the server and vLLM on the GPU machine
```

Your private keys never leave your laptop. The server gets its own key, which the GPU
machine accepts only for forwarding to `127.0.0.1:LLM_PORT`. If the GPU machine
restarts, run `./deploy_all.sh` again: vLLM and its `authorized_keys` entry are not kept
across a pod restart. `deploy/README.md` has more detail on this setup.

## Option C: without Docker

```bash
sudo ./run_kexdr.sh install     # distribution packages, Python venv in kexdr_run/
sudo ./run_kexdr.sh             # probe in the background, orchestrator in the foreground
./run_kexdr.sh triage --watch 60 --endpoint http://127.0.0.1:8000/v1 --model Qwen/Qwen2.5-32B-Instruct
./run_kexdr.sh dashboard        # http://127.0.0.1:8080/
./run_kexdr.sh status
sudo ./run_kexdr.sh stop
```

Run the three long-running commands in separate terminals or under systemd.

## The dashboard

It opens the store read-only and changes nothing. Two views, switched at the top right:

- **Cases**: communities filed for review. Filters: alerts, all, waiting for the model,
  handed to analysts. Each case shows why it was flagged, a drawing of what happened,
  the model's verdict and report, and the details of any entity you select (command
  line, path, address, captured traffic, rule marks).
- **Whole graph**: every community in the current graph, including ones still active
  and ones that were never flagged. A map shows each community as a tile sized by its
  number of entities (open ones tinted, rule-marked ones outlined in red); the list
  beside it can be filtered and searched by command, path or address. A community
  opens in the same case view.

A case can be drawn as a **Timeline** (one lane per kind of entity, time left to right,
long pauses folded) or as **Links** (a force layout of who touched what). Links that
*Hippocampus* restored from memory of exited processes are drawn dashed in green.

The dashboard listens on 127.0.0.1 because it shows command lines and paths of the
host's users. Reach it through an SSH tunnel. It answers only requests addressed to an
IP address or `localhost`; to use a host name, list it in
`KEXDR_DASHBOARD_ALLOWED_HOSTS`.

## Alerts

Triage prints one line per new alert and, if `KEXDR_ALERT_WEBHOOK` is set, POSTs the
same JSON there:

```
ALERT {"event": "alert", "alert_id": 4, "community_id": "comm_…", "reason": "rule" | "escalation",
       "time": "…Z", "scores": {…}, "flagged_for": [...], "ai_verdict": …, "ai_summary": …}
```

A rule alert goes out at once, before the model has seen it. When the model's verdict on
it arrives, an `ALERT_UPDATE` line follows. If the webhook is down, events are held and
delivered in order once it is back.

What the orchestrator does with each verdict:

| Action | Meaning |
|---|---|
| `escalated` | No rule mark, the model said malicious: an alert is added. |
| `no_alert` | No rule mark, the model said benign or could not decide. |
| `alert_confirmed` | Rule-marked, the model agrees it is malicious. |
| `alert_kept` | Rule-marked, the model could not decide. |
| `verdict_recorded_alert_kept` | Rule-marked, the model said benign; the alert stays (suppression off). |
| `withheld` | The same, with `KEXDR_SUPPRESSION=1` and a confident benign verdict. |
| `discarded_to_human_review` | The report cited entities the model was not shown, or broke the schema. |
| `no_verdict_human_review` | No usable verdict after `--max-attempts` rounds (2). |

## When a community reaches the model

1. Every 5 min (`KEXDR_CLUSTER_INTERVAL_S`), the orchestrator ingests new logs and
   rebuilds the communities with Leiden.
2. A community closes once it has had no new edge for 30 min (`KEXDR_CLOSE_AFTER_S`),
   and is then filed for review. Every closed community is filed (`KEXDR_REVIEW_ALL=1`);
   set it to 0 to file only flagged ones (a rule mark, or a recall, memory or network
   score above its threshold).
3. A community that never goes quiet, such as sshd under constant brute force, is filed
   as it stands after 6 h (`KEXDR_REVIEW_MAX_OPEN_S`), and again every 6 h.
4. Triage picks up filed communities every 60 s (`KEXDR_TRIAGE_INTERVAL_S`), flagged
   ones first.

So the first model verdicts appear at least 35 min after activity stops. To see them
sooner while testing, shorten the timers in `.env` and recreate the orchestrator:

```bash
KEXDR_CLOSE_AFTER_S=300
KEXDR_REVIEW_MAX_OPEN_S=1800
KEXDR_CLUSTER_INTERVAL_S=120
```
```bash
docker compose up -d --force-recreate orchestrator triage
```

## Fitting the model's context

Each community is packed into an excerpt that fits `KEXDR_LLM_CONTEXT_TOKENS`, with room
for the prompts and 4,096 generated tokens. Provenance data is mostly numbers, and many
tokenizers (Qwen's among them) give each digit its own token, so the excerpt is sized at
2 bytes per token. If the model server still rejects a conversation as too long, triage
reads the real token count from the error, lowers the estimate to match, and retries the
community with a smaller excerpt. The lower estimate is then used for every later
community. You can set the starting value with `KEXDR_BYTES_PER_TOKEN`.

## Settings

All settings live in `.env` (see `.env.example` for the full list).

| Setting | Default | |
|---|---|---|
| `KEXDR_LLM_MODE` | `ollama` | `ollama`, `vllm` or `external` |
| `KEXDR_LLM_ENDPOINT`, `KEXDR_LLM_MODEL` | local ollama | OpenAI-compatible endpoint and model name |
| `KEXDR_LLM_CONTEXT_TOKENS` | 32768 | the model's context window |
| `KEXDR_LLM_TOOL_MODE` | `native` | `json` for servers without tool calling |
| `KEXDR_TRIAGE_INTERVAL_S` | 60 | how often triage looks for new communities |
| `KEXDR_ALERT_WEBHOOK` | none | every alert is POSTed here as JSON |
| `KEXDR_CLOSE_AFTER_S` | 1800 | quiet time before a community closes |
| `KEXDR_REVIEW_ALL` | 1 | review every closed community, not only flagged ones |
| `KEXDR_REVIEW_MAX_OPEN_S` | 21600 | review a still-active community after this long |
| `KEXDR_SUPPRESSION` | 0 | allow a confident benign verdict to withhold a rule alert |
| `KEXDR_DELTA_MAX_DAYS` | 7 | how far back exited processes are recalled |
| `KEXDR_RULES` | `config/rules.json` | rule file, a JSON list of `{id, bins, args, desc}` (`config/rules.example.json`) |
| `KEXDR_JIT_ALLOWLIST` | written at start | JIT runtimes allowed to map writable+executable memory, `sha256:<hex> /path` per line (see *JIT allowlist*) |
| `KEXDR_DASHBOARD_BIND`, `_PORT` | 127.0.0.1, 8080 | dashboard address |
| `KEXDR_LOG_RETENTION_DAYS` | 7 | ingested logs older than this are deleted |
| `KEXDR_CANDIDATE_RETENTION_DAYS` | 30 | reviewed snapshots older than this are dropped; alerts and verdicts stay |

Files under `./config` are mounted in the containers at `/opt/kexdr/config`.

## Rules

A rule marks a process when its binary's basename is on the rule's list and its
arguments match the rule's pattern. All rules live in one file, `config/rules.json`
(226 rules covering 124 ATT&CK technique IDs), in two kinds:

| Kind | Rules | A mark |
|---|---|---|
| Alerting | 128, built from the Linux tests of Atomic Red Team | raises a rule alert, and puts the community first in the model's queue |
| Priority-only (`"priority_only": true`) | 98 broader rules: discovery commands, service control, scanners, miners, tunnels, container escapes, and others | raises no alert; it puts the community first in the model's queue and gives the process more weight in what the model sees |

Priority-only rules also match routine administration (`ps aux`, `systemctl restart`,
`curl -o`), so they inform the model instead of alerting. If the model judges such a
community malicious, it raises the alert itself (`escalated`). The model sees the two
kinds apart: `rule_marks` and `rule_hints` in the excerpt. On the dashboard, an alerting
mark is a red ring and a priority-only mark a dashed amber one.

Kernel signals add alerting marks with no rule: writable and executable memory, a
write-then-execute promotion, ptrace injection (T1055), and a privilege change (T1548).
Renaming a binary removes its rule marks, never these.

The alerting rules were built from Atomic Red Team (commit `a0e3f9bc69fe`, 2026-11-06)
by `scripts/build_atomic_rules.py`. Each program a test runs becomes a rule with the
test's technique ID: the program's name and the arguments that make the test what it is
(a sensitive path such as `/etc/shadow` or `/etc/ld.so.preload`, distinctive words, and
flags of tools that are not everyday ones). The tests' own sample names never reach a
pattern, tests for other systems are left out, and a rule that matches any line of
`scripts/benign_commands.txt` (routine administration) is dropped. To rebuild them from a
newer Atomic Red Team (the priority-only rules in the file are kept):

```bash
git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
pip install pyyaml
python3 scripts/build_atomic_rules.py atomic-red-team/atomics -o config/rules.json
```

A rule is a JSON object:

```json
{"id": "T1003.008", "bins": ["cat"], "args": "/etc/shadow", "desc": "…"}
```

with optional `bin_pattern` (a regular expression for the binary name or the command
line, for tools without a fixed name), `args_or_cmd` (match `args` against the whole
command line too) and `priority_only`. Add your own rules to the file, or point
`KEXDR_RULES` at another one. To stop a rule from alerting on routine work at your site,
set `"priority_only": true` on it.

## JIT allowlist

JIT runtimes such as Java, Node.js, .NET, PHP, Ruby and Erlang map memory that is
writable and executable as part of their normal work, which is also what injected code
needs. The collector raises no injection signal for a binary on the JIT allowlist. An
entry is the binary's SHA-256 and its path, so a payload that only takes a runtime's name
or path is not exempt.

`scripts/jit_allowlist.py` writes the list at every start (`kexdr-up.sh`, and
`run_kexdr.sh` before it starts the probe) into `data/jit_allowlist.txt`. It holds:

- JIT runtimes the package manager (dpkg or rpm) installed on the host, if the file
  still matches the package's checksum;
- JIT runtimes inside the docker containers running at that moment, under the path they
  have inside the container;
- every line of `config/jit_allowlist.txt`, for runtimes you installed by hand (under
  `/opt`, by nvm or sdkman) and trust. `config/jit_allowlist.example.txt` shows the format.

What it left out, and why, is in `data/jit_allowlist.log`. A new binary has a new hash:
after upgrading a runtime or starting new containers, write the list again and restart
the probe:

```bash
sudo ./kexdr-up.sh                                          # Docker: rewrites the list, restarts the probe if it changed
python3 scripts/jit_allowlist.py data/jit_allowlist.txt && docker compose restart probe
sudo ./run_kexdr.sh jit-allowlist && sudo ./run_kexdr.sh stop && sudo ./run_kexdr.sh start   # without Docker
```

## Where the data is

Everything is under `data/` (`KEXDR_DATA_DIR`):

| Path | Content |
|---|---|
| `logs/YYYY-MM-DD/audit_HH.json` | collector records |
| `hippocampus.db` | SQLite store: `candidates` (filed communities and their snapshots), `alerts`, `verdicts` (append-only), `lineage` and `tombstones` (memory of exited processes) |
| `verdicts.jsonl` | one line per review: tools called, turns, time, outcome; rotated past 64 MB |
| `report/report.html` | the current graph, read by the dashboard |
| `jit_allowlist.txt`, `package_paths.txt` | written by `kexdr-up.sh` from the host: the JIT allowlist, and the package-owned paths that are never used to recall exited processes |

Keep this directory restricted: it holds command lines and paths of the host's users.

## Data handling

The collector hooks no data-transfer system call. Its protocol decoders copy at most
1,024 bytes per socket and direction, and zero credential fields before a record is
written: HTTP `Authorization`, `Cookie`, `X-API-Key`, URL userinfo and secret-like query
parameters; FTP `PASS` and `ACCT`; PostgreSQL password messages; Redis `AUTH`. Payloads
it cannot decode keep only their connection record. Command lines are scrubbed the same
way (`--password=x`, `NAME_TOKEN=x`, `sshpass -p x`, `curl -u user:x`, `mysql -px`,
`-H "Authorization: …"`); option names stay, so rules still match.

The model sees attacker-controlled strings (process names, arguments, paths, host names)
only as escaped, length-capped values under `untrusted`, and it can call only read-only
tools plus `submit_verdict`.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Attribution mode: SYSCALL-ONLY` | No BTF, kernel older than 5.11, or no cgroup v2. Processes and files are still tracked; flows are not bound to their process. |
| Dashboard: "Sensor silent" | The probe stopped or lost its hooks: `docker compose logs --tail 50 probe`. |
| No model verdicts yet | Usually timing: see *When a community reaches the model*. Check the queue with the "Waiting" filter on the dashboard. |
| "No usable verdict: HTTP 400 … maximum context length" | Fixed automatically by the retry described above. If it persists, set `KEXDR_BYTES_PER_TOKEN=1` in `.env`. |
| Triage logs "waiting for the model" | The endpoint does not answer: check the model server (and in Option B, `systemctl status kexdr-llm-tunnel` on the server). |
| Dashboard answers 403 | You opened it by host name: use `127.0.0.1` or add the name to `KEXDR_DASHBOARD_ALLOWED_HOSTS`. |

Communities that ended without a verdict are handed to analysts and leave the model's
queue. To queue them again, for example after fixing the model, set them back to
untriaged:

```bash
docker compose exec -T triage python3 -c "
import sqlite3; c = sqlite3.connect('/data/hippocampus.db', timeout=60)
ids = [r[0] for r in c.execute(\"select distinct community_id from verdicts where action='no_verdict_human_review'\")]
c.executemany('update candidates set triaged=0 where cid=?', [(i,) for i in ids]); c.commit(); print('requeued', len(ids))"
```

## Dataset

`docs/TETHER-15_Dataset_Description_and_Ground_Truth.pdf` describes TETHER-15: 15
SOC-adjudicated Linux intrusions replayed in an isolated cyber range and recorded with
the keXDR collector, in the same hourly JSON format that `data/logs/` holds. It covers the
campaigns, the replay environment, the record format, and 304 ground-truth labels.
Attacker addresses and domains are defanged in the document (`1.2.3[.]4`).

To replay recorded logs such as TETHER-15 through the same pipeline (after
`./run_kexdr.sh install`, or `pip install -r requirements.txt`; no root or eBPF needed),
then triage the result and open it in the dashboard:

```bash
python3 kexdr_mcp.py --ingest 'TETHER-15/*/*.json' --db replay.db --final --report replay.html --no-serve
python3 kexdr_triage.py --db replay.db --in-place --endpoint http://127.0.0.1:8000/v1 --model Qwen/Qwen2.5-32B-Instruct
python3 kexdr_dashboard.py --db replay.db --report replay.html --logs TETHER-15
```

`--final` closes every community at the end of the input. Add `--host-ip` with the
address of the host that recorded the logs, so that its inbound and outbound flows are
told apart.

## Example: two days, replayed

The screenshots come from an earlier deployment on an internet-facing Linux host that
runs Docker. Its archived report covers parts of two days (2026-01-15 and 2026-02-13):
33,398 entities in 171 communities. Each community was filed again in a fresh store,
and its rule marks were re-evaluated with the current rule set; the setuid signals were
kept as recorded. Each community was then triaged from its packed excerpt, the same
JSON the triage stage sends to the model. Here an LLM (Claude) read the excerpts and
returned the verdicts, standing in for a served model. In the screenshots the host's
address is hidden and public addresses are defanged.

The rules raised 8 alerts and the model 4 more, 12 in all:

| Case | Flagged by | Verdict | What it shows |
|---|---|---|---|
| `sh -qO- http://45.92.1[.]50/rondo.dau.sh?` | recall, memory; hint | malicious, 0.90 (escalated) | Two exited processes, restored by *Hippocampus*, that fetched a RondoDox loader and saved it as a hidden file. Without recall the community is routine cloud-init and apt work. |
| `sh 777 logicdr.sh` | rule (T1548); hints | malicious, 0.95 (alert confirmed) | A container runs `masscan` over /16 ranges for port 2375, starts `dropbear -c /usr/bin/.update`, and installs `S99backup*` init scripts: a Docker API worm. |
| `next-server (v1 -c /dev/shm/lrt &` | recall, network; hint | malicious, 0.90 (escalated) | A renamed process runs from `/dev/shm`, receives an XMRig-style config and talks to many addresses. |
| `wget` | rule (T1548); hint | malicious, 0.85 (alert confirmed) | A container logs in to a mining pool over Stratum JSON-RPC. |
| `193.142.147[.]209` (two cases) | recall, network | malicious, 0.80 and 0.85 (escalated) | One address lists containers through the exposed Docker API, uploads a tar into one and creates exec instances. |
| `sshd`, `runc`, `nc` (two), `uname`, `systemd` | rule (T1548) | benign (alerts kept) | Privilege separation, container starts, health checks and cron jobs. With suppression off, the alerts stay. |

Two communities were judged inconclusive: requests to a Next.js app and to a PHP
build known to ship a backdoor, with no process activity in the excerpt. The other 157
were benign; most are internet scanners and SSH password guessing.

The worm, drawn as **Links**. Red rings are rule marks, dotted amber rings are hints
(priority only), and green dashed links were restored from memory:

![The Docker API worm, drawn as Links](docs/images/case_worm.png)

A case with no process at all, drawn as a **Timeline**; the selected flow shows its
captured traffic:

![Docker API use from outside, drawn as a Timeline](docs/images/case_dockerapi.png)

The **Whole graph** view lists every community, flagged or not:

![The Whole graph view](docs/images/whole_graph.png)

## Self-test

```bash
./run_kexdr.sh selftest                                   # no root needed
docker compose run --rm --no-deps orchestrator selftest   # the same, inside the image
```

It runs the pipeline end to end on synthetic records, with a stub model in place of a
language model, and checks recall of exited processes, attribution, packing, the verdict
rule and alert delivery. Run as root with BCC installed, it also loads the eBPF programs
through the kernel verifier.

## License

keXDR is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE).
**Commercial use is not permitted.** You may use, change and share it for noncommercial
purposes, such as research, teaching and personal study. If you share it, pass on the
license and the `Required Notice` line in `NOTICE`.

Third-party components keep their own licenses: the two JavaScript libraries in `assets/`
and the Atomic Red Team material behind `config/rules.json` are under the MIT License.
See `NOTICE`.
