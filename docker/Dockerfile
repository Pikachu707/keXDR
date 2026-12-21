# keXDR image: one image, four roles (probe, orchestrator, triage, dashboard).
# The probe compiles its eBPF programs at start with BCC against the HOST's kernel
# headers, which docker-compose.yml mounts read-only from /lib/modules and /usr/src.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bpfcc-tools python3-bpfcc libbpfcc \
      python3 python3-venv python3-pip \
      ca-certificates curl kmod iproute2 procps tini \
 && rm -rf /var/lib/apt/lists/*

# --system-site-packages: BCC's Python bindings come from the distribution package
RUN python3 -m venv --system-site-packages /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir igraph leidenalg mcp
ENV PATH=/opt/venv/bin:$PATH

WORKDIR /opt/kexdr
COPY ebpf_probe.py kexdr_mcp.py kexdr_triage.py kexdr_dashboard.py run_kexdr.sh ./
COPY triage_prompts ./triage_prompts
COPY config ./config
COPY docker/entrypoint.sh /usr/local/bin/kexdr-entrypoint
# the graph report inlines two JavaScript libraries, shipped and pinned by SHA-256
COPY assets/ /opt/kexdr/assets/
ENV KEXDR_ASSETS=/opt/kexdr/assets \
    KEXDR_DATA=/data \
    KEXDR_PYTHON=/opt/venv/bin/python

RUN chmod 755 /usr/local/bin/kexdr-entrypoint ./*.py ./run_kexdr.sh \
 && python3 -c "import bcc, igraph, leidenalg, mcp" \
 && python3 -m py_compile ebpf_probe.py kexdr_mcp.py kexdr_triage.py kexdr_dashboard.py

VOLUME ["/data"]
# -s: with pid: host (the probe) tini is not PID 1 and must register as subreaper
ENTRYPOINT ["/usr/bin/tini", "-s", "--", "/usr/local/bin/kexdr-entrypoint"]
CMD ["help"]
