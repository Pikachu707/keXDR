#!/usr/bin/env python3
"""Write the JIT allowlist of this host: one "sha256:<hex> /path" line per JIT runtime.

    python3 scripts/jit_allowlist.py data/jit_allowlist.txt

JIT runtimes (Java, Node.js, .NET, PHP, Ruby, Erlang, LuaJIT, PyPy, ...) map memory
that is writable and executable as part of their normal work.  The collector raises no
injection signal for a binary on this list.  An entry is keyed by the binary's SHA-256
and its path, so a payload that only takes a runtime's name or path is not exempt.

The list holds:
  - runtimes installed on the host by the package manager (dpkg or rpm) whose file
    still matches the package's checksum; a runtime installed by hand (under /opt, or
    by nvm or sdkman) is not added: list it in config/jit_allowlist.txt if you trust it;
  - runtimes inside the containers running now (docker), under the path they have inside
    the container;
  - every line of config/jit_allowlist.txt, the place for your own entries.

kexdr-up.sh and run_kexdr.sh run this at every start.  Run it again, and restart the
probe, after upgrading a runtime or starting new containers: a new binary has a new hash.
"""
import glob
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OWN = os.path.join(HERE, "..", "config", "jit_allowlist.txt")

NAMES = ["java", "node", "nodejs", "dotnet", "mono", "mono-sgen", "php", "php-fpm",
         "php-cgi", "ruby", "luajit", "pypy", "pypy3", "beam.smp", "deno", "bun", "julia",
         "chromium", "chromium-browser", "chrome", "google-chrome", "electron", "qemu-system-x86_64"]
DIRS = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"]
GLOBS = ["/usr/lib/jvm/*/bin/java", "/usr/lib/jvm/*/jre/bin/java", "/opt/java/*/bin/java",
         "/opt/java/openjdk/bin/java", "/usr/share/dotnet/dotnet", "/usr/lib/dotnet/dotnet",
         "/usr/lib/erlang/erts-*/bin/beam.smp", "/usr/lib64/erlang/erts-*/bin/beam.smp",
         "/usr/local/lib/erlang/erts-*/bin/beam.smp", "/usr/sbin/php-fpm*", "/usr/bin/php[0-9]*",
         "/usr/local/bin/node", "/usr/local/bin/java"]


def resolve(root, path, depth=0):
    """`path` as seen inside `root` (a container's /proc/<pid>/root), symlinks followed
    within that root.  Returns the path inside the root, or None."""
    parts = [p for p in path.split("/") if p]
    cur = "/"
    while parts and depth < 40:
        nxt = os.path.join(cur, parts.pop(0))
        full = root + nxt if root != "/" else nxt
        if os.path.islink(full):
            target = os.readlink(full)
            depth += 1
            base = "/" if target.startswith("/") else cur
            parts = [p for p in target.split("/") if p] + parts
            cur = base
            continue
        if parts and not os.path.isdir(full):
            return None
        cur = os.path.normpath(nxt)
    return cur if os.path.isfile(root + cur if root != "/" else cur) else None


def is_elf(full):
    try:
        with open(full, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def sha256(full):
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def candidates(root):
    found = set()
    for d in DIRS:
        for n in NAMES:
            found.add(os.path.join(d, n))
    for g in GLOBS:
        pattern = (root + g) if root != "/" else g
        for p in glob.glob(pattern):
            found.add(p[len(root):] if root != "/" else p)
    out = set()
    for p in found:
        r = resolve(root, p)
        if r and is_elf(root + r if root != "/" else r):
            out.add(r)
    return sorted(out)


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def package_intact(path):
    """True if the package manager owns `path` and its file is unmodified."""
    if run(["sh", "-c", "command -v dpkg-query"]).strip():
        owner = run(["dpkg-query", "-S", path])
        if owner and ":" in owner:
            pkgs = owner.split(":", 1)[0].replace(" ", "").split(",")
            changed = run(["dpkg", "--verify"] + pkgs)
            return not any(line.split()[-1] == path and "5" in line.split()[0]
                           for line in changed.splitlines() if line.split())
    owner = run(["rpm", "-qf", path]) if run(["sh", "-c", "command -v rpm"]).strip() else ""
    if owner.strip() and "not owned" not in owner:
        changed = run(["rpm", "-Vf", path])
        return not any(line.split()[-1] == path and "5" in line.split()[0]
                       for line in changed.splitlines() if line.split())
    return False


def containers():
    """(name, pid) of each running docker container."""
    if not run(["sh", "-c", "command -v docker"]).strip():
        return []
    ids = run(["docker", "ps", "-q"]).split()
    if not ids:
        return []
    out = []
    for c in json.loads(run(["docker", "inspect"] + ids) or "[]"):
        pid = (c.get("State") or {}).get("Pid")
        if pid:
            out.append((c.get("Name", "").lstrip("/"), pid))
    return out


def main():
    entries, notes = {}, []
    for path in candidates("/"):
        if package_intact(path):
            entries[(sha256(path), path)] = "host, package-owned"
        else:
            notes.append(f"not added (not from a package, or modified): {path}")
    for name, pid in containers():
        root = f"/proc/{pid}/root"
        if not os.path.isdir(root):
            continue
        for path in candidates(root):
            try:
                entries.setdefault((sha256(root + path), path), f"container {name}")
            except OSError:
                pass
    if os.path.exists(OWN):
        with open(OWN, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].startswith("sha256:"):
                    entries.setdefault((parts[0].lower(), os.path.normpath(parts[1])),
                                       "config/jit_allowlist.txt")
    lines = ["# keXDR JIT allowlist, written by scripts/jit_allowlist.py; do not edit:",
             "# add your own entries to config/jit_allowlist.txt instead."]
    lines += [f"{h} {p}  # {why}" for (h, p), why in sorted(entries.items(), key=lambda e: e[0][1])]
    text = "\n".join(lines) + "\n"
    if len(sys.argv) > 1:
        tmp = sys.argv[1] + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, sys.argv[1])
    else:
        sys.stdout.write(text)
    for n in notes:
        print(n, file=sys.stderr)
    print(f"JIT allowlist: {len(entries)} binaries", file=sys.stderr)


if __name__ == "__main__":
    main()
