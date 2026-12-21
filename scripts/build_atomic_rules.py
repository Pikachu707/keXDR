#!/usr/bin/env python3
"""Build a keXDR rule set from the Linux tests of Atomic Red Team.

    git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
    python3 scripts/build_atomic_rules.py atomic-red-team/atomics -o config/rules.json

Every command line of every Linux test (sh or bash executor) is split into the
programs it runs.  A program becomes a rule {id, bins, args, desc}: the technique ID of
the test, the program's basename, and a pattern over its arguments.  The pattern asks
for the arguments that make the test what it is, in any order:

  - a sensitive path the test touches (/etc/shadow, authorized_keys, /etc/cron.d, ...);
  - words that are not paths, flags or the test's own placeholder values;
  - flags, for programs that are not everyday tools.

Everyday tools (cat, ls, curl, systemctl, ...) become rules only when the test gives
them a sensitive path or a distinctive word: `cat /etc/shadow` is a rule, `ls -la` is
not.  A few tools that only attackers run on a server (masscan, hydra, xmrig, ...)
become rules on their name alone.  Shell built-ins, redirections and heredoc bodies are
not programs and are skipped.  Values a test takes from its input arguments, and the
sample names tests use (art, atomic, evil_*, T1xxx), never reach a pattern, so a rule
matches the technique and not one test's files.  Tests for other systems (FreeBSD's
pw/sockstat/chflags, cloud simulators) are left out.

Last, every rule is run against scripts/benign_commands.txt, a list of everyday
administration commands; a rule that matches any of them is dropped, since it would
raise an alert on routine work.

The rules are written into config/rules.json (or -o).  Rules already in that file that
did not come from Atomic Red Team (their "source" does not start with
"atomic-red-team", such as the priority-only rules) are kept, after the new ones.
"""
import argparse
import glob
import json
import os
import re
import shlex
import sys

import yaml

SHELL_WORDS = {
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until",
    "case", "esac", "function", "{", "}", "[", "[[", "]", "]]", "!", "export", "cd",
    "echo", "printf", "set", "unset", "source", ".", "true", "false", "exit", "return",
    "read", "local", "declare", "eval", "sleep", "wait", "test", ":", "alias", "shift",
    "trap", "ulimit", "umask", "exec", "command", "builtin", "let", "type", "hash",
    "pushd", "popd", "break", "continue", "select", "time"}
WRAPPERS = {"sudo", "nohup", "env", "timeout", "nice", "ionice", "stdbuf", "setsid", "doas"}
CONTROL = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&"}
REDIRECT = {">", ">>", "<", "<<", "<<<", ">&", "&>", "&>>", "<&", ">|"}

# tools that only attackers run on a server: a rule on the name alone
OFFENSIVE = {"masscan", "zmap", "hydra", "medusa", "ncrack", "john", "hashcat",
             "mimipenguin", "linpeas.sh", "linenum.sh", "lse.sh", "pspy", "pspy64",
             "chisel", "xmrig", "minerd", "cpuminer", "msfconsole", "msfvenom", "sqlmap",
             "nikto", "laZagne.py", "lazagne", "swaks", "bettercap", "responder",
             "proxychains", "proxychains4", "unshadow", "nping"}

# everyday tools: a rule only with a sensitive path or a distinctive word
COMMON = {
    "cat", "ls", "rm", "cp", "mv", "mkdir", "rmdir", "touch", "grep", "egrep", "fgrep",
    "head", "tail", "sed", "awk", "gawk", "cut", "sort", "uniq", "wc", "tr", "chmod",
    "chown", "chgrp", "ln", "find", "tee", "base64", "id", "whoami", "hostname",
    "uname", "date", "ps", "which", "whereis", "stat", "file", "dd", "mount", "umount",
    "ip", "ifconfig", "netstat", "ss", "df", "du", "free", "uptime", "w", "who", "last",
    "lastlog", "printenv", "history", "systemctl", "service", "kill", "pkill",
    "killall", "pgrep", "python", "python2", "python3", "perl", "ruby", "php", "node",
    "bash", "sh", "zsh", "dash", "ksh", "curl", "wget", "tar", "gzip", "gunzip",
    "bzip2", "xz", "zip", "unzip", "openssl", "ssh", "scp", "sftp", "rsync", "git",
    "apt", "apt-get", "yum", "dnf", "rpm", "dpkg", "pip", "pip3", "make", "gcc", "cc",
    "g++", "useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd", "crontab",
    "at", "atq", "atrm", "nc", "ncat", "netcat", "nmap", "docker", "kubectl", "less",
    "more", "vi", "vim", "nano", "xxd", "od", "strings", "hexdump", "md5sum",
    "sha256sum", "sha1sum", "tac", "rev", "diff", "cmp", "basename", "dirname",
    "realpath", "readlink", "mktemp", "seq", "yes", "nproc", "lscpu", "lsblk", "lsmod",
    "lspci", "lsusb", "lsof", "getent", "groups", "locale", "timedatectl",
    "hostnamectl", "journalctl", "dmesg", "sysctl", "modprobe", "insmod", "rmmod",
    "iptables", "ufw", "firewall-cmd", "setenforce", "getenforce", "chattr", "lsattr",
    "shred", "wipe", "truncate", "split", "join", "paste", "xargs", "nslookup", "dig",
    "host", "ping", "traceroute", "arp", "route", "gpg", "ssh-keygen",
    "ssh-add", "su", "runuser", "script", "tmux", "screen", "socat", "telnet",
    "ftp", "tftp", "mkfifo", "mknod", "chroot", "unshare", "nsenter", "capsh", "setcap",
    "getcap", "ldd", "ld", "objdump", "readelf", "gdb", "strace", "ltrace"}

SENSITIVE = [
    r"/etc/shadow", r"/etc/gshadow", r"/etc/passwd", r"/etc/sudoers(?:\.d)?", r"/etc/group",
    r"/etc/crontab", r"/etc/cron\.(?:d|daily|hourly|weekly|monthly|allow|deny)",
    r"/var/spool/cron", r"/etc/ld\.so\.preload", r"/etc/ld\.so\.conf", r"/etc/rc\.local",
    r"/etc/rc\.d", r"/etc/init\.d", r"/etc/systemd/system", r"/usr/lib/systemd/system",
    r"/lib/systemd/system", r"/run/systemd", r"/etc/profile(?:\.d)?", r"/etc/bash\.bashrc",
    r"/etc/environment", r"/etc/pam\.d", r"/etc/security", r"/etc/ssh/sshd_config",
    r"/etc/update-motd\.d", r"/etc/motd", r"/etc/hosts", r"/etc/resolv\.conf",
    r"/etc/selinux", r"/etc/audit", r"/etc/modules", r"/etc/xdg/autostart",
    r"\.ssh/authorized_keys", r"\.ssh/id_[a-z0-9]+", r"\.ssh/known_hosts", r"\.ssh/config",
    r"\.bash_history", r"\.bash_logout", r"\.bash_profile", r"\.bashrc", r"\.profile",
    r"\.zshrc", r"\.viminfo", r"\.netrc", r"\.pgpass", r"\.aws/credentials", r"\.docker/config\.json",
    r"/proc/[0-9a-z*]+/(?:mem|maps|environ|cmdline|status)", r"/proc/sys/kernel",
    r"/proc/self", r"/dev/shm", r"/dev/tcp/", r"/dev/udp/", r"/dev/mem", r"/dev/kmem",
    r"/var/log", r"/var/run/docker\.sock", r"/run/docker\.sock", r"/boot", r"/lib/modules",
    r"/sys/kernel", r"/var/lib/docker", r"/etc/kubernetes", r"\.kube/config",
    r"/var/www", r"/usr/share/nginx", r"/etc/nginx", r"/etc/apache2", r"/etc/httpd",
    r"stratum\+tcp://", r"/etc/apt/apt\.conf\.d", r"/etc/yum\.repos\.d", r"/etc/skel",
    r"/etc/issue", r"/etc/os-release", r"/etc/machine-id", r"/root(?:/|$)"]
SENSITIVE_RX = [re.compile(p) for p in SENSITIVE]

WORD_RX = re.compile(r"^[A-Za-z][A-Za-z0-9_.+:-]{2,40}$")
GENERIC_WORDS = {
    "ARG", "tmp", "the", "and", "for", "with", "from", "into", "root", "user", "users",
    "home", "file", "files", "null", "dev", "true", "false", "yes", "all", "none",
    "default", "test", "atomic", "atomics", "red", "team", "hello", "world", "bin",
    "usr", "local", "etc", "var", "lib", "echo", "name", "path", "data", "output",
    "input", "out", "txt", "log", "sh", "bash", "https", "http"}
PLACEHOLDER = re.compile(r"#\{[^}]*\}")
TESTY = re.compile(r"art(?:[-_.]|$)|^art|atomic|evil|redteam|red_team|sample|example|"
                   r"^t1\d{3}|testuser|test[-_]?file|\.(?:sh|py|txt|ldif|log|bin|c)$|^test", re.IGNORECASE)
# other systems, and simulators that only exist in test labs
FOREIGN = {"pw", "sockstat", "chflags", "b64encode", "b64decode", "pfctl", "certctl",
           "sysrc", "kldload", "kldstat", "kldunload", "pkg", "stratus", "procstat",
           "launchctl", "defaults", "osascript", "security", "dscl", "csrutil", "spctl"}


def clean_lines(text):
    """Join continuations, drop comments and heredoc bodies."""
    lines, out, i = text.replace("\\\n", " ").splitlines(), [], 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        m = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", line)
        if m:
            end = m.group(1)
            while i < len(lines) and lines[i].strip() != end:
                i += 1
            i += 1
            line = line[:m.start()]
        out.append(line)
    return out


def substitute(line, defaults=()):
    line = PLACEHOLDER.sub("ARG", line)
    for d in defaults:          # a test's sample values, also where it spells them out
        line = line.replace(d, "ARG")
    for _ in range(3):                                   # $( ... ) and `...`: values, not programs
        line = re.sub(r"\$\([^()]*\)", "ARG", line)
    line = re.sub(r"`[^`]*`", "ARG", line)
    return re.sub(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", "ARG", line)


def simple_commands(line, depth=0):
    """Programs and their arguments in one shell line."""
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        return []
    cmds, cur, skip_next = [], [], False
    for t in toks:
        if skip_next:
            skip_next = False
            continue
        if t in CONTROL:
            if cur:
                cmds.append(cur)
            cur = []
            continue
        if t in REDIRECT or re.fullmatch(r"\d?[<>]+&?", t):
            skip_next = True
            continue
        if re.fullmatch(r"\d", t) and cur == []:
            continue
        cur.append(t)
    if cur:
        cmds.append(cur)
    out = []
    for argv in cmds:
        argv = strip_wrappers(argv)
        if not argv:
            continue
        b = os.path.basename(argv[0])
        if b in ("bash", "sh", "zsh", "dash") and len(argv) >= 3 and argv[1] == "-c" and depth < 2:
            for inner in clean_lines(substitute(argv[2])):
                out += simple_commands(inner, depth + 1)
            continue
        out.append(argv)
    return out


def strip_wrappers(argv):
    while argv:
        b = os.path.basename(argv[0])
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", argv[0]):
            argv = argv[1:]
        elif b in WRAPPERS:
            argv = argv[1:]
            while argv and (argv[0].startswith("-") or re.fullmatch(r"[0-9.]+[smhd]?", argv[0])
                            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", argv[0])):
                if argv[0] in ("-u", "-g") and len(argv) > 1:
                    argv = argv[1:]
                argv = argv[1:]
        else:
            break
    return argv


def esc_flag(f):
    return r"(?:^|\s)" + re.escape(f) + r"(?=[\s=]|$)"


def esc_word(w):
    return r"(?<![A-Za-z0-9_])" + re.escape(w) + r"(?![A-Za-z0-9_])"


def rule_for(argv):
    """(bin, args regex) for one program, or None if it says nothing distinctive."""
    b = os.path.basename(argv[0])
    if not b or b in SHELL_WORDS or "ARG" in b or b in FOREIGN or b.startswith("-") \
            or not re.fullmatch(r"[A-Za-z0-9_.+-]+", b) or (TESTY.search(b) and b not in OFFENSIVE):
        return None
    args = argv[1:]
    joined = " ".join(args)
    paths, words, flags = [], [], []
    for rx in SENSITIVE_RX:
        m = rx.search(joined)
        if m and m.group(0) not in paths:
            paths.append(m.group(0))
    for a in args:
        if a.startswith("-") and len(a) > 1 and a != "--":
            f = a.split("=", 1)[0]
            if "ARG" not in f and re.fullmatch(r"--?[A-Za-z0-9][A-Za-z0-9_-]*", f) and f not in flags:
                flags.append(f)
        elif WORD_RX.match(a) and "ARG" not in a and "/" not in a and not a.isdigit() \
                and not TESTY.search(a) and not re.fullmatch(r"[0-9.:]+", a) \
                and a.lower() not in GENERIC_WORDS and a not in words:
            words.append(a)
    if b in COMMON:
        if not paths and not words:
            return None
        terms = [re.escape(p) if not p.startswith("/proc/") else p for p in paths[:2]] + \
                [esc_word(w) for w in words[:2]]
        terms += [esc_flag(f) for f in flags[:1]]
    elif b in OFFENSIVE:
        terms = []
    else:
        if not (paths or words or flags):
            return None
        terms = [re.escape(p) for p in paths[:2]] + [esc_word(w) for w in words[:2]] + \
                [esc_flag(f) for f in flags[:2]]
    terms = terms[:3]
    pattern = "".join(f"(?=.*{t})" for t in terms) or ".*"
    re.compile(pattern)
    return b, pattern


def normalise_args(argv):
    """As kexdr_mcp.normalise_args: the text a rule's pattern is matched against."""
    return " ".join(os.path.normpath(a.strip()) if a.strip().startswith("/") else a.strip()
                    for a in argv)


def benign_hits(rule, benign):
    rx = re.compile(rule["args"])
    return [line for line, argv in benign
            if os.path.basename(argv[0]) in rule["bins"] and rx.search(normalise_args(argv[1:]))]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("atomics", help="the atomics/ folder of Atomic Red Team")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--benign", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                       "benign_commands.txt"))
    a = ap.parse_args()
    benign = []
    with open(a.benign, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                benign.append((line, shlex.split(line)))
    rules = {}
    for path in sorted(glob.glob(os.path.join(a.atomics, "T*", "T*.yaml"))):
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        tid = doc.get("attack_technique")
        for test in doc.get("atomic_tests") or []:
            if "linux" not in (test.get("supported_platforms") or []):
                continue
            ex = test.get("executor") or {}
            if ex.get("name") not in ("sh", "bash") or not ex.get("command"):
                continue
            defaults = sorted({str(v.get("default")) for v in (test.get("input_arguments") or {}).values()
                               if isinstance(v, dict) and v.get("default") not in (None, "")
                               and len(str(v.get("default"))) >= 3}, key=len, reverse=True)
            for line in clean_lines(ex["command"]):
                for argv in simple_commands(substitute(line, defaults)):
                    r = rule_for(argv)
                    if not r:
                        continue
                    b, pattern = r
                    key = (tid, pattern)
                    desc = f"{doc.get('display_name', tid)}: {test.get('name', '')}".strip()
                    if key in rules:
                        if b not in rules[key]["bins"]:
                            rules[key]["bins"].append(b)
                    else:
                        rules[key] = {"id": tid, "bins": [b], "args": pattern, "desc": desc,
                                      "source": f"atomic-red-team {test.get('auto_generated_guid', '')}"}
    kept = []
    if os.path.exists(a.out):
        with open(a.out, encoding="utf-8") as f:
            kept = [r for r in json.load(f) if not str(r.get("source", "")).startswith("atomic-red-team")]
    dropped = 0
    for key in list(rules):
        if benign_hits(rules[key], benign):
            del rules[key]
            dropped += 1
    new = sorted(rules.values(), key=lambda r: (r["id"], r["bins"], r["args"]))
    out = new + kept
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
        f.write("\n")
    print(f"{dropped} rules dropped for matching everyday commands", file=sys.stderr)
    print(f"{len(new)} rules from Atomic Red Team covering {len({r['id'] for r in new})} "
          f"technique IDs, and {len(kept)} other rules kept -> {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
