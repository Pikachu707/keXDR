#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# keXDR — kernel-side telemetry collector.
#
# Collects host and network events from one in-kernel observation point and writes them
# as JSON lines to a rotating log, for the orchestrator to build a provenance graph from.
#
# WHAT IT COLLECTS  (paper, Section 4.1)
#   Execution and privilege : sys_enter_execve, sys_enter_setuid, sys_enter_ptrace
#                             (request code and target PID), plus fork/exit for the
#                             Lineage Ledger and Tombstones
#   Files                   : openat, openat2, renameat2, linkat, unlinkat.  An open
#                             with write intent (O_WRONLY, O_RDWR, O_TRUNC) counts as a
#                             modification; a rename or link also files the artifact
#                             under its new path.
#   Memory                  : mmap requesting PROT_WRITE|PROT_EXEC, mprotect promoting a
#                             previously writable range, memfd_create
#   Network                 : every packet, with the process that owns its socket
#
#   Every event carries the acting process's context: timestamp, PID, PPID, UID,
#   cgroup ID (CGID), process start time, and binary hash.  PPID is the parent at the
#   moment of the hook; after a re-parent it holds the new value, and the true
#   ancestor must come from the orchestrator's Lineage Ledger.
#
# HOW A PACKET IS ATTRIBUTED TO A PROCESS  (Section 4.2)
#   The owner is written onto the socket when the socket is created, in
#   bpf_sk_storage attached to the struct sock, at connect() or accept():
#
#       outgoing TCP     fentry on tcp_v4_connect / tcp_v6_connect
#       incoming TCP     fexit  on inet_csk_accept
#       connected UDP    fentry on udp_sendmsg / udpv6_sendmsg (connected sockets only)
#
#   A CGROUP_SKB program then follows skb->sk on every packet and reads the stored
#   context through kappa = <netns, socket cookie>, so attribution is a lookup on the
#   kernel object rather than a match on addresses within a time window.  Such
#   records carry attribution="exact".
#
#   Packets with no socket to read -- unconnected datagrams, packets without skb->sk,
#   packets that arrive before accept() returns -- fall back to a five-tuple lookup and
#   carry attribution="degraded".  A socket handed on by fork, dup2 or SCM_RIGHTS keeps
#   its creator as owner.
#
# PAYLOAD HANDLING  (Section 4.3)
#   A bounded prefix of each socket's payload is copied, at most 1024 bytes PER
#   DIRECTION, reassembled from the first 4 in-order segments in that direction, and
#   used to identify the logical destination (HTTP Host, TLS SNI, DNS query name).
#   IP fragments, IPv6 packets whose extension headers cannot be walked, and fields
#   beyond the window fall back to L4.  Data-transfer syscalls are not instrumented.
#
# REQUIREMENTS
#   Linux 5.8-6.8 with BTF and cgroup v2, BCC, and root.  Without BTF the fentry/fexit
#   programs cannot load, and keXDR runs syscall-only: it cannot bind sockets, so no
#   network programs are attached.
#
# JIT ALLOWLIST
#   Binaries that legitimately create W+X memory (JVM, V8, .NET, LuaJIT, ...) are
#   listed in a file keyed by binary hash AND path (--jit-allowlist).  An allowlisted
#   process does not raise the injection signal; a payload that merely names itself
#   after a JIT runtime has its own hash and is not exempt.
#
# USAGE
#   sudo python3 ebpf_probe.py -o ./audit_logs --jit-allowlist jit_allowlist.txt
#   Logs land in <output>/YYYY-MM-DD/audit_HH.json

import argparse
import ctypes as ct
import hashlib
import json
import os
import re
import resource
import socket
import struct
import sys
import threading
import time
import traceback
from collections import OrderedDict
from datetime import datetime, timezone

from bcc import BPF

# ============================================================================
# Global state
# ============================================================================
LOG_BASE_DIR = None
CURRENT_LOG_HANDLE = None
CURRENT_FILE_PATH = None

# Attribution quality tags carried on every network record.
ATTR_EXACT = "exact"        # recovered through kappa off skb->sk
ATTR_DEGRADED = "degraded"  # kappa unavailable; netns-scoped five-tuple kappa5 only

# Whether a logical destination could be read out of the payload.
L7_RESOLVED = "resolved"
L7_UNRESOLVED = "unresolved"   # QUIC, ECH: no application-layer destination exists
L7_FALLBACK_L4 = "l4_fallback" # field deferred past the projection window


class C:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'

    C_EXEC = '\033[93m\033[1m'
    C_OPEN = '\033[92m'
    C_CONN = '\033[95m'
    C_NET = '\033[96m\033[1m'
    C_MEMFD = '\033[91m\033[1m'
    C_INJECT = '\033[35m\033[1m'
    C_DEL = '\033[41m\033[37m'
    C_PRIV = '\033[43m\033[30m'
    C_BIND = '\033[36m'
    C_LIFE = '\033[90m'


# ============================================================================
# BPF C program
# ============================================================================
bpf_text_template = r"""
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/fs.h>
#include <linux/mm_types.h>
#include <linux/string.h>
#include <linux/ptrace.h>
#include <uapi/linux/ptrace.h>
#include <linux/binfmts.h>
#include <linux/nsproxy.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/ipv6.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/in.h>

#ifndef PROT_READ
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4
#endif
#ifndef O_WRONLY
#define O_WRONLY 00000001
#define O_RDWR   00000002
#define O_TRUNC  00001000
#endif
#define WRITE_INTENT_MASK (O_WRONLY | O_RDWR | O_TRUNC)
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

/* Injected by the loader. */
#define FILTER_TGID YOUR_PID_GOES_HERE
#define COALESCE_TTL_NS COALESCE_TTL_GOES_HERE

#define TASK_COMM_LEN 16
/* 384 B of event data: an exec path up to 127 B and a file path up to 375 B.  A path cut
   short names a different artifact key than the open that wrote it, and recall then
   cannot join the two. */
#define DATA_BUF_LEN_MAX 384
#define EXEC_PATH_LEN 128
#define MAX_ARGS 8
#define ARG_LEN 32
#define REN_NAME_LEN 188

/* the projection is *bounded*, not zero-copy.  1024 B spans the request
   line, a TLS ClientHello and a DNS question, and caps how much of a conversation
   can ever reach the log. */
#define MAX_L7 1024
#define L7_CHUNK 256
#define MAX_SEGS 4

/* ---------------- event type ids (shared with userspace) ---------------- */
#define EV_EXEC 0
#define EV_OPEN 1
#define EV_CONNECT 2
#define EV_MEMFD 5
#define EV_INJECT 6
#define EV_DELETE 7
#define EV_SETUID 8
#define EV_MMAP 9
#define EV_MPROTECT 10
#define EV_BIND 11   /* announces socket-key -> owner binding */
#define EV_FORK 12
#define EV_EXIT 13   /* closes a Process Tombstone */
#define EV_RENAME 14 /* renameat2: artifact also filed under its new path */
#define EV_LINK 15   /* linkat: artifact also filed under its new path */
#define EV_ACCEPT 16 /* accept(): the incoming flow and its owner, recorded by the hook */

/* ---------------- attribution tags ---------------- */
#define A_EXACT 1
#define A_DEGRADED 2

/* =========================================================================
 * Security context of the process at the moment of a kernel transition:
 * timestamp, PID, PPID, UID, cgroup id and an identity for the running binary.
 * H(bin) is anchored here as the binary's inode identity; the cryptographic
 * digest itself is computed once per identity in userspace and cached.  An
 * in-kernel SHA-256 over a whole binary is not a thing the verifier will take.
 * ========================================================================= */
struct csec_t {
    u64 ts;             /* bpf_ktime_get_boot_ns at the kernel transition */
    u64 pid;
    u64 ppid;
    u64 cgroup_id;      /* persistent container identity anchor */
    u32 uid;
    u32 netns;
    u64 bin_dev;        /* H(bin) part 1: superblock device */
    u64 bin_ino;        /* H(bin) part 2: inode number */
    u64 bin_gen;        /* H(bin) part 3: i_generation, defeats inode reuse */
    u64 start_ns;       /* task start_boottime: process start time, defeats PID reuse */
    char comm[TASK_COMM_LEN];
};

/* Per-socket kernel storage: the whole point of the design.  Packet and syscall
   reach the same kernel object rather than the same tuple. */
/* compile-time check that the word-sized copy above is exact */
typedef char kexdr_csec_wordsize_check[(sizeof(struct csec_t) % 8 == 0) ? 1 : -1];

/* One reassembly window per direction (Section 4.3): up to 1024 B, taken from the
   first MAX_SEGS in-order segments sent in that direction.  The two directions carry
   independent TCP sequence spaces, so they cannot share a buffer or a next_seq. */
struct dir_win_t {
    u32 l7_len;         /* bytes accumulated in this direction's window */
    u32 next_seq;       /* expected TCP seq: enforces in-sequence assembly */
    u16 seg_count;
    u8  window_closed;
    u8  emitted_l7;
    u8  cut;            /* a segment did not fit: the window holds a prefix only */
};

struct sk_ctx_t {
    struct csec_t sec;
    u64 cookie;         /* kappa part 2, latched lazily on the first packet */
    u64 last_report_ns; /* per-socket coalescing of flow records */
    struct dir_win_t win[2];   /* [0] ingress, [1] egress */
    u8  bind_emitted;
    u8  l7_proto;
    u8  passive;        /* 1 if bound at accept(), 0 if bound at connect() */
    u8  pad[5];
    /* L7_CHUNK bytes of slack past MAX_L7 in each direction.  Nothing ever reports more
       than that direction's l7_len; the tail exists so that (off & (MAX_L7-1)) + L7_CHUNK
       stays inside the map value for every masked offset, which lets the verifier
       accept the append without relying on branch refinement surviving a spill. */
    u8  l7_buf[2][MAX_L7 + L7_CHUNK];
};

#ifdef KEXDR_KAPPA
BPF_SK_STORAGE(sk_ctx_map, struct sk_ctx_t);
#endif

/* ---------------- syscall event ---------------- */
struct exec_data_t   { char filename[EXEC_PATH_LEN]; char args[MAX_ARGS][ARG_LEN]; };
struct connect_data_t{ u32 daddr; u16 dport; u16 family; u8 daddr6[16];
                       u64 cookie; char _pad[DATA_BUF_LEN_MAX - 34]; };
struct open_data_t   { char filename[DATA_BUF_LEN_MAX]; };   /* memfd name, ptrace args */
/* File opens carry the open flags, so write intent (O_WRONLY, O_RDWR, O_TRUNC) can be
   told from a read, and the directory fd, so userspace can normalise a relative path. */
struct file_data_t   { u32 flags; s32 dfd; char filename[DATA_BUF_LEN_MAX - 8]; };
/* renameat2 / linkat: both paths, so the artifact is also filed under its new path. */
struct rename_data_t { s32 olddfd; s32 newdfd; char oldname[REN_NAME_LEN]; char newname[REN_NAME_LEN]; };
struct unlink_data_t { char filename[DATA_BUF_LEN_MAX]; };
struct setuid_data_t { u32 target_uid; };
/* `reserved` was a comm-keyed JIT flag.  The allowlist is keyed by binary hash and path,
   which the kernel cannot compute, so the decision is made in userspace. */
struct mmap_data_t   { u64 addr; u64 len; u32 prot; u32 flags; u8 wx_now; u8 wx_promoted; u8 reserved; u8 pad; };
struct life_data_t   { u64 child_pid; u64 exit_code; };
/* accept(): both ends of the new connection, so a flow the network stream missed is
   still recorded with its owner (Sec. 4.3, Deployment). */
struct accept_data_t { u32 daddr; u32 saddr; u16 dport; u16 lport; u16 family; u16 _r;
                       u8 daddr6[16]; u8 saddr6[16]; };

struct __attribute__((packed)) syscall_event_t {
    struct csec_t sec;
    u32 event_type;
    u32 arg_count;
    union {
        struct exec_data_t exec;
        struct connect_data_t connect;
        struct open_data_t open;
        struct file_data_t file;
        struct rename_data_t rename;
        struct unlink_data_t unlink;
        struct setuid_data_t setuid;
        struct mmap_data_t mmap_evt;
        struct life_data_t life;
        struct accept_data_t acc;
    } data;
};

/* userspace parses the payload with DATA_LEN = DATA_BUF_LEN_MAX: keep them equal */
typedef char kexdr_data_len_check[(sizeof(((struct syscall_event_t *)0)->data) == DATA_BUF_LEN_MAX) ? 1 : -1];

/* ---------------- network event ---------------- */
struct __attribute__((packed)) network_event_t {
    struct csec_t sec;      /* zeroed when attribution == A_DEGRADED */
    u64 cookie;             /* kappa part 2 */
    u64 timestamp;
    u32 netns;              /* kappa part 1, and the kappa5 netns component.
                               Non-zero only on the exact path: see the degraded
                               branch below for why it cannot be filled otherwise. */
    u8  ip_ver;
    u8  attribution;        /* A_EXACT | A_DEGRADED */
    u8  protocol;           /* L4 */
    u8  app_protocol;       /* coarse in-kernel class; decoding is userspace */
    u32 src_ip;  u32 dst_ip;
    u8  src_ip6[16]; u8 dst_ip6[16];
    u16 src_port; u16 dst_port;
    u16 payload_len;        /* bytes of window actually captured */
    u8  ip_ttl; u8 tcp_flags;
    u8  egress;
    u8  seg_count;
    u8  truncated;          /* window filled or segment budget exhausted */
    u8  passive;
    u8  l7_dir;             /* direction the shipped payload was captured in */
    u8  ip_frag;            /* 1: IP fragment, no L7 (falls back to L4) */
    u8  raw_payload[MAX_L7];
};

/* execve / connect / mmap ride a reserved ring and were never dropped;
   the bulk ring absorbs the repetitive openat and packet records. */
BPF_PERF_OUTPUT(prio_events);
BPF_PERF_OUTPUT(syscall_events);
BPF_PERF_OUTPUT(network_events);

BPF_PERCPU_ARRAY(syscall_buffer, struct syscall_event_t, 1);
BPF_PERCPU_ARRAY(network_buffer, struct network_event_t, 1);

/* Self-identification latch: the exclusion keys on the probe's TGID
   *and* its start_boottime, both captured in kernel at load time, so it cannot be
   inherited by a task that recycles our PID. */
struct self_id_t { u64 tgid; u64 start_boottime; u8 latched; };
BPF_ARRAY(self_id, struct self_id_t, 1);

/* mprotect W->X promotion tracking, fixed capacity by construction. */
struct wrange_t { u64 addr; u64 len; u64 ts; };
struct wkey_t   { u64 pid; u64 page; };
/* Keyed by <pid, first page>, not by pid alone.  One slot per process is wrong twice
   over: a process holds many writable mappings at once, and any later allocation --
   including whatever the runtime does between the write and the mprotect -- evicts the
   range the promotion check is about to look for. */
BPF_TABLE("lru_hash", struct wkey_t, struct wrange_t, writable_ranges, 8192);

/* mmap is recorded on EXIT, because sys_enter_mmap carries only the caller's address
   *hint*, which is NULL for every anonymous mapping.  Registering that hint means the
   later mprotect looks up page 0 and never matches. */
struct mmap_pend_t { u64 len; u32 prot; u32 flags; };
BPF_HASH(mmap_pending, u64, struct mmap_pend_t, 10240);

/* Per-artifact coalescing. key = pid ^ hash(path) */
BPF_TABLE("lru_hash", u64, u64, artifact_seen, 65536);

/* No JIT map in kernel: the allowlist is keyed by binary hash and path (Section 4.1),
   and a process name is attacker-chosen.  Userspace applies it to every W+X record. */

/* ========================================================================= */
/* helpers */
/* ========================================================================= */

static __always_inline int is_self(void)
{
    u64 tgid = bpf_get_current_pid_tgid() >> 32;
    if (tgid != FILTER_TGID)
        return 0;

    u32 z = 0;
    struct self_id_t *s = self_id.lookup(&z);
    if (!s || !s->latched)
        return 1;   /* pre-latch: our own TGID, conservative */

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    u64 sb = 0;
    bpf_probe_read_kernel(&sb, sizeof(sb), &t->start_boottime);
    return sb == s->start_boottime;
}

static __always_inline u32 task_netns(struct task_struct *t)
{
    u32 inum = 0;
    struct nsproxy *ns = NULL;
    struct net *net = NULL;
    bpf_probe_read_kernel(&ns, sizeof(ns), &t->nsproxy);
    if (!ns) return 0;
    bpf_probe_read_kernel(&net, sizeof(net), &ns->net_ns);
    if (!net) return 0;
    bpf_probe_read_kernel(&inum, sizeof(inum), &net->ns.inum);
    return inum;
}

/* H(bin) anchor: <s_dev, i_ino, i_ctime> of the currently mapped executable. */
static __always_inline void fill_binary_identity(struct task_struct *t, struct csec_t *sec)
{
    struct mm_struct *mm = NULL;
    struct file *exe = NULL;
    struct inode *inode = NULL;
    struct super_block *sb = NULL;

    bpf_probe_read_kernel(&mm, sizeof(mm), &t->mm);
    if (!mm) return;
    bpf_probe_read_kernel(&exe, sizeof(exe), &mm->exe_file);
    if (!exe) return;
    bpf_probe_read_kernel(&inode, sizeof(inode), &exe->f_inode);
    if (!inode) return;

    bpf_probe_read_kernel(&sec->bin_ino, sizeof(u64), &inode->i_ino);
    bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
    if (sb) {
        u32 dev = 0;
        bpf_probe_read_kernel(&dev, sizeof(dev), &sb->s_dev);
        sec->bin_dev = (u64)dev;
    }
    /* i_generation rather than i_ctime: the ctime field was renamed __i_ctime in 6.6
       and its layout is not stable across 5.8-6.8.  Inode generation
       lists inode generation as a key component anyway. */
    u32 gen = 0;
    bpf_probe_read_kernel(&gen, sizeof(gen), &inode->i_generation);
    sec->bin_gen = (u64)gen;
}

/* Fills the security context synchronously with the transition it describes. */
static __always_inline void fill_csec(struct csec_t *sec)
{
    u64 id_pid = bpf_get_current_pid_tgid();
    u64 id_uid = bpf_get_current_uid_gid();

    sec->ts = bpf_ktime_get_boot_ns();
    sec->pid = id_pid >> 32;
    sec->uid = id_uid & 0xFFFFFFFF;
    sec->cgroup_id = bpf_get_current_cgroup_id();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    sec->ppid = 0;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        pid_t ptgid = 0;
        bpf_probe_read_kernel(&ptgid, sizeof(ptgid), &parent->tgid);
        sec->ppid = (u64)ptgid;
    }
    sec->netns = task_netns(task);
    bpf_probe_read_kernel(&sec->start_ns, sizeof(sec->start_ns), &task->start_boottime);
    fill_binary_identity(task, sec);
    bpf_get_current_comm(&sec->comm, sizeof(sec->comm));
}

/* The BPF backend cannot lower a call to memset, and clang emits one for any
   object past its inline threshold -- every event struct here is over it.  So the
   zeroing is written as explicit stores with a compile-time constant length, which
   fully unrolls.  The two 1 KB payload buffers are deliberately NOT cleared: both
   are read by userspace only up to their explicit length field, and clearing them
   on every packet would cost more than it protects. */
#define KEXDR_BZERO(p, nbytes) do { \
    u8 *__q = (u8 *)(p); \
    _Pragma("unroll")                                                    \
    for (int __i = 0; __i < (int)(nbytes); __i++) __q[__i] = 0;          \
} while (0)

/* Same reasoning for the security-context copies: 88 B sits close to clang's inline threshold
   for memcpy, and a libcall there would fail the same way.  Both endpoints are at
   offset 0 of an 8-aligned map value, so the word-sized copy is aligned. */
#define KEXDR_BCOPY_CSEC(dst, src) do { \
    u64 *__d = (u64 *)(void *)(dst); \
    const u64 *__s = (const u64 *)(const void *)(src); \
    _Pragma("unroll")                                                    \
    for (int __i = 0; __i < (int)(sizeof(struct csec_t) / 8); __i++)     \
        __d[__i] = __s[__i];                                             \
} while (0)

/* Packet context has no process helpers (CGROUP_SKB exposes neither
   bpf_get_current_pid_tgid nor _comm nor _uid_gid on 6.8, measured), and `current` in
   an ingress softirq is not the peer anyway.  Anything emitted from there must carry
   the context that was latched on the socket, so the two constructors are separate. */
#define KEXDR_BCOPY_L7(dst, src) do { \
    u64 *__d = (u64 *)(void *)(dst); \
    const u64 *__s = (const u64 *)(const void *)(src); \
    _Pragma("unroll")                                                    \
    for (int __i = 0; __i < (int)(MAX_L7 / 8); __i++) __d[__i] = __s[__i]; \
} while (0)

static __always_inline struct syscall_event_t *new_event_raw(u32 type)
{
    u32 key = 0;
    struct syscall_event_t *e = syscall_buffer.lookup(&key);
    if (!e) return NULL;
    KEXDR_BZERO(e, sizeof(*e));
    e->event_type = type;
    return e;
}

static __always_inline struct syscall_event_t *new_event(u32 type)
{
    struct syscall_event_t *e = new_event_raw(type);
    if (!e) return NULL;
    fill_csec(&e->sec);
    return e;
}

/* djb2 over a bounded prefix; used only as a coalescing key, never as evidence. */
static __always_inline u64 str_hash(const char *s, int max)
{
    u64 h = 5381;
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (i >= max) break;
        char c = s[i];
        if (c == 0) break;
        h = ((h << 5) + h) + (u64)c;
    }
    return h;
}

/* repeated accesses to the same artifact by the same process collapse
   in kernel.  This is a collection policy, not a detection policy: the first access
   in each TTL window is always emitted. */
static __always_inline int artifact_is_new(u64 pid, u64 h)
{
    u64 key = pid ^ (h << 1);
    u64 now = bpf_ktime_get_boot_ns();
    u64 *prev = artifact_seen.lookup(&key);
    if (prev && (now - *prev) < COALESCE_TTL_NS)
        return 0;
    artifact_seen.update(&key, &now);
    return 1;
}

/* ========================================================================= */
/* execution provenance and privilege transitions */
/* ========================================================================= */

/* Shared by openat and openat2.  Repeated reads of one artifact by one process are
   coalesced; a write-intent open is coalesced separately, so a read never hides the
   later write that turns the file into an artifact worth recalling. */
static __always_inline void emit_file_open(void *ctx, int dfd, const char __user *fname, u64 flags)
{
    struct syscall_event_t *event = new_event(EV_OPEN);
    if (!event) return;
    event->data.file.flags = (u32)flags;
    event->data.file.dfd = dfd;
    bpf_probe_read_user_str(&event->data.file.filename, sizeof(event->data.file.filename), fname);

    u64 h = str_hash(event->data.file.filename, DATA_BUF_LEN_MAX - 8);
    if (flags & WRITE_INTENT_MASK) h ^= 0x9e3779b97f4a7c15ULL;
    if (!artifact_is_new(event->sec.pid, h)) return;
    syscall_events.perf_submit(ctx, event, sizeof(*event));
}

/* execve is recorded when it SUCCEEDS.  The entry hook keeps the path and argv; the
   exit hook emits the record only if the call returned 0.  A shell or execvp() tries
   every PATH entry in turn, and each failed attempt would otherwise appear as an exec of
   a binary that does not exist.  The exit hook also runs in the new image, so the
   record's binary hash and comm are those of the program that now runs. */
BPF_TABLE("lru_hash", u32, struct exec_data_t, exec_pending, 10240);

#define KEXDR_BCOPY_EXEC(dst, src) do { \
    u64 *__d = (u64 *)(void *)(dst); \
    const u64 *__s = (const u64 *)(const void *)(src); \
    _Pragma("unroll")                                                    \
    for (int __i = 0; __i < (int)(sizeof(struct exec_data_t) / 8); __i++) \
        __d[__i] = __s[__i];                                             \
} while (0)

static __always_inline int exec_enter(const char __user *filename,
                                      const char __user *const __user *argp)
{
    if (is_self()) return 0;
    /* the per-CPU event buffer serves as scratch: exec_data_t is too big for the stack */
    struct syscall_event_t *scratch = new_event_raw(EV_EXEC);
    if (!scratch) return 0;
    bpf_probe_read_user_str(&scratch->data.exec.filename,
                            sizeof(scratch->data.exec.filename), filename);
    const char __user *arg = NULL;
    #pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        if (bpf_probe_read_user(&arg, sizeof(arg), &argp[i]) != 0) break;
        if (!arg) break;
        bpf_probe_read_user_str(scratch->data.exec.args[i], ARG_LEN, arg);
    }
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    exec_pending.update(&tgid, &scratch->data.exec);
    return 0;
}

static __always_inline int exec_exit(void *ctx, long ret)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct exec_data_t *x = exec_pending.lookup(&tgid);
    if (!x) return 0;
    if (ret != 0) {                      /* failed: no exec happened */
        exec_pending.delete(&tgid);
        return 0;
    }
    struct syscall_event_t *event = new_event(EV_EXEC);
    if (!event) {
        exec_pending.delete(&tgid);
        return 0;
    }
    KEXDR_BCOPY_EXEC(&event->data.exec, x);
    exec_pending.delete(&tgid);
    #pragma unroll
    for (int i = 0; i < MAX_ARGS; i++)
        if (event->data.exec.args[i][0]) event->arg_count = i + 1;
    /* reserved ring: execve is never dropped under overload */
    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_exec_syscall(struct tracepoint__syscalls__sys_enter_execve *ctx)
{
    return exec_enter((const char __user *)ctx->filename, ctx->argv);
}

int trace_exec_exit(struct tracepoint__syscalls__sys_exit_execve *ctx)
{
    return exec_exit(ctx, ctx->ret);
}

/* execveat runs fexecve(), the usual way to run a memfd payload (AT_EMPTY_PATH with an
   empty path); userspace then names the image from /proc/<pid>/exe. */
int trace_execveat_syscall(struct tracepoint__syscalls__sys_enter_execveat *ctx)
{
    return exec_enter((const char __user *)ctx->filename, ctx->argv);
}

int trace_execveat_exit(struct tracepoint__syscalls__sys_exit_execveat *ctx)
{
    return exec_exit(ctx, ctx->ret);
}

int trace_fork(struct tracepoint__sched__sched_process_fork *ctx)
{
    if (is_self()) return 0;
    struct syscall_event_t *event = new_event(EV_FORK);
    if (!event) return 0;
    event->data.life.child_pid = (u64)ctx->child_pid;
    /* Lineage Ledger input: every observed parent-child relation. */
    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_exit(struct tracepoint__sched__sched_process_exit *ctx)
{
    if (is_self()) return 0;
    u64 id = bpf_get_current_pid_tgid();
    /* thread exits are noise; only the thread-group leader closes a Tombstone */
    if ((id >> 32) != (id & 0xFFFFFFFF)) return 0;

    struct syscall_event_t *event = new_event(EV_EXIT);
    if (!event) return 0;
    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_openat_syscall(struct tracepoint__syscalls__sys_enter_openat *ctx)
{
    /* Self-latch: the loader opens a sentinel immediately after attach,
       and we capture our own start_boottime in kernel rather than trusting a value
       handed down from userspace. */
    u64 tgid = bpf_get_current_pid_tgid() >> 32;
    if (tgid == FILTER_TGID) {
        u32 z = 0;
        struct self_id_t *s = self_id.lookup(&z);
        if (s && !s->latched) {
            struct task_struct *t = (struct task_struct *)bpf_get_current_task();
            u64 sb = 0;
            bpf_probe_read_kernel(&sb, sizeof(sb), &t->start_boottime);
            s->tgid = tgid;
            s->start_boottime = sb;
            s->latched = 1;
        }
        return 0;
    }
    if (is_self()) return 0;
    emit_file_open(ctx, (int)ctx->dfd, (const char __user *)ctx->filename, (u64)ctx->flags);
    return 0;
}

/* openat2 carries its flags in a user-space struct open_how. */
int trace_openat2_syscall(struct tracepoint__syscalls__sys_enter_openat2 *ctx)
{
    if (is_self()) return 0;
    u64 flags = 0;
    bpf_probe_read_user(&flags, sizeof(flags), (void *)ctx->how);   /* open_how.flags */
    emit_file_open(ctx, (int)ctx->dfd, (const char __user *)ctx->filename, flags);
    return 0;
}

/* renameat2 and linkat file the artifact under its new path as well.  Never coalesced:
   both are rare, and each one moves an artifact key. */
static __always_inline int emit_rename(void *ctx, u32 type, int olddfd, const char __user *oldname,
                                       int newdfd, const char __user *newname)
{
    struct syscall_event_t *event = new_event(type);
    if (!event) return 0;
    event->data.rename.olddfd = olddfd;
    event->data.rename.newdfd = newdfd;
    bpf_probe_read_user_str(&event->data.rename.oldname, sizeof(event->data.rename.oldname), oldname);
    bpf_probe_read_user_str(&event->data.rename.newname, sizeof(event->data.rename.newname), newname);
    syscall_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_renameat2_syscall(struct tracepoint__syscalls__sys_enter_renameat2 *ctx)
{
    if (is_self()) return 0;
    return emit_rename(ctx, EV_RENAME, (int)ctx->olddfd, (const char __user *)ctx->oldname,
                       (int)ctx->newdfd, (const char __user *)ctx->newname);
}

int trace_linkat_syscall(struct tracepoint__syscalls__sys_enter_linkat *ctx)
{
    if (is_self()) return 0;
    return emit_rename(ctx, EV_LINK, (int)ctx->olddfd, (const char __user *)ctx->oldname,
                       (int)ctx->newdfd, (const char __user *)ctx->newname);
}

/* connect() is kept as a *syscall* record because it states intent (the logical
   destination the process asked for) even when the flow is later rewritten by a
   proxy or SNAT rule.  Ownership itself is not established here — sk_storage is. */
int trace_connect_syscall(struct tracepoint__syscalls__sys_enter_connect *ctx)
{
    if (is_self()) return 0;

    const struct sockaddr __user *uaddr = (const struct sockaddr __user *)ctx->uservaddr;
    if (!uaddr) return 0;

    struct syscall_event_t *event = new_event(EV_CONNECT);
    if (!event) return 0;

    u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family);
    event->data.connect.family = family;

    if (family == AF_INET) {
        struct sockaddr_in a4 = {};
        bpf_probe_read_user(&a4, sizeof(a4), uaddr);
        event->data.connect.daddr = a4.sin_addr.s_addr;
        event->data.connect.dport = bpf_ntohs(a4.sin_port);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 a6 = {};
        bpf_probe_read_user(&a6, sizeof(a6), uaddr);
        __builtin_memcpy(event->data.connect.daddr6, &a6.sin6_addr, 16);
        event->data.connect.dport = bpf_ntohs(a6.sin6_port);
    } else {
        return 0;
    }
    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

/* ========================================================================= */
/* memory semantics for fileless threats */
/* ========================================================================= */

/* mmap is split across enter and exit.  sys_enter_mmap has the prot bits but not the
   address: its `addr` argument is only the caller's hint, and every anonymous mapping
   passes NULL there.  Recording that hint registers page 0, so the mprotect promotion
   check below never finds anything -- which is exactly what a ground-truth test of the
   deferred W->X pattern reports as a miss. */
int trace_mmap_syscall(struct tracepoint__syscalls__sys_enter_mmap *ctx)
{
    if (is_self()) return 0;

    u32 prot = (u32)ctx->prot;
    if (!(prot & PROT_WRITE))
        return 0;                       /* nothing we track starts read-only */

    u64 id = bpf_get_current_pid_tgid();
    struct mmap_pend_t p = {};
    p.len = (u64)ctx->len;
    p.prot = prot;
    p.flags = (u32)ctx->flags;
    mmap_pending.update(&id, &p);
    return 0;
}

int trace_mmap_exit(struct tracepoint__syscalls__sys_exit_mmap *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    struct mmap_pend_t *p = mmap_pending.lookup(&id);
    if (!p) return 0;

    u64 addr = (u64)ctx->ret;
    u32 prot = p->prot;
    u64 len = p->len;
    u32 mflags = p->flags;     /* copied before the delete: p must not be used after it */
    mmap_pending.delete(&id);

    if (addr == 0 || addr > 0xfffffffffffff000ULL)
        return 0;                       /* mmap failed; ret is a negative errno */

    u64 pid = id >> 32;

    /* Writable-but-not-executable ranges are remembered, not reported: they are the
       first half of the deferred W->X pattern that trace_mprotect_syscall looks for. */
    if (!(prot & PROT_EXEC)) {
        struct wkey_t k = {};
        k.pid = pid;
        k.page = addr >> 12;
        struct wrange_t w = {};
        w.addr = addr;
        w.len = len;
        w.ts = bpf_ktime_get_boot_ns();
        writable_ranges.update(&k, &w);
        return 0;
    }

    /* A mapping is only an injection indicator when it is writable AND executable.
       Requiring both matters: a filter on PROT_EXEC alone reports every ordinary
       library mapping -- a dozen or more per dynamically linked exec, carrying no path
       and so no provenance value -- on the reserved ring that exists to keep execve and
       connect from being crowded out. */
    struct syscall_event_t *event = new_event(EV_MMAP);
    if (!event) return 0;

    event->data.mmap_evt.addr = addr;
    event->data.mmap_evt.len = len;
    event->data.mmap_evt.prot = prot;
    event->data.mmap_evt.flags = mflags;
    event->data.mmap_evt.wx_now = 1;

    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

/* the dominant loader pattern defers the W->X promotion to a second call,
   so mmap alone misses it.  Fixed-capacity per-PID LRU of previously writable ranges. */
int trace_mprotect_syscall(struct tracepoint__syscalls__sys_enter_mprotect *ctx)
{
    if (is_self()) return 0;

    u32 prot = (u32)ctx->prot;
    if (!(prot & PROT_EXEC)) return 0;

    u64 pid = bpf_get_current_pid_tgid() >> 32;
    u64 addr = (u64)ctx->start;
    u64 len = (u64)ctx->len;

    /* mprotect may target an offset inside the mapping rather than its base, so walk
       back a bounded number of pages looking for a registered range that contains it.
       Bounded by construction: 16 lookups, only on mprotect, which is rare. */
    u8 promoted = 0;
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        struct wkey_t k = {};
        k.pid = pid;
        k.page = (addr >> 12) - (u64)i;
        struct wrange_t *w = writable_ranges.lookup(&k);
        if (w && addr >= w->addr && addr < (w->addr + w->len)) {
            promoted = 1;
            break;
        }
    }

    /* X-only on a range never seen writable is ordinary library loading; the
       promotion case is the one worth a record. */
    if (!promoted && !(prot & PROT_WRITE)) return 0;

    struct syscall_event_t *event = new_event(EV_MPROTECT);
    if (!event) return 0;
    event->data.mmap_evt.addr = addr;
    event->data.mmap_evt.len = len;
    event->data.mmap_evt.prot = prot;
    event->data.mmap_evt.wx_now = (prot & PROT_WRITE) ? 1 : 0;
    event->data.mmap_evt.wx_promoted = promoted;

    prio_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_memfd_create_syscall(struct tracepoint__syscalls__sys_enter_memfd_create *ctx)
{
    if (is_self()) return 0;
    struct syscall_event_t *event = new_event(EV_MEMFD);
    if (!event) return 0;
    bpf_probe_read_user_str(&event->data.open.filename,
                            sizeof(event->data.open.filename),
                            (const char __user *)ctx->uname);
    syscall_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_ptrace_syscall(struct tracepoint__syscalls__sys_enter_ptrace *ctx)
{
    if (is_self()) return 0;
    struct syscall_event_t *event = new_event(EV_INJECT);
    if (!event) return 0;
    /* request code and target PID distinguish benign debugging from hijacking */
    u64 raw[2];
    raw[0] = (u64)ctx->request;
    raw[1] = (u64)ctx->pid;
    bpf_probe_read_kernel(event->data.open.filename, sizeof(raw), raw);
    syscall_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_unlinkat_syscall(struct tracepoint__syscalls__sys_enter_unlinkat *ctx)
{
    if (is_self()) return 0;
    struct syscall_event_t *event = new_event(EV_DELETE);
    if (!event) return 0;
    event->data.file.flags = (u32)ctx->flag;
    event->data.file.dfd = (int)ctx->dfd;
    bpf_probe_read_user_str(&event->data.file.filename,
                            sizeof(event->data.file.filename),
                            (const char __user *)ctx->pathname);
    /* anti-forensics indicator: never coalesced */
    syscall_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_setuid_syscall(struct tracepoint__syscalls__sys_enter_setuid *ctx)
{
    if (is_self()) return 0;
    struct syscall_event_t *event = new_event(EV_SETUID);
    if (!event) return 0;
    event->data.setuid.target_uid = (u32)ctx->uid;
    syscall_events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

/* =========================================================================
 * socket-unique attribution.  kappa = <netns, socket cookie>
 * ========================================================================= */

static __always_inline void stamp_socket(struct sk_ctx_t *v, u8 passive)
{
    /* Everything ahead of l7_buf; each direction's buffer is bounded by its own l7_len,
       which is reset here. */
    KEXDR_BZERO(v, __builtin_offsetof(struct sk_ctx_t, l7_buf));
    fill_csec(&v->sec);
    v->passive = passive;
}

#ifdef KEXDR_KAPPA
/* Active open.
   fentry runs on the caller's own connect() stack, so bpf_get_current_* refer to the
   connecting process even when the connect is non-blocking.  A SOCK_OPS program cannot
   be used here: on 6.8 that program type exposes neither the process-context helpers
   needed to build the security context nor bpf_sk_storage_get. */
#ifdef KEXDR_KAPPA_TRACING
KFUNC_PROBE(tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
    if (!sk) return 0;
    if (is_self()) return 0;
    struct sk_ctx_t *v = sk_ctx_map.sk_storage_get(sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!v) return 0;
    stamp_socket(v, 0);
    return 0;
}

KFUNC_PROBE(tcp_v6_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
    if (!sk) return 0;
    if (is_self()) return 0;
    struct sk_ctx_t *v = sk_ctx_map.sk_storage_get(sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!v) return 0;
    stamp_socket(v, 0);
    return 0;
}

/* These two must be fentry/fexit, not kprobes.  bpf_sk_storage_get is exposed to
   BPF_PROG_TYPE_TRACING only: a kprobe asking for it fails to load with
   "unknown func bpf_sk_storage_get#107".  fentry/fexit also hand us a BTF-typed
   struct sock * rather than a scalar dug out of pt_regs.  The cost is that the
   argument lists below must match the kernel's prototypes, so this block is compiled
   separately and dropped if it does not.

   A listening socket has no owner until its handshake completes, which is why the
   write for a passive open happens at accept rather than at listen. */
#ifdef KEXDR_ACCEPT_ARG
/* 6.10 and later: inet_csk_accept(struct sock *sk, struct proto_accept_arg *arg) */
struct proto_accept_arg;
KRETFUNC_PROBE(inet_csk_accept, struct sock *lsk, struct proto_accept_arg *arg,
               struct sock *ret)
#else
KRETFUNC_PROBE(inet_csk_accept, struct sock *lsk, int flags, int *err, bool kern,
               struct sock *ret)
#endif
{
    if (!ret) return 0;
    if (is_self()) return 0;

    struct sk_ctx_t *v = sk_ctx_map.sk_storage_get(ret, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!v) return 0;
    stamp_socket(v, 1);

    /* The accept is also a record of its own: the owner, which ran this accept, and
       both ends of the connection. */
    struct syscall_event_t *e = new_event(EV_ACCEPT);
    if (!e) return 0;
    u16 fam = 0, dport = 0, lport = 0;
    bpf_probe_read_kernel(&fam, sizeof(fam), &ret->__sk_common.skc_family);
    bpf_probe_read_kernel(&dport, sizeof(dport), &ret->__sk_common.skc_dport);
    bpf_probe_read_kernel(&lport, sizeof(lport), &ret->__sk_common.skc_num);
    e->data.acc.family = fam;
    e->data.acc.dport = bpf_ntohs(dport);
    e->data.acc.lport = lport;
    if (fam == AF_INET) {
        bpf_probe_read_kernel(&e->data.acc.daddr, 4, &ret->__sk_common.skc_daddr);
        bpf_probe_read_kernel(&e->data.acc.saddr, 4, &ret->__sk_common.skc_rcv_saddr);
    } else {
        bpf_probe_read_kernel(e->data.acc.daddr6, 16, &ret->__sk_common.skc_v6_daddr);
        bpf_probe_read_kernel(e->data.acc.saddr6, 16, &ret->__sk_common.skc_v6_rcv_saddr);
    }
    prio_events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}

/* Connected UDP carries most DNS traffic and takes the same path.  Only a CONNECTED
   socket is stamped: an unconnected datagram socket can talk to many peers, so its
   packets have no single owning flow and fall back to the five-tuple, tagged degraded.
   For UDP the kernel marks a connected socket with TCP_ESTABLISHED. */
#ifndef TCP_ESTABLISHED
#define TCP_ESTABLISHED 1
#endif
static __always_inline int stamp_connected_udp(struct sock *sk)
{
    if (!sk) return 0;
    if (is_self()) return 0;
    if (sk->__sk_common.skc_state != TCP_ESTABLISHED) return 0;

    struct sk_ctx_t *v = sk_ctx_map.sk_storage_get(sk, 0, 0);
    if (v) return 0;   /* already owned: the creator keeps it */
    v = sk_ctx_map.sk_storage_get(sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!v) return 0;
    stamp_socket(v, 0);
    return 0;
}

KFUNC_PROBE(udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
    return stamp_connected_udp(sk);
}

KFUNC_PROBE(udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
    return stamp_connected_udp(sk);
}
#endif /* KEXDR_KAPPA_TRACING */
#endif /* KEXDR_KAPPA */

/* ---------------- bounded L7 projection ---------------- */

/* Coarse in-kernel classification only.  Structured decoding into HTTP/TLS/DNS/SSH/
   MySQL/PostgreSQL/Redis/SMB/FTP/LDAP/ICMP is deferred to userspace over the payload
   already captured here. */
#define L7_UNKNOWN 0
#define L7_HTTP 1
#define L7_SSH 3
#define L7_FTP 4
#define L7_SMB 6
#define L7_DNS 7
#define L7_MYSQL 8
#define L7_PGSQL 9
#define L7_REDIS 10
#define L7_LDAP 11
#define L7_ICMP 13
#define L7_TLS 14
#define L7_QUIC 20   /* reported unresolved: no application-layer destination */

static __always_inline u8 classify_window(u8 *buf, u32 len, u16 sport, u16 dport, u8 l4)
{
    if (l4 == IPPROTO_ICMP) return L7_ICMP;

    if (l4 == IPPROTO_UDP) {
        if (dport == 53 || sport == 53) return L7_DNS;
        if (dport == 443 || sport == 443) return L7_QUIC;
        return L7_UNKNOWN;
    }

    if (len >= 3) {
        if (buf[0] == 22 && buf[1] == 3) return L7_TLS;
        if (buf[0] == 'S' && buf[1] == 'S' && buf[2] == 'H') return L7_SSH;
        if (buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T') return L7_HTTP;
        if (buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S') return L7_HTTP;
        if (buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'T') return L7_HTTP;
        if (buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T') return L7_HTTP;
        if (buf[0] == 'D' && buf[1] == 'E' && buf[2] == 'L') return L7_HTTP;
        if (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A') return L7_HTTP;
        if (buf[0] == 'O' && buf[1] == 'P' && buf[2] == 'T') return L7_HTTP;
        if (buf[0] == 'P' && buf[1] == 'A' && buf[2] == 'T') return L7_HTTP;
        if (buf[0] == 'C' && buf[1] == 'O' && buf[2] == 'N') return L7_HTTP;
    }
    if (len >= 4 && buf[0] == 0xfe && buf[1] == 'S' && buf[2] == 'M' && buf[3] == 'B')
        return L7_SMB;
    if (len >= 1 && buf[0] == '*') {
        if (dport == 6379 || sport == 6379) return L7_REDIS;
    }
    if (len >= 1 && buf[0] == 0x30) {
        if (dport == 389 || sport == 389 || dport == 636 || sport == 636) return L7_LDAP;
    }

    /* port-derived last resort; the decoder in userspace still gets the bytes */
    if (dport == 3306 || sport == 3306) return L7_MYSQL;
    if (dport == 5432 || sport == 5432) return L7_PGSQL;
    if (dport == 6379 || sport == 6379) return L7_REDIS;
    if (dport == 21   || sport == 21)   return L7_FTP;
    if (dport == 445  || sport == 445)  return L7_SMB;
    if (dport == 389  || sport == 389)  return L7_LDAP;
    if (dport == 53   || sport == 53)   return L7_DNS;
    return L7_UNKNOWN;
}

/* Appends this packet's payload to the window of direction d (0 ingress, 1 egress). */
static __always_inline int window_append(struct __sk_buff *skb, struct sk_ctx_t *v, u32 d,
                                         u32 poff, u32 plen)
{
    d &= 1;
    /* The offset is bounded by masking rather than by a branch.  Branch refinement
       applies to a register, and clang may spill this value before the test and reload
       the unrefined copy afterwards, in which case the bound never reaches the pointer
       arithmetic and the verifier rejects the access.  A mask is data flow, so whatever
       gets spilled is already bounded. */
    u32 off = v->win[d].l7_len;
    /* The empty asm makes clang forget what it knows about off (for instance, from the
       previous chunk of the same packet), so it cannot drop the mask below as a no-op.
       The verifier needs the mask; it cannot see clang's reasoning. */
    asm volatile("" : "+r"(off));
    off &= (MAX_L7 - 1);
    if (off >= MAX_L7 - L7_CHUNK)
        return 0;

    /* Copy exactly what this packet carries, up to one chunk.  Rounding down to a
       power of two would cut a short record such as a DNS question mid-field.  want is
       masked rather than clamped so its bound also reaches the pointer arithmetic. */
    asm volatile("" : "+r"(plen));
    u32 want = plen & (L7_CHUNK - 1);   /* 0..255 */
    if (plen >= L7_CHUNK)
        want = L7_CHUNK - 1;
    if (want == 0)
        return 0;

    /* off is at most MAX_L7-1 and want at most L7_CHUNK-1, while each direction's buffer
       runs to MAX_L7 + L7_CHUNK, so this is in range for every value either can take. */
    if (bpf_skb_load_bytes(skb, poff, &v->l7_buf[d][off & (MAX_L7 - 1)], want) != 0)
        return 0;
    v->win[d].l7_len = off + want;      /* <= 767 + 255 = 1022 */
    return want;
}

/* Shared IPv4/IPv6 parse + kappa recovery + window management. */
static __always_inline int project_skb(struct __sk_buff *skb, u32 nhoff, u8 egress,
                                       u8 have_sk)
{
    u32 zero = 0;
    struct network_event_t *event = network_buffer.lookup(&zero);
    if (!event) return 0;
    KEXDR_BZERO(event, __builtin_offsetof(struct network_event_t, raw_payload));

    u8 vbyte = 0;
    if (bpf_skb_load_bytes(skb, nhoff, &vbyte, 1) < 0) return 0;
    u8 ver = vbyte >> 4;

    u32 l4_off = 0;
    u8 l4 = 0;
    u16 l3_payload = 0;

    u8 nonfirst_frag = 0;   /* no L4 header in this packet */

    if (ver == 4) {
        u8 ihl = (vbyte & 0x0F) * 4;
        u16 tot = 0, frag = 0;
        if (bpf_skb_load_bytes(skb, nhoff + 2, &tot, 2) < 0) return 0;
        tot = bpf_ntohs(tot);
        bpf_skb_load_bytes(skb, nhoff + 6, &frag, 2);
        frag = bpf_ntohs(frag);
        bpf_skb_load_bytes(skb, nhoff + 8, &event->ip_ttl, 1);
        bpf_skb_load_bytes(skb, nhoff + 9, &l4, 1);
        bpf_skb_load_bytes(skb, nhoff + 12, &event->src_ip, 4);
        bpf_skb_load_bytes(skb, nhoff + 16, &event->dst_ip, 4);
        if (tot < ihl) return 0;
        l3_payload = tot - ihl;
        l4_off = nhoff + ihl;
        event->ip_ver = 4;
        /* IP fragments fall back to L4 (Section 4.3): a first fragment still has its
           ports, a later one has none; neither yields an L7 window. */
        if (frag & 0x3FFF) {
            event->ip_frag = 1;
            if (frag & 0x1FFF) nonfirst_frag = 1;
        }
    } else if (ver == 6) {
        u16 plen6 = 0;
        if (bpf_skb_load_bytes(skb, nhoff + 4, &plen6, 2) < 0) return 0;
        l3_payload = bpf_ntohs(plen6);
        bpf_skb_load_bytes(skb, nhoff + 6, &l4, 1);
        bpf_skb_load_bytes(skb, nhoff + 7, &event->ip_ttl, 1);
        bpf_skb_load_bytes(skb, nhoff + 8, event->src_ip6, 16);
        bpf_skb_load_bytes(skb, nhoff + 24, event->dst_ip6, 16);
        l4_off = nhoff + 40;
        event->ip_ver = 6;

        /* Walk up to 6 extension headers (hop-by-hop, routing, destination options,
           fragment, AH) to reach the transport header.  A chain longer than that, or an
           ESP header, leaves l4 unknown and the packet is not projected. */
        u32 ext = 0;
        #pragma unroll
        for (int i = 0; i < 6; i++) {
            u8 nh = 0, hl = 0;
            if (l4 == 0 || l4 == 43 || l4 == 60) {
                if (bpf_skb_load_bytes(skb, l4_off, &nh, 1) < 0) return 0;
                bpf_skb_load_bytes(skb, l4_off + 1, &hl, 1);
                u32 len = ((u32)hl + 1) * 8;
                l4_off += len; ext += len; l4 = nh;
            } else if (l4 == 44) {
                u16 fo = 0;
                if (bpf_skb_load_bytes(skb, l4_off, &nh, 1) < 0) return 0;
                bpf_skb_load_bytes(skb, l4_off + 2, &fo, 2);
                fo = bpf_ntohs(fo);
                event->ip_frag = 1;
                if (fo & 0xFFF8) nonfirst_frag = 1;
                l4_off += 8; ext += 8; l4 = nh;
            } else if (l4 == 51) {
                if (bpf_skb_load_bytes(skb, l4_off, &nh, 1) < 0) return 0;
                bpf_skb_load_bytes(skb, l4_off + 1, &hl, 1);
                u32 len = ((u32)hl + 2) * 4;
                l4_off += len; ext += len; l4 = nh;
            } else {
                break;
            }
        }
        if (ext > l3_payload) return 0;
        l3_payload -= ext;
    } else {
        return 0;
    }

    u32 poff = 0, plen = 0;
    u32 seq = 0;

    if (nonfirst_frag) {
        /* no transport header: an L4 record without ports or payload */
    } else if (l4 == IPPROTO_TCP) {
        u16 s = 0, d = 0;
        bpf_skb_load_bytes(skb, l4_off, &s, 2);
        bpf_skb_load_bytes(skb, l4_off + 2, &d, 2);
        event->src_port = bpf_ntohs(s);
        event->dst_port = bpf_ntohs(d);
        bpf_skb_load_bytes(skb, l4_off + 4, &seq, 4);
        seq = bpf_ntohl(seq);
        u8 doff_b = 0;
        bpf_skb_load_bytes(skb, l4_off + 12, &doff_b, 1);
        u8 doff = (doff_b >> 4) * 4;
        bpf_skb_load_bytes(skb, l4_off + 13, &event->tcp_flags, 1);
        if (l3_payload > doff) plen = l3_payload - doff;
        poff = l4_off + doff;
        if (event->ip_frag) plen = 0;          /* first fragment: ports only */
    } else if (l4 == IPPROTO_UDP) {
        u16 s = 0, d = 0;
        bpf_skb_load_bytes(skb, l4_off, &s, 2);
        bpf_skb_load_bytes(skb, l4_off + 2, &d, 2);
        event->src_port = bpf_ntohs(s);
        event->dst_port = bpf_ntohs(d);
        if (l3_payload > 8) plen = l3_payload - 8;
        poff = l4_off + 8;
        if (event->ip_frag) plen = 0;
    } else if (l4 == IPPROTO_ICMP || l4 == IPPROTO_ICMPV6) {
        plen = l3_payload;
        poff = l4_off;
        if (event->ip_frag) plen = 0;
    } else {
        return 0;
    }

    event->protocol = l4;
    event->egress = egress;
    event->timestamp = bpf_ktime_get_boot_ns();


    struct sk_ctx_t *v = NULL;
#ifdef KEXDR_KAPPA
    if (have_sk) {
        struct bpf_sock *sk = skb->sk;
        if (sk) {
            sk = bpf_sk_fullsock(sk);
            if (sk)
                v = sk_ctx_map.sk_storage_get(sk, 0, 0);
        }
    }
#endif

    if (!v) {
        /* kappa unavailable: unconnected datagram socket, forwarded traffic, or a
           packet that reached the backlog before accept() returned.  These are tagged
           degraded and carry no owner rather than being guessed at. */
        /* kappa5 = <netns, proto, saddr, sport, daddr, dport>.  The netns component
           is not optional: without it the key is a bare five-tuple, and two containers
           can legitimately hold the same one. */
        event->attribution = A_DEGRADED;

        /* kappa5 = <netns, proto, saddr, sport, daddr, dport> is netns-SCOPED, and we
           cannot supply the netns component here.  netns is a property of the socket
           or the task, and this branch is by definition reached when there is no
           socket; bpf_get_netns_cookie is not exposed to CGROUP_SKB on 6.8 (measured),
           and `current` in the ingress softirq is not the peer.  So the key we can
           actually build is a bare five-tuple.  It is reported as such -- netns 0 with
           netns_scoped false -- so the orchestrator never treats it as disambiguated
           between namespaces. */
        event->netns = 0;
        if (plen > 0) {
            u32 want = plen > L7_CHUNK ? L7_CHUNK : plen;
            #pragma unroll
            for (int i = 0; i < 7; i++) {
                u32 n = L7_CHUNK >> i;
                if (n > want) continue;
                if (bpf_skb_load_bytes(skb, poff, event->raw_payload, n) == 0) {
                    event->payload_len = n;
                    break;
                }
            }
        }
        if (plen > event->payload_len)
            event->truncated = 1;
        /* These bytes came from this packet, so the payload direction is the record's
           own direction -- unlike the exact path, where the shipped window may have
           been accumulated on earlier packets. */
        event->l7_dir = egress;
        event->app_protocol = classify_window(event->raw_payload, event->payload_len,
                                              event->src_port, event->dst_port, l4);
        network_events.perf_submit(skb, event, sizeof(*event));
        return 0;
    }

    /* ---- exact path ---- */
    if (v->cookie == 0)
        v->cookie = bpf_get_socket_cookie(skb);

    event->attribution = A_EXACT;
    event->cookie = v->cookie;
    event->netns = v->sec.netns;
    event->passive = v->passive;
    KEXDR_BCOPY_CSEC(&event->sec, &v->sec);

    /* Announce the socket-key to owner binding once per socket so the orchestrator can
       index it in O(1) and never has to match on a tuple. */
    if (!v->bind_emitted) {
        v->bind_emitted = 1;
        struct syscall_event_t *be = new_event_raw(EV_BIND);
        if (be) {
            /* current is wrong here (softirq), so copy the stored context verbatim */
            KEXDR_BCOPY_CSEC(&be->sec, &v->sec);
            be->data.connect.cookie = v->cookie;
            be->data.connect.dport = event->dst_port;
            be->data.connect.daddr = event->dst_ip;
            be->data.connect.family = (event->ip_ver == 6) ? AF_INET6 : AF_INET;
            __builtin_memcpy(be->data.connect.daddr6, event->dst_ip6, 16);
            prio_events.perf_submit(skb, be, sizeof(*be));
        }
    }

    /* ---- reassembly windows, one per direction ----
       Up to 1024 B over the first 4 in-order segments of each direction.  A field an
       adversary split across segments therefore still classifies; a field deferred
       beyond the window falls back to L4, which userspace reports rather than mis-parses.
       Retransmissions and reordered segments inside the window are skipped: the window
       does not advance, and the next in-sequence segment lands normally. */
    u32 d = egress & 1;
    struct dir_win_t *w = &v->win[d];

    if (plen > 0 && !w->window_closed) {
        int in_order = (w->seg_count == 0) || (seq == w->next_seq) || (l4 != IPPROTO_TCP);
        if (in_order) {
            /* A segment larger than one chunk is copied in up to five chunks, so a
               single-segment ClientHello or HTTP request still fills the 1024 B window
               instead of stopping at its first 255 bytes. */
            int n = 0;
            #pragma unroll
            for (int k = 0; k < 5; k++) {
                if ((u32)n >= plen) break;
                int got = window_append(skb, v, d, poff + (u32)n, plen - (u32)n);
                if (got <= 0) break;
                n += got;
            }
            if ((u32)n < plen)
                w->cut = 1;
            if (n > 0) {
                w->seg_count++;
                if (l4 == IPPROTO_TCP) w->next_seq = seq + plen;
                /* The window also closes when the message is complete.  Waiting only
                   for MAX_SEGS or a full buffer would leave a one-segment request (an
                   HTTP GET, a DNS question, a short ClientHello: the common case) open
                   forever.  PSH marks the end of a write; a datagram is one message.
                   A ClientHello split across segments still accumulates, because the
                   stack sets PSH only on the last segment of a write. */
                u8 psh = (l4 == IPPROTO_TCP) ? (event->tcp_flags & 0x08) : 1;
                if (w->seg_count >= MAX_SEGS || w->l7_len >= MAX_L7 - L7_CHUNK || psh)
                    w->window_closed = 1;
            }
        }
    }

    if (v->l7_proto == L7_UNKNOWN && w->l7_len > 0)
        v->l7_proto = classify_window(v->l7_buf[d], w->l7_len,
                                      event->src_port, event->dst_port, l4);
    event->app_protocol = v->l7_proto;
    event->seg_count = (u8)w->seg_count;

    /* Emit each direction's projection once its window closes, then coalesce flow
       records so a long-lived socket does not re-ship its prefix on every packet. */
    u64 now = event->timestamp;
    int emit = 0;

    if (w->window_closed && !w->emitted_l7) {
        w->emitted_l7 = 1;
        emit = 1;
        u32 n = w->l7_len;
        if (n > MAX_L7) n = MAX_L7;
        event->payload_len = (u16)n;
        /* Truncated: the segment budget ran out, or a segment was longer than the room
           left.  Userspace then reports a missing field as an L4 fallback rather than
           as absent (a post-quantum ClientHello can put the SNI past 1024 B). */
        event->truncated = (w->seg_count >= MAX_SEGS || w->cut) ? 1 : 0;
        event->l7_dir = (u8)d;
        /* Both sides are map values, i.e. direct memory: an unrolled word copy avoids
           the helper, which is gated per program type. */
        KEXDR_BCOPY_L7(event->raw_payload, v->l7_buf[d]);
    } else if ((now - v->last_report_ns) > COALESCE_TTL_NS) {
        emit = 1;
        event->payload_len = 0;   /* flow record: header semantics only */
    }

    if (emit) {
        v->last_report_ns = now;
        network_events.perf_submit(skb, event, sizeof(*event));
    }
    return 0;
}

/* cgroup_skb sees the packet starting at the network header, and — crucially — has
   skb->sk, which is what makes the binding exact. */
#ifdef KEXDR_KAPPA
int kexdr_skb_egress(struct __sk_buff *skb) { project_skb(skb, 0, 1, 1); return 1; }
int kexdr_skb_ingress(struct __sk_buff *skb) { project_skb(skb, 0, 0, 1); return 1; }
#endif

/* Degraded leg only.  A raw socket filter is an off-socket collector: it starts at the
   Ethernet header and has no owning socket, so everything it reports is A_DEGRADED.
   It exists to cover forwarded traffic and hosts where cgroup attach is unavailable. */
int socket_filter(struct __sk_buff *skb)
{
    u32 nhoff = 0xFFFFFFFF;
    u8 vb = 0;
    if (nhoff == 0xFFFFFFFF) { bpf_skb_load_bytes(skb, 14, &vb, 1); if ((vb >> 4) == 4 || (vb >> 4) == 6) nhoff = 14; }
    if (nhoff == 0xFFFFFFFF) { bpf_skb_load_bytes(skb, 16, &vb, 1); if ((vb >> 4) == 4 || (vb >> 4) == 6) nhoff = 16; }
    if (nhoff == 0xFFFFFFFF) { bpf_skb_load_bytes(skb, 0,  &vb, 1); if ((vb >> 4) == 4 || (vb >> 4) == 6) nhoff = 0;  }
    if (nhoff == 0xFFFFFFFF) { bpf_skb_load_bytes(skb, 4,  &vb, 1); if ((vb >> 4) == 4 || (vb >> 4) == 6) nhoff = 4;  }
    if (nhoff == 0xFFFFFFFF) return 0;
    project_skb(skb, nhoff, 2, 0);
    return 0;
}
"""


# ============================================================================
# Userspace: wire structures (must mirror the C definitions byte for byte)
# ============================================================================
# event data layout, mirrored from the C side (DATA_BUF_LEN_MAX, EXEC_PATH_LEN, ...)
DATA_LEN, EXEC_PATH_LEN, MAX_ARGS, ARG_LEN, REN_NAME_LEN = 384, 128, 8, 32, 188


class Csec(ct.Structure):
    """Security context: timestamp, PID, PPID, UID, cgroup id, binary identity."""
    _pack_ = 1
    _fields_ = [
        ("ts", ct.c_uint64),
        ("pid", ct.c_uint64),
        ("ppid", ct.c_uint64),
        ("cgroup_id", ct.c_uint64),
        ("uid", ct.c_uint32),
        ("netns", ct.c_uint32),
        ("bin_dev", ct.c_uint64),
        ("bin_ino", ct.c_uint64),
        ("bin_gen", ct.c_uint64),
        ("start_ns", ct.c_uint64),
        ("comm", ct.c_char * 16),
    ]


class SyscallEvent(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("sec", Csec),
        ("event_type", ct.c_uint32),
        ("arg_count", ct.c_uint32),
        ("data", ct.c_ubyte * DATA_LEN),
    ]


class NetworkEvent(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("sec", Csec),
        ("cookie", ct.c_uint64),
        ("timestamp", ct.c_uint64),
        ("netns", ct.c_uint32),
        ("ip_ver", ct.c_uint8),
        ("attribution", ct.c_uint8),
        ("protocol", ct.c_uint8),
        ("app_protocol", ct.c_uint8),
        ("src_ip", ct.c_uint32),
        ("dst_ip", ct.c_uint32),
        ("src_ip6", ct.c_ubyte * 16),
        ("dst_ip6", ct.c_ubyte * 16),
        ("src_port", ct.c_uint16),
        ("dst_port", ct.c_uint16),
        ("payload_len", ct.c_uint16),
        ("ip_ttl", ct.c_uint8),
        ("tcp_flags", ct.c_uint8),
        ("egress", ct.c_uint8),
        ("seg_count", ct.c_uint8),
        ("truncated", ct.c_uint8),
        ("passive", ct.c_uint8),
        ("l7_dir", ct.c_uint8),
        ("ip_frag", ct.c_uint8),
        ("raw_payload", ct.c_ubyte * 1024),
    ]


class MmapData(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("addr", ct.c_uint64),
        ("len", ct.c_uint64),
        ("prot", ct.c_uint32),
        ("flags", ct.c_uint32),
        ("wx_now", ct.c_uint8),
        ("wx_promoted", ct.c_uint8),
        ("reserved", ct.c_uint8),
        ("pad", ct.c_uint8),
    ]


class AcceptData(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("daddr", ct.c_uint32),
        ("saddr", ct.c_uint32),
        ("dport", ct.c_uint16),
        ("lport", ct.c_uint16),
        ("family", ct.c_uint16),
        ("_r", ct.c_uint16),
        ("daddr6", ct.c_ubyte * 16),
        ("saddr6", ct.c_ubyte * 16),
    ]


class ConnectData(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("daddr", ct.c_uint32),
        ("dport", ct.c_uint16),
        ("family", ct.c_uint16),
        ("daddr6", ct.c_ubyte * 16),
        ("cookie", ct.c_uint64),
    ]


# Event type ids, mirrored from the C side.
EV_EXEC, EV_OPEN, EV_CONNECT = 0, 1, 2
EV_MEMFD, EV_INJECT, EV_DELETE, EV_SETUID, EV_MMAP = 5, 6, 7, 8, 9
EV_MPROTECT, EV_BIND, EV_FORK, EV_EXIT = 10, 11, 12, 13
EV_RENAME, EV_LINK, EV_ACCEPT = 14, 15, 16

A_EXACT, A_DEGRADED = 1, 2

PROTO_NAMES = {
    0: "UNKNOWN", 1: "HTTP", 3: "SSH", 4: "FTP", 6: "SMB", 7: "DNS",
    8: "MySQL", 9: "PostgreSQL", 10: "Redis", 11: "LDAP", 13: "ICMP",
    14: "TLS", 20: "QUIC",
}

PORT_MAP = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 8080: "HTTP", 443: "HTTPS", 8443: "HTTPS",
    110: "POP3", 995: "POP3", 139: "NetBIOS", 445: "SMB",
    143: "IMAP", 993: "IMAP", 161: "SNMP", 389: "LDAP", 636: "LDAP",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
}

TASK_COMM_LEN = 16  # must match the kernel-side #define

# JIT allowlist, keyed by binary hash AND path.  Loaded from --jit-allowlist; one entry
# per line: "sha256:<hex> /absolute/path/to/binary".  A W+X mapping by an allowlisted
# binary raises no injection signal.  Keying on the hash means a payload that only
# names itself after a JIT runtime (or a kernel thread) is not exempt.
JIT_ALLOWLIST = set()


def load_jit_allowlist(path):
    entries = set()
    if not path:
        return entries
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2 or not parts[0].startswith('sha256:'):
                print(f"{C.WARNING}jit allowlist: skipping malformed line: {line}{C.ENDC}")
                continue
            entries.add((parts[0].lower(), os.path.normpath(parts[1].strip())))
    return entries


def exe_path(pid):
    try:
        p = os.readlink("/proc/%d/exe" % pid)
        return p[:-len(" (deleted)")] if p.endswith(" (deleted)") else p
    except Exception:
        return None


def jit_allowlisted(binary_hash, pid):
    if not JIT_ALLOWLIST or not binary_hash or not binary_hash.startswith('sha256:'):
        return False
    path = exe_path(pid)
    return bool(path) and (binary_hash, os.path.normpath(path)) in JIT_ALLOWLIST

ansi_escape = re.compile(r'(?:\x1B[@-_]|[\x80-\x9F])[0-?]*[ -/]*[@-~]|\x1B]0;.*?\x07')

seen_flows = {}
attached_interfaces = set()
iface_socks = {}               # interface -> raw socket fd of the degraded leg


def attach_iface(sock_fn, iface):
    """Attach the degraded leg to one interface and keep its socket, so that the socket
    can be closed when the interface goes away.  Container hosts create and delete veth
    interfaces all day; BCC keeps only the last socket, and the others would leak until
    the probe runs out of file descriptors."""
    before = getattr(sock_fn, "sock", None)
    try:
        BPF.attach_raw_socket(sock_fn, iface)
    except Exception:
        return False
    fd = getattr(sock_fn, "sock", None)
    if fd is not None and fd != before:
        iface_socks[iface] = fd
    attached_interfaces.add(iface)
    return True


def detach_gone(current):
    for iface in list(attached_interfaces - current):
        fd = iface_socks.pop(iface, None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        attached_interfaces.discard(iface)
attach_latencies = [0.0, 0]    # sum and count: a mean, not a list that grows with veth churn

# kappa index: <netns, cookie> -> owning process, published for the orchestrator.
kappa_index = OrderedDict()
KAPPA_INDEX_MAX = 200000

# Short-lived record of exactly-attributed five-tuples, so the degraded raw-socket leg
# does not re-report a flow the cgroup path already bound exactly.
exact_flow_ttl = OrderedDict()
EXACT_FLOW_TTL_S = 10.0

# H(bin): SHA-256 resolved once per <dev, ino, generation> and cached.
_binhash_cache = OrderedDict()
BINHASH_CACHE_MAX = 8192

# Heartbeat (Section 3.2): an adversary with CAP_BPF can detach the programs; keXDR
# notices through heartbeat loss.  Each heartbeat runs a short canary process and checks
# that its execve reached the log through the kernel hook, so a detached probe shows up
# as a missing canary rather than as a quiet host.
HEARTBEAT_MARK = "--kexdr-heartbeat-"
heartbeat_state = {"seq": 0, "pending": None, "seen": set()}
MY_PID = 0

STATS = {
    "syscall_events": 0,
    "network_events": 0,
    "exact": 0,
    "degraded": 0,
    "degraded_dup": 0,   # duplicates of an exactly-bound flow, excluded from the ratio
    "lost_bulk": 0,
    "lost_prio": 0,
    "l7_unresolved": 0,
}


def strip_ansi(text):
    return ansi_escape.sub('', text).replace('\x07', '')


def int_to_ip(addr_int):
    try:
        return socket.inet_ntoa(struct.pack("=I", addr_int))
    except Exception:
        return "0.0.0.0"


def ip6_to_str(raw):
    try:
        return socket.inet_ntop(socket.AF_INET6, bytes(raw))
    except Exception:
        return "::"


def extract_cstr(buf, maxlen):
    s = bytes(buf[:maxlen]).split(b'\x00', 1)[0]
    try:
        return s.decode('utf-8', 'replace')
    except Exception:
        return repr(s)


def decode_tcp_flags(flags):
    res = []
    for bit, name in ((0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"), (0x10, "ACK"),
                      (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN")):
        if flags & bit:
            res.append(name)
    return "[" + ", ".join(res) + "]" if res else "[NONE]"


O_WRONLY, O_RDWR, O_TRUNC = 0o1, 0o2, 0o1000
WRITE_INTENT_MASK = O_WRONLY | O_RDWR | O_TRUNC
AT_FDCWD = -100


# pid -> cwd, read while the process is alive.  Filled on EXEC (from the process, or
# from its parent, whose cwd it inherited at fork) and on every successful lookup.
_cwd_cache = OrderedDict()
CWD_CACHE_MAX = 16384


def remember_cwd(pid, ppid=None):
    for cand in (pid, ppid):
        if not cand:
            continue
        try:
            cwd = os.readlink("/proc/%d/cwd" % cand)
        except Exception:
            continue
        _cwd_cache[pid] = cwd
        _cwd_cache.move_to_end(pid)
        if len(_cwd_cache) > CWD_CACHE_MAX:
            _cwd_cache.popitem(last=False)
        return cwd
    return None


def normalise_path(path, dfd, pid):
    """Artifact keys use the normalised absolute path (Section 5).

    A relative path is resolved against the process's cwd (dfd == AT_FDCWD) or the
    directory behind dfd, read from /proc while the process is still alive.  If that is
    no longer possible the path is kept as given and marked, never guessed.
    """
    if not path:
        return path
    if path.startswith('/'):
        return os.path.normpath(path)
    try:
        if dfd == AT_FDCWD:
            base = remember_cwd(pid) or _cwd_cache.get(pid)
        else:
            base = os.readlink("/proc/%d/fd/%d" % (pid, dfd))
        if base:
            return os.path.normpath(os.path.join(base, path))
    except Exception:
        pass
    return "unresolved:" + path


def binary_hash(sec, pid):
    """Resolve H(bin) from the inode identity the kernel captured.

    The kernel cannot hash a binary, so it anchors the identity as
    <s_dev, i_ino, i_generation> and we digest the file once per identity.  If the
    file is already gone (the dropper deleted itself, which is the interesting case),
    we still return a stable identity string rather than nothing.
    """
    ident = (sec.bin_dev, sec.bin_ino, sec.bin_gen)
    if ident == (0, 0, 0):
        return None
    hit = _binhash_cache.get(ident)
    if hit is not None:
        _binhash_cache.move_to_end(ident)
        return hit

    digest = None
    try:
        with open("/proc/%d/exe" % pid, "rb") as f:
            # The record may be processed after the task exec'd something else (an
            # execve record carries the pre-exec binary).  Hashing the new binary and
            # caching it under the old identity would mislabel every later record, so
            # the file is hashed only if it is still the inode the kernel reported.
            if os.fstat(f.fileno()).st_ino != sec.bin_ino:
                return "inode:%d:%d:%d" % ident
            h = hashlib.sha256()
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
            digest = "sha256:" + h.hexdigest()
    except Exception:
        # The process is gone before its binary could be read.  The identity string is
        # returned but not cached: a later process running the same binary must still
        # get its hash (the JIT allowlist and the Tombstone are keyed by it).
        return "inode:%d:%d:%d" % ident

    _binhash_cache[ident] = digest
    if len(_binhash_cache) > BINHASH_CACHE_MAX:
        _binhash_cache.popitem(last=False)
    return digest


def csec_dict(sec, pid_hint=None):
    """Serialise the security context as the orchestrator expects to consume it."""
    pid = int(sec.pid) if sec.pid else (pid_hint or 0)
    d = {
        "pid": pid,
        "ppid": int(sec.ppid),
        "uid": int(sec.uid),
        "cgroup_id": int(sec.cgroup_id),
        "netns": int(sec.netns),
        "comm": sec.comm.decode('utf-8', 'replace').rstrip('\x00'),
        "boot_ns": int(sec.ts),
        "start_ns": int(sec.start_ns),
    }
    bh = binary_hash(sec, pid)
    if bh:
        d["binary_hash"] = bh
    return d


def remember_kappa(netns, cookie, sec):
    if not cookie:
        return
    key = "%d:%d" % (netns, cookie)
    kappa_index[key] = sec
    kappa_index.move_to_end(key)
    if len(kappa_index) > KAPPA_INDEX_MAX:
        kappa_index.popitem(last=False)


# ============================================================================
# Rotated JSON logging: YYYY-MM-DD/audit_HH.json, in UTC
# ============================================================================
def get_log_file_handle():
    global CURRENT_LOG_HANDLE, CURRENT_FILE_PATH
    if not LOG_BASE_DIR:
        return None

    # UTC, like the records' own timestamps: local time would repeat an hour file at a
    # daylight-saving change and put a record in a day directory other than its date
    now = datetime.now(timezone.utc)
    day_dir = os.path.join(LOG_BASE_DIR, now.strftime("%Y-%m-%d"))
    full_path = os.path.join(day_dir, "audit_%s.json" % now.strftime("%H"))

    if full_path != CURRENT_FILE_PATH:
        if CURRENT_LOG_HANDLE:
            try:
                CURRENT_LOG_HANDLE.close()
            except Exception:
                pass
            CURRENT_LOG_HANDLE = None
        if not os.path.exists(day_dir):
            try:
                os.makedirs(day_dir, exist_ok=True)
            except Exception as e:
                print(f"{C.FAIL}Failed to create log dir: {e}{C.ENDC}")
                return None
        try:
            CURRENT_LOG_HANDLE = open(full_path, 'a', encoding='utf-8')
            CURRENT_FILE_PATH = full_path
            # A probe killed mid-write leaves a partial last line.  Appending to it
            # would glue the next record to it, and the reader drops both.
            if not _ends_with_newline(full_path):
                CURRENT_LOG_HANDLE.write('\n')
                CURRENT_LOG_HANDLE.flush()
            print(f"{C.OKCYAN}Log rotated: {full_path}{C.ENDC}")
        except Exception as e:
            if CURRENT_LOG_HANDLE:
                try:
                    CURRENT_LOG_HANDLE.close()
                except Exception:
                    pass
            CURRENT_LOG_HANDLE, CURRENT_FILE_PATH = None, None
            _log_problem(f"cannot open log file {full_path}: {e}")
            return None
    return CURRENT_LOG_HANDLE


def _ends_with_newline(path):
    """True for an empty file or one whose last byte is a newline."""
    try:
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                return True
            f.seek(-1, os.SEEK_END)
            return f.read(1) == b'\n'
    except OSError:
        return True


LOG_PROBLEMS = {'dropped': 0, 'last_notice': 0.0}


def _log_problem(msg):
    """Records the probe could not write are counted; the reason is printed at most
    once a minute, not once per event (a full disk would flood the console)."""
    LOG_PROBLEMS['dropped'] += 1
    now = time.time()
    if now - LOG_PROBLEMS['last_notice'] >= 60.0:
        LOG_PROBLEMS['last_notice'] = now
        print(f"{C.FAIL}Log write failed ({LOG_PROBLEMS['dropped']} records dropped so far): "
              f"{msg}{C.ENDC}", file=sys.stderr, flush=True)


LOG_LOCK = threading.Lock()


def log_json_event(data):
    # The main loop and the interface-discovery thread (heartbeats) both log: at the
    # top of the hour one of them would close the handle the other is writing to.
    with LOG_LOCK:
        _log_json_event(data)


def _log_json_event(data):
    handle = get_log_file_handle()
    if not handle:
        return
    try:
        if 'timestamp' not in data:
            data['timestamp'] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        # Serialise first, then write one line: json.dump streams, so a value it cannot
        # encode would leave half a record in the file, glued to the next one.
        line = json.dumps(data) + '\n'
    except (TypeError, ValueError) as e:
        _log_problem(f"record not serialisable: {e}")
        return
    try:
        handle.write(line)
        handle.flush()
    except Exception as e:
        _log_problem(str(e))


def format_header(ts, tag, color, pid, uid, ppid, cg, comm):
    return (f"{C.DIM}[{ts}]{C.ENDC} {color}[ {tag:<5} ]{C.ENDC} "
            f"{C.DIM}UID:{uid:<5} PID:{pid:<6} PPID:{ppid:<6} CG:{cg:<8} {comm:<16}{C.ENDC}")


def hdr(ts, tag, color, sec):
    comm = sec.comm.decode('utf-8', 'replace').rstrip('\x00')
    return format_header(ts, tag, color, sec.pid, sec.uid, sec.ppid, sec.cgroup_id, comm)

# --- L7 Parsers ---

# Credential fields are zeroed by the decoder, before a record is printed, logged or
# reaches the orchestrator (Ethics: Minimizing Harm).
ZEROED = "[zeroed]"
HTTP_CREDENTIAL_HEADERS = {'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
                           'x-api-key'}


HTTP_SECRET_PARAM = re.compile(
    r'([?&;][^=&#;\s]*?(?:pass|pwd|token|secret|key|sig|auth|session|sid|credential|'
    r'code|otp|jwt|saml)[^=&#;\s]*=)[^&#;\s]*', re.I)


_SECRET_NAME = r'(?:pass|pwd|token|secret|api[-_]?key|apikey|auth|credential|session)'
_ARG_SECRET_EQ = re.compile(r'^(-{0,2}[\w.-]*' + _SECRET_NAME + r'[\w.-]*[=:])(.+)$', re.I)
_ARG_URL_USERINFO = re.compile(r'(://)[^/@\s]+@')
_ARG_SECRET_OPT = re.compile(r'^--[\w.-]*' + _SECRET_NAME + r'[\w.-]*$', re.I)
_ARG_HEADER = re.compile(r'^\s*(authorization|proxy-authorization|cookie|x-api-key|'
                         r'x-auth-token)\s*:', re.I)


def redact_argv(cmd, argv):
    """argv is logged and reaches the model, so credentials on a command line are
    zeroed as they are in payloads: --password=x, NAME_TOKEN=x, the value after
    --password / sshpass -p / curl -u user:pw, mysql -pSECRET, a -H Authorization
    header and URL userinfo.  The option names stay, so rules still match."""
    base = os.path.basename(str(cmd)).lower()
    out, nxt = [], None
    for a in argv:
        if nxt == 'all' and not a.startswith('-'):   # a flag that takes no value is not one
            out.append(ZEROED); nxt = None; continue
        if nxt == 'after_colon':
            out.append(a.split(':', 1)[0] + ':' + ZEROED if ':' in a else ZEROED)
            nxt = None; continue
        nxt = None
        a = _ARG_URL_USERINFO.sub(r'\1' + ZEROED + '@', a)
        if _ARG_HEADER.match(a):
            a = a.split(':', 1)[0] + ': ' + ZEROED
        elif _ARG_SECRET_OPT.match(a) or (base == 'sshpass' and a == '-p'):
            nxt = 'all'
        elif base.startswith('curl') and a in ('-u', '--user', '-U', '--proxy-user'):
            nxt = 'after_colon'
        elif base.startswith(('mysql', 'mariadb')) and a.startswith('-p') and len(a) > 2 \
                and not a.startswith('--'):
            a = '-p' + ZEROED
        else:
            m = _ARG_SECRET_EQ.match(a)
            if m:
                a = m.group(1) + ZEROED
        out.append(a)
    return out


def parse_http_details(payload):
    try:
        text = payload[:1024].decode('utf-8', 'ignore')
        lines = text.splitlines()
        if not lines: return None

        methods = ('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ', 'HTTP/')
        if not lines[0].startswith(methods): return None

        # userinfo in an absolute-form request target (a proxy request) is a credential
        first = re.sub(r'(://)[^/@\s]+@', r'\1' + ZEROED + '@', lines[0])
        # so is the value of a query parameter named like one (?password=, &token=,
        # X-Amz-Signature=, &session_id=): the request line is logged, its secrets are not
        first = HTTP_SECRET_PARAM.sub(lambda m: m.group(1) + ZEROED, first)
        info = [f"Request/Status: {C.BOLD}{first[:100]}{C.ENDC}"]
        for line in lines[1:]:
            line = line.strip()
            if not line: break
            if ': ' in line:
                key, val = line.split(': ', 1)
                if key.strip().lower() in HTTP_CREDENTIAL_HEADERS:
                    val = ZEROED
                val_display = val if len(val) < 120 else val[:117] + "..."
                info.append(f"{C.DIM}{key}:{C.ENDC} {val_display}")

        return "\n".join(info)
    except:
        return None


def parse_generic_text(payload):
    """Not used for records: an undecoded payload (telnet, a custom C2 protocol) keeps
    only its L4 record, because nothing in it can be told apart from a credential."""
    try:
        text = payload[:512].decode('utf-8', 'ignore')
        printable = sum(1 for c in text if c.isprintable() or c in '\r\n\t')
        if printable / len(text) > 0.9:
            lines = text.splitlines()
            if len(lines) > 0:
                clean_lines = [l.strip() for l in lines if l.strip()]
                return "\n".join([f"{l[:100]}" for l in clean_lines])
    except:
        pass
    return None


def parse_tls_details(payload):
    try:
        if len(payload) < 9 or payload[0] != 22: return None
        hs_type = payload[5]
        if hs_type == 1:
            # Client Hello Logic
            pos = 43
            if pos >= len(payload): return "Client Hello"
            pos += 1 + payload[pos]
            if pos + 2 >= len(payload): return "Client Hello"
            pos += 2 + ((payload[pos] << 8) | payload[pos + 1])
            if pos >= len(payload): return "Client Hello"
            pos += 1 + payload[pos]
            if pos + 2 >= len(payload): return "Client Hello"
            ext_len = (payload[pos] << 8) | payload[pos + 1]
            pos += 2
            end = pos + ext_len
            sni = "N/A"
            while pos + 4 <= end and pos + 4 <= len(payload):
                etype = (payload[pos] << 8) | payload[pos + 1]
                elen = (payload[pos + 2] << 8) | payload[pos + 3]
                if etype == 0x0000:
                    if pos + 9 < len(payload):
                        nlen = (payload[pos + 7] << 8) | payload[pos + 8]
                        if pos + 9 + nlen <= len(payload):
                            sni = payload[pos + 9: pos + 9 + nlen].decode('utf-8', 'ignore')
                    break
                pos += 4 + elen
            return f"TLS Client Hello | SNI: {C.BOLD}{sni}{C.ENDC}"
        return f"TLS Handshake (Type {hs_type})"
    except:
        return None


def parse_dns_details(payload):
    try:
        if len(payload) < 12: return None
        trans_id = (payload[0] << 8) | payload[1]
        qr = (payload[2] >> 7) & 1
        pos = 12
        labels = []
        while pos < len(payload):
            length = payload[pos]
            if (length & 0xC0) == 0xC0:
                labels.append("<ptr>")
                pos += 2
                break
            if length == 0:
                pos += 1
                break
            pos += 1
            if pos + length > len(payload): break
            labels.append(payload[pos:pos + length].decode('utf-8', 'ignore'))
            pos += length

        qtype_str = ""
        if pos + 2 <= len(payload):
            qtype = (payload[pos] << 8) | payload[pos + 1]
            qtypes = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA'}
            qtype_name = qtypes.get(qtype, f"TYPE{qtype}")
            qtype_str = f"[{qtype_name}] "

        type_label = "Response" if qr else "Query"
        return f"DNS {type_label} [ID:{trans_id:04x}] {qtype_str}{C.BOLD}{'.'.join(labels)}{C.ENDC}"
    except:
        return None


def parse_smb_details(payload):
    try:
        if payload.startswith(b'\xfeSMB'): return "SMB2/3 Header"
        if payload.startswith(b'\xffSMB'): return "SMB1 Header"
        if len(payload) > 5 and payload[4:8] == b'\xfeSMB': return "SMB2/3 (NetBIOS)"
        return None
    except:
        return None


def parse_ftp_details(payload):
    try:
        out = []
        for line in payload.decode('utf-8', 'ignore').splitlines()[:8]:
            line = line.strip()
            if not line:
                continue
            verb = line.split(' ', 1)[0].upper()
            # only what has the shape of FTP: a command verb or a numeric reply.  Port 21
            # can carry anything, and an unrecognised line may hold a credential.
            if not (re.fullmatch(r'[A-Z]{3,4}', verb) or re.fullmatch(r'\d{3}-?', verb[:4])):
                continue
            if verb in ('PASS', 'ACCT'):
                line = f"{verb} {ZEROED}"
            out.append(line[:120])
        return "\n".join(out) or None
    except Exception:
        return None


def parse_redis_details(payload):
    try:
        try:
            text = payload.decode('utf-8', 'ignore').strip()
        except:
            text = ""
        marker = payload[0:1]
        if marker == b'*':
            lines = re.split(b'\r?\n', payload)
            args = []
            idx = 1
            try:
                num_args = int(lines[0][1:])
                while idx < len(lines) and len(args) < num_args:
                    curr = lines[idx]
                    if curr.startswith(b'$'):
                        idx += 1
                        if idx < len(lines): args.append(lines[idx].decode('utf-8', 'ignore'))
                    elif curr:
                        args.append(curr.decode('utf-8', 'ignore'))
                    idx += 1
                return f"Redis Cmd: {' '.join(redact_redis(args))}"
            except:
                pass
        elif marker == b'+':
            return f"Redis Status: {text[1:]}"
        if text:
            words = text.split()
            first = words[0].upper()
            if first in {'PING', 'SET', 'GET', 'DEL', 'KEYS', 'INFO', 'SELECT', 'AUTH', 'HELLO'}:
                return f"Redis Inline: {' '.join(redact_redis(words))[:80]}"
        return None
    except:
        return None


def redact_redis(args):
    """AUTH [user] password, and HELLO ... AUTH user password."""
    out = list(args)
    up = [a.upper() for a in out]
    if up and up[0] == 'AUTH':
        out[1:] = [ZEROED] * (len(out) - 1)
    if 'AUTH' in up[1:] and up[0] == 'HELLO':
        i = up.index('AUTH', 1)
        for j in range(i + 1, min(i + 3, len(out))):
            out[j] = ZEROED
    return out


def parse_mysql_details(payload):
    try:
        if len(payload) < 5: return None
        seq = payload[3]
        body = payload[4:]
        if seq == 0 and len(body) > 0:
            cmd = body[0]
            if cmd == 0x03: return f"MySQL Query: {body[1:].decode('utf-8', 'ignore').strip()}"
            if len(body) > 10 and body[0] == 10: return "MySQL Server Greeting"
        if seq == 1 and len(body) > 30: return "MySQL Login Attempt"
        return None
    except:
        return None


def parse_pgsql_details(payload):
    try:
        if len(payload) < 5: return None
        if chr(payload[0]) == 'Q':
            query = payload[5:].split(b'\x00')[0].decode('utf-8', 'ignore')
            return f"PgSQL Query: {query}"
        if chr(payload[0]) == 'p':
            return f"PgSQL PasswordMessage {ZEROED}"
        return None
    except:
        return None


def parse_icmp_details(ev, payload):
    if len(payload) >= 2: return f"ICMP Type {payload[0]} Code {payload[1]}"
    return None


def parse_ldap_details(payload):
    if len(payload) > 5 and payload[0] == 0x30: return "LDAP Message (ASN.1)"
    return None



# ============================================================================
# Logical destination extraction
# ----------------------------------------------------------------------------
# Attribution and destination identification are two different questions.  kappa
# fixes *which process owns a flow*; this function answers *which endpoint the flow
# actually reaches*, from L7 semantics that survive the address rewriting a proxy or
# SNAT rule applies downstream of connect().  The orchestrator needs it as a field,
# not buried in a display string, because it is the join key for the gateway leg.
# ============================================================================
def normalise_host(h):
    """Destination names are compared across records (the gateway join matches a
    request's name against a later flow), so they are put in one form: lower case, no
    trailing dot, no port.  "[v6]:port" keeps the address inside the brackets."""
    if not h:
        return None
    h = h.strip().lower()
    if h.startswith('['):
        h = h[1:].split(']', 1)[0]
    elif h.count(':') == 1:
        h = h.split(':', 1)[0]
    h = h.rstrip('.')
    return h or None


def _http_host(payload):
    try:
        head = payload[:1024].decode('utf-8', 'ignore')
        lines = head.split('\r\n')
        # CONNECT names its target in the request line (the proxy case)
        first = lines[0].split(' ')
        if len(first) >= 2 and first[0] == 'CONNECT':
            return normalise_host(first[1])
        # absolute form ("GET http://host/x", sent to a forward proxy): the target's
        # authority names the destination and takes precedence over Host (RFC 9112 3.2.2)
        if len(first) >= 2 and first[1][:8].lower().startswith(('http://', 'https://')):
            auth = first[1].split('://', 1)[1].split('/', 1)[0].split('?', 1)[0]
            auth = auth.rsplit('@', 1)[-1]          # never the userinfo
            h = normalise_host(auth)
            if h:
                return h
        for line in lines[1:]:
            if not line:
                break
            if line.lower().startswith('host:'):
                return normalise_host(line.split(':', 1)[1])
    except Exception:
        pass
    return None


def _tls_sni(payload):
    """Returns (sni, ech_present).  ECH means there is no cleartext destination."""
    try:
        if len(payload) < 9 or payload[0] != 22 or payload[5] != 1:
            return None, False
        pos = 43
        if pos >= len(payload):
            return None, False
        pos += 1 + payload[pos]                                    # session id
        if pos + 2 > len(payload):
            return None, False
        pos += 2 + ((payload[pos] << 8) | payload[pos + 1])         # cipher suites
        if pos >= len(payload):
            return None, False
        pos += 1 + payload[pos]                                     # compression
        if pos + 2 > len(payload):
            return None, False
        ext_len = (payload[pos] << 8) | payload[pos + 1]
        pos += 2
        end = min(pos + ext_len, len(payload))

        sni, ech = None, False
        while pos + 4 <= end:
            etype = (payload[pos] << 8) | payload[pos + 1]
            elen = (payload[pos + 2] << 8) | payload[pos + 3]
            if etype == 0x0000 and pos + 9 <= len(payload):
                nlen = (payload[pos + 7] << 8) | payload[pos + 8]
                if pos + 9 + nlen <= len(payload):
                    sni = normalise_host(payload[pos + 9: pos + 9 + nlen].decode('utf-8', 'ignore'))
            elif etype == 0xfe0d:
                ech = True
            pos += 4 + elen
        return sni, ech
    except Exception:
        return None, False


def _dns_qname(payload, tcp=False):
    try:
        if tcp:
            payload = payload[2:]          # DNS over TCP: 2-byte length prefix
        if len(payload) < 13:
            return None
        pos, labels = 12, []
        while pos < len(payload):
            n = payload[pos]
            if n == 0 or (n & 0xC0) == 0xC0:
                break
            pos += 1
            if pos + n > len(payload):
                break
            labels.append(payload[pos:pos + n].decode('utf-8', 'ignore'))
            pos += n
        return normalise_host(".".join(labels)) if labels else None
    except Exception:
        return None


def extract_l7_destination(proto_id, payload, dst_port, truncated, l4=17):
    """-> (logical_dst, kind, status).

    status is one of L7_RESOLVED / L7_UNRESOLVED / L7_FALLBACK_L4.  We never invent a
    destination: QUIC and Encrypted Client Hello are reported unresolved, and a header
    deferred past the projection window (or an IP fragment) is reported as an L4
    fallback.  Keeping the cases distinct in the log is what lets the orchestrator avoid
    asserting a destination it cannot establish.
    """
    if proto_id == 20:                       # QUIC
        return None, "quic", L7_UNRESOLVED

    if not payload:
        return None, None, L7_FALLBACK_L4

    if proto_id == 1:
        host = _http_host(payload)
        if host:
            return host, "http_host", L7_RESOLVED
        return None, "http_host", (L7_FALLBACK_L4 if truncated else L7_UNRESOLVED)

    if proto_id == 14:
        sni, ech = _tls_sni(payload)
        # With ECH the cleartext SNI is the provider's public name, not the destination,
        # so ECH is unresolved even when an SNI is present.
        if ech:
            return None, "tls_ech", L7_UNRESOLVED
        if sni:
            return sni, "tls_sni", L7_RESOLVED
        return None, "tls_sni", (L7_FALLBACK_L4 if truncated else L7_UNRESOLVED)

    if proto_id == 7:
        q = _dns_qname(payload, tcp=(l4 == 6))
        if q:
            return q, "dns_qname", L7_RESOLVED
        return None, "dns_qname", L7_FALLBACK_L4

    return None, None, L7_FALLBACK_L4


# ============================================================================
# Network event handler
# ============================================================================
# One console line per event is for a person watching a terminal.  Under Docker or a
# service manager stdout is a log that nobody rotates (the json-file driver keeps it
# all), and a busy host would fill the disk with it: there only the start-up notes,
# warnings and the periodic [stats] line are printed.  --echo / --no-echo override.
ECHO = sys.stdout.isatty()


def echo(*a, **kw):
    if ECHO:
        print(*a, **kw)


def handle_network_event(cpu, data, size):
    try:
        ev = ct.cast(data, ct.POINTER(NetworkEvent)).contents
        STATS["network_events"] += 1
        now = time.time()

        if ev.ip_ver == 6:
            sip, dip = ip6_to_str(ev.src_ip6), ip6_to_str(ev.dst_ip6)
        else:
            sip, dip = int_to_ip(ev.src_ip), int_to_ip(ev.dst_ip)

        exact = (ev.attribution == A_EXACT)
        # kappa5 = <netns, proto, saddr, sport, daddr, dport>.  The netns
        # component is what keeps two containers holding the same five-tuple apart, so
        # it is part of the key rather than a display field.
        netns_scoped = bool(ev.netns)
        kappa5 = "%s:%d:%s:%d:%s:%d" % (ev.netns if netns_scoped else "?",
                                        ev.protocol, sip, ev.src_port, dip, ev.dst_port)
        # The dedup key deliberately OMITS netns.  It has to: an exact record carries
        # the task netns inum and a degraded one cannot carry any netns at all, so a
        # netns-scoped key would never match across the two legs and every flow would
        # be reported twice.  What this match actually is, then, is a bare five-tuple
        # over a short window -- weaker than kappa5, and it is only ever used to drop a
        # duplicate, never to assert an owner.
        dedup_key = (sip, ev.src_port, dip, ev.dst_port, ev.protocol)

        if exact:
            STATS["exact"] += 1
            exact_flow_ttl[dedup_key] = now
            if len(exact_flow_ttl) > 20000:
                exact_flow_ttl.popitem(last=False)
        else:
            # Do not double-report a flow the cgroup path already bound exactly; the
            # degraded leg exists for traffic with no owning socket, not as a second
            # opinion on traffic that has one.
            seen_at = exact_flow_ttl.get(dedup_key)
            if seen_at and (now - seen_at) < EXACT_FLOW_TTL_S:
                # Counted apart from genuinely unattributed traffic: folding these into
                # `degraded` would deflate the exact share, which is the one number
                # meant to report how much traffic resolved through the socket key.
                STATS["degraded_dup"] += 1
                return
            STATS["degraded"] += 1

        payload = bytes(ev.raw_payload)[:min(ev.payload_len, 1024)]
        proto_id = ev.app_protocol
        proto_name = PROTO_NAMES.get(proto_id, "UNKNOWN")

        # Structured decoding over payload already captured in kernel.
        l7_info = None
        if payload:
            if proto_id == 1:
                l7_info = parse_http_details(payload)
            elif proto_id == 14:
                l7_info = parse_tls_details(payload)
            elif proto_id == 7:
                l7_info = parse_dns_details(payload)
            elif proto_id == 3 and payload.startswith(b'SSH-'):
                l7_info = "SSH Banner: " + payload.split(b'\r\n')[0].decode('utf-8', 'ignore')
            elif proto_id == 13:
                l7_info = parse_icmp_details(ev, payload)
            elif proto_id == 8:
                l7_info = parse_mysql_details(payload)
            elif proto_id == 9:
                l7_info = parse_pgsql_details(payload)
            elif proto_id == 10:
                l7_info = parse_redis_details(payload)
            elif proto_id == 6:
                l7_info = parse_smb_details(payload)
            elif proto_id == 4:
                l7_info = parse_ftp_details(payload)
            elif proto_id == 11:
                l7_info = parse_ldap_details(payload)
            # an undecoded payload keeps only its L4 record (no raw text is logged)

        if proto_name == "UNKNOWN":
            if ev.dst_port in PORT_MAP:
                proto_name = PORT_MAP[ev.dst_port] + "?"
            elif ev.src_port in PORT_MAP:
                proto_name = PORT_MAP[ev.src_port] + "?"
            elif ev.protocol == 6:
                proto_name = "TCP"
            elif ev.protocol == 17:
                proto_name = "UDP"

        logical_dst, l7_kind, l7_status = extract_l7_destination(
            proto_id, payload, ev.dst_port, bool(ev.truncated), ev.protocol)
        if l7_status == L7_UNRESOLVED:
            STATS["l7_unresolved"] += 1

        should_print = (l7_info is not None) or (dedup_key not in seen_flows) or \
                       (now - seen_flows.get(dedup_key, 0) > 5)

        direction = {1: "egress", 0: "ingress", 2: "promisc"}.get(ev.egress, "unknown")
        kappa = ("%d:%d" % (ev.netns, ev.cookie)) if exact else None

        # The console is de-duplicated per flow; the log is not, for exact records: the
        # kernel already coalesces them per socket, and a record dropped here (say, the
        # one carrying an undecodable payload) would be lost to the orchestrator.  The
        # degraded leg reports every packet, so its records keep the 5 s de-duplication.
        if should_print or exact:
            seen_flows[dedup_key] = now
            if should_print:
                echo(f"{C.DIM}{'-' * 78}{C.ENDC}")
                tag = (f"{C.OKGREEN}kappa={kappa}{C.ENDC}" if exact
                       else f"{C.WARNING}DEGRADED (kappa5){C.ENDC}")
                echo(f"{C.C_NET}[ NET   ] {sip}:{ev.src_port} --> {dip}:{ev.dst_port} "
                      f"({proto_name}){C.ENDC} {C.DIM}[{direction}]{C.ENDC} {tag}")
                if exact:
                    comm = ev.sec.comm.decode('utf-8', 'replace').rstrip('\x00')
                    echo(f"         {C.DIM}owner: {comm} pid={ev.sec.pid} "
                          f"cg={ev.sec.cgroup_id} {'passive' if ev.passive else 'active'}{C.ENDC}")
                if logical_dst:
                    echo(f"         {C.DIM}logical dst ({l7_kind}):{C.ENDC} {C.BOLD}{logical_dst}{C.ENDC}")
                elif l7_status == L7_UNRESOLVED:
                    echo(f"         {C.DIM}logical dst: unresolved ({l7_kind}){C.ENDC}")
                if ev.protocol == 6:
                    echo(f"         {C.DIM}Flags: {decode_tcp_flags(ev.tcp_flags)} "
                          f"segs={ev.seg_count}{C.ENDC}")
                if l7_info:
                    for line in str(l7_info).split('\n'):
                        echo(f"         {C.DIM}|-{C.ENDC} {line}")

            rec = {
                "type": "NETWORK",
                "subtype": proto_name,
                "src_ip": sip, "src_port": ev.src_port,
                "dst_ip": dip, "dst_port": ev.dst_port,
                "proto_id": ev.protocol,
                "ip_ver": ev.ip_ver,
                "direction": direction,
                # --- the fields the orchestrator joins on ---
                "attribution": ATTR_EXACT if exact else ATTR_DEGRADED,
                "netns": int(ev.netns),
                "sk_cookie": int(ev.cookie),
                "kappa": kappa,
                # Present on every record, exact or not: it is the degraded join key,
                # and on an exact record it is what lets a later degraded packet on the
                # same flow inherit this owner instead of being guessed at.
                "kappa5": kappa5,
                "netns_scoped": netns_scoped,
                # --- destination identification, kept separate from attribution ---
                "logical_dst": logical_dst,
                "l7_kind": l7_kind,
                "l7_status": l7_status,
                "segments": int(ev.seg_count),
                # Which direction the shipped bytes were captured in.  A loopback flow
                # is seen once per endpoint socket, so without this a request and its
                # reply are indistinguishable downstream.
                "l7_payload_dir": {0: "ingress", 1: "egress"}.get(ev.l7_dir, "unknown"),
                "truncated": bool(ev.truncated),
                "ip_fragment": bool(ev.ip_frag),
                "payload_info": strip_ansi(str(l7_info)) if l7_info else "",
            }
            if exact:
                rec.update(csec_dict(ev.sec))
                rec["passive_open"] = bool(ev.passive)
            log_json_event(rec)

        if len(seen_flows) > 4000:
            seen_flows.clear()
    except Exception:
        pass


# ============================================================================
# Syscall / lifecycle event handler
# ============================================================================
PTRACE_REQ = {
    0: "PTRACE_TRACEME", 1: "PTRACE_PEEKTEXT", 2: "PTRACE_PEEKDATA",
    3: "PTRACE_PEEKUSER", 4: "PTRACE_POKETEXT", 5: "PTRACE_POKEDATA",
    6: "PTRACE_POKEUSER", 8: "PTRACE_KILL", 9: "PTRACE_SINGLESTEP",
    16: "PTRACE_ATTACH", 17: "PTRACE_DETACH", 12: "PTRACE_GETREGS", 13: "PTRACE_SETREGS",
    0x4206: "PTRACE_SEIZE", 0x4207: "PTRACE_INTERRUPT",
}


def prot_string(prot):
    parts = []
    if prot & 0x1: parts.append("READ")
    if prot & 0x2: parts.append("WRITE")
    if prot & 0x4: parts.append("EXEC")
    return "|".join(parts) if parts else "NONE"


def handle_syscall_event(cpu, data, size):
    try:
        ev = ct.cast(data, ct.POINTER(SyscallEvent)).contents
        STATS["syscall_events"] += 1
        sec = ev.sec
        et = ev.event_type
        if MY_PID and int(sec.ppid) == MY_PID:
            # The collector's own children are its heartbeat canaries.  Their execve is
            # the proof that the exec hook is still attached, so it is recorded here,
            # before the rest is dropped as non-provenance.
            if et == EV_EXEC:
                for i in range(1, min(ev.arg_count, MAX_ARGS)):
                    off = EXEC_PATH_LEN + i * ARG_LEN
                    a = extract_cstr(ev.data[off:off + ARG_LEN], ARG_LEN)
                    if a.startswith(HEARTBEAT_MARK):
                        heartbeat_state["seen"].add(a[len(HEARTBEAT_MARK):])
            return
        ts_str = datetime.now().strftime("%H:%M:%S")
        base = csec_dict(sec)

        if et == EV_EXEC:
            remember_cwd(int(sec.pid), int(sec.ppid))
            # execve("./x") names the binary relative to the cwd.  The executed key must
            # be the same absolute path the dropper wrote, or recall cannot join them.
            raw = extract_cstr(ev.data, EXEC_PATH_LEN)
            if raw:
                filename = normalise_path(raw, AT_FDCWD, int(sec.pid))
            else:
                # fexecve()/execveat(fd, "", AT_EMPTY_PATH): the image has no path argument;
                # the record is emitted after the exec, so /proc names it (a memfd shows
                # as "/memfd:<name> (deleted)")
                try:
                    filename = os.readlink("/proc/%d/exe" % int(sec.pid))
                except OSError:
                    filename = "unresolved:<fd>"
            args = [filename]
            for i in range(1, min(ev.arg_count, MAX_ARGS)):
                off = EXEC_PATH_LEN + i * ARG_LEN
                a = extract_cstr(ev.data[off:off + ARG_LEN], ARG_LEN)
                if a:
                    args.append(a)
            cmd, arguments = args[0], " ".join(args[1:])
            if HEARTBEAT_MARK in arguments:
                # our own canary: proves the exec hook is attached; not provenance
                heartbeat_state["seen"].add(arguments.split(HEARTBEAT_MARK, 1)[1].split()[0])
                return
            arguments = " ".join(redact_argv(cmd, args[1:]))
            echo(f"{hdr(ts_str, 'EXEC', C.C_EXEC, sec)} CMD: {C.BOLD}{cmd} {arguments}{C.ENDC}")
            log_json_event(dict(base, type="SYSCALL", subtype="EXEC", cmd=cmd, args=arguments))

        elif et == EV_FORK:
            life = struct.unpack("QQ", bytes(ev.data[:16]))
            child = life[0]
            parent_cwd = _cwd_cache.get(int(sec.pid)) or remember_cwd(int(sec.pid))
            if parent_cwd and child not in _cwd_cache:
                _cwd_cache[child] = parent_cwd      # inherited at fork
            # Lineage Ledger input: every observed parent-child relation is recorded,
            # so a pruned ancestor can later be recovered by lineage as well as by
            # artifact.
            log_json_event(dict(base, type="SYSCALL", subtype="FORK", child_pid=child))

        elif et == EV_EXIT:
            _cwd_cache.pop(int(sec.pid), None)
            # Closes a Process Tombstone: the orchestrator distils the terminated
            # process and keeps it discoverable after it leaves the active graph.
            echo(f"{hdr(ts_str, 'EXIT', C.C_LIFE, sec)} process exited")
            log_json_event(dict(base, type="SYSCALL", subtype="EXIT"))

        elif et == EV_OPEN:
            flags, dfd = struct.unpack("Ii", bytes(ev.data[:8]))
            raw = extract_cstr(ev.data[8:], DATA_LEN - 8)
            fname = normalise_path(raw, dfd, int(sec.pid))
            write = bool(flags & WRITE_INTENT_MASK)
            # System paths are logged too: the orchestrator decides which keys are
            # "common" (package-owned, read-only, touched by >20 processes a day).
            if fname:
                tag = 'WRITE' if write else 'OPEN'
                echo(f"{hdr(ts_str, tag, C.C_OPEN, sec)} {fname}")
                log_json_event(dict(base, type="SYSCALL", subtype="OPEN", filename=fname,
                                    open_flags=flags, write_intent=write))

        elif et in (EV_RENAME, EV_LINK):
            olddfd, newdfd = struct.unpack("ii", bytes(ev.data[:8]))
            o1, o2 = 8, 8 + REN_NAME_LEN
            old = normalise_path(extract_cstr(ev.data[o1:o2], REN_NAME_LEN), olddfd, int(sec.pid))
            new = normalise_path(extract_cstr(ev.data[o2:o2 + REN_NAME_LEN], REN_NAME_LEN),
                                 newdfd, int(sec.pid))
            sub = "RENAME" if et == EV_RENAME else "LINK"
            echo(f"{hdr(ts_str, sub[:5], C.C_OPEN, sec)} {old} -> {new}")
            # The artifact is filed under its new path as well as the old one.
            log_json_event(dict(base, type="SYSCALL", subtype=sub,
                                filename=old, new_filename=new))

        elif et == EV_CONNECT:
            cd = ct.cast(ev.data, ct.POINTER(ConnectData)).contents
            if cd.family == socket.AF_INET6:
                daddr = ip6_to_str(cd.daddr6)
            else:
                daddr = int_to_ip(cd.daddr)
            if cd.dport:
                echo(f"{hdr(ts_str, 'CONN', C.C_CONN, sec)} -> {daddr}:{cd.dport}")
                # This records *intent*, not ownership.  Ownership was already written
                # into sk_storage in kernel; the orchestrator must not re-derive it here.
                log_json_event(dict(base, type="SYSCALL", subtype="CONNECT",
                                    dst_ip=daddr, dst_port=cd.dport,
                                    requested_dst=f"{daddr}:{cd.dport}"))

        elif et == EV_ACCEPT:
            a = ct.cast(ev.data, ct.POINTER(AcceptData)).contents
            if a.family == socket.AF_INET6:
                peer, local = ip6_to_str(a.daddr6), ip6_to_str(a.saddr6)
            else:
                peer, local = int_to_ip(a.daddr), int_to_ip(a.saddr)
            echo(f"{hdr(ts_str, 'ACCPT', C.C_CONN, sec)} {peer}:{a.dport} -> :{a.lport}")
            # Seen from the flow, an incoming connection runs peer -> local.
            log_json_event(dict(base, type="SYSCALL", subtype="ACCEPT",
                                src_ip=peer, src_port=a.dport,
                                dst_ip=local, dst_port=a.lport))

        elif et == EV_BIND:
            cd = ct.cast(ev.data, ct.POINTER(ConnectData)).contents
            kappa = "%d:%d" % (sec.netns, cd.cookie)
            remember_kappa(sec.netns, cd.cookie, base)
            daddr = ip6_to_str(cd.daddr6) if cd.family == socket.AF_INET6 else int_to_ip(cd.daddr)
            echo(f"{hdr(ts_str, 'BIND', C.C_BIND, sec)} kappa={kappa} -> {daddr}:{cd.dport}")
            # The binding announcement: <netns, cookie> -> owner.  This is what lets the
            # orchestrator do an O(1) exact join instead of a |t_net - t_host| <= delta
            # window over a five-tuple.
            log_json_event(dict(base, type="BIND", subtype="KAPPA", kappa=kappa,
                                netns=int(sec.netns), sk_cookie=int(cd.cookie),
                                dst_ip=daddr, dst_port=cd.dport))

        elif et == EV_MEMFD:
            name = extract_cstr(ev.data, DATA_LEN)
            echo(f"{hdr(ts_str, 'MEMFD', C.C_MEMFD, sec)} fileless storage: {name}")
            log_json_event(dict(base, type="SYSCALL", subtype="MEMFD", name=name))

        elif et == EV_INJECT:
            req_code, target_pid = struct.unpack("QQ", bytes(ev.data[:16]))
            req_name = PTRACE_REQ.get(req_code, f"PTRACE_CMD_{req_code}")
            if req_code == 0:
                target_pid = sec.ppid
            echo(f"{hdr(ts_str, 'INJ', C.C_INJECT, sec)} {C.BOLD}{req_name}{C.ENDC} on PID {target_pid}")
            log_json_event(dict(base, type="SYSCALL", subtype="INJECT",
                                request_code=req_code, request_name=req_name,
                                target_pid=target_pid))

        elif et == EV_DELETE:
            _, dfd = struct.unpack("Ii", bytes(ev.data[:8]))
            fname = normalise_path(extract_cstr(ev.data[8:], DATA_LEN - 8), dfd, int(sec.pid))
            echo(f"{hdr(ts_str, 'DEL', C.C_DEL, sec)} DELETED: {fname}")
            log_json_event(dict(base, type="SYSCALL", subtype="DELETE", filename=fname))

        elif et == EV_SETUID:
            target_uid = struct.unpack("I", bytes(ev.data[:4]))[0]
            echo(f"{hdr(ts_str, 'PRIV', C.C_PRIV, sec)} setuid -> {target_uid}")
            log_json_event(dict(base, type="SYSCALL", subtype="SETUID", target_uid=target_uid))

        elif et in (EV_MMAP, EV_MPROTECT):
            m = ct.cast(ev.data, ct.POINTER(MmapData)).contents
            p_str = prot_string(m.prot)
            wx = bool(m.wx_now) or bool(m.wx_promoted)
            # The probe only ships W+X mappings and W->X promotions.  Each raises the
            # injection signal unless the binary is on the hash+path allowlist.
            allowlisted = jit_allowlisted(base.get("binary_hash"), int(sec.pid))
            signal = wx and not allowlisted
            label = "W->X promoted (mprotect)" if m.wx_promoted else "W+X at map time"
            color = C.FAIL if signal else C.OKBLUE
            jit = " [JIT allowlist: no signal]" if allowlisted else ""
            tag = "MPROT" if et == EV_MPROTECT else "MMAP"
            echo(f"{hdr(ts_str, tag, color, sec)} {hex(m.addr)} len={m.len} "
                  f"[{p_str}] {label}{jit}")
            log_json_event(dict(base, type="SYSCALL",
                                subtype=("MPROTECT" if et == EV_MPROTECT else "MMAP"),
                                addr=hex(m.addr), len=m.len, prot=p_str,
                                wx=wx,
                                wx_promoted=bool(m.wx_promoted),
                                jit_allowlisted=allowlisted,
                                injection_signal=signal))
    except Exception:
        traceback.print_exc()


# ============================================================================
# Loader
# ============================================================================
def kernel_at_least(major, minor):
    try:
        v = os.uname().release.split('-')[0].split('.')
        return (int(v[0]), int(v[1])) >= (major, minor)
    except Exception:
        return False


def build_bpf(pid, coalesce_ns):
    text = bpf_text_template.replace("YOUR_PID_GOES_HERE", str(pid))
    text = text.replace("COALESCE_TTL_GOES_HERE", str(coalesce_ns) + "ULL")
    return text


def attach_cgroup_programs(b, cgroup_path):
    """Attach the exact-attribution path.  Returns a list of (fn, fd, type) to detach.

    Everything here is what makes the binding exact.  If any of it fails we say so
    loudly rather than continuing and quietly reporting tuple matches as attribution.
    """
    try:
        from bcc import BPFAttachType
        T_INGRESS = BPFAttachType.CGROUP_INET_INGRESS
        T_EGRESS = BPFAttachType.CGROUP_INET_EGRESS
    except Exception:
        T_INGRESS, T_EGRESS = 0, 1

    attached = []
    cg_fd = os.open(cgroup_path, os.O_RDONLY)

    # No sock_ops program any more: on 6.8 that type has neither the process helpers
    # needed to build the security context nor bpf_sk_storage_get.  Active opens bind through
    # fentry(tcp_v4_connect / tcp_v6_connect) instead, which BCC attaches at load.
    fn_eg = b.load_func("kexdr_skb_egress", BPF.CGROUP_SKB)
    b.attach_func(fn_eg, cg_fd, T_EGRESS)
    attached.append((fn_eg, cg_fd, T_EGRESS))

    fn_in = b.load_func("kexdr_skb_ingress", BPF.CGROUP_SKB)
    b.attach_func(fn_in, cg_fd, T_INGRESS)
    attached.append((fn_in, cg_fd, T_INGRESS))
    print(f"{C.OKGREEN}  cgroup_skb ingress+egress attached (kappa recovery live){C.ENDC}")
    return attached


def _env_interval():
    """KEXDR_HEARTBEAT_INTERVAL_S, which the orchestrator and the dashboard also read:
    all three must agree, or a healthy sensor is reported as detached."""
    try:
        v = float(os.environ.get("KEXDR_HEARTBEAT_INTERVAL_S") or 30.0)
    except ValueError:
        v = 30.0
    return v if v > 0 else 30.0


def main():
    global LOG_BASE_DIR, ECHO

    parser = argparse.ArgumentParser(description="keXDR kernel-native telemetry engine (K)")
    parser.add_argument("-i", "--iface", default="",
                        help="Interface for the degraded leg (default: auto-discover)")
    parser.add_argument("-o", "--output", default="",
                        help="Base directory for logs (YYYY-MM-DD/audit_HH.json)")
    parser.add_argument("--cgroup", default="/sys/fs/cgroup",
                        help="cgroup v2 mount point for the exact-attribution path")
    parser.add_argument("--no-kappa", action="store_true",
                        help="Skip socket binding and run syscall-only")
    parser.add_argument("--no-degraded-leg", action="store_true",
                        help="Do not attach the raw-socket fallback collector")
    parser.add_argument("--no-coalesce", action="store_true",
                        help="Disable per-artifact coalescing of repeated file opens")
    parser.add_argument("--coalesce-ms", type=int, default=5000,
                        help="Per-artifact coalescing window in ms (default 5000)")
    parser.add_argument("--scan-interval", type=float, default=2.0,
                        help="Interface tracker period in seconds (default 2)")
    parser.add_argument("--echo", dest="echo", action="store_true", default=None,
                        help="print every event to the console (default: only on a terminal)")
    parser.add_argument("--no-echo", dest="echo", action="store_false",
                        help="never print individual events")
    parser.add_argument("--stats-interval", type=float, default=60.0,
                        help="Seconds between attribution statistics lines")
    parser.add_argument("--heartbeat-interval", type=float, default=_env_interval(),
                        help="Seconds between heartbeat canaries (0 disables)")
    parser.add_argument("--jit-allowlist", default="",
                        help='JIT allowlist file: "sha256:<hex> /path" per line')
    args = parser.parse_args()
    if args.echo is not None:
        ECHO = args.echo

    # Started in the background by a script, a process inherits SIGINT as ignored.  Both
    # signals must reach the loop below: its `finally` detaches the cgroup programs, which
    # otherwise stay attached after the process exits.
    # The handler only sets a flag.  Raising from it is not enough: a signal that lands
    # while a perf-buffer callback runs raises inside a ctypes callback, where Python
    # prints the exception and drops it, and the probe never stops.
    import signal
    stop = threading.Event()

    def _stop(signum, frame):
        stop.set()
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    print(f"{C.HEADER}{'=' * 80}{C.ENDC}")
    print(f"{C.HEADER}keXDR — Kernel-Native Telemetry (K){C.ENDC}")
    print(f"{C.DIM}kappa = <netns, socket cookie> on bpf_sk_storage | bounded L7 "
          f"projection <= 1024 B{C.ENDC}")
    print(f"{C.HEADER}{'=' * 80}{C.ENDC}")

    if args.output:
        LOG_BASE_DIR = args.output
        os.makedirs(LOG_BASE_DIR, exist_ok=True)
        print(f"{C.OKCYAN}Logging to {LOG_BASE_DIR}{C.ENDC}")

    try:
        resource.setrlimit(resource.RLIMIT_MEMLOCK,
                           (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    except Exception:
        pass

    global JIT_ALLOWLIST
    JIT_ALLOWLIST = load_jit_allowlist(args.jit_allowlist)
    print(f"{C.OKCYAN}JIT allowlist: {len(JIT_ALLOWLIST)} binaries (hash + path){C.ENDC}")

    my_pid = os.getpid()
    global MY_PID
    MY_PID = my_pid
    coalesce_ns = 0 if args.no_coalesce else args.coalesce_ms * 1000000
    text = build_bpf(my_pid, coalesce_ns)

    # Socket binding needs the fentry/fexit programs, and those need BTF.  If they do
    # not load, keXDR runs syscall-only (Section 4.3): it cannot bind sockets, so it
    # attaches no network program at all rather than report unbound flows.
    b = None
    kappa_mode = False
    if not args.no_kappa:
        try:
            cflags = ["-DKEXDR_KAPPA", "-DKEXDR_KAPPA_TRACING"]
            if kernel_at_least(6, 10):
                cflags.append("-DKEXDR_ACCEPT_ARG")
            b = BPF(text=text, cflags=cflags)
            kappa_mode = True
        except Exception as e:
            msg = str(e).strip().splitlines()[-1] if str(e).strip() else e
            print(f"{C.WARNING}fentry/fexit programs unavailable: {msg}{C.ENDC}")
            print(f"{C.WARNING}  (needs BTF and matching prototypes for tcp_v4/v6_connect, "
                  f"inet_csk_accept, udp_sendmsg and udpv6_sendmsg){C.ENDC}")
            print(f"{C.WARNING}Running syscall-only: sockets cannot be bound, no network "
                  f"records are produced.{C.ENDC}")
    if b is None:
        try:
            b = BPF(text=text)
        except Exception as e:
            msg = str(e).strip().splitlines()[-1] if str(e).strip() else repr(e)
            print(f"{C.FAIL}Cannot load the eBPF programs: {msg}{C.ENDC}")
            print(f"{C.FAIL}  Needs root (CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN), tracefs, and the "
                  f"headers of the running kernel (/lib/modules/$(uname -r)/build).  In a "
                  f"container: privileged, with the host's /lib/modules and /usr/src mounted."
                  f"{C.ENDC}")
            sys.exit(1)

    attached_cgroup = []
    try:
        # --- execution, memory, filesystem, lifecycle ---
        tps = [
            ("syscalls:sys_enter_execve", "trace_exec_syscall"),
            ("syscalls:sys_exit_execve", "trace_exec_exit"),
            ("syscalls:sys_enter_execveat", "trace_execveat_syscall"),
            ("syscalls:sys_exit_execveat", "trace_execveat_exit"),
            ("syscalls:sys_enter_openat", "trace_openat_syscall"),
            ("syscalls:sys_enter_openat2", "trace_openat2_syscall"),
            ("syscalls:sys_enter_renameat2", "trace_renameat2_syscall"),
            ("syscalls:sys_enter_linkat", "trace_linkat_syscall"),
            ("syscalls:sys_enter_connect", "trace_connect_syscall"),
            ("syscalls:sys_enter_memfd_create", "trace_memfd_create_syscall"),
            ("syscalls:sys_enter_ptrace", "trace_ptrace_syscall"),
            ("syscalls:sys_enter_unlinkat", "trace_unlinkat_syscall"),
            ("syscalls:sys_enter_setuid", "trace_setuid_syscall"),
            ("syscalls:sys_enter_mmap", "trace_mmap_syscall"),
            ("syscalls:sys_exit_mmap", "trace_mmap_exit"),
            ("syscalls:sys_enter_mprotect", "trace_mprotect_syscall"),
            ("sched:sched_process_fork", "trace_fork"),
            ("sched:sched_process_exit", "trace_exit"),
        ]
        for tp, fn in tps:
            try:
                b.attach_tracepoint(tp=tp, fn_name=fn)
            except Exception as e:
                print(f"{C.WARNING}tracepoint {tp} unavailable: {e}{C.ENDC}")

        # NOTE: sys_enter_read / sys_enter_write are deliberately NOT attached.
        # K records which artifact a process opened or removed, never the bytes it
        # moved.  Adding them would put terminal and file content into the log and
        # multiply the collector's overhead.

        # --- socket-scoped ownership ---
        if kappa_mode:
            # KFUNC_PROBE / KRETFUNC_PROBE are attached by BCC when the module loads,
            # so reaching here at all means they took.
            print(f"{C.OKGREEN}  fentry(tcp_v4_connect/tcp_v6_connect) attached "
                  f"(owner written at connect()){C.ENDC}")
            print(f"{C.OKGREEN}  fexit(inet_csk_accept) attached "
                  f"(owner written at accept()){C.ENDC}")
            print(f"{C.OKGREEN}  fentry(udp_sendmsg/udpv6_sendmsg) attached "
                  f"(connected UDP / DNS){C.ENDC}")
            try:
                attached_cgroup = attach_cgroup_programs(b, args.cgroup)
            except Exception as e:
                kappa_mode = False
                print(f"{C.FAIL}cgroup attach failed: {e}{C.ENDC}")
                print(f"{C.WARNING}Running syscall-only: sockets cannot be bound.{C.ENDC}")


        # Latch our own <TGID, start_boottime> in kernel.
        try:
            sentinel = "/proc/self/cmdline"
            with open(sentinel, "rb"):
                pass
        except Exception:
            pass

        # --- degraded leg: off-socket collector for traffic with no owning socket ---
        sock_fn = None
        # The raw-socket leg reports packets with no owning socket (forwarded traffic).
        # It only runs next to the exact path: in syscall-only mode there is no network
        # stream to complement.
        if kappa_mode and not args.no_degraded_leg:
            sock_fn = b.load_func("socket_filter", BPF.SOCKET_FILTER)
            ifaces = [args.iface] if args.iface else \
                     [n for _, n in socket.if_nameindex()]
            for iface in ifaces:
                attach_iface(sock_fn, iface)
            print(f"{C.OKCYAN}  degraded leg on {len(attached_interfaces)} interface(s){C.ENDC}")

        def lost_bulk(count):
            STATS["lost_bulk"] += count

        def lost_prio(count):
            # Should stay at zero: execve/connect/mmap ride the reserved ring.
            STATS["lost_prio"] += count
            print(f"{C.FAIL}[!] reserved ring lost {count} records{C.ENDC}")

        b["prio_events"].open_perf_buffer(handle_syscall_event, page_cnt=256, lost_cb=lost_prio)
        b["syscall_events"].open_perf_buffer(handle_syscall_event, page_cnt=128, lost_cb=lost_bulk)
        b["network_events"].open_perf_buffer(handle_network_event, page_cnt=256, lost_cb=lost_bulk)

        if kappa_mode:
            mode = f"{C.OKGREEN}EXACT (kappa on every socket){C.ENDC}"
        else:
            mode = f"{C.WARNING}SYSCALL-ONLY (no socket binding){C.ENDC}"
        print(f"\n{C.OKGREEN}Monitoring active. Attribution mode: {mode}\n{C.ENDC}")

        # Interface tracker: 2 s enumerate-and-diff, no orchestrator API.
        # The attach blind spot is bounded by this interval, and we measure it rather
        # than assume it.
        def auto_discover():
            while True:
                time.sleep(args.scan_interval)
                if sock_fn is None or args.iface:     # --iface: that interface only
                    continue
                try:
                    current = {n for _, n in socket.if_nameindex()}
                    detach_gone(current)
                    for iface in current - attached_interfaces:
                        t0 = time.time()
                        if attach_iface(sock_fn, iface):
                            attach_latencies[0] += time.time() - t0
                            attach_latencies[1] += 1
                            print(f"{C.OKGREEN}[auto-discovery] attached {iface}{C.ENDC}")
                except Exception:
                    pass

        threading.Thread(target=auto_discover, daemon=True).start()

        last_stats = time.time()
        last_hb = 0.0
        while not stop.is_set():
            try:
                b.perf_buffer_poll(timeout=50)
                if args.heartbeat_interval and (time.time() - last_hb) > args.heartbeat_interval:
                    last_hb = time.time()
                    hs = heartbeat_state
                    alive = None
                    if hs["pending"] is not None:
                        alive = hs["pending"] in hs["seen"]
                        hs["seen"].discard(hs["pending"])
                    log_json_event({"type": "HEARTBEAT", "seq": hs["seq"],
                                    "exec_hook_alive": alive,
                                    "network_bound": bool(kappa_mode)})
                    if alive is False:
                        print(f"{C.FAIL}[!] heartbeat canary {hs['pending']} never reached "
                              f"the exec hook: programs may have been detached{C.ENDC}")
                    hs["seq"] += 1
                    hs["pending"] = str(hs["seq"])
                    try:
                        import subprocess
                        subprocess.run(["/bin/true", HEARTBEAT_MARK + hs["pending"]],
                                       timeout=5, check=False)
                    except Exception:
                        pass
                if args.stats_interval and (time.time() - last_stats) > args.stats_interval:
                    last_stats = time.time()
                    # degraded_dup is excluded by construction: those packets were
                    # already attributed exactly on the cgroup leg.
                    tot = STATS["exact"] + STATS["degraded"]
                    share = (100.0 * STATS["exact"] / tot) if tot else 0.0
                    print(f"{C.DIM}[stats] syscall={STATS['syscall_events']} "
                          f"net={STATS['network_events']} "
                          f"exact={STATS['exact']} ({share:.1f}%) "
                          f"degraded={STATS['degraded']} "
                          f"dup_dropped={STATS['degraded_dup']} "
                          f"l7_unresolved={STATS['l7_unresolved']} "
                          f"lost_bulk={STATS['lost_bulk']} lost_prio={STATS['lost_prio']}"
                          f"{C.ENDC}")
            except KeyboardInterrupt:
                break
    except Exception as e:
        print(f"\n{C.FAIL}Error: {e}{C.ENDC}")
        traceback.print_exc()
    finally:
        for fn, fd, atype in attached_cgroup:
            try:
                b.detach_func(fn, fd, atype)
            except Exception:
                pass
        if attach_latencies[1]:
            print(f"{C.DIM}mean interface attach latency: "
                  f"{attach_latencies[0] / attach_latencies[1]:.2f}s{C.ENDC}")
        if CURRENT_LOG_HANDLE:
            try:
                CURRENT_LOG_HANDLE.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
