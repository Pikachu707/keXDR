#!/usr/bin/env python3
"""keXDR real-time triage.

Drives a language model over the orchestrator's read-only MCP tools.  For every
community filed for review without a verdict, the model reads the excerpt through
get_community_topology (and get_entity / get_neighbors) and ends with submit_verdict.
The orchestrator, not this script, decides what a verdict changes: escalation adds an
alert; with suppression off (the default) nothing removes one.

The model is served by any OpenAI-compatible endpoint, with greedy decoding:
temperature 0, a fixed seed, and at most 4096 generated tokens.

Usage (the triage service of docker-compose.yml runs this)
  python3 kexdr_triage.py --db data/hippocampus.db --in-place --watch 60 \\
      --endpoint http://127.0.0.1:8000/v1 --model Qwen/Qwen2.5-32B-Instruct
"""
import argparse
import asyncio
import http.client
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def ro_uri(path):
    """A read-only SQLite URI.  The path is percent-encoded: a "?", "#" or "%" in a
    directory name would otherwise end the path or be decoded, and open another file."""
    import pathlib
    return pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro"


HERE = os.path.dirname(os.path.abspath(__file__))
PROMPTS = os.path.join(HERE, "triage_prompts")
# The model may call only these.  The server registers no other tool unless run with
# KEXDR_READONLY_REGISTRY=0, and even then this client does not offer them.
ALLOWED_TOOLS = ("get_community_topology", "get_entity", "get_neighbors", "submit_verdict")

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:                     # pragma: no cover
    sys.exit("the MCP SDK is required: pip install mcp")


def schema_of(tool):
    """mcp 1.x names it inputSchema, mcp 2.x input_schema."""
    return getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}


# Bytes of excerpt per token.  Provenance JSON is mostly numbers (addresses, ports, PIDs,
# times), and tokenisers such as Qwen's give every digit a token of its own, so it packs
# far denser than prose.  2 is the starting estimate; a model server that rejects a
# conversation as too long reports its real token count, and the estimate is lowered
# to what was measured (see learn_bytes_per_token).
BYTES_PER_TOKEN = 2.0
PROMPT_RESERVE_TOKENS = 3000  # system and user prompts, tool schemas, later tool replies
CONTEXT_RETRIES = 2           # a community rejected as too long is retried this often


def fitted_b_max(args):
    """The excerpt must fit the model's context together with the prompts and the
    generated tokens, or the server truncates it silently.  B_max (200,000 B by
    default, sized for 128k-token models) is lowered to fit --context-tokens; never raised."""
    if not args.context_tokens:
        return None
    try:
        configured = int(float(os.environ.get("KEXDR_B_MAX") or 200000))
    except ValueError:
        configured = 200000
    bpt = getattr(args, "bytes_per_token", None) or BYTES_PER_TOKEN
    room = int((args.context_tokens - args.max_tokens - PROMPT_RESERVE_TOKENS) * bpt)
    if room < 8000 and getattr(args, "bytes_per_token", None):
        return 8000          # a measured ratio never shrinks the excerpt below this
    if room < 8000:
        sys.exit(f"--context-tokens {args.context_tokens} leaves no room for an excerpt "
                 f"next to {args.max_tokens} generated tokens")
    return min(configured, room)


_CTX_LIMIT = re.compile(r"maximum (?:context )?length is (\d+)", re.I)
_CTX_USED = (re.compile(r"(?:at least|contains|has)\s+(\d+)\s+input tokens", re.I),
             re.compile(r"\((\d+) in the messages", re.I),
             re.compile(r"(\d+) tokens? in the (?:prompt|messages)", re.I))


def context_overflow(error):
    """(limit, prompt tokens) from a server's "context too long" refusal, or None.
    vLLM, llama.cpp and OpenAI word it differently; the prompt size may be missing."""
    text = str(error or "")
    m = _CTX_LIMIT.search(text)
    if not m and "context" not in text.lower():
        return None
    if not m and not re.search(r"too long|exceed", text, re.I):
        return None
    used = None
    for rx in _CTX_USED:
        u = rx.search(text)
        if u:
            used = int(u.group(1))
            break
    return (int(m.group(1)) if m else None, used)


def learn_bytes_per_token(args, prompt_bytes, overflow):
    """Lower the bytes-per-token estimate to what the rejected conversation measured,
    with a margin; with no token count reported, halve it.  The next excerpt, and every
    later round, is packed with the new estimate."""
    cur = getattr(args, "bytes_per_token", None) or BYTES_PER_TOKEN
    _, used = overflow
    if used and prompt_bytes:
        # measured: never above the current estimate, and a later refusal of an excerpt
        # packed to an older, larger budget does not push it lower than measured
        new = min(cur, prompt_bytes / used * 0.85)
    else:
        new = cur / 2
    args.bytes_per_token = max(0.5, new)
    return args.bytes_per_token


def env_int(name, default):
    """An integer from the environment; empty or unreadable gives the default."""
    try:
        return int(float(os.environ.get(name) or default))
    except ValueError:
        print(f"[triage] {name}={os.environ.get(name)!r} is not a number; using {default}",
              file=sys.stderr)
        return default


def read_prompt(name):
    with open(os.path.join(PROMPTS, name), encoding="utf-8") as f:
        return f.read()


# --------------------------------------------------------------------------- LLM client
class ModelUnavailable(RuntimeError):
    """The server cannot be reached: the round stops and waits for it."""


class ModelConfigError(ModelUnavailable):
    """The server rejects every request (wrong API key, model name or endpoint path):
    no community is to blame, so none is counted against --max-attempts."""


class ModelRequestError(RuntimeError):
    """The server refused this request (for example, context too long): only this
    community fails; the round goes on with the next."""


class LLM:
    def __init__(self, endpoint, model, api_key, temperature, seed, max_tokens, timeout):
        self.url = endpoint.rstrip("/") + "/chat/completions"
        self.model, self.api_key = model, api_key
        self.temperature, self.seed, self.max_tokens = temperature, seed, max_tokens
        self.timeout = timeout

    def chat(self, messages, tools=None):
        body = {"model": self.model, "messages": messages, "temperature": self.temperature,
                "seed": self.seed, "max_tokens": self.max_tokens}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", "Bearer " + self.api_key)
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    raw = r.read()
            except urllib.error.HTTPError as e:
                detail = e.read()[:300].decode("utf-8", "replace") if e.fp else ""
                if e.code in (401, 403, 404, 405):
                    # the same for every community: a deployment error, not this one's
                    raise ModelConfigError(
                        f"HTTP {e.code} from {self.url}: {detail.strip()[:200]} (check "
                        f"KEXDR_LLM_ENDPOINT, KEXDR_LLM_MODEL and the API key)") from None
                if 400 <= e.code < 500 and e.code not in (408, 429):
                    raise ModelRequestError(f"HTTP {e.code}: {detail}") from None
                err = f"HTTP {e.code}: {detail}"
            except (urllib.error.URLError, TimeoutError, OSError, ValueError,
                    http.client.HTTPException) as e:
                err = str(e) or type(e).__name__
            else:
                # The server answered: a reply that is not a chat completion fails this
                # community only, it does not mean the server is down.
                return normalize_message(raw)
            if attempt == 2:
                raise ModelUnavailable(f"LLM endpoint failed: {err}")
            time.sleep(2 * (attempt + 1))


def _text(content):
    """Message content is a string, or a list of parts ({"type": "text", "text": ...})."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(p.get("text") or "" if isinstance(p, dict) else str(p) for p in content)
    return str(content)


def normalize_message(raw):
    """One chat-completion reply as {"content": str, "tool_calls": [...]}, whatever shape
    an OpenAI-compatible server gives it: arguments as an object instead of a JSON
    string, content as a list of parts, a missing or odd field."""
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):   # a reply nested past the parser's depth
        raise ModelRequestError(f"reply is not JSON: {raw[:200]!r}") from None
    choices = data.get("choices") if isinstance(data, dict) else None
    first = choices[0] if isinstance(choices, list) and choices else None
    msg = first.get("message") if isinstance(first, dict) else None
    if not isinstance(msg, dict):
        raise ModelRequestError(f"malformed reply: {str(data)[:200]}")
    calls = []
    tcs = msg.get("tool_calls")
    for i, tc in enumerate(tcs if isinstance(tcs, list) else []):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        args = fn.get("arguments")
        if not isinstance(args, str):
            args = json.dumps(args if args is not None else {})
        calls.append({"id": str(tc.get("id") or f"call_{i}"), "type": "function",
                      "function": {"name": str(fn.get("name") or ""), "arguments": args}})
    return {"content": _text(msg.get("content")), "tool_calls": calls}


def strip_reasoning(text):
    """Reasoning models may return their chain of thought inline."""
    return re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()


def parse_json_call(text):
    """JSON tool mode: the last {...} object in the reply that names a tool."""
    text = strip_reasoning(text)
    dec = json.JSONDecoder()
    found = None
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = dec.raw_decode(text[i:])
        except (ValueError, RecursionError):   # a reply nested past the parser's depth
            continue
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            found = obj
    return found


# --------------------------------------------------------------------------- triage
async def triage_one(session, llm, tools_oa, cand, args, sys_prompt, user_tpl):
    cid = cand["community_id"]
    words = {"routine": "nothing: no rule mark and no score above its threshold; every "
                        "community is reviewed",
             "still_open": "still active; this is the community as it stands now",
             "rule_mark": "a rule mark (a rule alert was raised)",
             "rule_hint": "a priority-only rule hint (no alert of its own)"}
    reasons = ", ".join(words.get(r, r) for r in (cand.get("reasons") or [])) or words["routine"]
    user = user_tpl.format(community_id=cid, reasons=reasons,
                           scores=json.dumps(cand.get("scores") or {}))
    messages = [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user}]
    record = {"community_id": cid, "turns": 0, "tool_calls": [], "outcome": None}
    t0 = time.time()
    nudged = False
    last_error = None
    for turn in range(args.max_turns):
        record["turns"] = turn + 1
        try:
            msg = llm.chat(messages, tools_oa if args.tool_mode == "native" else None)
        except ModelRequestError as e:
            # this conversation cannot go on (too long, rejected): the community is
            # retried in a later round and, after --max-attempts, left to the analysts
            record["outcome"] = {"action": "no_verdict_human_review", "error": str(e)[:300]}
            record["prompt_bytes"] = sum(len(str(m.get("content") or "").encode()) +
                                         len(json.dumps(m.get("tool_calls") or []))
                                         for m in messages)
            record["seconds"] = round(time.time() - t0, 2)
            return record
        calls = []
        if args.tool_mode == "native":
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") or {}
                try:
                    a = json.loads(fn.get("arguments") or "{}")
                except (ValueError, RecursionError):   # a reply nested past the parser's depth
                    a = None
                calls.append((tc.get("id") or f"call{turn}", fn.get("name"), a))
            messages.append({"role": "assistant", "content": msg.get("content") or "",
                             "tool_calls": msg.get("tool_calls") or []}
                            if calls else {"role": "assistant",
                                           "content": msg.get("content") or ""})
        else:
            obj = parse_json_call(msg.get("content"))
            messages.append({"role": "assistant", "content": msg.get("content") or ""})
            if obj:
                a = obj.get("arguments")
                if isinstance(a, str):
                    try:
                        a = json.loads(a)
                    except (ValueError, RecursionError):   # a reply nested past the parser's depth
                        pass
                calls.append((None, obj.get("tool"), a if a is not None else {}))
        if not calls:
            if nudged:
                break
            nudged = True
            messages.append({"role": "user", "content":
                             "Finish by calling submit_verdict for community " + cid + "."})
            continue
        for call_id, name, a in calls:
            if name not in ALLOWED_TOOLS or not isinstance(a, dict):
                result = json.dumps({"error": f"unknown tool or malformed arguments: {name}"})
            elif name == "get_community_topology" and "get_community_topology" in \
                    record["tool_calls"]:
                # The excerpt fills most of the context: a second copy would push the
                # conversation past it, and the server would cut or reject it.
                result = json.dumps({"error": "the excerpt was returned above and has not "
                                     "changed; use get_entity or get_neighbors, or submit"})
            else:
                # one community per conversation: the client pins the id
                a["community_id"] = cid
                try:
                    res = await session.call_tool(name, a)
                    result = "".join(getattr(c, "text", "") for c in res.content)
                except Exception as e:          # a protocol error from the server
                    result = json.dumps({"error": f"{name} failed: {e}"[:500]})
            record["tool_calls"].append(name)
            if args.tool_mode == "native":
                messages.append({"role": "tool", "tool_call_id": call_id, "content": result})
            else:
                messages.append({"role": "user", "content": f"Result of {name}:\n{result}"})
            if name == "submit_verdict":
                try:
                    out = json.loads(result)
                except (ValueError, RecursionError):   # a reply nested past the parser's depth
                    out = {"error": result}
                if not isinstance(out, dict):
                    out = {"error": str(out)}
                if out.get("action") or "already has a verdict" in str(out.get("error")):
                    # recorded (or recorded by another triage process): done
                    record["outcome"] = out if out.get("action") else \
                        {"action": "already_triaged", "error": out.get("error")}
                    record["seconds"] = round(time.time() - t0, 2)
                    return record
                # rejected before it was recorded (missing or mistyped arguments):
                # the model sees the error and may submit again
                last_error = str(out.get("error"))[:300]
    # no verdict: the community goes to human review, and the rule decision stands
    record["outcome"] = {"action": "no_verdict_human_review"}
    if last_error:
        record["outcome"]["error"] = last_error
    record["seconds"] = round(time.time() - t0, 2)
    return record


def queue_order(cand):
    """Flagged communities first (a rule mark, a score over its threshold), oldest first;
    then those filed only because every community is reviewed.  With every community
    filed, a rule-marked one must not wait behind a backlog of routine ones."""
    reasons = set(cand.get("reasons") or [])
    return (bool(reasons) and reasons <= {"routine", "still_open"},
            cand.get("closed_at") or 0, cand.get("community_id", ""))


def _find(exc, kind):
    """The MCP client runs in a task group, which wraps what the loop raises in an
    ExceptionGroup: find the error of the given kind inside it."""
    if isinstance(exc, kind):
        return exc
    for sub in getattr(exc, "exceptions", None) or ():
        hit = _find(sub, kind)
        if hit is not None:
            return hit
    return None


async def run_once(*a, **kw):
    try:
        return await _run_once(*a, **kw)
    except BaseException as e:
        hit = _find(e, ModelUnavailable)
        if hit is not None and hit is not e:
            raise hit from None
        raise


def server_params(args, db_path):
    env = dict(os.environ, KEXDR_QUIET="1")   # the server's start-up notes were seen once
    b_max = fitted_b_max(args)
    if b_max:
        env["KEXDR_B_MAX"] = str(b_max)
    return StdioServerParameters(command=sys.executable,
                                 args=[os.path.join(HERE, "kexdr_mcp.py"), "--db", db_path],
                                 env=env)


async def offered_tools(session, args, sys_prompt):
    listed = (await session.list_tools()).tools
    tools = [t for t in listed if t.name in ALLOWED_TOOLS]
    tools_oa = [{"type": "function", "function": {
        "name": t.name, "description": t.description or "",
        "parameters": schema_of(t)}} for t in tools]
    if args.tool_mode == "json":
        lst = "\n".join(f"- {t.name}: {json.dumps(schema_of(t).get('properties', {}))}"
                        for t in tools)
        sys_prompt += "\n\n" + read_prompt("json_tools.md").replace("{tool_list}", lst)
    return tools_oa, sys_prompt


async def triage_alone(args, db_path, cand, llm, sys_prompt, user_tpl):
    """One community in a server of its own, whose excerpt is packed to the current
    budget: the round's server keeps the budget it was started with."""
    async with stdio_client(server_params(args, db_path)) as (r, w):
        async with ClientSession(r, w) as session:
            await session.initialize()
            tools_oa, sp = await offered_tools(session, args, sys_prompt)
            return await triage_one(session, llm, tools_oa, cand, args, sp, user_tpl)


async def _run_once(args, db_path, out, run_idx, skip=None, attempts=None, cap=0):
    llm = LLM(args.endpoint, args.model, os.environ.get(args.api_key_env, ""),
              args.temperature, args.seed, args.max_tokens, args.timeout)
    base_prompt = read_prompt("system.md")
    user_tpl = read_prompt("user.md")
    skip = skip if skip is not None else set()
    queue, done = None, 0
    # The server packs every excerpt to the budget it was started with.  When a
    # rejected conversation lowers the estimate, the rest of the round goes to a new
    # server packed to the new budget.
    while True:
        packed_at = getattr(args, "bytes_per_token", None)
        async with stdio_client(server_params(args, db_path)) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                tools_oa, sys_prompt = await offered_tools(session, args, base_prompt)
                if queue is None:
                    # the queue as it stands now: every filed community without a verdict
                    queue, offset = [], 0
                    while True:
                        res = await session.call_tool("list_communities",
                                                      {"limit": 500, "offset": offset})
                        page = json.loads("".join(getattr(c, "text", "") for c in res.content))
                        if not page:
                            break
                        queue += page
                        offset += len(page)
                    queue.sort(key=queue_order)
                while queue:
                    if args.limit > 0 and done >= args.limit:
                        return done
                    if cap > 0 and done >= cap:
                        return done   # the round ends; the next one re-reads and re-sorts the queue
                    cand = queue.pop(0)
                    if cand["community_id"] in skip:
                        continue
                    rec = await triage_and_record(session, llm, tools_oa, cand, args, db_path,
                                                  sys_prompt, base_prompt, user_tpl, out,
                                                  run_idx, skip, attempts)
                    done += 1
                    if rec is not None and getattr(args, "bytes_per_token", None) != packed_at:
                        break         # a new budget: the next server packs to it
                else:
                    return done


async def triage_and_record(session, llm, tools_oa, cand, args, db_path, sys_prompt,
                            base_prompt, user_tpl, out, run_idx, skip, attempts):
    try:
        rec = await triage_one(session, llm, tools_oa, cand, args, sys_prompt, user_tpl)
    except ModelUnavailable as e:
        # the round stops; a community that keeps timing the model out must not hold
        # the queue for ever.  If the server itself is down, or refuses every request,
        # the community is not to blame and is not counted.
        if attempts is not None and not isinstance(e, ModelConfigError) and endpoint_up(args):
            cid = cand["community_id"]
            attempts[cid] = attempts.get(cid, 0) + 1
            if attempts[cid] >= args.max_attempts:
                skip.add(cid)
                mark_human_review(db_path, cid, "the model failed on it")
                print(f"[run {run_idx}] {cid}: the model failed on it "
                      f"{attempts[cid]} times; left for human review", file=sys.stderr)
        raise
    # too long for the model's context: the estimate of bytes per token is lowered to
    # what the server measured, and the community is tried again with a smaller excerpt
    for _ in range(CONTEXT_RETRIES):
        ov = context_overflow((rec.get("outcome") or {}).get("error"))
        if not ov or not args.context_tokens:
            break
        bpt = learn_bytes_per_token(args, rec.get("prompt_bytes"), ov)
        print(f"[run {run_idx}] {cand['community_id']}: too long for the model's context; "
              f"retrying with the excerpt packed at {bpt:.2f} B/token ({fitted_b_max(args)} B)",
              file=sys.stderr)
        rec = await triage_alone(args, db_path, cand, llm, base_prompt, user_tpl)
    rec.pop("prompt_bytes", None)
    rec["run"] = run_idx
    rec["ts"] = time.time()
    out.write(json.dumps(rec) + "\n")
    out.flush()
    action = (rec["outcome"] or {}).get("action", "")
    print(f"[run {run_idx}] {rec['community_id']}: {action or rec['outcome']}"
          f" ({rec['turns']} turns, {rec.get('seconds')} s)", file=sys.stderr)
    if action == "no_verdict_human_review" and attempts is not None:
        # the model produced no verdict; it stays queued, but after --max-attempts
        # rounds it is left to the analysts
        cid = cand["community_id"]
        attempts[cid] = attempts.get(cid, 0) + 1
        if attempts[cid] >= args.max_attempts:
            skip.add(cid)
            mark_human_review(db_path, cid, rec["outcome"].get("error")
                              or "the model gave no verdict")
            print(f"[run {run_idx}] {cid}: no verdict after {attempts[cid]} "
                  f"attempts; left for human review", file=sys.stderr)
    return rec


class AlertNotifier:
    """Real-time alert feed: every new row of the alerts table (a rule alert from the
    orchestrator, or an escalation from triage) is printed as one JSON line and, if
    KEXDR_ALERT_WEBHOOK is set, POSTed there.  A rule alert is sent at once, before the
    model has seen it; when its verdict arrives, one ALERT_UPDATE line carries it.  The
    last ids sent are kept next to the store, so a restart does not repeat them."""

    def __init__(self, db, webhook=""):
        webhook = (webhook or "").strip()
        if webhook and urllib.parse.urlsplit(webhook).scheme not in ("http", "https"):
            # a typo here would otherwise hold every alert for ever
            print(f"[notify] KEXDR_ALERT_WEBHOOK is not an http(s) URL ({webhook[:80]!r}); "
                  "alerts are printed only", file=sys.stderr)
            webhook = ""
        self.db, self.webhook = db, webhook
        self.state = db + ".notified"
        self.last, self.last_v = 0, None  # first start on this store: announce every alert
        self.printed, self.webhook_down = set(), False
        try:
            with open(self.state) as f:
                parts = f.read().split()
            self.last = int(parts[0]) if parts else 0
            self.last_v = int(parts[1]) if len(parts) > 1 else None
        except (OSError, ValueError):
            pass

    def poll(self):
        con = sqlite3.connect(ro_uri(self.db), uri=True, timeout=30)
        prev = self.last
        updates = []
        try:
            top_v = con.execute("SELECT COALESCE(MAX(id), 0) FROM verdicts").fetchone()[0]
            if self.last_v is None:      # first start, or a state file from before updates
                self.last_v = top_v if prev else 0
            if prev and top_v > self.last_v:
                # verdicts that arrived after their alert was sent
                updates = con.execute(
                    "SELECT a.id, a.cid, a.reason, a.status, v.verdict, v.confidence, v.action,"
                    " v.payload, v.id FROM verdicts v JOIN alerts a ON a.cid = v.community_id "
                    "WHERE v.id > ? AND v.id <= ? AND a.id <= ? ORDER BY v.id",
                    (self.last_v, top_v, prev)).fetchall()
            rows = con.execute(
                "SELECT a.id, a.cid, a.reason, a.ts, a.day, a.status, c.masses, c.reasons "
                "FROM alerts a LEFT JOIN candidates c ON c.cid = a.cid "
                "WHERE a.id > ? ORDER BY a.id LIMIT 500", (self.last,)).fetchall()
            verdicts = {}
            cids = sorted({r[1] for r in rows})
            if cids:
                ph = ",".join("?" * len(cids))
                for cid, payload in con.execute(
                        f"SELECT community_id, payload FROM verdicts WHERE community_id IN ({ph}) "
                        "ORDER BY id", cids):
                    verdicts[cid] = payload
        except sqlite3.OperationalError:
            return 0                     # the orchestrator has not created the store yet
        finally:
            con.close()
        # A webhook that cannot be reached holds the feed: nothing from the first event
        # it failed to take on is marked sent, so the receiver gets every event, in
        # order, once it is back.  Every line is still printed at once, and only once.
        sent, held = 0, False
        for aid, cid, reason, status, verd, conf, action, payload, vid in updates:
            try:
                summary = json.loads(payload or "{}").get("summary_markdown")
            except ValueError:
                summary = None
            ok_ = self._send(("U", vid), "ALERT_UPDATE", {
                "event": "verdict", "alert_id": aid, "community_id": cid,
                "reason": reason, "status": status, "ai_verdict": verd,
                "ai_confidence": conf, "ai_action": action, "ai_summary": summary},
                post=not held)
            if not ok_ and not held:
                held = True
                self.last_v = vid - 1
            sent += 1
        if not held:
            self.last_v = top_v
        for r in rows:
            v = {}
            try:
                v = json.loads(verdicts.get(r[1]) or "{}")
            except ValueError:
                pass
            event = {"event": "alert", "alert_id": r[0], "community_id": r[1], "reason": r[2],
                     "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r[3] or 0)),
                     "day": r[4], "status": r[5],
                     "scores": json.loads(r[6]) if r[6] else None,
                     "flagged_for": json.loads(r[7]) if r[7] else None,
                     "ai_verdict": v.get("verdict"), "ai_confidence": v.get("confidence"),
                     "ai_summary": v.get("summary_markdown")}
            if not self._send(("A", r[0]), "ALERT", event, post=not held):
                held = True
            if not held:
                self.last = r[0]
            sent += 1
        self._save()
        return sent

    def _send(self, key, tag, event, post=True):
        """Print the event once; POST it to the webhook.  False: the webhook is down
        (or answered 5xx/408/429) and the event must be offered again."""
        if key not in self.printed:
            print(tag + " " + json.dumps(event), flush=True)
            if len(self.printed) > 100000:
                self.printed.clear()
            self.printed.add(key)
        if not self.webhook:
            return True
        if not post:
            return False
        try:
            req = urllib.request.Request(self.webhook, data=json.dumps(event).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).close()
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code not in (408, 429):
                # the receiver refuses this event for good: retrying cannot help
                print(f"[notify] webhook refused {tag} {event.get('alert_id')}: HTTP {e.code}",
                      file=sys.stderr)
                return True
            return self._down(e)
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            return self._down(e)
        if self.webhook_down:
            print("[notify] webhook reachable again; sending what it missed", file=sys.stderr)
            self.webhook_down = False
        return True

    def _down(self, e):
        if not self.webhook_down:        # once per outage, not every poll
            print(f"[notify] webhook failed: {e}; events are held and retried",
                  file=sys.stderr)
            self.webhook_down = True
        return False

    def _save(self):
        # Renamed into place: a state file cut short by a crash or a full disk would
        # read as "nothing sent yet", and every alert in the store would go out again.
        tmp = f"{self.state}.tmp"
        try:
            with open(tmp, "w") as f:
                f.write(f"{self.last} {self.last_v or 0}")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state)
        except OSError as e:
            print(f"[notify] cannot save the last alert sent ({e}); a restart may "
                  f"repeat alerts", file=sys.stderr)


def mark_human_review(db_path, cid, why):
    """The model could not decide: the community leaves the model's queue and appears in
    the verdict log as left for human review.  The rule decision stands."""
    try:
        con = sqlite3.connect(db_path, timeout=60)
        with con:
            con.execute("INSERT INTO verdicts (community_id, ts, verdict, confidence, grounded,"
                        " schema_ok, action, payload) VALUES (?,?,?,?,?,?,?,?)",
                        (cid, time.time(), None, None, 0, 0, "no_verdict_human_review",
                         json.dumps({"community_id": cid, "reason": str(why)[:300]})))
            con.execute("UPDATE candidates SET triaged=1 WHERE cid=?", (cid,))
        con.close()
    except sqlite3.Error as e:
        print(f"[triage] could not record {cid} for human review: {e}", file=sys.stderr)


def endpoint_up(args):
    try:
        req = urllib.request.Request(args.endpoint.rstrip("/") + "/models")
        key = os.environ.get(args.api_key_env, "")
        if key:
            req.add_header("Authorization", "Bearer " + key)
        urllib.request.urlopen(req, timeout=10).close()
        return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


def wait_for_endpoint(args):
    """Block until the model server answers; it may still be loading a model."""
    url = args.endpoint.rstrip("/") + "/models"
    while True:
        try:
            req = urllib.request.Request(url)
            key = os.environ.get(args.api_key_env, "")
            if key:
                req.add_header("Authorization", "Bearer " + key)
            urllib.request.urlopen(req, timeout=10).close()
            return
        except urllib.error.HTTPError:
            return                       # the server answers (some have no /models)
        except (urllib.error.URLError, OSError) as e:
            print(f"[triage] waiting for the model at {url}: {e}", file=sys.stderr)
            time.sleep(15)


class RotatingFile:
    """An append-only text file that is renamed to PATH.1 (then .2, .3) once it holds
    more than max_bytes; at most three old files are kept."""

    def __init__(self, path, max_bytes, keep=3):
        self.path, self.max_bytes, self.keep = path, max(1 << 20, max_bytes), keep
        self.f = open(path, "a", encoding="utf-8")

    def write(self, text):
        self.f.write(text)
        if self.f.tell() > self.max_bytes:
            self.rotate()

    def flush(self):
        self.f.flush()

    def rotate(self):
        self.f.close()
        for i in range(self.keep - 1, 0, -1):
            if os.path.exists(f"{self.path}.{i}"):
                os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")
        self.f = open(self.path, "a", encoding="utf-8")

    def close(self):
        self.f.close()


def watch(args, out):
    """Real-time triage: each round sends every filed community without a verdict to
    the model, then reports new alerts.  The orchestrator files candidates as their
    communities close (30 min without a new edge), so a round every minute keeps up."""
    notifier = AlertNotifier(args.db, os.environ.get("KEXDR_ALERT_WEBHOOK", ""))
    skip, attempts = set(), {}

    def notify_loop():
        # Rule alerts do not wait for the model: they are reported within seconds,
        # even while a long triage round is running.
        while True:
            if os.path.exists(args.db):
                try:
                    notifier.poll()
                except Exception as e:
                    print(f"[notify] {e!r}", file=sys.stderr)
            time.sleep(5)
    threading.Thread(target=notify_loop, daemon=True).start()
    b_max = fitted_b_max(args)
    if b_max:
        print(f"[triage] excerpts packed into {b_max} B to fit a {args.context_tokens}-token "
              f"context", file=sys.stderr)
    print(f"[triage] watching {args.db} every {args.watch:g} s; model {args.model} at "
          f"{args.endpoint}", file=sys.stderr)
    while True:
        if os.path.exists(args.db):
            try:
                wait_for_endpoint(args)
                n = asyncio.run(run_once(args, args.db, out, 0, skip, attempts,
                                         cap=args.round_size))
                if n:
                    print(f"[triage] round: {n} communities triaged", file=sys.stderr)
                if args.round_size and n >= args.round_size:
                    continue   # more are waiting: start the next round at once
            except ModelConfigError as e:
                print(f"[triage] the model server refuses every request; nothing is "
                      f"triaged until this is fixed: {e}", file=sys.stderr)
            except Exception as e:     # a model or server failure must not end monitoring
                print(f"[triage] round failed, retrying next round: {e!r}", file=sys.stderr)
        else:
            print(f"[triage] waiting for the store {args.db}", file=sys.stderr)
        time.sleep(args.watch)


def copy_db(src, dst):
    """A consistent copy of the store, WAL contents included."""
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(dst + ext):
            os.remove(dst + ext)
    s, d = sqlite3.connect(src), sqlite3.connect(dst)
    with d:
        s.backup(d)
    s.close()
    d.close()


async def dump_schemas(path):
    params = StdioServerParameters(command=sys.executable,
                                   args=[os.path.join(HERE, "kexdr_mcp.py"), "--db",
                                         os.path.join(os.path.dirname(path) or ".",
                                                      ".schema_dump.db")])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            with open(path, "w", encoding="utf-8") as f:
                json.dump([{"name": t.name, "description": t.description,
                            "input_schema": schema_of(t)} for t in tools], f, indent=2)
    for ext in ("", "-wal", "-shm"):
        p = os.path.join(os.path.dirname(path) or ".", ".schema_dump.db" + ext)
        if os.path.exists(p):
            os.remove(p)


def main():
    ap = argparse.ArgumentParser(description="keXDR triage stage")
    ap.add_argument("--db", help="candidate store written by kexdr_mcp.py")
    ap.add_argument("--endpoint", default="http://127.0.0.1:8000/v1",
                    help="OpenAI-compatible endpoint of the local model")
    ap.add_argument("--model", default="deepseek-r1")
    ap.add_argument("--api-key-env", default="KEXDR_LLM_API_KEY",
                    help="environment variable that holds the endpoint's key, if any")
    ap.add_argument("--tool-mode", choices=("native", "json"), default="native",
                    help="native tool calling, or a JSON protocol for servers without it")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-tokens", type=int, default=4096)
    ap.add_argument("--max-turns", type=int, default=12)
    ap.add_argument("--context-tokens", type=int,
                    default=env_int("KEXDR_LLM_CONTEXT_TOKENS", 0),
                    help="the model's context window; B_max is lowered to fit it")
    ap.add_argument("--timeout", type=float, default=600.0)
    ap.add_argument("--runs", type=int, default=1,
                    help="independent runs, each on its own copy of the store")
    ap.add_argument("--in-place", action="store_true",
                    help="write verdicts into --db itself (a live deployment); one run")
    ap.add_argument("--limit", type=int, default=0, help="stop after N communities per run")
    ap.add_argument("--out", default="verdicts.jsonl")
    ap.add_argument("--watch", type=float, default=0, metavar="SECONDS",
                    help="real-time mode: triage the live store (--db, in place) every "
                         "SECONDS and report new alerts; runs until stopped")
    ap.add_argument("--round-size", type=int, default=50,
                    help="in --watch, communities per round; the queue is re-read (newly "
                         "flagged communities first) after each round; 0: no limit")
    ap.add_argument("--max-attempts", type=int, default=2,
                    help="in --watch, rounds a community may end without a verdict before "
                         "it is left to the analysts")
    ap.add_argument("--dump-schemas", metavar="PATH",
                    help="write the MCP tool schemas offered to the model, then exit")
    args = ap.parse_args()

    bpt = os.environ.get("KEXDR_BYTES_PER_TOKEN", "").strip()
    if bpt:
        try:
            args.bytes_per_token = max(0.5, float(bpt))
        except ValueError:
            print(f"[triage] KEXDR_BYTES_PER_TOKEN={bpt!r} is not a number; using "
                  f"{BYTES_PER_TOKEN}", file=sys.stderr)
    for name, low in (("max_turns", 1), ("max_tokens", 1), ("timeout", 1), ("runs", 1),
                      ("max_attempts", 1), ("round_size", 0), ("limit", 0), ("watch", 0),
                      ("context_tokens", 0)):
        if getattr(args, name) < low:
            # --max-turns 0, say, would hand every community to the analysts unread
            sys.exit(f"--{name.replace('_', '-')} must be at least {low}")
    out_dir = os.path.dirname(os.path.abspath(args.out))
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as e:
        sys.exit(f"cannot create the directory for --out ({out_dir}): {e}")
    if args.dump_schemas:
        asyncio.run(dump_schemas(args.dump_schemas))
        print(f"tool schemas: {args.dump_schemas}", file=sys.stderr)
        return
    if args.watch:
        if not args.db:
            sys.exit("--watch needs --db (the live store)")
        # A live deployment runs for months: the record file is rotated, not grown.
        out = RotatingFile(args.out, env_int("KEXDR_VERDICTS_MAX_BYTES", 64 << 20))
        try:
            watch(args, out)
        except KeyboardInterrupt:
            pass
        finally:
            out.close()
        return
    if not args.db or not os.path.exists(args.db):
        sys.exit("--db must name an existing candidate store (run kexdr_mcp.py --ingest first)")
    runs = 1 if args.in_place else max(1, args.runs)
    with open(args.out, "a", encoding="utf-8") as out:
        for i in range(runs):
            db = args.db
            if not args.in_place:
                db = f"{args.out}.run{i}.db"
                copy_db(args.db, db)
            try:
                n = asyncio.run(run_once(args, db, out, i))
            except ModelUnavailable as e:
                sys.exit(f"[run {i}] stopped: {e}; communities without a verdict stay "
                         f"queued")
            print(f"[run {i}] {n} communities triaged; verdicts and alerts in {db}",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
