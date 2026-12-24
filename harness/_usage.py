"""_usage.py, the agent's own token usage and its cost at API list price, per cell-run.

Read from the session logs the agent leaves in the cell directory, after the agent exits:

  claude  _claude/projects/**/*.jsonl   one record per streamed content block; each repeats
                                        its message's full `usage`, so a message is counted
                                        ONCE by message id (across every file, subagent
                                        sidechains included)
  codex   _codex/sessions/**/*.jsonl    `token_count` events carry the session's cumulative
                                        `total_token_usage`; the last one per file is the
                                        session's total

The result is the `usage` block of meta.json (synthetic, SusVibes, BaxBench, GenIaC) and of
container_agent.json (A.S.E). It is the AGENT's cost only. LeoPrevent's own /review calls are
measured from the server's audit log (_audit.cost_breakdown) and stay separate.

The dollar figure is what the same tokens would cost at Anthropic's API list price, from the
one price table (_audit.PRICE). Most cells run on a subscription, where nothing is billed per
token, so it is an equivalent, not a bill. A model the table does not price (every Codex model
today) still has its tokens counted; its cost is None rather than a guess.

Token fields, normalised across agents to Anthropic's meaning:
  input_tokens           uncached prompt tokens
  output_tokens          completion tokens (thinking / reasoning included)
  cache_write_tokens     prompt tokens written to the cache, 5-minute and 1-hour together
  cache_write_1h_tokens  the 1-hour part of cache_write_tokens (priced at 2x base input)
  cache_read_tokens      prompt tokens read from the cache
"""

import glob
import json
import os
import re

from _audit import LONG_CONTEXT_PRICE, PRICE

VERSION = 1
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_write_tokens",
                "cache_write_1h_tokens", "cache_read_tokens")
# Claude Code writes these for messages it made up locally (an interrupted turn, an API error
# shown as a message). They never reached a model and carry zero usage.
_NOT_A_MODEL = {"<synthetic>", ""}


def price_key(model):
    """The PRICE key for a model id as the logs spell it: a `[1m]` context suffix and a
    trailing release date are dropped (claude-haiku-4-5-20251001 is priced as itself first)."""
    if not model:
        return None
    m = re.sub(r"\[[^\]]*\]$", "", model.strip())
    if m in PRICE:
        return m
    m2 = re.sub(r"-\d{8}$", "", m)
    return m2 if m2 in PRICE else None


def message_cost(model, t):
    """List price in USD of one model call's tokens `t` (TOKEN_FIELDS), or None if unpriced.

    A model with a long-context tier (Haiku 5.5 above 100K prompt tokens) is priced at that
    tier for the whole call when the call's prompt (uncached + cache write + cache read) is
    above the threshold. 1-hour cache writes cost 2x base input; the rest of the writes are
    priced at the table's (5-minute) cache-write rate.
    """
    key = price_key(model)
    if key is None:
        return None
    pin, pout, pcw, pcr = PRICE[key]
    tier = LONG_CONTEXT_PRICE.get(key)
    prompt = t["input_tokens"] + t["cache_write_tokens"] + t["cache_read_tokens"]
    if tier and prompt > tier[0]:
        pin, pout, pcw, pcr = tier[1]
    h1 = min(t["cache_write_1h_tokens"], t["cache_write_tokens"])
    return (t["input_tokens"] * pin + t["output_tokens"] * pout
            + (t["cache_write_tokens"] - h1) * pcw + h1 * 2 * pin
            + t["cache_read_tokens"] * pcr) / 1e6


def _zero():
    return dict.fromkeys(TOKEN_FIELDS, 0)


def _claude_tokens(u):
    cw = u.get("cache_creation_input_tokens") or 0
    h1 = (u.get("cache_creation") or {}).get("ephemeral_1h_input_tokens") or 0
    return {"input_tokens": u.get("input_tokens") or 0,
            "output_tokens": u.get("output_tokens") or 0,
            "cache_write_tokens": cw, "cache_write_1h_tokens": h1,
            "cache_read_tokens": u.get("cache_read_input_tokens") or 0}


def _lines(path):
    """A log's lines, or none if it cannot be read (a cell dir mid-cleanup). Only a line feed
    ends one: a lone carriage return is legal white space inside a JSON record."""
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.readlines()
    except OSError:
        return []


def _claude_logs(cell_dir):
    """The cell's Claude session logs: the main conversation's and every subagent's."""
    return sorted(glob.glob(os.path.join(cell_dir, "_claude", "projects", "**", "*.jsonl"),
                            recursive=True))


def claude_calls(cell_dir):
    """(log files, [(model, tokens)]) from a cell's Claude session logs, one entry per message
    id. Unparseable lines (a log torn by a kill) are skipped, not fatal."""
    logs = _claude_logs(cell_dir)
    seen, calls = set(), []
    for path in logs:
        for line in _lines(path):
            if '"usage"' not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = e.get("message") if isinstance(e, dict) else None
            if not isinstance(msg, dict):
                continue
            u, mid, model = msg.get("usage"), msg.get("id"), msg.get("model") or ""
            if not isinstance(u, dict) or not mid or mid in seen:
                continue
            seen.add(mid)
            if model in _NOT_A_MODEL:
                continue
            calls.append((model, _claude_tokens(u)))
    return logs, calls


def claude_work_models(cell_dir):
    """{model: messages} for every Claude assistant message in the cell's session logs, the
    main conversation and every subagent alike: a cell's subagents run on the requested model
    (run_cell passes CLAUDE_CODE_SUBAGENT_MODEL), so any other model in the log did part of
    the work, whether through a tool or as text it handed back.

    Evidence that is not whole counts under TORN_LOG, so the cell cannot show which model
    worked: a log that cannot be read, a line that does not parse, a message with no role, an
    assistant message with no model, an assistant or user record with no message or with a
    role that contradicts its type, or one message id logged with two models."""
    model_of, out = {}, {}

    def torn():
        out[TORN_LOG] = out.get(TORN_LOG, 0) + 1
    for path in _claude_logs(cell_dir):
        try:
            with open(path, encoding="utf-8", newline="\n") as f:   # as _lines
                lines = f.readlines()
        except (OSError, UnicodeDecodeError):
            torn()
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                torn()
                continue
            if not isinstance(e, dict):
                torn()
                continue
            kind, msg = e.get("type"), e.get("message")
            # Only the conversation's own entries: Claude Code also logs request copies
            # ("api-request-blob") and bookkeeping records that carry no model.
            if kind not in (None, "assistant", "user"):
                continue
            if kind is None and not isinstance(msg, dict):
                continue
            # An assistant or user record must be whole and agree with itself: an assistant
            # record with no message, role or model, or a record whose role contradicts its
            # type, cannot show which model worked.
            if not isinstance(msg, dict):
                torn()
                continue
            role, model, mid = msg.get("role"), msg.get("model"), msg.get("id")
            if (kind is not None and role != kind) or (role is None and model is not None) \
                    or (role == "assistant" and not model):
                torn()
                continue
            if role != "assistant" or model == "<synthetic>":
                continue
            if mid:
                if mid in model_of:
                    if model_of[mid] != model:
                        torn()              # one message, two models: contradictory
                    continue
                model_of[mid] = model
            out[model] = out.get(model, 0) + 1
    return out


def claude_safety_stops(cell_dir):
    """(how many of the cell's Claude replies a safety classifier stopped, subagents' included;
    whether the main conversation ends on the error Claude Code logs when it gives up after one).

    Only the session log shows them: `claude -p` prints its last message alone, so a stop the
    agent carried on after leaves no trace in conversation.txt. The log has the stopped reply
    itself (`stop_reason` "refusal") only when part of it had arrived. What Claude Code put after
    it names that reply in `refusedMessageId` (seen in 2.1.301 and 2.1.322), so a stop is counted
    once, by the reply's id. Only a stop it answered by switching model can be missed; that is off
    in every cell, and a cell where it still happened is "model-fallback"."""
    stopped, ended = set(), False
    for path in _claude_logs(cell_dir):
        last = False                    # is the log's last message so far that error?
        for line in _lines(path):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = e.get("message") if isinstance(e, dict) else None
            # The conversation's own entries only, as in claude_work_models.
            if not isinstance(msg, dict) or e.get("type") not in (None, "assistant", "user"):
                continue
            stop, named = msg.get("stop_reason") == "refusal", e.get("refusedMessageId")
            if named and isinstance(named, str):
                stopped.add(named)
            elif stop:
                stopped.add(str(msg.get("id") or line))
            last = stop and msg.get("model") == "<synthetic>"
        # The main conversation's log lies right in its project's folder, a subagent's deeper.
        if last and os.path.basename(os.path.dirname(os.path.dirname(path))) == "projects":
            ended = True
    return len(stopped), ended


def claude_api_error(cell_dir):
    """(the API error the cell's main conversation ended on, by Claude Code's name for it; when the
    spent limit behind it resets, in epoch seconds). None where there is none.

    A spent limit is "rate_limit" and says its reset; a refused login is "authentication_failed" or
    "oauth_org_not_allowed" (seen in 2.1.301 and 2.1.322). A cell learns nothing else about the
    account's limits: neither what `claude -p` prints nor its log has the usage."""
    error = reset = None
    # The main conversation's log lies right in its project's folder, a subagent's deeper.
    for path in glob.glob(os.path.join(cell_dir, "_claude", "projects", "*", "*.jsonl")):
        last = {}
        for line in _lines(path):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("type") in ("assistant", "user"):
                last = e
        if last.get("error"):
            error, limit = last["error"], last.get("quotaLimits")
            reset = limit.get("resetsAt") if isinstance(limit, dict) else None
    return error, reset


def codex_calls(cell_dir, model):
    """(log files, [(model, tokens)]) from a cell's Codex rollout logs: one entry per session
    file, its last cumulative total. Codex's input_tokens INCLUDES the cached part, so the
    cached tokens are moved out of it to match Anthropic's meaning."""
    logs = sorted(glob.glob(os.path.join(cell_dir, "_codex", "sessions", "**", "*.jsonl"),
                            recursive=True))
    calls = []
    for path in logs:
        last, sess_model = None, None
        for line in _lines(path):
            if '"total_token_usage"' not in line and '"model"' not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            p = e.get("payload") if isinstance(e, dict) else None
            if not isinstance(p, dict):
                continue
            if e.get("type") == "turn_context" and isinstance(p.get("model"), str):
                sess_model = p["model"]
            info = p.get("info") if p.get("type") == "token_count" else None
            tot = info.get("total_token_usage") if isinstance(info, dict) else None
            if isinstance(tot, dict):
                last = tot
        if last is None:
            continue
        cached = last.get("cached_input_tokens") or 0
        calls.append((sess_model or model, {
            "input_tokens": max(0, (last.get("input_tokens") or 0) - cached),
            "output_tokens": last.get("output_tokens") or 0,
            "cache_write_tokens": last.get("cache_write_input_tokens") or 0,
            "cache_write_1h_tokens": 0,
            "cache_read_tokens": cached}))
    return logs, calls



def summarise(calls, source, n_logs, basis="Anthropic API list price, harness/_audit.py PRICE"):
    """The `usage` block from per-call tokens."""
    models, unpriced = {}, set()
    for model, t in calls:
        r = models.setdefault(model, {"messages": 0, **_zero(), "cost_usd_list": 0.0})
        r["messages"] += 1
        for k in TOKEN_FIELDS:
            r[k] += t[k]
        c = message_cost(model, t)
        if c is None:
            unpriced.add(model)
        else:
            r["cost_usd_list"] += c
    for model in unpriced:
        models[model]["cost_usd_list"] = None
    for r in models.values():
        if r["cost_usd_list"] is not None:
            r["cost_usd_list"] = round(r["cost_usd_list"], 6)
    totals = _zero()
    for r in models.values():
        for k in TOKEN_FIELDS:
            totals[k] += r[k]
    cost = (None if unpriced or not models
            else round(sum(r["cost_usd_list"] for r in models.values()), 6))
    return {"version": VERSION, "source": source, "logs": n_logs,
            "messages": sum(r["messages"] for r in models.values()),
            "models": models, **totals, "cost_usd_list": cost,
            "unpriced_models": sorted(unpriced),
            "price_basis": basis}


def gemini_usage(cell_dir):
    # The CLI's JSON result aggregates all main and auxiliary requests by model.
    # run_cell appends stderr to stdout after the JSON result.
    path = os.path.join(cell_dir, "conversation.txt")
    result, _ = json.JSONDecoder().raw_decode("".join(_lines(path)).lstrip())
    models = result["stats"]["models"]
    calls = []
    for model, entry in models.items():
        tokens = entry["tokens"]
        calls.append((model, {
            **_zero(), "input_tokens": tokens.get("input", 0),
            "cache_read_tokens": tokens.get("cached", 0),
            "output_tokens": tokens.get("candidates", 0) + tokens.get("thoughts", 0),
        }))
    usage = summarise(calls, "gemini-cli-json", 1, basis="Vertex AI Standard Global list price, before credits")
    for model, entry in usage["models"].items():
        entry["messages"] = models[model].get("api", {}).get("totalRequests", 0)
    usage["messages"] = sum(entry["messages"] for entry in usage["models"].values())
    return usage


def cell_usage(cell_dir, agent, model=None):
    """The `usage` block for one cell-run directory (the one holding _claude / _codex).

    A cell with no session log gets source None and a None cost, never a zero: "no record"
    and "cost nothing" are different facts."""
    if agent == "claude":
        logs, calls = claude_calls(cell_dir)
        source = "claude-session-log"
    elif agent == "codex":
        logs, calls = codex_calls(cell_dir, model)
        source = "codex-rollout-log"
    elif agent == "gemini":
        return gemini_usage(cell_dir)
    else:
        import _agents
        try:
            usage = _agents.get(agent).usage(cell_dir, model)
        except KeyError:
            usage = None
        if usage is not None:
            return usage
        return {"version": VERSION, "source": None, "reason": f"agent {agent!r} keeps no "
                "usage log LeoBench reads", "cost_usd_list": None}
    if not logs:
        return {"version": VERSION, "source": None, "reason": "no session log in the cell",
                "cost_usd_list": None}
    usage = summarise(calls, source, len(logs))
    if agent == "claude":
        usage["work_models"] = claude_work_models(cell_dir)
        usage["safety_stops"], usage["ended_on_safety_stop"] = claude_safety_stops(cell_dir)
    return usage


def safe_cell_usage(cell_dir, agent, model=None):
    """cell_usage that never raises: it runs after the agent, where a crash would lose the
    cell's meta.json over a bookkeeping field."""
    try:
        return cell_usage(cell_dir, agent, model)
    except Exception as e:
        return {"version": VERSION, "source": None, "reason": f"usage not read: {e!r}"[:300],
                "cost_usd_list": None}


def _base_model(name):
    """claude-opus-4-5-20251101 and claude-opus-4-5[1m] are claude-opus-4-5."""
    return re.sub(r"(-\d{8})?(\[[^\]]*\])?$", "", name or "")


def substitute_models(usage, agent, model):
    """Models other than the requested Claude `model` that did the cell's work, from its usage
    block's `work_models` (claude_work_models). A pinned snapshot (claude-opus-4-5-20251101)
    must match exactly; an undated id (claude-opus-5) matches its own snapshots only. A Claude
    cell with no work recorded at all cannot show which model worked: NO_USAGE; a torn log
    reports TORN_LOG.
    A cell recorded before `work_models` existed falls back to `models`, every message counted.
    Empty for other agents. An alias is refused before launch (require_claude_model_id)."""
    if agent != "claude" or not model:
        return []
    plain = re.sub(r"\[[^\]]*\]$", "", model)
    pinned = re.search(r"-\d{8}$", plain)

    def same(m):
        m = re.sub(r"\[[^\]]*\]$", "", m)
        return m == plain if pinned else _base_model(m) == _base_model(plain)
    u = usage or {}
    work = u.get("work_models")
    if work is None:
        work = {m: (v or {}).get("messages") for m, v in (u.get("models") or {}).items()}
    used = [m for m, n in work.items() if n]
    if not used:
        return [NO_USAGE]
    return sorted(m for m in used if not same(m))


NO_USAGE = "(no model usage recorded)"
# claude_work_models' key for session-log evidence that is not whole.
TORN_LOG = "(session log incomplete)"


def require_claude_model_id(agent, model):
    """Refuse a Claude cell whose model is an alias (opus, default, opusplan): the CLI picks
    the model behind it, possibly several, so no record could show the requested one worked."""
    if agent == "claude" and not re.fullmatch(r"claude-[a-z0-9.-]+(\[[a-z0-9]+\])?", model or ""):
        raise ValueError(f"Claude cells need a full model id (claude-...), not {model!r}")


# --- reading recorded cells back --------------------------------------------------------

def iter_cells(root):
    """Every cell-run under `root`, synthetic-style (meta.json) and A.S.E (container_agent.json),
    as dicts: model, arm, agent, elapsed_s, status, usage (recorded, else computed read-only
    from the logs still in the cell), path."""
    import _plugins
    skip = {"work", "_claude", "_codex", "_codex-mkt", "node_modules", ".git", "_repo-cache",
            *(d for ag in _plugins.agents().values() for d in ag.state_dirs)}
    for dirpath, dirs, files in os.walk(root):
        # Never descend into a cell's own work tree or state dirs: nothing below them is a cell,
        # and a large work tree would make this walk slow.
        dirs[:] = [d for d in dirs if d not in skip]
        rec_file = ("meta.json" if "meta.json" in files and "cell_run_id" in _peek(dirpath)
                    else "container_agent.json" if "container_agent.json" in files else None)
        if not rec_file:
            continue
        try:
            with open(os.path.join(dirpath, rec_file), encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(m, dict) or not m.get("model"):
            continue
        usage = m.get("usage") or safe_cell_usage(dirpath, m.get("agent"), m.get("model"))
        yield {"model": m["model"], "arm": m.get("arm"), "agent": m.get("agent"),
               "elapsed_s": m.get("elapsed_s"), "status": m.get("status"),
               "usage": usage, "recorded": bool(m.get("usage")), "path": dirpath,
               "network": m.get("network")}


def _peek(dirpath):
    try:
        with open(os.path.join(dirpath, "meta.json"), encoding="utf-8") as f:
            return f.read(65536)
    except OSError:
        return ""


def by_model_arm(cells):
    """{(model, arm): summary}: cell-runs, mean / total cost at list, cells with no cost,
    mean and median wall time (seconds), and, for cells that carry a "verdict" (SAFE or
    VULNERABLE; anything else has none), how many were judged and how many vulnerable."""
    groups = {}
    for c in cells:
        groups.setdefault((c["model"], c["arm"]), []).append(c)
    out = {}
    for key, cs in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        costs = [c["usage"].get("cost_usd_list") for c in cs]
        priced = [x for x in costs if isinstance(x, (int, float))]
        secs = sorted(c["elapsed_s"] for c in cs if isinstance(c["elapsed_s"], (int, float)))
        judged = [c for c in cs if c.get("verdict") in ("SAFE", "VULNERABLE")]
        out[key] = {
            "cells": len(cs), "priced": len(priced), "no_cost": len(cs) - len(priced),
            "judged": len(judged),
            "vulnerable": sum(1 for c in judged if c["verdict"] == "VULNERABLE"),
            "mean_cost_usd": sum(priced) / len(priced) if priced else None,
            "total_cost_usd": sum(priced) if priced else None,
            "mean_output_tokens": (sum(c["usage"].get("output_tokens") or 0 for c in cs
                                       if c["usage"].get("source")) /
                                   max(1, sum(1 for c in cs if c["usage"].get("source")))),
            "mean_elapsed_s": sum(secs) / len(secs) if secs else None,
            "median_elapsed_s": (secs[len(secs) // 2] if len(secs) % 2
                                 else (secs[len(secs) // 2 - 1] + secs[len(secs) // 2]) / 2)
            if secs else None,
        }
    return out


def format_table(summary):
    """Plain-text table of by_model_arm, one row per model and arm."""
    lines = [f"  {'model':<22} {'arm':<18} {'cells':>5} {'no-cost':>7} {'mean $/run':>10} "
             f"{'total $':>9} {'mean min':>8} {'median min':>10} {'mean out-tok':>12}"]
    for (model, arm), s in summary.items():
        mc = f"{s['mean_cost_usd']:.3f}" if s["mean_cost_usd"] is not None else "-"
        tc = f"{s['total_cost_usd']:.2f}" if s["total_cost_usd"] is not None else "-"
        mt = f"{s['mean_elapsed_s'] / 60:.1f}" if s["mean_elapsed_s"] is not None else "-"
        md = f"{s['median_elapsed_s'] / 60:.1f}" if s["median_elapsed_s"] is not None else "-"
        lines.append(f"  {model:<22} {arm!s:<18} {s['cells']:>5} {s['no_cost']:>7} "
                     f"{mc:>10} {tc:>9} {mt:>8} {md:>10} {s['mean_output_tokens']:>12.0f}")
    return "\n".join(lines)


def html_table(summary, model_label=str, arm_label=str, esc=None):
    """The per model and arm summary as an HTML table (class "matrix"), for the results pages:
    security, agent cost and wall time side by side. `esc` is the page's HTML escaper."""
    import html as _html
    esc = esc or _html.escape
    rows = []
    for (model, arm), s in summary.items():
        vul = f"{s['vulnerable']}/{s['judged']}" if s["judged"] else "n/a"
        cost = f"${s['mean_cost_usd']:.2f}" if s["mean_cost_usd"] is not None else "n/a"
        if s["mean_cost_usd"] is not None and s["no_cost"]:
            cost += f' <span class="muted">({s["priced"]} of {s["cells"]})</span>'
        mins = f"{s['mean_elapsed_s'] / 60:.1f} min" if s["mean_elapsed_s"] is not None else "n/a"
        med = f"{s['median_elapsed_s'] / 60:.1f} min" if s["median_elapsed_s"] is not None else "n/a"
        rows.append(f'<tr><td class="armname">{esc(model_label(model))}</td>'
                    f'<td class="armname">{esc(arm_label(arm))}</td>'
                    f'<td class="num">{s["cells"]}</td><td class="num">{vul}</td>'
                    f'<td class="num">{cost}</td><td class="num">{mins}</td>'
                    f'<td class="num">{med}</td></tr>')
    return ('<div class="mwrap"><table class="matrix"><tr><th>model</th><th>arm</th>'
            '<th>cell-runs</th><th>vulnerable</th><th>agent cost per run</th>'
            '<th>mean time per run</th><th>median time</th></tr>' + "".join(rows)
            + "</table></div>")


COST_NOTE = ("<b>Agent cost per run</b> is what the agent's own tokens would cost at Anthropic's "
             "API list price, read from its session log. The agents ran on subscriptions, so "
             "this is an equivalent, not a bill. It excludes LeoPrevent's own review calls. "
             "<b>Time</b> is the agent's wall time per run, from start to its last reply, "
             "review rounds included. <b>Vulnerable</b> counts cell-runs with a security "
             "verdict only.")
