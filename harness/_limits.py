"""_limits.py, keep a subscription-auth run inside the operator's plan-limit floor.

A cell only starts while every agent's subscription has quota left above the floor:

  5-hour window   more than FLOOR_5H percent remaining
  weekly window   more than FLOOR_WEEK percent remaining

per agent: a cell of an agent under a floor waits, polling until its window resets, while
cells of an agent above both floors carry on (operator rule, 2026-09-24; the weekly floor was
lowered from 25% to 5% and the gate made per agent on 2026-10-02, so a held Codex no longer
stalls Claude). Cells already running are left to finish. A caller that names no agent gets the
old behaviour: every agent in LEOBENCH_LIMITS_AGENTS must be above both floors.

Readings:
  Claude  a one-word `claude -p` on Haiku, whose stream-json rate_limit_event carries the
          account's live five_hour and seven_day utilization. Costs a trivial amount of quota.
          It runs on the token the cells use (CLAUDE_CODE_OAUTH_TOKEN, else the file
          LEOPREVENT_ENV_FILE names), so it reads the account the run spends, not whatever
          `claude` login this host happens to have (which may be another account, or expired).
  Codex   for a run pinned to its own login ($LEOBENCH_CODEX_AUTH, which run_cycle sets): a
          one-line `codex exec` on a copy of THAT login in a throwaway CODEX_HOME, read from the
          session's rate_limits record. It needs no earlier cell, so a fresh run can start, and
          it can only ever read the pinned account. Unpinned: the newest rate_limits record in
          any Codex session log (every Codex turn writes one). A reading past its window's
          reset time is treated as a fresh, empty window, so a run blocked on Codex resumes
          after the reset and its next cell refreshes the reading.

A reading that cannot be taken counts as under the floor: the guard fails closed.

LeoPrevent on a subscription (LEOPREVENT_MODEL_BACKEND=claude-cli) spends a SECOND Claude
account, the server's: set LEOBENCH_LP_TOKEN_FILE to the env file holding that account's
CLAUDE_CODE_OAUTH_TOKEN and the pseudo-agent `lp` joins the gated set. run_cycle holds a
leoprevent cell while either its agent or `lp` is under its floor. `lp` has its own floors,
LEOBENCH_LP_FLOOR (default 5, both windows, as the agents'; operator 2026-10-17), or the override
file benchmark-runs/_limits-override.json ({"lp": N}), read at every check.

LEOBENCH_LIMITS_AGENTS (default "claude,codex") names the agents whose limits gate the run, so
an agent that is not running (its account exhausted, say) can be left out of the check.
"""
import glob
import json
import math
import os
import shutil
import subprocess
import tempfile
import threading
import time

FLOOR_5H = 5.0
FLOOR_WEEK = 5.0
POLL_S = 300
CACHE_S = 300

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))


def runs_dir():
    """Where benchmark-runs live ($LEOBENCH_RUNS_DIR, else benchmark-runs/ beside harness/)."""
    return os.path.abspath(os.environ.get("LEOBENCH_RUNS_DIR") or os.path.join(ROOT, "benchmark-runs"))
_lock = threading.Lock()
_cache = {}
MAX_RESET_AHEAD_S = 14 * 86400   # no plan window resets further out than this


def _window(used, reset, now=None):
    """(used%, reset_epoch) if the pair is a plausible reading, else None.

    The readings come from another program's output, so a format change could hand us a
    string, None, NaN or a bool. NaN is the dangerous one: every comparison with it is false,
    so `left <= floor` would never hold and the guard would let cells run without limit. A
    window that fails these checks makes its whole reading None, which state() treats as
    under the floor. A reset in the past is valid (a stale reading of a window since reset).
    """
    now = time.time() if now is None else now
    for v in (used, reset):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            return None
    if not 0.0 <= used <= 100.0:
        return None
    if reset != 0 and not 1e9 < reset < now + MAX_RESET_AHEAD_S:
        return None
    return float(used), float(reset)


# Every quota probe is a real one-line chat on the account it reads, so it shows up in that
# account's history (claude.ai, ChatGPT). The prompt says what triggered it: the run's Linear
# issue and title ($LEOBENCH_ISSUE, set by the run's launch script), else the run name, and the
# sending script. An anonymous "reply with just: ok" could not be traced back to a run.


def probe_prompt(sender):
    """e.g. 'ISSUE-1: SusVibes run (...) quota check from quota_watch, reply ok'."""
    label = (os.environ.get("LEOBENCH_ISSUE") or
             f"LeoBench {os.environ.get('LEOBENCH_RUN') or 'run'}")
    return f"{label} quota check from {sender}, reply ok"


def claude_limit_events(token=None):
    """The rate_limit_info of each rate_limit_event of one trivial `claude -p` ([]: it gave none),
    for this process's Claude credential, or for `token` (an OAuth token) when given."""
    env, isolate = None, []
    if token:
        # Nothing on this machine may name another credential or provider than this token: not its
        # environment, and not its Claude settings.
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC_", "CLAUDE_CODE_USE_"))}
        env["CLAUDE_CODE_OAUTH_TOKEN"] = token
        isolate = ["--setting-sources", ""]
    try:
        out = subprocess.run(
            # --no-session-persistence: a probe must leave no Claude Code session on disk. The
            # Codex desktop app imports ~/.claude sessions into ChatGPT; 5,214 saved probes from
            # /tmp were turning up as chats in the operator's ChatGPT workspace (2026-10-23).
            ["claude", "-p", probe_prompt("harness/_limits.py claude_reading"),
             "--no-session-persistence", "--model", "claude-haiku-4-5-20251001",
             "--output-format", "stream-json", "--verbose", *isolate],
            capture_output=True, text=True, timeout=120, cwd="/tmp", env=env).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    events = []
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "rate_limit_event":
            events.append(ev.get("rate_limit_info") or {})
    return events


def claude_reading(token=None):
    """{'5h': (used%, reset_epoch), 'week': (used%, reset_epoch)} or None, from claude_limit_events."""
    for info in claude_limit_events(token):
        w = info.get("unifiedWindows") or {}
        # The weekly window is always there. The 5-hour one is not: a verified Ultra account
        # has none (seen 2026-11-11), and requiring it left the reading None, which
        # holds every cell forever. A missing 5-hour window is a plan property, not a failure.
        if "seven_day" in w:
            out = {}
            for key, name in (("5h", "five_hour"), ("week", "seven_day")):
                if name not in w:
                    continue
                win = w.get(name)
                util = win.get("utilization") if isinstance(win, dict) else None
                used = 100 * util if isinstance(util, (int, float)) and not isinstance(util, bool) else None
                out[key] = _window(used, win.get("resetsAt") if isinstance(win, dict) else None)
            return out if all(out.values()) else None
    return None


def _codex_windows(rl):
    """{'5h'|'week': (used%, reset)} from one Codex rate_limits record, or None."""
    out = {}
    for w in (rl.get("primary"), rl.get("secondary")):
        if w:
            if not isinstance(w, dict):
                return None
            key = "5h" if w.get("window_minutes") == 300 else "week"
            out[key] = _window(w.get("used_percent"), w.get("resets_at") or 0)
    return out if out and all(out.values()) else None


def _newest_rate_limits(paths):
    best_ts, best = "", None
    for p in paths:
        try:
            with open(p, errors="replace") as f:
                for line in f:
                    if '"rate_limits"' not in line:
                        continue
                    ev = json.loads(line)
                    rl = _find(ev, "rate_limits")
                    ts = ev.get("timestamp") if isinstance(ev, dict) else None
                    if (isinstance(rl, dict) and (rl.get("primary") or rl.get("secondary"))
                            and isinstance(ts, str) and ts > best_ts):
                        best_ts, best = ts, rl
        except (OSError, ValueError):
            continue
    return best


def codex_probe_reading(auth_path):
    """A live reading of the Codex login at `auth_path`: one `codex exec` in a throwaway
    CODEX_HOME holding a copy of it, as ase/scripts/quota_gate.py does. None if it fails."""
    import _agents
    home = tempfile.mkdtemp(prefix="quota-codex-")
    try:
        shutil.copyfile(auth_path, os.path.join(home, "auth.json"))
        os.chmod(os.path.join(home, "auth.json"), 0o600)
        with open(os.path.join(home, "config.toml"), "w") as f:
            f.write("[features]\nhooks = true\n")
        env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
        env["CODEX_HOME"] = home
        try:
            subprocess.run(["codex", "exec", probe_prompt("harness/_limits.py codex_probe_reading"),
                            "-c", 'web_search="disabled"', "--skip-git-repo-check"],
                           env=env, cwd=home, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=180)
        finally:
            # Codex rotates its refresh token when it refreshes: hand a newer token for the same
            # account back to the pinned login, or the probe signs that login out.
            probe = os.path.join(home, "auth.json")
            acct, refreshed = _agents._codex_identity(probe)
            src_acct, src_refreshed = _agents._codex_identity(auth_path)
            if acct and acct == src_acct and refreshed and refreshed > (src_refreshed or ""):
                _agents._atomic_copy(probe, os.path.realpath(auth_path))
        best = _newest_rate_limits(glob.glob(os.path.join(home, "sessions", "**", "*.jsonl"),
                                             recursive=True))
        return _codex_windows(best) if best else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    finally:
        shutil.rmtree(home, ignore_errors=True)


def codex_reading():
    """The pinned login's live reading (codex_probe_reading) when the run is pinned, else the
    newest Codex rate_limits record with a window in it, or None.

    Newest by the record's own timestamp, not the file's mtime: a session log copied or
    touched later (a published run, a staged cell) keeps an old reading, and picking it by
    mtime read 53% used on 2026-10-02 while the account was at 66%, a fail-open under-read.
    """
    # A run pinned to its own Codex login (_agents.pin_codex_auth) asks that login directly:
    # cell logs on this host may belong to another account's run, and a fresh run has none.
    pinned = os.environ.get("LEOBENCH_CODEX_AUTH")
    if pinned:
        return codex_probe_reading(pinned) if os.path.isfile(pinned) else None
    cells = glob.glob(os.path.join(runs_dir(), "*", "*", "iteration-*", "*", "*",
                                   "_codex", "sessions", "**", "*.jsonl"), recursive=True)
    home = glob.glob(os.path.expanduser("~/.codex/sessions/**/*.jsonl"), recursive=True)
    # The newest files of EACH source: on 2026-10-12 a burst of host sessions whose records
    # carry `rate_limits: null` filled a shared top 200 and hid every cell's reading.
    newest = lambda ps: sorted(ps, key=os.path.getmtime, reverse=True)[:200]  # noqa: E731
    best = _newest_rate_limits(newest(cells) + newest(home))
    return _codex_windows(best) if best else None


def _find(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = _find(v, key)
            if r is not None:
                return r
    return None


def gated_agents():
    agents = [x.strip() for x in os.environ.get("LEOBENCH_LIMITS_AGENTS", "claude,codex").split(",")
              if x.strip()]
    if os.environ.get("LEOBENCH_LP_TOKEN_FILE") and "lp" not in agents:
        agents.append("lp")
    return agents


# An operator override read at every check, so a floor can change under a live run whose
# processes were started with an older LEOBENCH_LP_FLOOR: {"lp": <percent remaining>}.
OVERRIDE_FILE = os.path.join(runs_dir(), "_limits-override.json")


def floors(agent):
    """(5-hour floor, weekly floor) in percent REMAINING for this gated account."""
    if agent == "lp":
        f = float(os.environ.get("LEOBENCH_LP_FLOOR", "5"))
        try:
            with open(OVERRIDE_FILE, encoding="utf-8") as fh:
                f = float(json.load(fh).get("lp", f))
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        return f, f
    # The operator may also lower an agent's floor for one run (2026-11-28: "use 100%
    # of Ultra"): {"claude": 0} in the same file, both windows.
    try:
        with open(OVERRIDE_FILE, encoding="utf-8") as fh:
            f = float(json.load(fh)[agent])
        return f, f
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return FLOOR_5H, FLOOR_WEEK


def _token_from(path):
    """CLAUDE_CODE_OAUTH_TOKEN from an env file, or None. Never logged.

    Parsed as run_cell.load_env_value parses it for the cells (an inline '# comment' dropped,
    either quote style stripped), so the probe reads the same token the cells run on."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k != "CLAUDE_CODE_OAUTH_TOKEN":
                    continue
                v = v.split("#", 1)[0].strip().strip('"').strip("'")
                return v or None
    except OSError:
        pass
    return None


DEFAULT_ENV_FILE = os.path.join(ROOT, "..", "leoprevent", "server", ".env")


def agent_token():
    """The Claude subscription token the cells run on, as run_cell resolves it. Never logged."""
    return (os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
            or _token_from(os.environ.get("LEOPREVENT_ENV_FILE", DEFAULT_ENV_FILE)))


def agent_reading():
    """The coding agent's Claude subscription: the cells' token, else this host's login."""
    return claude_reading(agent_token())


def lp_reading():
    """The LeoPrevent server's subscription (LEOBENCH_LP_TOKEN_FILE), read like claude's."""
    token = _token_from(os.environ.get("LEOBENCH_LP_TOKEN_FILE", ""))
    return claude_reading(token) if token else None


def state(agents=None):
    """(allowed, reason) for these agents (default: every gated agent), from readings cached for
    CACHE_S so parallel workers share one probe. An agent not in LEOBENCH_LIMITS_AGENTS is not
    gated, so asking about it alone is always allowed."""
    agents = [x for x in (agents or gated_agents()) if x in gated_agents()]
    key = tuple(sorted(agents))
    with _lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_S:
            return hit[1]
        now = time.time()
        problems, seen = [], []
        readers = {"claude": agent_reading, "codex": codex_reading, "lp": lp_reading}
        for agent, reading in ((x, readers[x]()) for x in agents if x in readers):
            if reading is None:
                problems.append(f"{agent}: no limit reading")
                continue
            for window, floor in zip(("5h", "week"), floors(agent)):
                if window not in reading:
                    continue
                used, reset = reading[window]
                if reset and now > reset:
                    used = 0.0            # that window has reset since the reading
                left = 100.0 - used
                seen.append(f"{agent} {window} {left:.0f}% left")
                if left <= floor:
                    when = time.strftime("%a %d %b %H:%M", time.localtime(reset)) if reset else "?"
                    problems.append(f"{agent} {window} {left:.0f}% left (floor {floor:.0f}%), "
                                    f"resets {when}")
        _cache[key] = (now, (not problems, "; ".join(problems or seen)))
        return _cache[key][1]


def wait_until_allowed(log, agents=None):
    """Block until these agents (default: every gated agent) are above both floors, logging
    each check that holds a cell."""
    while True:
        ok, why = state(agents)
        if ok:
            return why
        log(f"limits: holding; {why}")
        time.sleep(POLL_S)
