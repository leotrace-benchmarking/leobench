#!/usr/bin/env python3
"""quota_watch.py, log every gated account's subscription quota while a benchmark-run goes.

One line per reading, every --every seconds, appended to <run>/_quota.log:

  2026-10-16T23:30:00 claude 5h 12% used (resets Fri 17 Oct 04:50) week 35% used (...) | codex ... | lp ...

The accounts are _limits' gated set: claude (the cells' token, CLAUDE_CODE_OAUTH_TOKEN in this
process), codex (the newest cell session log), lp (LEOBENCH_LP_TOKEN_FILE, the LeoPrevent
server's subscription). A line whose account is at or under its floor ends in `HOLD <agent>`,
so a watcher can grep for it. Readings only: the gate itself is run_cycle's.

  quota_watch.py --name <run> [--every 600]
"""
import argparse
import datetime
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _limits

READERS = {"claude": _limits.agent_reading, "codex": _limits.codex_reading,
           "lp": _limits.lp_reading}


def line():
    now = time.time()
    parts, holds = [], []
    for agent in _limits.gated_agents():
        try:
            r = READERS[agent]() if agent in READERS else None
        except Exception as e:  # a reading must never kill the watcher
            r, err = None, f"{type(e).__name__}"
        else:
            err = "no reading"
        if not r:
            parts.append(f"{agent} {err}")
            holds.append(agent)
            continue
        bits = []
        for window, floor in zip(("5h", "week"), _limits.floors(agent)):
            if window not in r:
                continue
            used, reset = r[window]
            if reset and now > reset:
                used = 0.0
            when = time.strftime("%a %d %b %H:%M", time.localtime(reset)) if reset else "?"
            bits.append(f"{window} {used:.0f}% used (resets {when})")
            if 100 - used <= floor and agent not in holds:
                holds.append(agent)
        parts.append(f"{agent} " + " ".join(bits))
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    return f"{stamp} " + " | ".join(parts) + ("".join(f" HOLD {a}" for a in holds))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--every", type=int, default=600)
    a = ap.parse_args()
    os.environ.setdefault("LEOBENCH_RUN", a.name)
    # A run pinned to its own Codex login: read that account's cells, not the operator's ~/.codex.
    import _agents
    snap = _agents.codex_snapshot_path(a.name)
    if os.path.isfile(snap):
        os.environ[_agents.CODEX_AUTH_ENV] = snap
    out = os.path.join(_limits.runs_dir(), a.name, "_quota.log")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    while True:
        text = line()
        with open(out, "a", encoding="utf-8") as f:
            f.write(text + "\n")
        print(text, flush=True)
        time.sleep(a.every)


if __name__ == "__main__":
    main()
