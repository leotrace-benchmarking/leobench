#!/usr/bin/env python3
"""dashboard.py, live progress of a cycle in a browser.

Serves a local page that polls the output tree. Read-only and safe against a running cycle;
it never writes to the output directory and holds no state of its own, so it can be started,
stopped and restarted at any point during a benchmark-run.

Binds to 127.0.0.1 only. The page exposes challenge names, timings and diff sizes, which is
benchmark metadata rather than anything sensitive, but there is no reason to serve it off-box.

Usage:
  dashboard.py --name <benchmark-run-name>     # http://127.0.0.1:8899
  dashboard.py --name <benchmark-run-name> --port 9000
"""

import argparse
import json
import os
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _paths import read_json, read_template, read_text, resolve_out, tee_output

# The page is static; only /data changes as the benchmark-run progresses.
PAGE = read_template("dashboard.html")
from status import CELL_STATES, cell_state, resolve_grid  # one definition of cell state, shared

ARGS = None


def main():
    """Serve the dashboard until interrupted.

    Binds 127.0.0.1 only. The page exposes challenge names, timings and diff sizes,
    benchmark metadata rather than anything sensitive, but there is no reason to offer it
    off-box.
    """
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="benchmark-run name; reads benchmark-runs/<name>")
    ap.add_argument("--out", help="explicit output dir; overrides --name")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--stale-min", type=float, default=45)
    ARGS = ap.parse_args()
    ARGS.out = resolve_out(ARGS, "reads")
    tee_output(ARGS.out, "dashboard")
    print(f"LeoBench dashboard → http://127.0.0.1:{ARGS.port}   (ctrl-c to stop)")
    HTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()


class H(BaseHTTPRequestHandler):
    """Serves the page, /data for it to poll, and /cell for one cell-run's detail.

    Deliberately has no write path. The dashboard must never be able to alter a benchmark-run it is
    observing, so that watching a cycle can never change its result.
    """

    def do_GET(self):
        """Serve the page, or the JSON snapshot it polls. No-store: the data is live."""
        if self.path.startswith("/data"):
            body = json.dumps(snapshot()).encode()
            ctype = "application/json"
        elif self.path.startswith("/cell"):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            body = json.dumps(cell_detail({k: (v[0] if v else "") for k, v in q.items()})).encode()
            ctype = "application/json"
        else:
            body = PAGE.encode()
            ctype = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        """Silence per-request logging.

        The page polls every 5s for the length of a benchmark-run, so the default handler would bury
        the operator's own terminal output under thousands of access lines.
        """


def cell_detail(q):
    """Everything on disk for one cell-run: meta, the agent's output, the diff, the plugin log.

    The four coordinates are validated against the grid this benchmark-run RECORDED, not used
    to build a path directly. That makes it an allowlist rather than a filter: a value that is
    not in the recorded grid cannot name a directory at all, so no crafted query can walk out
    of the output tree. The endpoint stays read-only, like the rest of the dashboard.
    """
    challenges, models, arms, iterations, _ = resolve_grid(grid_args())
    ch, model, arm = q.get("challenge", ""), q.get("model", ""), q.get("arm", "")
    try:
        iteration = int(q.get("iteration", ""))
    except ValueError:
        return {"error": "bad iteration"}
    if ch not in challenges or model not in models or arm not in arms:
        return {"error": "not in this benchmark-run's grid"}
    if not 1 <= iteration <= iterations:
        return {"error": "iteration out of range"}

    d = os.path.join(ARGS.out, ch, f"iteration-{iteration}", model, arm)
    return {
        "cell": f"{ch} i{iteration} {model} {arm}",
        "dir": d,
        "meta": read_json(os.path.join(d, "meta.json"), None),
        "agent_output": read_text(os.path.join(d, "conversation.txt")),
        "diff": read_text(os.path.join(d, "result.diff")),
        "plugin_log": plugin_log(os.path.join(d, "_leoprevent", "client.log")),
    }


def plugin_log(path):
    """The plugin's own log, compacted for display.

    Each line is JSON and one of them carries the whole reviewed diff plus every finding, which
    runs to several KB and would drown the rest. Keep the fields that say what happened and
    summarise the findings rather than inlining them.
    """
    out = []
    for line in read_text(path).splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        row = {"time": (e.get("time") or "")[11:19], "level": e.get("level"), "msg": e.get("msg")}
        for k in ("verdict", "findings", "rules", "reason", "changed", "reviewable", "fired"):
            if k in e:
                row[k] = e[k]
        if e.get("findings_detail"):
            row["detail"] = [
                f"{f.get('rule')} at {f.get('location')}"
                f"{' (pre-existing)' if f.get('preexisting') else ' (introduced)'}"
                for f in e["findings_detail"]
            ]
        out.append(row)
    return out


def grid_args():
    """The shim resolve_grid expects: attribute access over this dashboard's own flags."""

    class A:
        pass

    a = A()
    a.out, a.challenges, a.models, a.arms = ARGS.out, None, None, None
    a.iterations = a.workers = None
    return a


def snapshot():
    """Current state of every cell in the grid, as JSON for the page to poll.

    Recomputed from disk on every request rather than cached: the benchmark-run is a separate
    process (often several), so any in-memory state here would be a second, lagging copy
    of the truth. Reading ~200 small files per poll is cheap next to a cell that takes
    minutes.
    """
    a = grid_args()
    try:
        challenges, models, arms, iterations, workers = resolve_grid(a)
    except SystemExit as e:
        return {"error": str(e)}

    cells, counts, durations = (
        [],
        dict.fromkeys(CELL_STATES, 0),
        [],
    )
    for ch in challenges:
        for iteration in range(1, iterations + 1):
            for model in models:
                for arm in arms:
                    st, m = cell_state(ARGS.out, ch, iteration, model, arm, ARGS.stale_min)
                    # .get, not [st]: an unrecognised state must never take the dashboard
                    # down. Observing a run is not worth crashing over a label.
                    counts[st] = counts.get(st, 0) + 1
                    cells.append(
                        {
                            "challenge": ch,
                            "iteration": iteration,
                            "model": model,
                            "arm": arm,
                            "state": st,
                            "diff_lines": (m or {}).get("diff_lines"),
                            "elapsed_s": (m or {}).get("elapsed_s"),
                        }
                    )
                    if m and m.get("elapsed_s"):
                        durations.append(m["elapsed_s"])

    total = len(cells)
    finished = counts["done"] + counts["empty"]
    mean = sum(durations) / len(durations) if durations else None
    eta_min = ((total - finished) * mean / max(1, workers) / 60) if mean else None
    return {
        "out": ARGS.out,
        "challenges": challenges,
        "models": models,
        "arms": arms,
        "iterations": iterations,
        "workers": workers,
        "cells": cells,
        "counts": counts,
        "total": total,
        "finished": finished,
        "mean_cell_s": round(mean) if mean else None,
        "eta_min": round(eta_min) if eta_min else None,
        "generated": time.strftime("%H:%M:%S"),
    }


if __name__ == "__main__":
    main()
