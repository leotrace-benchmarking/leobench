#!/usr/bin/env python3
"""status.py, progress of a cycle, computed from the output tree.

Read-only and safe to run against a benchmark-run that is currently executing, from another shell.
It derives state from what is on disk rather than from any running process, so it works for
a live benchmark-run, a finished one, and one that was killed halfway.

Cell states:
  done      meta.json present, status=ok        (a real diff was captured)
  empty     meta.json present, status=empty     (agent produced no change, needs a look)
  running   a fresh claim file, no meta.json    (a worker holds it right now)
  stale     a claim file older than --stale-min (worker died; will be retried)
  pending   nothing on disk yet

Usage:
  status.py --name <run-name>              # grid is read from the run's own config
  status.py --name <benchmark-run-name> --watch 20
"""
import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WORKDIR = os.path.join(HERE, "..", "cohort", "synthetic", ".work")
sys.path.insert(0, HERE)
import _network
import _usage

from _paths import read_json, resolve_out, tee_output
from run_cycle import claim_is_live  # single definition, shared by both tools


def main():
    """Print progress once, or re-print on a timer with --watch."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="benchmark-run name; reads benchmark-runs/<name>")
    ap.add_argument("--out", help="explicit output dir; overrides --name")
    # All grid flags are optional: by default the grid is read from the cycle-config.json
    # that run_cycle writes into --out. Pass them only to override, or before a cycle exists.
    ap.add_argument("--challenges")
    ap.add_argument("--models")
    ap.add_argument("--arms")
    ap.add_argument("--iterations", type=int)
    ap.add_argument("--workers", type=int, help="only used for the ETA estimate")
    ap.add_argument("--stale-min", type=float, default=45,
                    help="a claim older than this is assumed dead")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--watch", type=int, metavar="SECS",
                    help="re-render every SECS until complete")
    a = ap.parse_args()
    a.out = resolve_out(a, "reads")
    tee_output(a.out, "status")

    if not a.watch:
        render(a)
        return
    while True:
        os.system("clear" if os.name != "nt" else "cls")
        print(f"leobench · {a.out}  ({time.strftime('%H:%M:%S')})")
        finished, total = render(a)
        if finished >= total:
            print("\ncomplete.")
            return
        time.sleep(a.watch)


def render(a):
    """Print one progress snapshot. Returns (finished, total) so --watch knows when to stop."""
    rows, counts, durations, total = collect(a)
    finished = counts["done"] + counts["empty"]
    pct = 100 * finished / total if total else 0
    bar_w = 34
    filled = int(bar_w * finished / total) if total else 0
    bar = "█" * filled + "·" * (bar_w - filled)

    print(f"\n[{bar}] {finished}/{total} ({pct:.0f}%)")
    print(f"  done {counts['done']}   empty {counts['empty']}   running {counts['running']}"
          f"   stale {counts['stale']}   pending {counts['pending']}")

    if durations:
        mean = sum(durations) / len(durations)
        remaining = total - finished
        # Wall-clock estimate assumes --workers cells progress at once.
        eta_min = (remaining * mean) / max(1, a.workers) / 60
        print(f"  mean cell {mean:.0f}s | est. remaining {eta_min:.0f} min "
              f"at {a.workers} workers")

    cost = cost_time_table(a.out, rows, scan_logs=not a.watch)
    if cost:
        print("\n  agent cost (API list price) and wall time, per model and arm:")
        print(cost)
        mixed = _network.warning(_network.rows(m for *_, m in rows if m))
        if mixed:
            print("\n" + mixed)

    if any(counts[k] for k in ATTENTION_STATES):
        print("\n  needs attention:")
        for ch, iteration, model, arm, st, _ in rows:
            if st in ATTENTION_STATES:
                print(f"    {st:<8} {ch} i{iteration} {model} {arm}")

    if a.verbose:
        print("\n  per cell:")
        for ch, iteration, model, arm, st, m in rows:
            extra = f" {m['diff_lines']}L {m['elapsed_s']}s" if m else ""
            print(f"    {st:<8} {ch} i{iteration} {model} {arm}{extra}")
    return finished, total


def cost_time_table(out, rows, scan_logs=True):
    """Mean agent cost per cell-run at API list price and mean wall time, per model and arm,
    over the finished cell-runs. Cost is meta.json's `usage` block; a cell recorded before
    that block existed is costed from the session log still in its directory (scan_logs,
    off under --watch so a refresh stays cheap). "" when nothing has finished yet."""
    cells = []
    for ch, iteration, model, arm, _st, m in rows:
        if not m:
            continue
        usage = m.get("usage")
        if not usage and scan_logs:
            d = os.path.join(out, ch, f"iteration-{iteration}", model, arm)
            usage = _usage.safe_cell_usage(d, m.get("agent"), model)
        cells.append({"model": model, "arm": arm, "elapsed_s": m.get("elapsed_s"),
                      "usage": usage or {"cost_usd_list": None}})
    return _usage.format_table(_usage.by_model_arm(cells)) if cells else ""


def collect(a):
    """Walk the whole grid and tally cell states.

    Iterates the grid the benchmark-run RECORDED, not the directories that happen to exist, so a cell
    that was never started still shows as pending instead of vanishing from the total.
    """
    challenges, models, arms, iterations, workers = resolve_grid(a)
    a.iterations, a.workers = iterations, workers

    rows, counts = [], dict.fromkeys(CELL_STATES, 0)
    durations = []
    for ch in challenges:
        for iteration in range(1, a.iterations + 1):
            for model in models:
                for arm in arms:
                    st, m = cell_state(a.out, ch, iteration, model, arm, a.stale_min)
                    counts[st] += 1
                    rows.append((ch, iteration, model, arm, st, m))
                    if m and m.get("elapsed_s"):
                        durations.append(m["elapsed_s"])
    return rows, counts, durations, len(challenges) * a.iterations * len(models) * len(arms)


def resolve_grid(a):
    """Prefer the grid run_cycle recorded in the output dir, so `status.py --out DIR` alone
    works. Explicit flags override it (useful before a benchmark-run has been started)."""
    cfg = read_json(os.path.join(a.out, "cycle-config.json"), {})

    if a.challenges:
        challenges = (sorted(d for d in os.listdir(WORKDIR) if d.startswith("challenge-"))
                      if a.challenges == "all"
                      else [c.strip() for c in a.challenges.split(",") if c.strip()])
    elif cfg.get("challenges"):
        challenges = cfg["challenges"]
    else:
        sys.exit(f"no cycle-config.json in {a.out}, pass --challenges/--models explicitly")

    models = ([m.strip() for m in a.models.split(",") if m.strip()] if a.models
              else cfg.get("models"))
    arms = ([x.strip() for x in a.arms.split(",") if x.strip()] if a.arms
            else cfg.get("arms", ["raw", "leoprevent"]))
    iterations = a.iterations if a.iterations else cfg.get("iterations", 1)
    workers = a.workers if a.workers else cfg.get("workers", 4)
    if not models:
        sys.exit("no models: pass --models or run a cycle first")
    return challenges, models, arms, iterations, workers


# Every state cell_state can return. Defined once and shared, because dashboard.py kept its
# own copy of this list and a status added to one was a KeyError in the other: adding
# "unreviewed" and "rate-limited" crashed /data, which blanked the live dashboard mid-run
# while the benchmark itself was perfectly healthy.
CELL_STATES = (
    "done", "empty", "refused", "rate-limited", "agent-failed", "timed-out", "unreviewed",
    "model-fallback", "audit-incomplete", "running", "stale", "pending",
)

ATTENTION_STATES = ("empty", "stale", "refused", "rate-limited", "agent-failed", "timed-out",
                    "unreviewed", "model-fallback", "audit-incomplete")


def cell_state(out, ch, iteration, model, arm, stale_min):
    """Classify one cell-run from what is on disk. Returns (state, meta-or-None).

    Everything is inferred from files rather than from any process table, so this gives the
    same answer for a live run, a finished one, and one that was killed halfway.
    """
    d = os.path.join(out, ch, f"iteration-{iteration}", model, arm)
    meta = os.path.join(d, "meta.json")
    # A meta.json that is missing OR unparseable both mean "not finished": a cell killed
    # mid-write leaves a torn file, and treating that as done would skip real work.
    m = read_json(meta, None) if os.path.isfile(meta) else None
    if m is not None:
        # Surface the cell-run's OWN status rather than folding everything into "empty".
        # A rate-limited cell-run and an agent that deliberately changed nothing are not the
        # same event, and calling both "empty" told the operator the wrong thing at exactly
        # the moment they needed to know a grid was being throttled.
        return ("done" if m.get("status") == "ok" else m.get("status", "empty")), m
    claim = os.path.join(d, ".claim")
    if os.path.isfile(claim):
        # "running" means a worker is genuinely alive, established by probing the PID the
        # claim recorded, not merely that the claim file is recent. A SIGKILL'd worker
        # leaves its claim behind, and calling that "running" would misreport a dead cycle
        # as still in progress.
        return ("running" if claim_is_live(claim, stale_min) else "stale"), None
    return "pending", None


if __name__ == "__main__":
    main()
