#!/usr/bin/env python3
"""agent_cost.py, the agent's cost at API list price and wall time, per model and arm.

Read-only. Walks a benchmark-run tree and finds every cell-run in it, whatever the cohort:
synthetic-style cells (meta.json: synthetic, SusVibes, BaxBench, GenIaC) and A.S.E cells
(`_security/<task>_cycleN/container_agent.json` in an AICGSecEval output dir). Each cell's
cost is its recorded `usage` block; a cell recorded before that block existed is costed from
the session log still in its directory (_usage.py). Cells with no session log are counted
under no-cost, never as $0.

The dollar figure is an API-list equivalent: most cells run on a subscription, where nothing
is billed per token. It is the agent only; LeoPrevent's own review cost comes from the server
audit log (report.py) and is kept separate.

  agent_cost.py --name <benchmark-run>          # benchmark-runs/<name>
  agent_cost.py --root <any dir> [--json out.json]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _network
import _usage


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--name", help="benchmark-run name under benchmark-runs/")
    g.add_argument("--root", help="any directory holding cell-runs (an A.S.E output dir too)")
    ap.add_argument("--json", help="also write the per model/arm summary here")
    a = ap.parse_args(argv)
    root = a.root or os.path.join(os.environ.get("LEOBENCH_RUNS_DIR") or os.path.join(HERE, "..", "benchmark-runs"), a.name)
    if not os.path.isdir(root):
        ap.error(f"no such directory: {root}")
    cells = list(_usage.iter_cells(root))
    if not cells:
        ap.error(f"no cell-runs (meta.json / container_agent.json) under {root}")
    summary = _usage.by_model_arm(cells)
    print(_usage.format_table(summary))
    mixed = _network.warning(_network.rows(cells))
    if mixed:
        print("\n" + mixed)
    unpriced = sorted({m for c in cells for m in c["usage"].get("unpriced_models") or []})
    if unpriced:
        print(f"\n  not in the price table (tokens counted, no cost): {', '.join(unpriced)}")
    backfilled = sum(1 for c in cells if not c["recorded"])
    if backfilled:
        print(f"  {backfilled} of {len(cells)} cell-runs had no recorded usage block and were "
              f"costed from their session logs now")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump([{"model": m, "arm": arm, **s,
                        **({"network_warning": mixed} if mixed else {})} for (m, arm), s in summary.items()],
                      f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
