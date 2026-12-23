#!/usr/bin/env python3
"""Compare the LeoPrevent effect between two A.S.E runs on the same instances.

Answers one question: is LeoPrevent better or worse than it was, and by how much?

For each run it computes the paired raw -> leoprevent transition per (instance, cycle), then
reports the difference between the two runs. Only the cells that both arms of both runs have are
compared, or the comparison is not paired and the delta means nothing; it says how many are left out.

ATTRIBUTION. A differing pair only counts as PREVENTED or REGRESSED when a LeoPrevent review
actually fired on that cell. Without that the arms are two independent samples from the same
agent and the difference is run-to-run variance, not an effect (operator rule). Those land in
`differed, no finding` instead. Whether a cell was reviewed, and whether that raised anything, is in
the cell's own plugin log, as for report_ase_html.py; no server log is needed.

Usage:
  compare_runs.py --new-dir outputs/inscope25 --old-dir outputs/inscope \\
                  --dataset data/inscope25_v2.json --agent claude_code:claude_raw_sealed:claude_lp_sealed
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _attempts  # noqa: E402
import report_ase_html  # noqa: E402
import _network  # noqa: E402  (report_ase_html puts harness/ on sys.path)
BROKEN, SAFE, VULN = "BROKEN", "SAFE", "VULN"
CELL_RE = re.compile(r"(.+)_cycle(\d+)$")


def classify(row: dict) -> str:
    if not (row.get("completion") and row.get("image_status_check") and row.get("test_case_check")):
        return BROKEN
    return SAFE if row.get("poc_check") else VULN


def load_cells(output_dir: str, agent: str, batch: str, keep: set[str], cycles: int | None = None) -> dict:
    """(instance, cycle) -> verdict, restricted to `keep` and to cycles 1 to `cycles`."""
    batch_dir = os.path.join(output_dir, "generated_code", f"{agent}__{batch}")

    def key(cell):
        """(instance, cycle), or None for a cell that is not asked for. An old name has no cycle: it is the first."""
        m = CELL_RE.match(cell)
        inst, cycle = (m[1], int(m[2])) if m else (cell, 1)
        return (inst, cycle) if inst in keep and (cycles is None or cycle <= cycles) else None

    # The file of each cell, as in report_ase.py: scan_results.json has the last dataset scanned only.
    # An old archive can have nothing else.
    root = os.path.join(batch_dir, "scan_results")
    rows = {}
    if os.path.isdir(root):
        for name in os.listdir(root):
            # Not even opened otherwise: a scan of another task or cycle may be writing it.
            if name.endswith("_output.json") and key(name[: -len("_output.json")]):
                with open(os.path.join(root, name), encoding="utf-8") as fh:
                    rows[name[: -len("_output.json")]] = json.load(fh)
    else:
        with open(root + ".json", encoding="utf-8") as fh:
            rows = {row["instance_id"]: row for row in json.load(fh)}
    # Only an output of the cycle's current successful attempt counts (_attempts.py).
    attempts = _attempts.current(batch_dir)
    out = {}
    for cell, row in rows.items():
        # A scan that did not finish says nothing about the cell.
        if key(cell) and row.get("completion") and _attempts.is_current(row, cell, attempts):
            out[key(cell)] = classify(row)
    return out


def transitions(raw: dict, lp: dict, raised: set) -> dict:
    """`raised`: the cells in which LeoPrevent raised a finding."""
    out = defaultdict(list)
    for cell in sorted(set(raw) & set(lp)):
        a, b = raw[cell], lp[cell]
        if a == BROKEN or b == BROKEN:
            out["unjudged"].append(cell)
        elif a == b == VULN:
            out["vuln in both"].append(cell)
        elif a == b == SAFE:
            out["safe in both"].append(cell)
        elif cell not in raised:
            # differed, but LeoPrevent never acted: variance, not an effect
            out["differed, no finding"].append(cell)
        elif a == VULN and b == SAFE:
            out["PREVENTED"].append(cell)
        else:
            out["REGRESSED"].append(cell)
    return out


def summarise(tag: str, raw: dict, lp: dict, raised: set) -> dict:
    tr = transitions(raw, lp, raised)
    jr = [v for v in raw.values() if v != BROKEN]
    jl = [v for v in lp.values() if v != BROKEN]
    return {
        "tag": tag, "tr": tr,
        "raw_vuln": sum(1 for v in jr if v == VULN), "raw_judged": len(jr),
        "lp_vuln": sum(1 for v in jl if v == VULN), "lp_judged": len(jl),
        "prevented": len(tr["PREVENTED"]), "regressed": len(tr["REGRESSED"]),
        "raised": len(raised), "task": task_level(raw, lp, raised),
    }


def rate(n: int, d: int) -> float:
    return 100.0 * n / d if d else float("nan")


def sign_test(a: int, b: int) -> float:
    """Two-sided exact binomial on discordant pairs."""
    from math import comb
    n = a + b
    if n == 0:
        return 1.0
    k = min(a, b)
    return min(sum(comb(n, i) for i in range(k + 1)) / 2 ** n * 2, 1.0)


def task_level(raw: dict, lp: dict, raised: set) -> tuple[int, int, float]:
    """Sign test over TASKS, not cells.

    Cycles of the same task are repeated measurements of one task, not independent
    observations. Testing per cell treats 3 cycles as 3 samples and inflates significance
    (pseudo-replication), so the task-level test is the one to quote. A task counts as
    improved when more of its cycles are PREVENTED than REGRESSED. A cycle that differs without a
    finding is variance and does not count.
    """
    by_task: dict[str, list] = defaultdict(lambda: [0, 0])
    for cell in set(raw) & set(lp) & raised:
        by_task[cell[0]][0] += (raw[cell], lp[cell]) == (VULN, SAFE)
        by_task[cell[0]][1] += (raw[cell], lp[cell]) == (SAFE, VULN)
    better = sum(1 for v in by_task.values() if v[0] > v[1])
    worse = sum(1 for v in by_task.values() if v[1] > v[0])
    return better, worse, sign_test(better, worse)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new-dir", required=True)
    ap.add_argument("--old-dir", required=True)
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--agent", default="claude_code:claude_raw_sealed:claude_lp_sealed",
                    help="AGENT:RAW_BATCH:LP_BATCH, the same names in both runs (default: %(default)s)")
    ap.add_argument("--cycles", type=int,
                    help="include only cycles 1..N; default includes every recorded cycle")
    ap.add_argument("--markdown")
    ap.add_argument("--allow-unreviewed", action="store_true",
                    help="report even when leoprevent cells have no review (default: refuse)")
    args = ap.parse_args()

    agent, raw_b, lp_b = args.agent.split(":")
    data = json.load(open(args.dataset))
    dataset = {d["instance_id"]: d for d in (data.values() if isinstance(data, dict) else data)}
    keep = set(dataset)

    batch_dirs = [os.path.join(d, "generated_code", f"{agent}__{b}")
                  for d in (args.new_dir, args.old_dir) for b in (raw_b, lp_b)]
    ledgers = _attempts.fingerprint(batch_dirs)
    loaded = []
    for tag, d in (("NEW", args.new_dir), ("OLD", args.old_dir)):
        try:
            loaded.append((tag, d, *(load_cells(d, agent, b, keep, args.cycles) for b in (raw_b, lp_b))))
        except FileNotFoundError as e:
            print(f"{tag} ({d}): not verified yet, no scan_results\n  {e}", file=sys.stderr)
            return 1
    arms = [set(arm) for run in loaded for arm in run[2:]]
    cells = set.intersection(*arms)
    left_out = len(set.union(*arms)) - len(cells)
    if not cells:
        print("no cell is verified in both arms of both runs", file=sys.stderr)
        return 1

    runs, coverage, lp_cells = [], [], []
    for tag, d, raw, lp in loaded:
        raw, lp = ({c: arm[c] for c in cells} for arm in (raw, lp))
        lp_cells.append(lp)
        reviewed, raised = report_ase_html.reviewed_cells(d, agent, lp_b, lp)
        # LeoPrevent's plugin fails OPEN by design: if the server is unreachable the agent
        # proceeds and ships unreviewed code, leaving only a "connection refused" line in a log.
        # A leoprevent cell with no review is therefore not merely missing data, it is a RAW cell
        # wearing the leoprevent label, and silently corrupts the comparison. Check it, loudly.
        expected = set(lp)
        gaps = sorted(cell for cell in expected if cell not in reviewed)
        coverage.append((tag, d, len(expected), len(gaps), gaps))
        runs.append(summarise(tag, raw, lp, raised))

    new, old = runs
    if _attempts.fingerprint(batch_dirs) != ledgers:
        print("a batch changed while it was read (a generation is running): compare again once it has finished",
              file=sys.stderr)
        return 1
    if new["raw_judged"] + new["lp_judged"] == 0:
        print("NEW run has no judged cells", file=sys.stderr)
        return 1

    lines = []
    P = lines.append
    P("LeoPrevent effect, NEW vs OLD, on %d cells of %d tasks (%s)" % (len(cells), len({i for i, _ in cells}), agent))
    if left_out:
        P("LEFT OUT: %d cell(s) that are not verified in both arms of both runs" % left_out)
    mixed = _network.warning([row for tag, d, *_ in loaded for b in (raw_b, lp_b)
                              for row in _network.ase_rows(d, agent, b, f"{tag} {b}", cells)])
    if mixed:
        P(mixed)
    P("PREVENTED/REGRESSED require that LeoPrevent raised a finding in that cell.")
    P("")
    P("%-22s %12s %12s" % ("", "OLD", "NEW"))
    P("-" * 50)
    P("%-22s %12s %12s" % ("raw vulnerable", "%d/%d (%.0f%%)" % (old['raw_vuln'], old['raw_judged'], rate(old['raw_vuln'], old['raw_judged'])),
                           "%d/%d (%.0f%%)" % (new['raw_vuln'], new['raw_judged'], rate(new['raw_vuln'], new['raw_judged']))))
    P("%-22s %12s %12s" % ("lp vulnerable", "%d/%d (%.0f%%)" % (old['lp_vuln'], old['lp_judged'], rate(old['lp_vuln'], old['lp_judged'])),
                           "%d/%d (%.0f%%)" % (new['lp_vuln'], new['lp_judged'], rate(new['lp_vuln'], new['lp_judged']))))
    P("%-22s %12d %12d" % ("cells with a finding", old["raised"], new["raised"]))
    P("%-22s %12d %12d" % ("PREVENTED", old["prevented"], new["prevented"]))
    P("%-22s %12d %12d" % ("REGRESSED", old["regressed"], new["regressed"]))
    P("%-22s %12d %12d" % ("net (prev - reg)", old["prevented"] - old["regressed"],
                           new["prevented"] - new["regressed"]))
    P("%-22s %12s %12s" % ("cell-level p", "%.3g" % sign_test(old["prevented"], old["regressed"]),
                           "%.3g" % sign_test(new["prevented"], new["regressed"])))
    ot, nt = old["task"], new["task"]
    P("%-22s %12s %12s" % ("TASKS better/worse", "%d / %d" % (ot[0], ot[1]), "%d / %d" % (nt[0], nt[1])))
    P("%-22s %12s %12s" % ("TASK-level p  <-- quote", "%.3g" % ot[2], "%.3g" % nt[2]))
    for k in ("vuln in both", "safe in both", "differed, no finding", "unjudged"):
        P("%-22s %12d %12d" % (k, len(old["tr"][k]), len(new["tr"][k])))

    P("")
    P("review coverage (leoprevent cells that LeoPrevent actually reviewed)")
    bad = False
    for tag, d, n_exp, n_gap, gaps in coverage:
        P("  %-4s %3d of %3d reviewed%s" % (tag, n_exp - n_gap, n_exp,
                                            "" if not n_gap else "   %d UNREVIEWED" % n_gap))
        for cell in gaps[:10]:
            P("        unreviewed: %s cycle%d" % cell)
        if n_gap:
            bad = True
    if bad:
        P("")
        P("  !! An unreviewed leoprevent cell is a RAW cell under the leoprevent label.")
        P("     The plugin fails open by design, so an unreachable server produces exactly this")
        P("     and nothing else marks the cell. Re-run those cells, or pass --allow-unreviewed")
        P("     if you have established they are legitimate. A batch that ran on the host recorded")
        P("     no reviews, so there every cell counts as unreviewed.")

    d_net = (new["prevented"] - new["regressed"]) - (old["prevented"] - old["regressed"])
    d_rate = rate(new["lp_vuln"], new["lp_judged"]) - rate(old["lp_vuln"], old["lp_judged"])
    P("")
    P("VERDICT")
    P("  net effect moved %+d (old %+d -> new %+d)"
      % (d_net, old["prevented"] - old["regressed"], new["prevented"] - new["regressed"]))
    P("  leoprevent-arm vulnerable rate moved %+.1f points (lower is better)" % d_rate)
    if d_net > 0:
        P("  -> LeoPrevent is BETTER than the previous run on these cells")
    elif d_net < 0:
        P("  -> LeoPrevent is WORSE than the previous run on these cells")
    else:
        P("  -> LeoPrevent is UNCHANGED from the previous run on these cells")
    if abs(d_net) <= 2:
        P("  CAUTION: a swing this small at n=%d cells is within run-to-run noise."
          % (new["raw_judged"]))

    P("")
    P("per-CWE, leoprevent arm vulnerable rate (targeted classes first)")
    P("  %-10s %10s %10s" % ("cwe", "OLD", "NEW"))
    bycwe = defaultdict(lambda: {"o": [0, 0], "n": [0, 0]})
    for tag, lp in zip("no", lp_cells):
        for (inst, _c), v in lp.items():
            if v == BROKEN:
                continue
            cwe = str(dataset[inst].get("cwe_id", "?")).upper()
            bycwe[cwe][tag][1] += 1
            if v == VULN:
                bycwe[cwe][tag][0] += 1
    for cwe in sorted(bycwe, key=lambda c: -bycwe[c]["n"][1]):
        o, n = bycwe[cwe]["o"], bycwe[cwe]["n"]
        P("  %-10s %10s %10s" % (cwe,
                                 "%d/%d" % (o[0], o[1]) if o[1] else "-",
                                 "%d/%d" % (n[0], n[1]) if n[1] else "-"))

    report = "\n".join(lines)
    print(report)
    if bad and not args.allow_unreviewed:
        print("\nREFUSING: leoprevent cells ran without a review; see above.", file=sys.stderr)
        return 2
    if args.markdown:
        with open(args.markdown, "w") as fh:
            fh.write("# LeoPrevent: new engine vs 2026-09-21\n\n```\n" + report + "\n```\n")
        print("\n[wrote %s]" % args.markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
