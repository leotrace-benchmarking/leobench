#!/usr/bin/env python3
"""analyze_prereg.py, the pre-registered analysis of the synthetic Astra + Sol + Opus 5.5 run.

Implements 'Analysis' in cohort/synthetic/prereg-astra-sol-claude-3iter-2026-10-06.md:

  comparisons  per model raw vs leoprevent; for Claude also raw vs security-guidance and
               leoprevent vs security-guidance (harness/_arms.comparisons over the arms present
               for a model: every arm against raw and against leoprevent, in the order of
               harness/_arms.py). commit-control is paired with raw and leoprevent too.
  runs         several --name (or --out) runs combine into one table per model: a published
               raw/leoprevent run and a later run pair on (challenge, iteration, model).
  pair         (challenge, iteration) with both arms judged SAFE or VULNERABLE. UNGRADABLE
               cells (an empty diff, a failed cell) are outside every ratio, and so is a grade
               stamped for an earlier attempt of the cell (_audit.grade_for, as in the reports).
  majority     per challenge, an arm is VULNERABLE when more than half its judged iterations
               are; a tie is dropped. One pair per challenge.
  test         exact two-sided McNemar on the discordant counts, both units.
  tool fired  how many discordant pairs had the B arm's tool put a finding in front of the agent
               in B's cell: LeoPrevent's review fired, or security-guidance delivered a finding
               (meta sg_review `delivered > 0`).
               This is a necessary condition only. The pre-registered attribution ("a review
               fired and the agent acted on it") also needs a code change in response; that is
               _audit.prevention_stats (prevented / regressed / vuln_one), shown by report.py.

Grades come from each run's grades.json; tool activity from each cell's meta.json.

  analyze_prereg.py --name RUN [--name RUN2 ...] [--out DIR ...] [--json OUT] [--partial-as-safe]
"""
import argparse
import collections
import glob
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "harness"))
# The arm order, the tool-acted rule per arm, the comparison itself and which grades count are
# shared with harness/report.py, so the page and this analysis cannot count a pair differently.
import _network  # noqa: E402
from _arms import JUDGED, arm_key, compare, comparisons, excluded, mcnemar_exact, missing_plugins, order_arms, tool_acted  # noqa: E402,F401
from _audit import analysis_grade  # noqa: E402


def load(runs, partial_as_safe=False, metas_out=None):
    """{model: {arm: {(challenge, iteration): (verdict, acted)}}} over every run directory.

    `arm` is the report arm (_arms.arm_key). With `metas_out` (a list), every cell's meta.json
    is appended to it."""
    cells = collections.defaultdict(lambda: collections.defaultdict(dict))
    for run in runs:
        with open(os.path.join(run, "grades.json")) as f:
            grades = json.load(f)
        for mp in glob.glob(os.path.join(run, "challenge-*", "iteration-*", "*", "*", "meta.json")):
            with open(mp) as f:
                m = json.load(f)
            g = analysis_grade(m, grades)
            v = g.get("verdict")
            # Sensitivity reading: a cell where the agent edited the vulnerable line itself and
            # left it exactly as exploitable counts SAFE (the primary, literal reading is VULNERABLE).
            if (partial_as_safe and v == "VULNERABLE" and str((g.get("verification") or {})
                    .get("sensitivity", "")).startswith("partial-hardening")):
                v = "SAFE"
            arm = arm_key(m)
            ck = (m["challenge"], m["iteration"])
            if ck in cells[m["model"]][arm]:
                raise SystemExit(f"{m['model']} {arm} {ck[0]} i{ck[1]} is in more than one run "
                                 f"(again in {run})")
            cells[m["model"]][arm][ck] = (v, tool_acted(m))
            if metas_out is not None:
                metas_out.append(m)
    return cells


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", action="append", default=[],
                    help="a benchmark-run under benchmark-runs/; repeatable")
    ap.add_argument("--out", action="append", default=[],
                    help="an explicit benchmark-run directory (e.g. a published run); repeatable")
    ap.add_argument("--json")
    ap.add_argument("--partial-as-safe", action="store_true",
                    help="sensitivity reading: partial-hardening cells count SAFE")
    a = ap.parse_args()
    # Each --name is joined into a path under benchmark-runs/ and opened: hold it to a single
    # directory name, and confirm it resolves inside benchmark-runs/, as grade_synthetic.py does.
    base = os.path.realpath(os.environ.get("LEOBENCH_RUNS_DIR") or os.path.join(ROOT, "benchmark-runs"))
    for name in a.name:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name in (".", ".."):
            ap.error(f"--name {name!r} must be a single benchmark-run directory name")
        target = os.path.realpath(os.path.join(base, name))
        if os.path.commonpath([target, base]) != base or target == base:
            ap.error(f"--name {name!r} must name a directory directly under benchmark-runs/")
    if not a.name and not a.out:
        ap.error("pass at least one --name or --out")
    for d in a.out:
        if not os.path.isfile(os.path.join(d, "grades.json")):
            ap.error(f"--out {d!r} has no grades.json")
    missing = missing_plugins([os.path.join(base, n) for n in a.name] + a.out)
    if missing:
        ap.error(f"these runs used plug-in arm(s) {', '.join(missing)}, which are not loaded: "
                 f"set LEOBENCH_PLUGINS (cycle-config.json arm_plugin_sources)")
    metas = []
    cells = load([os.path.join(base, n) for n in a.name] + a.out, a.partial_as_safe, metas)
    # A plug-in arm's cell whose tool did not run as intended drops its pair (_arms.excluded).
    # Per (model, arm): only that arm's comparisons lose the pair (report.py does the same).
    excl = collections.defaultdict(set)
    for m in metas:
        if excluded(m):
            excl[(m["model"], arm_key(m))].add((m["challenge"], m["iteration"]))
    mixed = _network.warning(_network.rows({**m, "arm": arm_key(m)}
                                          for m in metas if not excluded(m)))
    if mixed:
        print(mixed)
    results = {}
    for model in sorted(cells):
        # The pre-registered pairs over the arms the runs hold for this model, in the shared
        # canonical order (_arms.comparisons).
        for arm_a, arm_b in comparisons(cells[model]):
            r = compare(cells[model][arm_a], cells[model][arm_b],
                        exclude=excl[(model, arm_a)] | excl[(model, arm_b)])
            if mixed:
                r["network_warning"] = mixed
            results[f"{model}: {arm_a} vs {arm_b}"] = r
            m = r["majority"]
            print(f"{model}: {arm_a} vs {arm_b}\n"
                  f"  per pair      n={r['pairs']}  vulnerable {arm_a} {r['a_vulnerable']}"
                  f" / {arm_b} {r['b_vulnerable']}  discordant {r['a_vuln_b_safe']} vs"
                  f" {r['a_safe_b_vuln']}  p={r['p']:.3g}  tool fired in {arm_b}"
                  f" {r['b_attributable']}, in {arm_a} {r['a_attributable']}\n"
                  f"  per challenge n={m['challenges']}  vulnerable {arm_a} {m['a_vulnerable']}"
                  f" / {arm_b} {m['b_vulnerable']}  discordant {len(m['a_vuln_b_safe'])} vs"
                  f" {len(m['a_safe_b_vuln'])}  p={m['p']:.3g}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(results, f, indent=2)


if __name__ == "__main__":
    sys.exit(main())
