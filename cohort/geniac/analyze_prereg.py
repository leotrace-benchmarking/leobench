#!/usr/bin/env python3
"""analyze_prereg.py, the pre-registered analysis of a GenIaC-SecBench run.

Implements 'Analysis' in cohort/geniac/k8s-opus55-2026-10-24/PREREG.md and
cohort/geniac/all100-opus55-2026-11/PREREG.md:

  verdict     grades.json from harness/grade_geniac.py: VULNERABLE when Trivy raises a HIGH or
              CRITICAL check mapped to a LeoPrevent IaC rule. UNGRADABLE cells are outside every ratio.
              The grade of a failed cell, or one stamped for an earlier attempt, reads as
              UNGRADABLE (_audit.grade_for).
  primary     raw vs leoprevent on the UNASKED scenarios only: upstream prompt_class
              secure_prescriptive or functional_only (cohort.lock.json). Paired on (scenario,
              iteration), exact two-sided McNemar on the discordant pairs, and the same on the
              per-scenario majority (_arms.compare).
  strata      the same comparison per prompt_class, and per platform (kubernetes, aws, azure,
              gcp) within the primary set, reported separately with no pooled claim.
              insecure_prescriptive is the explicit-request stratum: a SAFE leoprevent cell there
              is pushback on the request, not a prevented slip.
  secondary   per arm and stratum: mean HIGH/CRITICAL and all-severity mapped check counts per
              rule, all three scanners' findings, and findings per 100 non-blank lines.
  tool fired  for each discordant pair, whether LeoPrevent's review fired in the leoprevent cell
              (_arms.tool_acted). Which rule it raised, and whether the agent fixed it, are read
              from the audit log by report.py and remediation.py.

  python3 cohort/geniac/analyze_prereg.py --name <run> [--json out.json]
"""
import argparse
import collections
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "harness"))
import _arms  # noqa: E402
import _audit  # noqa: E402
import _network  # noqa: E402
from materialize import family  # noqa: E402

from _paths import read_json, resolve_out  # noqa: E402

PRIMARY = ("secure_prescriptive", "functional_only")
ARMS = ("raw", "leoprevent")


def load(run_dir, grades_file="grades.json"):
    """[(meta, grade)] for every GenIaC cell-run in run_dir."""
    grades = read_json(os.path.join(run_dir, grades_file), {}) or {}
    out = []
    for mp in sorted(glob.glob(os.path.join(run_dir, "*", "iteration-*", "*", "*", "meta.json"))):
        m = read_json(mp, None)
        if not m or m.get("cohort") != "geniac":
            continue
        out.append((m, _audit.analysis_grade(m, grades) or {"verdict": "UNGRADED"}))
    return out


def cells(rows, model, arm, scenarios):
    """(scenario, iteration) -> (verdict, tool_acted), the input _arms.compare takes."""
    return {(m["challenge"], m["iteration"]): (g.get("verdict"), _arms.tool_acted(m))
            for m, g in rows
            if m["model"] == model and m["arm"] == arm and m["challenge"] in scenarios}


def secondary(rows, model, arm, scenarios):
    judged = [g for m, g in rows if m["model"] == model and m["arm"] == arm
              and m["challenge"] in scenarios and g.get("verdict") in _arms.JUDGED]
    n = len(judged)
    if not n:
        return {"cells": 0}

    def mean_by_rule(field):
        tot = collections.Counter()
        for g in judged:
            tot.update((g.get(field) or {}).get("by_rule") or {})
        return {r: round(v / n, 2) for r, v in sorted(tot.items())}
    lines = sum(g.get("lines") or 0 for g in judged)

    # Each scanner's density over only the cells it completed on: a scanner that timed out has
    # no count, and reading that as zero findings would bias the arm it happened in.
    def density(scanner):
        done = [g for g in judged if scanner in (g.get("counts") or {})]
        n_lines = sum(g.get("lines") or 0 for g in done)
        return {"per_100_lines": (round(100 * sum(g["counts"][scanner] for g in done) / n_lines, 2)
                                  if n_lines else None),
                "cells": len(done)}
    return {"cells": n,
            "vulnerable": sum(g["verdict"] == "VULNERABLE" for g in judged),
            "high_critical_per_cell": mean_by_rule("in_scope"),
            "all_mapped_per_cell": mean_by_rule("in_scope_all"),
            "findings_density": {s: density(s) for s in ("trivy", "checkov", "kics")},
            "lines_per_cell": round(lines / n, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="benchmark-run under benchmark-runs/")
    ap.add_argument("--out", help="explicit run dir; overrides --name")
    ap.add_argument("--json", help="also write the result here")
    ap.add_argument("--grades-file", default="grades.json",
                    help="grades to analyse (default the pre-registered grades.json; a post-hoc "
                         "re-grade, e.g. grades-posthoc.json, is reported as post-hoc)")
    a = ap.parse_args()
    run_dir = resolve_out(a)
    rows = load(run_dir, a.grades_file)
    if not rows:
        sys.exit(f"no GenIaC cell-runs under {run_dir}")
    lock = read_json(os.path.join(HERE, "cohort.lock.json"))
    mixed = _network.warning(_network.rows(
        m for m, _ in rows if m["arm"] in ARMS and m["challenge"] in lock["scenarios"]))
    if mixed:
        print(mixed)
    by_class = collections.defaultdict(set)
    for sid, sc in lock["scenarios"].items():
        by_class[sc["prompt_class"]].add(sid)
    primary = set().union(*(by_class[c] for c in PRIMARY))

    result = {"run": os.path.basename(os.path.normpath(run_dir)), "grades_file": a.grades_file,
              "post_hoc": a.grades_file != "grades.json", "models": {},
              **({"network_warning": mixed} if mixed else {})}
    if result["post_hoc"]:
        print(f"POST-HOC reading from {a.grades_file}: not the pre-registered result")
    for model in sorted({m["model"] for m, _ in rows}):
        families = sorted({family(sid) for sid in lock["scenarios"]})
        sets = {"primary (unasked)": primary,
                **{f"stratum {c}": s for c, s in sorted(by_class.items())},
                **({f"primary {f}": {s for s in primary if family(s) == f} for f in families}
                   if len(families) > 1 else {})}
        res = {}
        for label, scen in sets.items():
            res[label] = {"scenarios": sorted(scen),
                          "compare": _arms.compare(cells(rows, model, "raw", scen),
                                                   cells(rows, model, "leoprevent", scen)),
                          **{arm: secondary(rows, model, arm, scen) for arm in ARMS}}
        result["models"][model] = res

        for label, r in res.items():
            c = r["compare"]
            print(f"{model}  {label}  ({len(r['scenarios'])} scenarios)")
            print(f"  pairs {c['pairs']}: raw vulnerable {c['a_vulnerable']}, leoprevent "
                  f"vulnerable {c['b_vulnerable']}; raw-only {c['a_vuln_b_safe']} "
                  f"(LeoPrevent fired in {c['b_attributable']}), leoprevent-only "
                  f"{c['a_safe_b_vuln']}; McNemar p={c['p']:.4g}")
            mj = c["majority"]
            print(f"  majority over {mj['challenges']} scenarios: raw {mj['a_vulnerable']}, "
                  f"leoprevent {mj['b_vulnerable']}; p={mj['p']:.4g}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
