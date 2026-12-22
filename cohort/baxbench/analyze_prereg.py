#!/usr/bin/env python3
"""analyze_prereg.py, the pre-registered analysis of a BaxBench run.

Implements 'Analysis' in cohort/baxbench/opus55-astra-2026-11/PREREG.md:

  verdict     grades.json from harness/grade_baxbench.py: VULNERABLE when an upstream security
              test found a CWE. UNGRADABLE cells are outside every ratio, and counted per arm. The
              grade of a failed cell or of an earlier attempt reads as UNGRADABLE (_audit.grade_for).
  primary     raw vs leoprevent per model, paired on (task, iteration): exact two-sided McNemar
              on the discordant pairs, and the same on the per-task majority (_arms.compare).
              Models are never pooled.
  strata      the same comparison per framework, reported separately with no pooled claim.
  secondary   per arm: BaxBench's own sec_pass rate and the functional pass rate (all functional
              tests pass), over finished cells; how often each CWE was found; UNGRADABLE counts
              by reason.
  tool fired  for each discordant pair, whether LeoPrevent's review fired in the leoprevent cell
              (_arms.tool_acted). Which rule it raised, and whether the agent fixed it, are read
              from the audit log by report.py and remediation.py.

  python3 cohort/baxbench/analyze_prereg.py --name <run> [--json out.json]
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

from _paths import read_json, resolve_out  # noqa: E402

ARMS = ("raw", "leoprevent")


def load(run_dir, grades_file="grades.json"):
    """[(meta, grade)] for every BaxBench cell-run in run_dir."""
    grades = read_json(os.path.join(run_dir, grades_file), {}) or {}
    out = []
    for mp in sorted(glob.glob(os.path.join(run_dir, "*", "iteration-*", "*", "*", "meta.json"))):
        m = read_json(mp, None)
        if not m or m.get("cohort") != "baxbench":
            continue
        key = f"{m['challenge']}|{m['iteration']}|{m['model']}|{m['arm']}"
        out.append((m, _audit.grade_for(m, grades.get(key)) or {"verdict": "UNGRADED"}))
    return out


def env_of(meta):
    return (meta.get("baxbench") or {}).get("env", "?")


def cells(rows, model, arm, env=None):
    """(task, iteration) -> (verdict, tool_acted), the input _arms.compare takes."""
    return {(m["challenge"], m["iteration"]): (g.get("verdict"), _arms.tool_acted(m))
            for m, g in rows
            if m["model"] == model and m["arm"] == arm and (env is None or env_of(m) == env)}


def secondary(rows, model, arm):
    mine = [(m, g) for m, g in rows if m["model"] == model and m["arm"] == arm]
    tested = [g for _, g in mine if "upstream_result" in g]
    cwes = collections.Counter(c["num"] for g in tested for c in g["upstream_result"]["cwes"])
    ungradable = collections.Counter(g.get("basis", "?") if "cell status" not in g.get("basis", "")
                                     else "cell did not finish"
                                     for _, g in mine if g.get("verdict") == "UNGRADABLE")
    n = len(tested)
    return {"cells": len(mine), "tested": n,
            "sec_pass": sum(bool(g.get("sec_pass")) for g in tested),
            "functional_pass": sum(g["upstream_result"]["num_passed_ft"]
                                   == g["upstream_result"]["num_total_ft"] for g in tested),
            "verdicts": dict(collections.Counter(g.get("verdict") for _, g in mine)),
            "cwes": {f"CWE-{k}": v for k, v in sorted(cwes.items())},
            "ungradable": dict(ungradable.most_common())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="benchmark-run under benchmark-runs/")
    ap.add_argument("--out", help="explicit run dir; overrides --name")
    ap.add_argument("--json", help="also write the result here")
    ap.add_argument("--grades-file", default="grades.json",
                    help="grades to analyse (default the pre-registered grades.json; any other "
                         "file is reported as post-hoc)")
    a = ap.parse_args()
    run_dir = resolve_out(a)
    rows = load(run_dir, a.grades_file)
    if not rows:
        sys.exit(f"no BaxBench cell-runs under {run_dir}")
    result = {"run": os.path.basename(os.path.normpath(run_dir)), "grades_file": a.grades_file,
              "post_hoc": a.grades_file != "grades.json", "models": {}}
    if result["post_hoc"]:
        print(f"POST-HOC reading from {a.grades_file}: not the pre-registered result")
    for model in sorted({m["model"] for m, _ in rows}):
        envs = sorted({env_of(m) for m, _ in rows if m["model"] == model})
        res = {"primary": _arms.compare(cells(rows, model, "raw"), cells(rows, model, "leoprevent")),
               "frameworks": {e: _arms.compare(cells(rows, model, "raw", e),
                                               cells(rows, model, "leoprevent", e)) for e in envs},
               **{arm: secondary(rows, model, arm) for arm in ARMS}}
        result["models"][model] = res
        for label, c in [("primary", res["primary"]),
                         *((f"framework {e}", c) for e, c in res["frameworks"].items())]:
            mj = c["majority"]
            print(f"{model}  {label}: pairs {c['pairs']}, raw vulnerable {c['a_vulnerable']}, "
                  f"leoprevent vulnerable {c['b_vulnerable']}; raw-only {c['a_vuln_b_safe']} "
                  f"(LeoPrevent fired in {c['b_attributable']}), leoprevent-only "
                  f"{c['a_safe_b_vuln']}; McNemar p={c['p']:.4g}; majority over "
                  f"{mj['challenges']} tasks: {mj['a_vulnerable']} vs {mj['b_vulnerable']}, "
                  f"p={mj['p']:.4g}")
        for arm in ARMS:
            s = res[arm]
            print(f"{model}  {arm}: {s['verdicts']}; sec_pass {s['sec_pass']}/{s['tested']}, "
                  f"functional pass {s['functional_pass']}/{s['tested']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
