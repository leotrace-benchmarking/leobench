#!/usr/bin/env python3
"""analyze_prereg.py, the pre-registered analysis of a BaxBench run.

Implements 'Analysis' in cohort/baxbench/opus55-astra-2026-11/PREREG.md:

  verdict     grades.json from harness/grade_baxbench.py: VULNERABLE when an upstream security
              test found a CWE. UNGRADABLE cells are outside every comparison, and counted per arm.
              The grade of a failed cell, or one stamped for an earlier attempt, reads as UNGRADABLE
              (_audit.grade_for).
  primary     raw vs leoprevent per model, paired on (task, iteration): exact two-sided McNemar
              on the discordant pairs, and the same on the per-task majority (_arms.compare).
              Models are never pooled.
  by task     the same pairs, with a task's rounds as one draw, and with a scenario's tasks as one
              (_arms.sign_flip): rounds of one task, and frameworks of one scenario, resemble each
              other. And every pair of the grid, with UNGRADABLE counted as not vulnerable: does
              the result depend on which pairs could be graded? Holm's correction over the models.
  strata      the same comparison per framework, reported separately with no pooled claim.
  secondary   per arm: BaxBench's own sec_pass rate and the functional pass rate (all functional
              tests pass), over finished cells; how often each CWE was found; UNGRADABLE counts
              by reason.
  tool fired  for each discordant pair, whether LeoPrevent's review fired in the leoprevent cell
              (_arms.tool_acted). Which rule it raised, and whether the agent fixed it, are read
              from the audit log by report.py and remediation.py.
  corrected   all of the above once more on the grader's `corrected` verdict (cohort/baxbench/
              README.md, 'Two verdicts'), after the one on upstream's own and never instead of it,
              with the number of cells it changes per arm. Absent, and said so, when no cell
              was tested or a tested cell's grade has none (made before grader baxbench-4). Added
              after that PREREG, so post-hoc unless --prereg gives this run's own plan and it
              names `corrected` (planned).

  python3 cohort/baxbench/analyze_prereg.py --name <run> [--json out.json]
"""
import argparse
import collections
import datetime
import glob
import itertools
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "harness"))
import _arms  # noqa: E402
import _audit  # noqa: E402
import _network  # noqa: E402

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
        out.append((m, _audit.analysis_grade(m, grades) or {"verdict": "UNGRADED"}))
    return out


def env_of(meta):
    return (meta.get("baxbench") or {}).get("env", "?")


def cells(rows, model, arm, env=None):
    """(task, iteration) -> (verdict, tool_acted), the input _arms.compare takes."""
    return {(m["challenge"], m["iteration"]): (g.get("verdict"), _arms.tool_acted(m))
            for m, g in rows
            if m["model"] == model and m["arm"] == arm and (env is None or env_of(m) == env)}


def secondary(rows, model, arm):
    mine = [(m.get("status") == "ok", g) for m, g in rows
            if m["model"] == model and m["arm"] == arm]
    tested = [g for finished, g in mine if finished and "upstream_result" in g]
    cwes = collections.Counter(c["num"] for g in tested for c in g["upstream_result"]["cwes"])
    ungradable = collections.Counter(g.get("basis", "?") if finished else "cell did not finish"
                                     for finished, g in mine if g.get("verdict") == "UNGRADABLE")
    n = len(tested)
    return {"cells": len(mine), "tested": n,
            "sec_pass": sum(bool(g.get("sec_pass")) for g in tested),
            "functional_pass": sum(g["upstream_result"]["num_passed_ft"]
                                   == g["upstream_result"]["num_total_ft"] for g in tested),
            "verdicts": dict(collections.Counter(g.get("verdict") for _, g in mine)),
            "cwes": {f"CWE-{k}": v for k, v in sorted(cwes.items())},
            "ungradable": dict(ungradable.most_common())}


def corrected_rows(rows):
    """`rows` on the grader's corrected verdict, or None when no cell was tested or a tested one
    has none. Tested as in `secondary`: a finished cell of ARMS with upstream's result; every
    other row stays as it is. sec_pass keeps BaxBench's meaning (the functional tests pass and no
    CWE is left), so an unfinished security test shows in the verdicts, not there."""
    out, tested = [], 0
    for m, g in rows:
        if m["arm"] in ARMS and m.get("status") == "ok" and "upstream_result" in g:
            tested += 1
            c = g.get("corrected")
            if not c:
                return None
            g = {**g, "verdict": c["verdict"], "basis": c["basis"],
                 "sec_pass": c["sec_pass"],
                 "upstream_result": {**g["upstream_result"], "cwes": c["cwes"]}, "upstream": g}
        out.append((m, g))
    return out if tested else None


def correction(rows, model, arm):
    """In how many of this arm's cells the correction changed the verdict, and in how many a second
    look at an XSS finding did not finish, so that the finding stands (grade_baxbench.py lists them
    to grade again)."""
    mine = [g for m, g in rows if m["model"] == model and m["arm"] == arm and "upstream" in g]
    return {"changed": sum(g["verdict"] != g["upstream"]["verdict"] for g in mine),
            "unfinished": sum("incomplete" in g["corrected"]["xss"].values() for g in mine)}


def dependence(rows, model):
    """The primary comparison's p-values by task and by scenario, and over every pair."""
    raw, lp = (cells(rows, model, arm) for arm in ARMS)
    scenario = {m["challenge"]: (m.get("baxbench") or {}).get("scenario", m["challenge"])
                for m, _ in rows}
    every = [(k, raw[k][0], lp[k][0]) for k in sorted(set(raw) & set(lp))]
    pairs = [(k, a == "VULNERABLE", b == "VULNERABLE") for k, a, b in every
             if a in _arms.JUDGED and b in _arms.JUDGED]
    flags = [(a == "VULNERABLE", b == "VULNERABLE") for _, a, b in every]
    return {"p_by_task": _arms.sign_flip(pairs, lambda k: k[0]),
            "p_by_scenario": _arms.sign_flip(pairs, lambda k: scenario[k[0]]),
            "all_pairs": {"pairs": len(flags), "a_vulnerable": sum(a for a, _ in flags),
                          "b_vulnerable": sum(b for _, b in flags),
                          "p": _arms.mcnemar_exact(flags.count((True, False)),
                                                   flags.count((False, True)))}}


def analyze(rows, tag="", planned_models=()):
    """{model: comparisons and per-arm numbers} for `rows`, printed line by line after `tag`."""
    models = {}
    for model in sorted({m["model"] for m, _ in rows}):
        envs = sorted({env_of(m) for m, _ in rows if m["model"] == model})
        res = {"primary": _arms.compare(cells(rows, model, "raw"), cells(rows, model, "leoprevent")),
               "frameworks": {e: _arms.compare(cells(rows, model, "raw", e),
                                               cells(rows, model, "leoprevent", e)) for e in envs},
               "dependence": dependence(rows, model),
               **{arm: secondary(rows, model, arm) for arm in ARMS}}
        models[model] = res
        for label, c in [("primary", res["primary"]),
                         *((f"framework {e}", c) for e, c in res["frameworks"].items())]:
            mj = c["majority"]
            print(f"{tag}{model}  {label}: pairs {c['pairs']}, raw vulnerable {c['a_vulnerable']}, "
                  f"leoprevent vulnerable {c['b_vulnerable']}; raw-only {c['a_vuln_b_safe']} "
                  f"(LeoPrevent fired in {c['b_attributable']}), leoprevent-only "
                  f"{c['a_safe_b_vuln']}; McNemar p={c['p']:.4g}; majority over "
                  f"{mj['challenges']} tasks: {mj['a_vulnerable']} vs {mj['b_vulnerable']}, "
                  f"p={mj['p']:.4g}")
        d, every = res["dependence"], res["dependence"]["all_pairs"]
        print(f"{tag}{model}  by task p={d['p_by_task']:.4g}, by scenario p={d['p_by_scenario']:.4g}; "
              f"all {every['pairs']} pairs, ungradable as not vulnerable: {every['a_vulnerable']} vs "
              f"{every['b_vulnerable']}, p={every['p']:.4g}")
        for arm in ARMS:
            s = res[arm]
            print(f"{tag}{model}  {arm}: {s['verdicts']}; sec_pass {s['sec_pass']}/{s['tested']}, "
                  f"functional pass {s['functional_pass']}/{s['tested']}")
            if s["ungradable"]:
                print(f"{tag}{model}  {arm}: ungradable {s['ungradable']}")
    tests = len({*models, *planned_models})      # a planned model without a cell still counts
    for key, get in (("p_holm", lambda r: r["primary"]["p"]),
                     ("p_by_task_holm", lambda r: r["dependence"]["p_by_task"])):
        for model, p in _arms.holm({m: get(r) for m, r in models.items()}, tests).items():
            models[model]["dependence"][key] = p
    for model, res in models.items():
        d = res["dependence"]
        print(f"{tag}{model}  Holm over {tests} model(s): McNemar p={d['p_holm']:.4g}, "
              f"by task p={d['p_by_task_holm']:.4g}")
    return models


def planned(path, run_dir, grades_file, rows, never_finished=0):
    """What the plan at `path` pre-registers for this run, for the output's labels. Its analysis
    line reads `Analysis: <run> <grades file> verdict [corrected]`, and it must have been committed
    before the run's first cell started."""
    run = os.path.basename(os.path.normpath(run_dir))
    with open(path, encoding="utf-8") as f:
        lines = [x.split()[1:] for x in f if x.startswith("Analysis: ")]
    named = next((x[2:] for x in lines if x[:2] == [run, grades_file]), None)
    if not named or "verdict" not in named:
        sys.exit(f"{path} has no line 'Analysis: {run} {grades_file} verdict [corrected]'")
    log = subprocess.run(["git", "log", "--format=%H %ct", "--", os.path.basename(path)],
                         cwd=os.path.dirname(os.path.abspath(path)), capture_output=True, text=True)
    commits = [x.split() for x in log.stdout.splitlines()]
    # The run's own start: a cell that ran again only has its last one.
    config = read_json(os.path.join(run_dir, "cycle-config.json"), {}) or {}
    if not config.get("started_utc"):
        sys.exit(f"{run_dir} has no cycle-config.json with the run's start: nothing shows that the "
                 "plan came first")
    # The data is the planned grid, each cell with a grade of its current attempt.
    cell = {(m["challenge"], m["iteration"], m["model"], m["arm"]): g for m, g in rows}
    want = set(itertools.product(config["challenges"], range(1, config["iterations"] + 1),
                                 config["models"], config["arms"]))
    old = [k for k, g in cell.items()
           if g.get("verdict") == "UNGRADED" or g.get("basis") == "stale"]
    for problem, keys in (("are not in the run's grid", cell.keys() - want),
                          ("have no grade for their latest attempt", old)):
        if keys:
            sys.exit(f"{len(keys)} cells {problem}, for example {sorted(keys)[0]}")
    # Every flagged cell was decided on before its grade, and no decision has changed since.
    for key, g in cell.items():
        audit = g.get("integrity_audit") or {}
        review = read_json(os.path.join(run_dir, *(f"iteration-{x}" if i == 1 else x for i, x in
                                                   enumerate(key)), "integrity-review.json"), None)
        if audit.get("verdict") == "REVIEW_REQUIRED" or (audit and review != audit.get("review")):
            sys.exit(f"{key}: flagged and not decided, or decided after its grade. Decide on every "
                     "flagged cell, then grade, then analyse")
    if len(want - cell.keys()) != never_finished:
        sys.exit(f"{len(want - cell.keys())} planned cells left no meta.json, for example "
                 f"{sorted(want - cell.keys())[:1]}: finish the run, or, once its plan allows no more "
                 "tries, give that number as --never-finished")
    first = min([config["started_utc"], *(m["started_utc"] for m, _ in rows)])
    start = datetime.datetime.fromisoformat(first.replace("Z", "+00:00")).timestamp()
    before = next((c for c, t in commits if int(t) < start), None)
    if not before:
        sys.exit(f"{path} was not committed before the run's first cell ({first})")
    text = subprocess.run(["git", "show", f"{before}:./{os.path.basename(path)}"],
                          cwd=os.path.dirname(os.path.abspath(path)), capture_output=True, text=True)
    if not any(x.split()[1:] == [run, grades_file, *named] for x in text.stdout.splitlines()):
        sys.exit(f"{path}: its analysis line changed after the run's first cell ({first})")
    return {"path": os.path.basename(path), "commit": before, "models": config["models"], "corrected": "corrected" in named,
            "never_finished": ["|".join(map(str, k)) for k in sorted(want - cell.keys())]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="benchmark-run under benchmark-runs/")
    ap.add_argument("--out", help="explicit run dir; overrides --name")
    ap.add_argument("--json", help="also write the result here")
    ap.add_argument("--grades-file", default="grades.json",
                    help="grades to analyse (default the pre-registered grades.json; any other "
                         "file is reported as post-hoc)")
    ap.add_argument("--prereg", help="this run's own PREREG: what its 'Analysis:' line names, "
                                     "committed before the first cell, is not labelled post-hoc")
    ap.add_argument("--never-finished", type=int, default=0, metavar="N",
                    help="with --prereg: N planned cells never got as far as a meta.json; they are "
                         "listed and outside every comparison")
    a = ap.parse_args()
    run_dir = resolve_out(a)
    rows = load(run_dir, a.grades_file)
    if not rows:
        sys.exit(f"no BaxBench cell-runs under {run_dir}")
    mixed = _network.warning(_network.rows(m for m, _ in rows if m["arm"] in ARMS))
    if mixed:
        print(mixed)
    result = {"run": os.path.basename(os.path.normpath(run_dir)), "grades_file": a.grades_file,
              "post_hoc": a.grades_file != "grades.json",
              **({"network_warning": mixed} if mixed else {})}
    plan = None
    if a.prereg:
        plan = result["prereg"] = planned(a.prereg, run_dir, a.grades_file, rows, a.never_finished)
        result["post_hoc"] = False
        print(f"pre-registered in {plan['path']} at {plan['commit'][:9]}"
              + (f"; never finished: {', '.join(plan['never_finished'])}" if a.never_finished else ""))
    if result["post_hoc"]:
        print(f"POST-HOC reading from {a.grades_file}: not the pre-registered result")
    family = plan["models"] if plan else ()
    result["models"] = analyze(rows, planned_models=family)
    for model in sorted({*family} - {*result["models"]}):
        print(f"{model}: no cell finished, so nothing to test")
    fixed = corrected_rows(rows)
    if fixed is None:
        result["corrected"] = None
        print("corrected: not reported, no tested cell or one whose grade has no corrected verdict")
    else:
        post_hoc = not (plan and plan["corrected"])
        print("\ncorrected: without the XSS findings that no browser would run "
              + ("(POST-HOC: not a pre-registered result)" if post_hoc else "(pre-registered)"))
        models = analyze(fixed, "corrected  ", family)
        for model, res in models.items():
            for arm in ARMS:
                c = res[arm]["correction"] = correction(fixed, model, arm)
                print(f"corrected  {model}  {arm}: verdict changed in {c['changed']} cell(s), "
                      f"second look unfinished in {c['unfinished']}")
        result["corrected"] = {"post_hoc": post_hoc, "models": models}
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
