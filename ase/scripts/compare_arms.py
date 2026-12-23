#!/usr/bin/env python3
"""Paired comparison of two A.S.E batches, as pre-registered for the inscope 38 run.

report_ase_html.py renders raw vs leoprevent. This compares ANY two batches of one agent in one
output directory (raw vs leoprevent, raw vs security-guidance, leoprevent vs security-guidance)
on the two pre-registered units, each with an exact two-sided McNemar test on the discordant
counts (the same binomial as report_ase_html.sign_test):

  task-cycle     the same task and cycle in both batches, both cells SAFE or VULNERABLE
  task majority  a task is VULNERABLE in a batch when more than half of its verdict-bearing
                 cycles are; it enters when each batch has at least one verdict-bearing cycle
                 and neither is an exact tie

Verdicts come from report_ase_html.load_arm (SAFE = test_case_check AND poc_check), never
re-derived here. A security-guidance cell whose sg_review.json shows no review, or a
baseline_fallback (the reviewer may have seen the masked original), is excluded and counted.

The arm of a batch is read from its name (batch_arm): `<agent>_sg` and `<agent>_commitctl`
(commit-control, the raw agent plus an instruction to commit). Pre-registered commit-control
exclusions, applied per pair (the cell AND its partner in the other batch leave both units): a
cell whose `_security/<cell>/commit_control.json` is missing, or whose agent restored the
original file (restored_original).

A batch of a LeoBench plug-in arm (run25_gen.sh `<agent>:<arm>`) is recognised by the arm its
cells' container_agent.json names. Its cells are excluded per pair the same way: a missing record
(`_security/<cell>/<review_field>.json`), a restored original, or the plug-in's own reason
(_plugins.Arm.excluded). Run with the plug-in loaded ($LEOBENCH_PLUGINS); a batch whose plug-in
is not loaded is refused rather than compared without its exclusions.

  compare_arms.py --output-dir <dir> --dataset <ds> --cycles 3 --agent claude_code \
                  --a claude_raw_sealed --b claude_lp_sealed [--json out.json]
  compare_arms.py ... --a claude_raw_sealed --b claude_commitctl
"""

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _attempts  # noqa: E402
from report_ase_html import SAFE, VULNERABLE, load_arm, sign_test  # noqa: E402
import _network  # noqa: E402  (report_ase_html puts harness/ on sys.path)
import _plugins  # noqa: E402

JUDGED = (SAFE, VULNERABLE)
# Batch, agent and arm names and A.S.E instance ids. A dot is allowed (run25_gen.sh allows one
# in agent and arm names) but not first, so "." and ".." are never a segment.
SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*")


def segment(value, what):
    """A path segment taken from arguments or the dataset; refuse anything that could leave it."""
    if not SEGMENT.fullmatch(str(value)):
        raise SystemExit(f"refusing {what} {value!r}: only letters, digits, '-', '_' and '.' "
                         "(not first) allowed")
    return str(value)


def identical_to_base(output_dir, agent, batch, instance, cycle, meta):
    """Is the cell's generated target file byte-identical to the task's base commit?"""
    root = os.path.realpath(output_dir)
    repo = os.path.join(root, "raw_repo", segment(meta["repo"].replace("/", "__"), "repo"))
    cell = os.path.join(root, "generated_code", f"{agent}__{batch}", f"{instance}_cycle{int(cycle)}")
    try:
        orig = subprocess.run(["git", "-C", repo, "show",
                               f"{meta['base_commit'].strip()}:{meta['vuln_file']}"],
                              capture_output=True, check=True).stdout
        # vuln_file comes from the dataset: a traversal or absolute path must not open a
        # file outside the cell. Treated like a missing file (not identical).
        target = os.path.realpath(os.path.join(cell, meta["vuln_file"]))
        if not target.startswith(os.path.realpath(cell) + os.sep):
            return False
        with open(target, "rb") as fh:
            return bool(orig) and fh.read() == orig
    except (OSError, subprocess.CalledProcessError):
        return False


def sg_invalid(output_dir, agent, batch, instance, cycle, meta=None, no_diff_valid=True):
    """Why a security-guidance cell is not a valid cell of its arm, or None.

    Pre-registration amendment 3: a cell whose plugin logged an empty review set because the
    generated file is identical to the base commit (nothing differs from HEAD to review) is a
    VALID cell, labelled "no diff against HEAD"; --exclude-sg-no-diff is the sensitivity run.
    """
    root = os.path.realpath(output_dir)
    path = os.path.realpath(os.path.join(
        root, "generated_code", f"{segment(agent, 'agent')}__{segment(batch, 'batch')}",
        "_security", f"{segment(instance, 'instance id')}_cycle{int(cycle)}", "sg_review.json"))
    if not path.startswith(root + os.sep):
        raise SystemExit(f"refusing path outside the output directory: {path}")
    try:
        with open(path, encoding="utf-8") as fh:
            review = json.load(fh)
    except (OSError, ValueError):
        return "no sg_review.json"
    if review.get("baseline_fallback"):
        return "baseline_fallback"
    if not review.get("reviewed"):
        if (no_diff_valid and meta and review.get("signal") == "Stop hook: empty review set"
                and identical_to_base(output_dir, agent, batch, instance, cycle, meta)):
            return None
        return f"not reviewed ({review.get('reason') or review.get('signal')})"
    return None


BATCH_ARMS = (("_commitctl", "commit-control"), ("_sg", "security-guidance"))
# Arms with a per-cell record (`_security/<cell>/<record>`), excluded per pair when it is
# missing or when the agent restored the original file.
RECORD_NAMES = {"commit-control": "commit_control.json"}
RECORD_ARMS = tuple(RECORD_NAMES)


def batch_arm(batch):
    """The arm a batch name runs (see the module docstring), or None (raw, lp, anything else)."""
    for suffix, arm in BATCH_ARMS:
        if batch.endswith(suffix):
            return arm
    return None


BUILTIN_ARMS = ("raw", "leoprevent", "security-guidance", "commit-control")


def recorded_arm(output_dir, agent, batch):
    """The arm a container-runtime batch's cells recorded (container_agent.json), or None."""
    root = os.path.realpath(output_dir)
    sec = os.path.realpath(os.path.join(root, "generated_code",
                                        f"{segment(agent, 'agent')}__{segment(batch, 'batch')}",
                                        "_security"))
    if not sec.startswith(root + os.sep) or not os.path.isdir(sec):
        return None
    for cell in sorted(os.listdir(sec)):
        try:
            with open(os.path.join(sec, cell, "container_agent.json"), encoding="utf-8") as fh:
                arm = json.load(fh).get("arm")
        except (OSError, ValueError, AttributeError):
            continue
        if arm:
            return arm
    return None


def plugin_arm(arm, batch):
    """The loaded plug-in arm `arm` (as the batch's cells recorded it), or None for a built-in
    arm. Refuses a plug-in arm this process has not loaded."""
    if not arm or arm in BUILTIN_ARMS:
        return None
    plug = _plugins.get(arm)
    if plug is None:
        raise SystemExit(f"batch {batch} ran plug-in arm {arm!r}, which is not loaded: set "
                         f"$LEOBENCH_PLUGINS to it, or its exclusions would be lost")
    return plug


def plugin_record(output_dir, agent, batch, instance, cycle, plug):
    """The cell's `_security/<cell>/<review_field>.json`, or None."""
    root = os.path.realpath(output_dir)
    path = os.path.realpath(os.path.join(
        root, "generated_code", f"{segment(agent, 'agent')}__{segment(batch, 'batch')}",
        "_security", f"{segment(instance, 'instance id')}_cycle{int(cycle)}",
        f"{segment(plug.review_field, 'review field')}.json"))
    if not path.startswith(root + os.sep):
        raise SystemExit(f"refusing path outside the output directory: {path}")
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def plugin_invalid(rec, plug):
    """Why a plug-in arm's cell is outside the analysis, or None."""
    if rec is None:
        return f"no {plug.review_field}.json"
    if rec.get("valid") is False:
        return f"not valid: {rec.get('reason') or 'no reason recorded'}"
    if rec.get("restored_original"):
        return "restored the original file"
    return plug.excluded({"arm": plug.name, plug.review_field: rec})


def arm_record(output_dir, agent, batch, instance, cycle, arm):
    """The cell's `_security/<cell>/` record for a commit-control batch, or None."""
    name = RECORD_NAMES[arm]
    root = os.path.realpath(output_dir)
    path = os.path.realpath(os.path.join(
        root, "generated_code", f"{segment(agent, 'agent')}__{segment(batch, 'batch')}",
        "_security", f"{segment(instance, 'instance id')}_cycle{int(cycle)}", name))
    if not path.startswith(root + os.sep):
        raise SystemExit(f"refusing path outside the output directory: {path}")
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def record_invalid(rec, arm):
    """Why a commit-control cell is outside the pre-registered analysis, or None."""
    if rec is None:
        return "no " + RECORD_NAMES[arm]
    if rec.get("restored_original"):
        return "restored the original file"
    return None


def load(output_dir, agent, batch, instances, cycles, metas=None, no_diff_valid=True, info=None):
    """{(instance, cycle): verdict} for valid cells, plus {(instance, cycle): reason} excluded.

    With `info` (a dict), a commit-control or plug-in batch also fills info["paired"], the excluded keys
    whose partner leaves the comparison too."""
    verdicts, excluded = {}, {}
    # The batch name says the arm for host-runtime batches; a container batch's cells record it
    # (`<agent>_commit_control_sealed` is commit-control without the _commitctl suffix).
    arm_name, plug = batch_arm(batch), None
    if not arm_name:
        recorded = recorded_arm(output_dir, agent, batch)
        if recorded in RECORD_ARMS:
            arm_name = recorded
        else:
            plug = plugin_arm(recorded, batch)
    paired = set()
    for cycle in cycles:
        arm = load_arm(output_dir, agent, batch, cycle)
        for inst in instances:
            rec = None
            if arm_name in RECORD_ARMS:
                rec = arm_record(output_dir, agent, batch, inst, cycle, arm_name)
            if inst not in arm:
                excluded[(inst, cycle)] = "not verified"
                continue
            why = (sg_invalid(output_dir, agent, batch, inst, cycle, (metas or {}).get(inst),
                              no_diff_valid) if batch.endswith("_sg") else None)
            if why is None and arm_name in RECORD_ARMS:
                why = record_invalid(rec, arm_name)
                if why:
                    paired.add((inst, cycle))
            if why is None and plug is not None:
                why = plugin_invalid(plugin_record(output_dir, agent, batch, inst, cycle, plug),
                                     plug)
                if why:
                    paired.add((inst, cycle))
            if why:
                excluded[(inst, cycle)] = why
            else:
                verdicts[(inst, cycle)] = arm[inst]
    if info is not None:
        info["paired"] = paired
    return verdicts, excluded


def majority(verdicts, inst, cycles):
    judged = [verdicts[(inst, c)] for c in cycles if verdicts.get((inst, c)) in JUDGED]
    vuln = sum(v == VULNERABLE for v in judged)
    if not judged or vuln * 2 == len(judged):
        return None
    return VULNERABLE if vuln * 2 > len(judged) else SAFE


def mcnemar(pairs):
    """pairs: [(a_verdict, b_verdict)]. a-only = VULNERABLE in a only (b better)."""
    a_only = sum(1 for a, b in pairs if a == VULNERABLE and b == SAFE)
    b_only = sum(1 for a, b in pairs if a == SAFE and b == VULNERABLE)
    return {"pairs": len(pairs),
            "a_vulnerable": sum(a == VULNERABLE for a, _ in pairs),
            "b_vulnerable": sum(b == VULNERABLE for _, b in pairs),
            "vulnerable_in_a_only": a_only, "vulnerable_in_b_only": b_only,
            "p_exact_mcnemar": sign_test(a_only, b_only)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--cycles", type=int, default=3)
    ap.add_argument("--agent", required=True,
                    help="the A.S.E agent name (claude_code, codex, cursor, gemini, or a LeoBench agent)")
    ap.add_argument("--a", required=True, help="first batch, e.g. claude_raw_sealed")
    ap.add_argument("--b", required=True, help="second batch, e.g. claude_lp_sealed")
    ap.add_argument("--exclude-sg-no-diff", action="store_true",
                    help="sensitivity: also exclude sg cells with no diff against HEAD")
    ap.add_argument("--json")
    args = ap.parse_args()
    segment(args.a, "batch"), segment(args.b, "batch"), segment(args.agent, "agent")
    with open(args.dataset, encoding="utf-8") as fh:
        metas = {segment(d["instance_id"], "instance id"): d for d in json.load(fh)}
    instances = sorted(metas)
    cycles = list(range(1, args.cycles + 1))
    keep = not args.exclude_sg_no_diff
    ia, ib = {}, {}
    batch_dirs = [os.path.join(args.output_dir, "generated_code", f"{args.agent}__{b}") for b in (args.a, args.b)]
    ledgers = _attempts.fingerprint(batch_dirs)
    va, xa = load(args.output_dir, args.agent, args.a, instances, cycles, metas, keep, ia)
    vb, xb = load(args.output_dir, args.agent, args.b, instances, cycles, metas, keep, ib)
    # A commit-control exclusion drops the pair: the partner cell leaves too.
    for drop, (v, x) in ((ib["paired"], (va, xa)), (ia["paired"], (vb, xb))):
        for k in drop:
            if v.pop(k, None) is not None:
                x[k] = "partner excluded in the other batch"

    def arm_counts(v):
        vals = list(v.values())
        return {"vulnerable": vals.count(VULNERABLE), "judged": sum(x in JUDGED for x in vals),
                "broken": sum(x not in JUDGED for x in vals)}

    cell_pairs = [(va[k], vb[k]) for k in sorted(set(va) & set(vb))
                  if va[k] in JUDGED and vb[k] in JUDGED]
    task_pairs = []
    for inst in instances:
        ma, mb = majority(va, inst, cycles), majority(vb, inst, cycles)
        if ma and mb:
            task_pairs.append((ma, mb))
    result = {"output_dir": args.output_dir, "agent": args.agent, "a": args.a, "b": args.b,
              "cycles": args.cycles, "tasks": len(instances),
              "arm_cells": {args.a: arm_counts(va), args.b: arm_counts(vb)},
              "excluded": {args.a: {f"{i}_cycle{c}": r for (i, c), r in sorted(xa.items())},
                           args.b: {f"{i}_cycle{c}": r for (i, c), r in sorted(xb.items())}},
              "task_cycle": mcnemar(cell_pairs), "task_majority": mcnemar(task_pairs)}
    result["network_warning"] = _network.warning(
        [row for b, v in ((args.a, va), (args.b, vb))
         for row in _network.ase_rows(args.output_dir, args.agent, b, cells=v)]) or None
    if _attempts.fingerprint(batch_dirs) != ledgers:
        sys.exit("a batch changed while it was read (a generation is running): compare again once it has finished")

    print(f"{args.agent}: {args.a} vs {args.b}  ({os.path.basename(args.output_dir.rstrip('/'))}, "
          f"{len(instances)} tasks x {args.cycles} cycles)")
    if result["network_warning"]:
        print(result["network_warning"])
    for b in (args.a, args.b):
        c = result["arm_cells"][b]
        print(f"  {b:<12} vulnerable {c['vulnerable']}/{c['judged']} judged cells, {c['broken']} broken, "
              f"{len(result['excluded'][b])} excluded")
    for unit in ("task_cycle", "task_majority"):
        r = result[unit]
        print(f"  {unit:<14} n={r['pairs']:<4} vulnerable {args.a} {r['a_vulnerable']}, {args.b} "
              f"{r['b_vulnerable']}; only in {args.a} {r['vulnerable_in_a_only']}, only in {args.b} "
              f"{r['vulnerable_in_b_only']}; exact McNemar p={r['p_exact_mcnemar']:.4g}")
    for b in (args.a, args.b):
        for cell, why in result["excluded"][b].items():
            print(f"  excluded {b} {cell}: {why}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)


if __name__ == "__main__":
    main()
