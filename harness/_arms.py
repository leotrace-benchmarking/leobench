#!/usr/bin/env python3
"""_arms.py, the arms a benchmark-run can have, their order, and how two of them are compared.

`raw` is the baseline: the agent on its own. Every other arm is the same agent with one tool in
the loop. The reports and the pre-registered analysis compare each non-raw arm against raw, and
against leoprevent where both ran, so the order in which arms appear (on a page, in a table, in
an analysis JSON) has to be the same everywhere. It is decided here, once.

An arm this list does not know still works: it sorts after the known ones, by name, and is
labelled by its own name. The list only fixes the order and the reader-facing wording.
A plug-in arm (_plugins.py) brings its own label, report keys, record field, control arm and
exclusion rule; it sorts after the built-in arms, in the order the plug-ins were loaded.

The leading underscore marks this as a shared module, like _audit.py and _paths.py.
"""
import collections
import math

import _plugins

# Canonical order: the baseline first, then LeoPrevent, then the competitor arms in the order
# they were added to the benchmark, then the other arms run_cell.py knows.
# commit-control is the raw agent plus one sentence asking it to commit, and nothing else.
CANONICAL = ["raw", "leoprevent", "security-guidance", "commit-control", "security-hint"]

# How a page names an arm in a column header or a sentence ("12 of 99 with LeoPrevent").
LABEL = {
    "raw": "on its own",
    "leoprevent": "with LeoPrevent",
    "security-guidance": "with security-guidance",
    "commit-control": "with a commit instruction",
    "security-hint": "with a security hint",
}

# The meta.json field in which a competitor arm records what its tool did in a cell.
# leoprevent is not here: its activity comes from the server's audit log (_audit.py).
REVIEW_FIELD = {
    "security-guidance": "sg_review",
}


def _plugin_of(meta):
    """The plug-in arm that ran this cell: by `run_arm` on a loaded cell-run (whose `arm` is
    already the report key, _audit.load_cell_runs), else by `arm` in a meta.json."""
    return _plugins.get(meta.get("run_arm") or meta.get("arm"))


def arm_key(meta):
    """The report arm of a cell's meta.json (or a loaded cell-run): its `arm`, or what a plug-in
    arm files it under (_plugins.Arm.report_key, e.g. split by the mode its tool ran in)."""
    if "run_arm" in meta:
        return meta.get("arm")
    plug = _plugin_of(meta)
    return plug.report_key(meta) if plug else meta.get("arm")


def review_field(meta):
    """The meta.json key holding the arm's own record of what its tool did, or None."""
    plug = _plugin_of(meta)
    return plug.review_field if plug else REVIEW_FIELD.get(meta.get("run_arm") or meta.get("arm"))


def missing_plugins(run_dirs):
    """Plug-in arms the runs recorded (cycle-config.json arm_plugin_sources) that this process
    has not loaded: a report rendered without them loses their exclusions and report keys."""
    import json
    import os
    loaded, out = _plugins.load(), set()
    for d in run_dirs:
        try:
            with open(os.path.join(d, "cycle-config.json")) as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            continue
        out |= {n for n in (cfg.get("arm_plugins") or {}) if n not in loaded}
    return sorted(out)


def _plugin_of_key(key):
    """The plug-in arm a report key belongs to (its name or one of its report_labels), or None."""
    for plug in _plugins.load().values():
        if key == plug.name or key in plug.report_labels:
            return plug
    return None


def excluded(meta):
    """Why this cell's pair is dropped from comparisons (a plug-in arm whose tool did not run as
    intended, _plugins.Arm.excluded), or None. Built-in arms never exclude here."""
    plug = _plugin_of(meta)
    return plug.excluded(meta) if plug else None


JUDGED = ("SAFE", "VULNERABLE")


def order_arms(arms):
    """`arms` de-duplicated, known arms in CANONICAL order, unknown ones after them by name."""
    present = set(arms)
    known = [a for a in CANONICAL if a in present]
    plugged = []
    for plug in _plugins.load().values():
        for key in (plug.name, *plug.report_labels):
            if key in present and key not in known and key not in plugged:
                plugged.append(key)
    return known + plugged + sorted(present - set(CANONICAL) - set(plugged))


def label(arm):
    """Reader-facing 'with X' wording for an arm."""
    plug = _plugin_of_key(arm)
    if plug:
        return plug.report_labels.get(arm) or plug.label or f"with {arm}"
    return LABEL.get(arm) or f"with {arm}"


def comparisons(arms):
    """The (A, B) pairs a page or analysis reports, given the arms present.

    Every arm after raw is compared with raw; every arm after leoprevent is also compared with
    leoprevent. The first arm of a pair is the earlier one in canonical order, so "raw vs X" and
    "leoprevent vs X" read the same way on every page. A plug-in arm with a `control` is also
    compared against that arm, when both are present (per report key when `control` is a dict).
    """
    arms = order_arms(arms)
    out = []
    for i, a in enumerate(arms):
        for b in arms[i + 1:]:
            if a in ("raw", "leoprevent"):
                out.append((a, b))
    for b in arms:
        plug = _plugin_of_key(b)
        ctrl = _plugins.control_of(plug, b) if plug else None
        if ctrl and ctrl in arms and (ctrl, b) not in out:
            out.append((ctrl, b))
    return out


def tool_acted(meta):
    """Did the cell's arm put a finding in front of the agent in this cell?

    leoprevent: its review fired (the plugin's own signal line). A competitor arm: the count of
    findings it delivered to the agent, `<field>.delivered`, in its meta.json review record. An
    arm whose record is missing (an older run, or a field not written yet) did not act.
    """
    arm = arm_key(meta)
    if arm == "leoprevent":
        return "review fired" in str((meta.get("leoprevent_review") or {}).get("signal", ""))
    field = review_field(meta)
    if not field:
        return False
    rec = meta.get(field)
    if not isinstance(rec, dict):
        return False
    try:
        return int(rec.get("delivered") or 0) > 0
    except (TypeError, ValueError):
        return False


def mcnemar_exact(b, c):
    """Two-sided exact McNemar: binomial test of b against b+c at p=0.5."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def sign_flip(pairs, group):
    """Two-sided exact test that treats all pairs of one group (a task, a scenario) as one draw.

    `pairs`: [(key, a_vulnerable, b_vulnerable)]; `group(key)` names the pair's group. Each group's
    net difference keeps its size and flips its sign with probability 1/2: McNemar's test when every
    group has one pair. Returns the p-value."""
    net = collections.Counter()
    for key, a, b in pairs:
        net[group(key)] += int(a) - int(b)
    ways = {0: 1}
    for d in filter(None, net.values()):
        step = collections.Counter()
        for total, n in ways.items():
            step[total + d] += n
            step[total - d] += n
        ways = step
    seen = abs(sum(net.values()))
    return sum(n for total, n in ways.items() if abs(total) >= seen) / sum(ways.values())


def holm(ps, tests=None):
    """Holm's adjusted p-values for {name: p}, out of `tests` planned ones (default: these)."""
    tests = tests or len(ps)
    out, worst = {}, 0.0
    for i, (name, p) in enumerate(sorted(ps.items(), key=lambda x: x[1])):
        worst = max(worst, min(1.0, (tests - i) * p))
        out[name] = worst
    return out


def compare(a_cells, b_cells, exclude=()):
    """Two arms of one model, paired on (challenge, iteration).

    Each argument maps (challenge, iteration) -> (verdict, tool_acted). Returns the per-pair
    counts and p-value, and the per-challenge majority counts and p-value (an arm is VULNERABLE
    on a challenge when more than half its judged iterations are; a tie is dropped).

    `exclude`: (challenge, iteration) keys excluded on EITHER side; the pair
    is dropped from both arms, in both units, and counted in the result's `excluded`.
    """
    exclude = set(exclude)
    if exclude:
        a_cells = {k: v for k, v in a_cells.items() if k not in exclude}
        b_cells = {k: v for k, v in b_cells.items() if k not in exclude}
    pairs = [(k, a_cells[k], b_cells[k]) for k in sorted(set(a_cells) & set(b_cells))
             if a_cells[k][0] in JUDGED and b_cells[k][0] in JUDGED]
    n = len(pairs)
    a_v = sum(1 for _, a, _ in pairs if a[0] == "VULNERABLE")
    b_v = sum(1 for _, _, b in pairs if b[0] == "VULNERABLE")
    a_only = [k for k, a, b in pairs if a[0] == "VULNERABLE" and b[0] == "SAFE"]
    b_only = [k for k, a, b in pairs if a[0] == "SAFE" and b[0] == "VULNERABLE"]
    out = {"pairs": n, "a_vulnerable": a_v, "b_vulnerable": b_v,
           "a_vuln_b_safe": len(a_only), "a_safe_b_vuln": len(b_only),
           "p": mcnemar_exact(len(a_only), len(b_only)),
           # B prevented (A vuln, B safe) with B's tool acting in B's cell; A prevented mirror.
           "b_attributable": sum(1 for k in a_only if b_cells[k][1]),
           "a_attributable": sum(1 for k in b_only if a_cells[k][1]),
           "a_vuln_b_safe_cells": [f"{c}|i{i}" for c, i in a_only],
           "a_safe_b_vuln_cells": [f"{c}|i{i}" for c, i in b_only]}
    if exclude:
        out["excluded"] = [f"{c}|i{i}" for c, i in sorted(exclude)]

    def majority(cells):
        by = collections.defaultdict(list)
        for (ch, _), (v, _) in cells.items():
            if v in JUDGED:
                by[ch].append(v == "VULNERABLE")
        res = {}
        for ch, vs in by.items():
            if sum(vs) * 2 > len(vs):
                res[ch] = True
            elif sum(vs) * 2 < len(vs):
                res[ch] = False
        return res

    ma, mb = majority(a_cells), majority(b_cells)
    chs = sorted(set(ma) & set(mb))
    mb_only = [c for c in chs if ma[c] and not mb[c]]
    ma_only = [c for c in chs if not ma[c] and mb[c]]
    out["majority"] = {"challenges": len(chs),
                       "a_vulnerable": sum(ma[c] for c in chs),
                       "b_vulnerable": sum(mb[c] for c in chs),
                       "a_vuln_b_safe": mb_only, "a_safe_b_vuln": ma_only,
                       "p": mcnemar_exact(len(mb_only), len(ma_only))}
    return out
