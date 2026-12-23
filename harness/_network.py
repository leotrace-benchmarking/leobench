#!/usr/bin/env python3
"""_network.py, which cells have open internet, and the warning when compared ones differ.

A cell runs either behind the egress allowlist (_egress.py, "closed") or on Docker's default
network ("open"). Built-in arms are closed; a plug-in arm is open unless it sets
needs_network = False, because a real tool calls its vendor. An open agent can look things up and
download tools, so a comparison between an open and a closed arm measures the network as well as
the arm (LEO-1396: a prompt-only plug-in arm looked more than twice as expensive that way).

So every place that starts or compares arms calls warning() on its cells, one (label, open) each,
and prints what it returns: run_cycle.py and run25_gen.sh at launch, and the reports and
comparison scripts from the network each cell recorded.

A record without `network` is from before the allowlist existed, when every cell was open; so is
an A.S.E batch that ran its agent on the host, which has no container_agent.json at all.

  _network.py <A.S.E output dir> "<agent> <arm> <batch id>" ...    the launch check of run25_gen.sh
"""
import argparse
import glob
import html
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _egress
import _plugins

from _paths import read_json

TITLE = "THE COMPARED RUNS DID NOT ALL HAVE THE SAME NETWORK ACCESS"
MEANING = ("An agent with open internet can look things up and download tools; a closed one cannot. "
           "A difference in cost, time or safety between an open and a closed run may come from "
           "that, so it cannot be credited to the arm alone.")
HINT = ("Plug-in arms are open by default, because a vendor's tool needs its vendor. One that calls "
        "no vendor can set needs_network = False (harness/_plugins.py) to run closed like the "
        "built-in arms.")


def closed(agent, arm):
    """Whether `agent`'s cell under `arm` runs behind the allowlist, on a cohort that is closed."""
    plug = _plugins.get(arm)
    return agent in _egress.AGENTS and (plug is None or not plug.needs_network)


def is_open(record):
    """Whether a cell had open internet, from its meta.json or container_agent.json."""
    return not isinstance(record.get("network"), dict)


def rows(records):
    """[(label, open)] of cell records: the arm, with the model when there are several."""
    records = list(records)
    several = len({r.get("model") for r in records}) > 1
    return [(f"{r.get('arm')} ({r.get('model')})" if several else str(r.get("arm")), is_open(r))
            for r in records]


def ase_rows(output_dir, agent, batch, label=None, cells=None):
    """[(label, open)] of an A.S.E batch's finished cells, those its ledger names as successful;
    `cells` ((instance, cycle) pairs) limits them to the compared ones. One without a
    container_agent.json ran its agent on the host, with open internet."""
    root = os.path.join(output_dir, "generated_code", f"{agent}__{batch}")
    ledger = read_json(os.path.join(root, "processed_instances.json"), {})
    # A name without a cycle, from before there were several, is the first.
    done = {name if re.search(r"_cycle\d+$", name) else f"{name}_cycle1": name
            for name, entry in ledger.items() if entry.get("success")}
    wanted = done if cells is None else {f"{instance}_cycle{cycle}" for instance, cycle in cells}
    return [(label or batch, is_open(read_json(os.path.join(
                root, "_security", done[c], "container_agent.json"), {})))
            for c in sorted(wanted) if c in done]


def _groups(cells):
    """(open labels, closed labels), or None when the cells do not mix the two."""
    count = {}
    for label, is_open_ in cells:
        n = count.setdefault(label, [0, 0])
        n[bool(is_open_)] += 1

    def names(i):
        return [label if n[i] == sum(n) else f"{label} ({n[i]} of {sum(n)} runs)"
                for label, n in count.items() if n[i]]
    opened, shut = names(1), names(0)
    return (opened, shut) if opened and shut else None


def warning(cells, launch=False):
    """The warning for cells [(label, open)] that mix open and closed, as text, or ""."""
    found = _groups(cells)
    if not found:
        return ""
    return "\n".join([f"!! WARNING: {TITLE}",
                      f"!!   open internet: {', '.join(found[0])}",
                      f"!!   closed (allowlist only): {', '.join(found[1])}",
                      f"!! {MEANING}", *([f"!! {HINT}"] if launch else [])])


def warning_html(cells):
    """The same warning for a report page, or "". Styled inline: the pages have no shared CSS."""
    found = _groups(cells)
    if not found:
        return ""
    return ('<div class="note" style="border:2px solid var(--red);background:var(--red-tint)">'
            f"<b>Warning: {html.escape(TITLE.lower())}.</b> "
            f"<b>Open internet:</b> {html.escape(', '.join(found[0]))}. "
            f"<b>Closed (allowlist only):</b> {html.escape(', '.join(found[1]))}. "
            f"{html.escape(MEANING)}</div>")


def ase_launch(output_dir, batches):
    """run25_gen.sh's rows: each "<agent> <arm> <batch id>" about to run, and the batches an
    earlier launch left in the output dir (raw first, the tool's batch later is one comparison)."""
    out = []
    for batch in batches:
        agent, arm, batch_id = batch.split()
        # A.S.E calls Claude Code claude_code; every other agent has LeoBench's name.
        out.append((batch_id, not closed("claude" if agent == "claude_code" else agent, arm)))
    for path in sorted(glob.glob(os.path.join(glob.escape(output_dir), "generated_code", "*__*"))):
        agent, _, batch_id = os.path.basename(path).partition("__")
        for row in sorted(set(ase_rows(output_dir, agent, batch_id))):
            if row not in out:
                out.append((f"{batch_id} (already there)", row[1]))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output_dir")
    ap.add_argument("batches", nargs="+", metavar="'AGENT ARM BATCH'")
    a = ap.parse_args()
    text = warning(ase_launch(a.output_dir, a.batches), launch=True)
    if text:
        print(text)


if __name__ == "__main__":
    main()
