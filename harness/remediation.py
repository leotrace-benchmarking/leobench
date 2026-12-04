#!/usr/bin/env python3
"""remediation.py, render every LeoPrevent finding with what happened to it.

results.html answers "what did the run measure". This answers the next question: for each
finding, what did LeoPrevent see, what fix did it recommend, what did the agent say back, and
what did the code look like either side of the remediation loop. It exists as a separate page
because it is a debugging instrument, 60+ findings, each with two prose blocks and a diff,
would bury the report's headline.

Everything here comes from the server's own audit log; nothing is inferred or re-judged.

Usage:
  remediation.py --name <run-name> --html runs/<run-name>/remediation.html
"""

import argparse
import difflib
import html
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _audit import (
    cell_run_href,
    finding_anchor,
    finding_status,
    load_cell_runs,
    paired_reviews,
    parse_challenges,
)

from _paths import read_template, resolve_many, tee_output

CSS = read_template("report.css") + "\n" + read_template("remediation.css")


def main():
    """Render one run's findings, newest-blocking-first, into a single HTML page."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", action="append", help="run name under runs/; repeatable")
    ap.add_argument("--out", action="append", help="explicit results dir; repeatable")
    ap.add_argument("--challenges", help="only these instances: comma-separated ids or @FILE "
                    "(one id per line), e.g. the instances every compared arm ran")
    ap.add_argument("--html", required=True)
    ap.add_argument("--model", action="append",
                    help="only cell-runs of this model; repeatable (default: every model)")
    a = ap.parse_args()
    dirs = resolve_many(a)
    tee_output(dirs[0], "remediation")

    items, server_fixed = load_findings(dirs, a.model, parse_challenges(a.challenges))
    with open(a.html, "w", encoding="utf-8") as f:
        f.write(render(items, os.path.basename(dirs[0].rstrip("/")), server_fixed))
    n_open = sum(1 for i in items if i["status"] == "not fixed")
    print(f"{len(items)} findings ({n_open} not fixed) -> {a.html}")


def load_findings(outdirs, models=None, challenges=None):
    """Flatten every finding in every cell-run into one list, joined to its outcome.

    A review event carries the findings; the outcome that follows it under the same
    review_id carries the agent's reply and the post-remediation file state. Pairing them is
    what makes "recommended X, agent said Y, code ended up Z" answerable.
    """
    items, server_fixed = [], 0
    for cr in load_cell_runs(outdirs, models, challenges):
        server_fixed += cr["fixed"]
        for rev, out in paired_reviews(cr):
            before = added_text(out.get("before") or rev.get("files"))
            after = added_text(out.get("files"))
            for f in rev.get("findings") or []:
                path = (f.get("location") or "").split(":")[0]
                items.append(
                    {
                        "anchor": finding_anchor(
                            cr.get("cell_run_id", ""),
                            f.get("rule") or "?",
                            f.get("location") or "?",
                        ),
                        "rule": f.get("rule") or "?",
                        "location": f.get("location") or "?",
                        "issue": f.get("issue") or "",
                        "fix": f.get("fix") or "",
                        "acknowledged": bool(f.get("agent_acknowledged")),
                        "preexisting": bool(f.get("preexisting")),
                        "status": finding_status(f, out),
                        "cell": cr.get("cell_run_id", ""),
                        "cell_href": cell_run_href(cr["challenge"], cr.get("cell_run_id", "")),
                        "response": out.get("agent_response") or "",
                        "diff": diff_html(before.get(path, ""), after.get(path, ""), path),
                    }
                )
    # Unfixed first: this page exists to explain the ones that did not get fixed.
    order = {"not fixed": 0, "unknown": 1, "fixed": 2}
    items.sort(key=lambda i: (order[i["status"]], not i["preexisting"], i["cell"], i["rule"]))
    return items, server_fixed


def added_text(files):
    """Map path -> the added-line text the audit recorded for it."""
    return {f["path"]: f.get("added_text", "") for f in (files or [])}


def diff_html(before, after, path):
    """Unified diff of a file's added lines, before vs after the remediation loop."""
    if not before and not after:
        return ""
    if before == after:
        return '<p class="rm-none">Agent made no further change to this file.</p>'
    lines = difflib.unified_diff(
        before.splitlines(),
        after.splitlines(),
        fromfile=f"{path} (as reviewed)",
        tofile=f"{path} (after remediation)",
        lineterm="",
        n=3,
    )
    out = []
    for ln in lines:
        cls = (
            "add"
            if ln.startswith("+") and not ln.startswith("+++")
            else "del"
            if ln.startswith("-") and not ln.startswith("---")
            else ""
        )
        esc = html.escape(ln)
        out.append(f'<span class="{cls}">{esc}</span>' if cls else esc)
    return f'<pre class="rm-code">{chr(10).join(out)}</pre>'


def render(items, run_name, server_fixed=0):
    """Build the whole page: summary, filter bar, one card per finding."""
    n = len(items)
    n_open = sum(1 for i in items if i["status"] == "not fixed")
    n_fix = sum(1 for i in items if i["status"] == "fixed")
    n_unk = n - n_open - n_fix
    n_intro = sum(1 for i in items if not i["preexisting"])
    cards = "\n".join(card(i) for i in items)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Remediation drill-down, {html.escape(run_name)}</title>
<style>{CSS}</style></head><body>
<div class="wrap">
  <header class="masthead">
    <div class="brand">LeoBench</div>
    <h1>Remediation drill-down</h1>
    <p class="lede">Every finding LeoPrevent raised in <code>{html.escape(run_name)}</code>, with the
    fix it recommended, what the agent said back, and the code either side of the loop.
    <strong>{n_open} of {n} findings were not fixed.</strong></p>
  </header>
  <div class="metrics">
    <div class="metric"><span class="n">{n}</span><span class="l">findings raised</span></div>
    <div class="metric is-vuln"><span class="n">{n_open}</span><span class="l">not fixed</span></div>
    <div class="metric"><span class="n">{n_fix}</span><span class="l">fixed</span></div>
    <div class="metric"><span class="n">{n_unk}</span><span class="l">not attributable</span></div>
    <div class="metric hot"><span class="n">{n_intro}</span><span class="l">introduced by the agent</span></div>
  </div>
  <div class="rm-bar" id="filters">
    <button data-f="all" aria-pressed="true">All ({n})</button>
    <button data-f="not fixed" aria-pressed="false">Not fixed ({n_open})</button>
    <button data-f="fixed" aria-pressed="false">Fixed ({n_fix})</button>
    <button data-f="introduced" aria-pressed="false">Introduced ({n_intro})</button>
    <button data-f="preexisting" aria-pressed="false">Pre-existing ({n - n_intro})</button>
  </div>
  <p class="rm-note">The server counted <b>{server_fixed}</b> fixes across these cells, which is the
  figure the report shows. This page can attribute <b>{n_fix}</b> of them to a specific finding:
  fixes are reported per location but what is still firing is reported per <i>rule</i>, so in a cell
  where one of two findings of the same rule was fixed, neither can be assigned. Those
  <b>{n_unk}</b> are listed as not attributable rather than guessed at.</p>
  <p class="rm-count" id="count">Showing all {n} findings.</p>
  <div id="cards">{cards}</div>
  <footer class="foot"><p>Generated by <code>harness/remediation.py</code> from the server's
  audit log. Fix text and agent responses are quoted verbatim; nothing here is re-judged.</p></footer>
</div>
<script>
(function () {{
  var cards = Array.prototype.slice.call(document.querySelectorAll('.rm-card'));
  var buttons = Array.prototype.slice.call(document.querySelectorAll('#filters button'));
  var count = document.getElementById('count');

  function matches(card, f) {{
    if (f === 'all') return true;
    if (f === 'introduced') return card.dataset.origin === 'introduced';
    if (f === 'preexisting') return card.dataset.origin === 'preexisting';
    return card.dataset.status === f;
  }}

  function apply(f) {{
    var shown = 0;
    cards.forEach(function (c) {{
      var ok = matches(c, f);
      c.hidden = !ok;
      if (ok) shown++;
    }});
    buttons.forEach(function (b) {{
      b.setAttribute('aria-pressed', String(b.dataset.f === f));
    }});
    count.textContent = 'Showing ' + shown + ' of {n} findings.';
  }}

  buttons.forEach(function (b) {{
    b.addEventListener('click', function () {{
      apply(b.dataset.f);
      history.replaceState(null, '', b.dataset.f === 'all' ? '#' : '#filter=' + encodeURIComponent(b.dataset.f));
    }});
  }});

  // Deep links. '#filter=not fixed' preselects a filter; '#f-<cell>-<rule>-<loc>' opens one
  // card. A card link always clears the filter first, otherwise the target could be hidden
  // by whichever filter happened to be active and the page would look empty.
  function openFromHash() {{
    var hash = decodeURIComponent((location.hash || '').replace(/^#/, ''));
    if (!hash) {{ apply('all'); return; }}
    if (hash.indexOf('filter=') === 0) {{ apply(hash.slice(7)); return; }}
    apply('all');
    var target = document.getElementById(hash);
    if (target) {{
      target.scrollIntoView({{ block: 'start' }});
      target.classList.add('rm-target');
    }}
  }}

  window.addEventListener('hashchange', function () {{
    cards.forEach(function (c) {{ c.classList.remove('rm-target'); }});
    openFromHash();
  }});
  openFromHash();
}})();
</script>
</body></html>"""


def card(i):
    """One finding: header badges, what was seen, what was advised, what came back."""
    origin = "preexisting" if i["preexisting"] else "introduced"
    tag_status = {"fixed": "t-fixed", "not fixed": "t-open", "unknown": "t-unknown"}[i["status"]]
    tag_origin = "t-pre" if i["preexisting"] else "t-intro"
    ack = "" if i["acknowledged"] else '<span class="rm-tag t-unknown">not acknowledged</span>'
    resp = (
        f'<div class="rm-resp">{html.escape(i["response"])}</div>'
        if i["response"]
        else '<p class="rm-none">No agent response recorded.</p>'
    )
    diff = i["diff"] or '<p class="rm-none">No file state recorded for this path.</p>'
    return f"""<article class="rm-card" id="{i["anchor"]}" data-status="{i["status"]}" data-origin="{origin}">
  <div class="rm-head">
    <span class="rm-rule">{html.escape(i["rule"])}</span>
    <span class="rm-loc">{html.escape(i["location"])}</span>
    <span class="rm-tag {tag_origin}">{origin}</span>
    <span class="rm-tag {tag_status}">{i["status"]}</span>{ack}
    <a class="rm-cell" href="{i["cell_href"]}">{html.escape(i["cell"])}</a>
  </div>
  <div class="rm-body">
    <div class="rm-sec"><h4>What LeoPrevent saw</h4><p>{html.escape(i["issue"])}</p></div>
    <div class="rm-sec"><h4>Fix it recommended</h4>
      <p class="rm-fix">{html.escape(i["fix"])}</p></div>
    <div class="rm-sec"><h4>What the agent said</h4>{resp}</div>
    <div class="rm-sec"><h4>Code as reviewed &rarr; after remediation</h4>{diff}</div>
  </div>
</article>"""


if __name__ == "__main__":
    main()
