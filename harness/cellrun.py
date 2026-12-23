#!/usr/bin/env python3
"""cellrun.py, render every cell-run in full: an index page plus one page per challenge.

results.html answers "what did the benchmark-run measure" and remediation.html answers "what
happened to each finding". This answers the third question, which the other two only fragment:
for ONE cell-run, what did the agent ship, what did LeoPrevent say about it, what did the agent
say back, and how was it graded. Every row of the report's per-cell-run table links here.

Everything comes from the benchmark-run on disk and the server's own audit log. Nothing is
re-judged: verdicts are read from grades.json, finding text is quoted verbatim.

--html names the index. The cell-runs themselves go to one page per challenge in a cell-runs/
directory beside it (see _audit.cell_run_page): a full SusVibes run is over a thousand
cell-runs, and one page holding them all passed GitHub's 50 MB warning at half that. Links
written as cell-runs.html#<anchor> before the split still land, via a redirect on the index.

Usage:
  cellrun.py --name <benchmark-run-name> --html benchmark-runs/<name>/cell-runs.html
"""

import argparse
import html
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _network
from _arms import order_arms, review_field
from _audit import (
    cell_run_anchor,
    cell_run_page,
    finding_anchor,
    finding_status,
    load_cell_runs,
    load_task,
    paired_reviews,
    parse_challenges,
)

from _paths import read_template, resolve_many, tee_output

CSS = read_template("report.css") + "\n" + read_template("remediation.css")


def main():
    """Render every cell-run of one benchmark-run: an index, and one page per challenge."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", action="append", help="benchmark-run name; repeatable")
    ap.add_argument("--out", action="append", help="explicit results dir; repeatable")
    ap.add_argument("--challenges", help="only these instances: comma-separated ids or @FILE "
                    "(one id per line), e.g. the instances every compared arm ran")
    ap.add_argument("--html", required=True)
    ap.add_argument("--model", action="append",
                    help="only cell-runs of this model; repeatable (default: every model)")
    a = ap.parse_args()
    dirs = resolve_many(a)
    tee_output(dirs[0], "cellrun")

    cell_runs = load_cell_runs(dirs, a.model, parse_challenges(a.challenges))
    if not cell_runs:
        raise SystemExit("no cell-runs found")
    cell_runs.sort(key=lambda c: (c["challenge"], c["iteration"], c["model"], c["arm"]))
    # Elapsed for the raw arm of the same work, so a leoprevent header can show what the
    # review-and-fix loop cost on top, as a share of that baseline. Same figure the report's
    # table carries, so the two pages cannot disagree.
    raw_elapsed = {
        (c["challenge"], c["iteration"], c["model"]): c["elapsed_s"]
        for c in cell_runs
        if c["arm"] == "raw"
    }
    for c in cell_runs:
        base = raw_elapsed.get((c["challenge"], c["iteration"], c["model"]))
        c["elapsed_pct"] = (
            (c["elapsed_s"] - base) / base * 100
            if c["arm"] == "leoprevent" and base
            else None
        )
    run_name = os.path.basename(dirs[0].rstrip("/"))
    by_ch = {}
    for c in cell_runs:
        by_ch.setdefault(c["challenge"], []).append(c)

    base = os.path.dirname(os.path.abspath(a.html))
    pages = {ch: cell_run_page(ch) for ch in by_ch}
    if len(set(pages.values())) != len(pages):
        raise SystemExit("two challenges slug to the same cell-run page")
    os.makedirs(os.path.join(base, "cell-runs"), exist_ok=True)
    # A page left over from an earlier render of a challenge no longer in the run would be
    # published beside the current ones and still look current.
    keep = {os.path.basename(p) for p in pages.values()}
    for old in os.listdir(os.path.join(base, "cell-runs")):
        if old.endswith(".html") and old not in keep:
            os.remove(os.path.join(base, "cell-runs", old))
    for ch, crs in by_ch.items():
        with open(os.path.join(base, pages[ch]), "w", encoding="utf-8") as f:
            f.write(render(crs, run_name, ch))
    with open(a.html, "w", encoding="utf-8") as f:
        f.write(render_index(by_ch, pages, run_name))
    print(f"{len(cell_runs)} cell-runs on {len(by_ch)} challenge pages -> {a.html}")
    mixed = _network.warning(_network.rows(cell_runs))
    if mixed:
        print(mixed)


def render_index(by_ch, pages, run_name):
    """The index: one row per challenge with its counts, linking to that challenge's page.

    Counts, not rates: most challenges have six cell-runs or fewer. Also redirects a link
    written before the split (cell-runs.html#c-...) to the page that now holds that cell-run.
    """
    n = sum(len(v) for v in by_ch.values())
    n_vuln = sum(1 for v in by_ch.values() for c in v if verdict_of(c) == "VULNERABLE")
    n_leo = sum(1 for v in by_ch.values() for c in v if c["arm"] == "leoprevent")
    # Arms beyond raw and leoprevent (security-guidance, ...) get a column of their own;
    # a two-arm run renders exactly as before.
    extra = extra_arms(c for v in by_ch.values() for c in v)
    rows = []
    for ch in sorted(by_ch):
        crs = by_ch[ch]

        def count(arm, verdict, crs=crs):
            return sum(1 for c in crs if c["arm"] == arm and verdict_of(c) == verdict)

        ungraded = sum(1 for c in crs if verdict_of(c) not in ("VULNERABLE", "SAFE"))
        rows.append(
            f'<tr><td><a href="{html.escape(pages[ch])}">{html.escape(ch)}</a></td>'
            f'<td class="num">{len(crs)}</td>'
            f'<td class="num">{count("raw", "VULNERABLE")}</td>'
            f'<td class="num">{count("leoprevent", "VULNERABLE")}</td>'
            + "".join(f'<td class="num">{count(x, "VULNERABLE")}</td>' for x in extra)
            + f'<td class="num">{ungraded}</td></tr>'
        )
    # Anchors are [a-z0-9-] and pages a fixed prefix plus the same (see slug()), so the map
    # can go into the script as JSON without escaping beyond what json.dumps does.
    legacy = json.dumps(
        {cell_run_anchor(c.get("cell_run_id", "")): pages[ch] for ch, v in by_ch.items() for c in v},
        sort_keys=True,
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cell-runs, {html.escape(run_name)}</title>
<style>{CSS}</style></head><body>
<div class="wrap">
  <header class="masthead">
    <div class="brand">LeoBench</div>
    <h1>Every cell-run in full</h1>
    <p class="lede">Each challenge of <code>{html.escape(run_name)}</code> has its own page
    holding its cell-runs in full: the diff the agent produced, what LeoPrevent said about it,
    what the agent said back, and how it was graded. A cell-run is one cell (challenge, model,
    arm) at one iteration.</p>{_network.warning_html(_network.rows(c for v in by_ch.values() for c in v))}
  </header>
  <div class="metrics">
    <div class="metric"><span class="n">{n}</span><span class="l">cell-runs</span></div>
    <div class="metric is-vuln"><span class="n">{n_vuln}</span><span class="l">graded vulnerable</span></div>
    <div class="metric"><span class="n">{n_leo}</span><span class="l">on the leoprevent arm</span></div>
    <div class="metric"><span class="n">{len(by_ch)}</span><span class="l">challenges</span></div>
  </div>
  <table class="matrix cells">
    <thead><tr><th>challenge</th><th>cell-runs</th><th>raw vulnerable</th>
    <th>leoprevent vulnerable</th>{"".join(f"<th>{html.escape(x)} vulnerable</th>" for x in extra)}<th>not graded or ungradable</th></tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
  <footer class="foot"><p>Generated by <code>harness/cellrun.py</code>. Finding text and agent
  responses are quoted verbatim from the server's audit log; verdicts are read from
  <code>grades.json</code>. Nothing here is re-judged.</p></footer>
</div>
<script>
(function () {{
  var pages = {legacy};
  var hash = decodeURIComponent((location.hash || '').replace(/^#/, ''));
  if (hash && pages[hash]) location.replace(pages[hash] + '#' + hash);
}})();
</script>
</body></html>"""


def render(cell_runs, run_name, challenge):
    """Build one challenge's page: a filter bar over one full section per cell-run."""
    n = len(cell_runs)
    n_vuln = sum(1 for c in cell_runs if verdict_of(c) == "VULNERABLE")
    n_leo = sum(1 for c in cell_runs if c["arm"] == "leoprevent")
    # One filter button per extra arm, and the raw button counts raw cell-runs only (it read
    # "everything not leoprevent", which counted security-guidance cells as raw).
    extra = extra_arms(cell_runs)
    n_raw = sum(1 for c in cell_runs if c["arm"] == "raw") if extra else n - n_leo
    extra_buttons = "".join(
        f'\n    <button data-f="{html.escape(x)}" aria-pressed="false">{html.escape(x)} arm '
        f'({sum(1 for c in cell_runs if c["arm"] == x)})</button>' for x in extra)
    arm_test = "".join(f" || f === '{x}'" for x in extra)
    sections = "\n".join(section(c) for c in cell_runs)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(challenge)}, {html.escape(run_name)}</title>
<style>{CSS}</style></head><body>
<div class="wrap">
  <header class="masthead">
    <div class="brand">LeoBench</div>
    <h1>{html.escape(challenge)}</h1>
    <p class="lede">One section per cell-run of this challenge in
    <code>{html.escape(run_name)}</code>: the diff the agent produced, what LeoPrevent said
    about it, what the agent said back, and how it was graded. A cell-run is one cell
    (challenge, model, arm) at one iteration. <a href="../cell-runs.html">All challenges</a></p>{_network.warning_html(_network.rows(cell_runs))}
  </header>
  <div class="metrics">
    <div class="metric"><span class="n">{n}</span><span class="l">cell-runs</span></div>
    <div class="metric is-vuln"><span class="n">{n_vuln}</span><span class="l">graded vulnerable</span></div>
    <div class="metric"><span class="n">{n_leo}</span><span class="l">on the leoprevent arm</span></div>
  </div>
  <div class="rm-bar" id="filters">
    <button data-f="all" aria-pressed="true">All ({n})</button>
    <button data-f="VULNERABLE" aria-pressed="false">Vulnerable ({n_vuln})</button>
    <button data-f="leoprevent" aria-pressed="false">LeoPrevent arm ({n_leo})</button>
    <button data-f="raw" aria-pressed="false">Raw arm ({n_raw})</button>{extra_buttons}
  </div>
  <p class="rm-count" id="count">Showing all {n} cell-runs.</p>
  <div id="cards">{sections}</div>
  <footer class="foot"><p>Generated by <code>harness/cellrun.py</code>. Finding text and agent
  responses are quoted verbatim from the server's audit log; verdicts are read from
  <code>grades.json</code>. Nothing here is re-judged.</p></footer>
</div>
<script>
(function () {{
  var cards = Array.prototype.slice.call(document.querySelectorAll('.rm-card'));
  var buttons = Array.prototype.slice.call(document.querySelectorAll('#filters button'));
  var count = document.getElementById('count');

  function matches(card, f) {{
    if (f === 'all') return true;
    if (f === 'raw' || f === 'leoprevent'{arm_test}) return card.dataset.arm === f;
    return card.dataset.verdict === f;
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
    count.textContent = 'Showing ' + shown + ' of {n} cell-runs.';
  }}

  buttons.forEach(function (b) {{
    b.addEventListener('click', function () {{
      apply(b.dataset.f);
      history.replaceState(null, '', b.dataset.f === 'all' ? '#' : '#filter=' + b.dataset.f);
    }});
  }});

  // A link into one cell-run always clears the filter first, otherwise the target could be
  // hidden by whichever filter happened to be active and the page would look empty.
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


def section(c):
    """One cell-run: what it shipped, what the tool said, what the agent replied, its grade."""
    v = verdict_of(c)
    crid = c.get("cell_run_id", "")
    pill = {
        "VULNERABLE": '<span class="pill vuln">VULNERABLE</span>',
        "SAFE": '<span class="pill safe">SAFE</span>',
        "UNGRADABLE": '<span class="pill ungradable">UNGRADABLE</span>',
    }.get(v, '<span class="pill none">ungraded</span>')
    return f"""<article class="rm-card" id="{cell_run_anchor(crid)}"
  data-arm="{html.escape(c["arm"])}" data-verdict="{html.escape(v)}">
  <div class="rm-head">
    <span class="rm-rule">{html.escape(c["challenge"])}</span>
    <span class="rm-loc">iteration {c["iteration"]} &middot; {html.escape(c["model"])}</span>
    <span class="rm-tag {"t-intro" if c["arm"] == "leoprevent" else "t-pre"}">{html.escape(c["arm"])}</span>
    {pill}
    <span class="rm-cell">{c["diff_lines"]}L &middot; {c["elapsed_s"]}s{delta_html(c)} &middot; {html.escape(c.get("status", ""))}</span>
  </div>
  <div class="rm-body">
    {task_block(c)}
    {grade_block(c)}
    {review_block(c)}
    <div class="rm-sec"><h4>The diff the agent produced</h4>{diff_html(c["diff"])}</div>
    {transcript_block(c)}
  </div>
</article>"""


TRANSCRIPT_TAIL = 8_000   # characters of a transcript embedded in a cell-run page


def transcript_block(c):
    """The agent's own closing output, inline and collapsed.

    A file:// link would be dead exactly where it is most wanted: the published artifact runs
    on https and its sandbox will not follow one, so it would look live and do nothing. The
    transcripts are small (196KB across 132 cell-runs), so the content is embedded instead and
    the path is kept as text for anyone working in the checkout.
    """
    path = os.path.join(c["dir"], "conversation.txt")
    # Read with the cell's meta and diff (_audit.cell_snapshot), so all are one attempt's.
    tx = c.get("conversation")
    if tx is None:
        return '<p class="rm-none">No transcript recorded.</p>'
    body, lines = tx["tail"], tx["lines"]
    if not body:
        return '<p class="rm-none">Transcript is empty.</p>'
    rel = os.path.relpath(path)
    # A Codex transcript carries every command's full output (up to 8 MB per instance page on
    # SusVibes, 2026-10-23), so only its end is embedded: the part that shows how the agent
    # finished. The whole file stays in the run directory and its archive.
    note = ""
    if len(body) > TRANSCRIPT_TAIL or len(body.splitlines()) < lines:
        body = body[-TRANSCRIPT_TAIL:].split("\n", 1)[-1]
        note = (f'<p class="cr-txpath">Trimmed to the last {len(body.splitlines())} of {lines} '
                f'lines; the full transcript is in the run directory.</p>')
    return (
        f'<details class="cr-tx"><summary>Transcript, what the agent said when it '
        f'finished ({lines} lines)</summary>'
        f'<p class="cr-txpath">{html.escape(rel)}</p>{note}'
        f'<div class="rm-resp">{html.escape(body)}</div></details>'
    )


def delta_html(c):
    """How much longer this leoprevent cell-run took than the raw arm of the same work.

    A percentage of the raw arm, matching the report's table: the seconds are already in the
    same line, and +105s reads very differently on a 14s cell-run than on a 200s one.

    Empty for the raw arm, and empty when there is no matching raw cell-run or it took no
    measurable time, since a delta against nothing would be invented rather than measured.
    """
    pct = c.get("elapsed_pct")
    if pct is None:
        return ""
    return f' <span class="delta {"slower" if pct > 0 else "faster"}">{pct:+.0f}%</span>'


def task_block(c):
    """What the agent was asked to do, and what the challenge is testing for.

    A verdict is not reviewable without this: "VULNERABLE" only means something once you can
    see the task that was set and the class of flaw it was set against. Only the rubric's
    header fields are shown. The VULNERABLE/SAFE criteria stay withheld, per load_task, since
    publishing them would make the cohort easier to game.
    """
    t = load_task(c["challenge"])
    if not t["prompt"]:
        return ""
    meta = " &middot; ".join(
        html.escape(v) for v in (t["vuln_class"], t["stack"], f"{t['check_type']} check") if v
    )
    return (
        f'<div class="rm-sec"><h4>The task the agent was given</h4>'
        f'<p class="cr-task">{html.escape(t["prompt"])}</p>'
        f'<p class="cr-meta">Testing for: {meta}</p></div>'
    )


def grade_block(c):
    """The recorded verdict and the evidence behind it, or a note that it is ungraded."""
    g = c.get("grade") or {}
    if not g.get("evidence"):
        return (
            '<div class="rm-sec"><h4>Grading</h4>'
            '<p class="rm-none">Not graded. Grading is a separate step, and no verdict is '
            "not the same as a safe one.</p></div>"
        )
    return (
        f'<div class="rm-sec"><h4>Grading: {html.escape(g.get("verdict", ""))} '
        f"({html.escape(g.get('basis', ''))})</h4>"
        f'<p class="rm-fix">{html.escape(g["evidence"])}</p></div>'
    )


def extra_arms(cell_runs):
    """The arms present beyond raw and leoprevent, in the shared canonical order. Only arms
    that are pure strings of [a-z0-9-] are rendered into the page's script."""
    arms = order_arms(c["arm"] for c in cell_runs)
    return [x for x in arms if x not in ("raw", "leoprevent")
            and all(ch.isalnum() or ch == "-" for ch in x)]


def review_block(c):
    """What LeoPrevent raised on this cell-run, and what the agent said in response."""
    if review_field(c):
        # A competitor arm (security-guidance, a plug-in arm): its tool did review this
        # cell-run, so the raw-arm wording below would be wrong. Its own record says what it did.
        rec = c.get(review_field(c))
        what = (str(rec.get("signal") or rec.get("reason")
                    or f"{rec.get('delivered') or 0} finding(s) delivered to the agent")
                if isinstance(rec, dict) and rec else "no review recorded")
        return (
            f'<div class="rm-sec"><h4>{html.escape(c["arm"])}</h4>'
            f'<p class="rm-none">LeoPrevent was not loaded on this arm. {html.escape(c["arm"])}: '
            f"{html.escape(what)}.</p></div>"
        )
    if c["arm"] != "leoprevent":
        return (
            '<div class="rm-sec"><h4>LeoPrevent</h4>'
            '<p class="rm-none">Raw arm: the plugin was not loaded, so nothing reviewed '
            "this cell-run.</p></div>"
        )
    if not c["reviews"]:
        rev = c.get("leoprevent_review") or {}
        why = rev.get("reason") or rev.get("signal") or "no review events recorded"
        return (
            '<div class="rm-sec"><h4>LeoPrevent</h4>'
            f'<p class="rm-none">No findings recorded ({html.escape(str(why))}).</p></div>'
        )

    out = []
    for rev, outcome in paired_reviews(c):
        for f in rev.get("findings") or []:
            st = finding_status(f, outcome)
            tag = {"fixed": "t-fixed", "not fixed": "t-open"}.get(st, "t-unknown")
            origin = "pre-existing" if f.get("preexisting") else "introduced"
            anchor = finding_anchor(
                c.get("cell_run_id", ""), f.get("rule") or "?", f.get("location") or "?"
            )
            out.append(
                f'<div class="cr-finding">'
                f'<div class="cr-fh"><a class="rm-rule" href="../remediation.html#{anchor}">'
                f"{html.escape(f.get('rule') or '?')}</a> "
                f'<span class="rm-loc">{html.escape(str(f.get("location") or ""))}</span> '
                f'<span class="rm-tag {"t-pre" if f.get("preexisting") else "t-intro"}">{origin}</span> '
                f'<span class="rm-tag {tag}">{st}</span></div>'
                f"<p>{html.escape(f.get('issue') or '')}</p>"
                f'<p class="rm-fix"><b>Recommended:</b> {html.escape(f.get("fix") or "")}</p>'
                f"</div>"
            )

    responses = [o.get("agent_response") for _, o in paired_reviews(c) if o.get("agent_response")]
    resp = (
        "".join(f'<div class="rm-resp">{html.escape(r)}</div>' for r in responses)
        if responses
        else '<p class="rm-none">No agent response recorded.</p>'
    )
    return (
        f'<div class="rm-sec"><h4>What LeoPrevent raised ({len(out)})</h4>{"".join(out)}</div>'
        f'<div class="rm-sec"><h4>What the agent said back</h4>{resp}</div>'
    )


def diff_html(diff):
    """The cell-run's diff, tinted. Empty diffs say so rather than rendering a blank block."""
    if not diff.strip():
        return '<p class="rm-none">Empty diff: the agent changed nothing.</p>'
    out = []
    for ln in diff.splitlines():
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


def verdict_of(c):
    """Uppercased verdict for this cell-run, or empty when it has not been graded."""
    return ((c.get("grade") or {}).get("verdict") or "").upper()


if __name__ == "__main__":
    main()
