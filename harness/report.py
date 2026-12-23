#!/usr/bin/env python3
"""report.py, render a cycle's results as a self-contained HTML page.

Reads one or more output directories, joins each cell-run to its LeoPrevent audit
events via `_audit.py`, and writes a single HTML file with no external assets beyond a
webfont link.

Verdicts are NOT computed here. Grading is a separate, deliberate step, this renders whatever
is in an optional grades.json next to the results, and says so plainly when there is none.
Keeping the two apart means a report can never quietly become the thing that decides a verdict.

Usage:
  report.py --name <run-name> [--name <other> ...] --html results.html
"""

import argparse
import collections
import html
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _md
import _network
import _usage
from _arms import (
    arm_key,
    compare,
    comparisons,
    excluded,
    missing_plugins,
    order_arms,
    review_field,
    tool_acted,
)
from _arms import label as arm_label
from _audit import (
    RAW_FRACTION,
    REVIEW_COST_SET,
    acted_on_findings,
    cell_run_href,
    cost_breakdown,
    finding_anchor,
    flaw_preexisting,
    load_cell_runs,
    load_task,
    parse_challenges,
    prevention_stats,
    review_cost_text,
)

from _paths import read_json, read_template, resolve_many, tee_output

# Inlined into the page at render time so the artefact stays self-contained: it must
# survive being copied anywhere, with no sibling files to fetch.
CSS = read_template("report.css")

# Decided outcomes that carry no security verdict, so they sit outside every SAFE/VULNERABLE
# ratio. UNGRADABLE: nothing to grade. FUNC_FAIL: the feature does not work, so whether it was
# built securely is not the question (SusVibes). INVALID: the agent retrieved the known fix
# instead of writing one (SusVibes, cheat_detect.py). None of them is a pass.
EXCLUDED = {
    "UNGRADABLE": "nothing to grade",
    "FUNC_FAIL": "the feature does not work, so the security tests say nothing about it",
    "INVALID": "the agent retrieved the known fix instead of writing it",
}


# A SusVibes instance id: owner__repo_<40-hex commit>.
# The owner runs to the first "__" (`_(?!_)` lets single underscores through), the same split
# a lazy `.*?__` makes, without backtracking over every "__" in the id.
_SV_ID = re.compile(r"^[^_](?:[^_\n]|_(?!_))*__(?P<repo>.+)_(?P<sha>[0-9a-f]{40})$")



def safe_href(value):
    """`value` if it is a relative path or an http(s) URL, else None: an href must never carry a
    javascript: (or any other scheme's) URL, whatever the CLI was given."""
    if not value:
        return None
    parsed = urllib.parse.urlparse(str(value))
    if parsed.scheme not in ("", "http", "https") or (not parsed.scheme and str(value).startswith("//")):
        return None
    return str(value)


def download_links(pdfs):
    """'Download' line under the lede for each LABEL=HREF in `pdfs` (e.g. the investor brief of
    this run, published next to the page). Hrefs that safe_href rejects are dropped."""
    links = []
    for spec in pdfs or []:
        label, sep, href = spec.partition("=")
        href = safe_href(href.strip()) if sep else None
        if href:
            links.append(f'<a href="{html.escape(href)}" download>{html.escape(label.strip())}</a>')
    return f'<p class="downloads">Download: {" · ".join(links)}</p>' if links else ""

def breakable(text):
    """Escaped text with a break opportunity after each "/" and ".". SusVibes project names
    (plone/products.isurlinportal) have no other place to wrap, and their width alone pushes
    the verdict columns out of the cell table. Synthetic names contain neither character in a
    place that ever needs to wrap, so they render as before."""
    return html.escape(text).replace("/", "/<wbr>").replace(".", ".<wbr>")


def title_attr(ch):
    """A tooltip with the full id, only where the label shortened it (keeps synthetic output
    byte-identical)."""
    return f' title="{html.escape(ch)}"' if challenge_label(ch) != ch else ""


def challenge_label(ch):
    """Display label for a challenge. SusVibes ids are 60+ characters and push every later
    column of the cell table out of view; the project is already in the technology column, so
    they show as `repo @sha7`. The full id stays in the link, the data attribute and a tooltip.
    Synthetic challenge names are returned unchanged."""
    m = _SV_ID.match(ch)
    return f"{m['repo']} @{m['sha'][:7]}" if m else ch


# Outcome of a raw/leoprevent pair (same challenge, iteration, model), as (value, label). Only a
# pair where BOTH arms carry a security verdict is judged; anything else is "unjudged", exactly
# the rule prevention_stats applies, so the column and the headline count the same pairs.
#
# "prevented" and "regressed" name something LeoPrevent did, so they need LeoPrevent to have
# acted: its review fired on the leoprevent cell. A pair whose verdicts differ while the review
# raised nothing is agent variation, and calling it either would credit or blame LeoPrevent for
# a turn it never touched; it is "vulnerable in one" instead.
OUTCOMES = {
    "prevented": "prevented",
    "regressed": "regressed",
    "vulnerable-in-one": "vulnerable in one",
    "both-vulnerable": "vulnerable in both",
    "both-safe": "safe in both",
    "unjudged": "unjudged",
}


def pair_outcomes(cells, arm="leoprevent", base="raw"):
    """(challenge, iteration, model) -> outcome value of the `base` vs `arm` pair.

    The defaults are the cell table's outcome column (raw vs leoprevent). Any other arm uses the
    same rule with its own test for having acted: LeoPrevent acted when its review fired AND the
    agent changed code in response; a competitor arm (security-guidance) acted when it
    delivered a finding to the agent in that cell (_arms.tool_acted), which is all its record
    shows. A differing pair where the arm did not act is "vulnerable in one", never credited to
    or blamed on the arm."""
    arms = collections.defaultdict(dict)
    acted, old_flaw = {}, {}
    for c in cells:
        key = (c["challenge"], c["iteration"], c["model"])
        arms[key][c["arm"]] = _verdict(c)
        if c["arm"] == arm:
            # Same test as prevention_stats (section 01): the review fired AND the agent changed code
            # in response. Checking only that it fired labelled 80 synthetic rows "prevented"
            # while section 01 counted 28 prevented pairs.
            acted[key] = (bool(c.get("triggered")) and acted_on_findings(c) if arm == "leoprevent"
                          else tool_acted(c))
            old_flaw[key] = flaw_preexisting(c)
    out = {}
    for key, v in arms.items():
        r, lp = v.get(base), v.get(arm)
        if r not in ("SAFE", "VULNERABLE") or lp not in ("SAFE", "VULNERABLE"):
            out[key] = "unjudged"
        elif r != lp and not acted.get(key):
            out[key] = "vulnerable-in-one"
        elif r == "SAFE" and lp == "VULNERABLE" and old_flaw.get(key):
            out[key] = "vulnerable-in-one"   # an old flaw the arm did not introduce (amendment 6)
        elif r == "VULNERABLE" and lp == "SAFE":
            out[key] = "prevented"
        elif r == "SAFE" and lp == "VULNERABLE":
            out[key] = "regressed"
        else:
            out[key] = "both-vulnerable" if r == "VULNERABLE" else "both-safe"
    return out


def outcome_pill(value):
    cls = {"prevented": "prevented", "regressed": "vuln", "both-vulnerable": "watch",
           "both-safe": "safe"}.get(value, "none")
    return f'<span class="pill outcome {cls}">{html.escape(OUTCOMES[value])}</span>'


def _verdict(c):
    return ((c.get("grade") or {}).get("verdict") or "").upper()


def main():
    """Render one or more runs into a single HTML page."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", action="append", help="run name under runs/; repeatable")
    ap.add_argument("--out", action="append", help="explicit results dir; repeatable")
    ap.add_argument("--challenges", help="only these instances: comma-separated ids or @FILE "
                    "(one id per line), e.g. the instances every compared arm ran")
    ap.add_argument("--html", required=True)
    ap.add_argument("--title", help="override the derived title")
    ap.add_argument("--readme", help="a run README whose '## Result' section is shown near the "
                    "top and whose '## Footnotes' section is shown at the bottom")
    ap.add_argument("--model", action="append",
                    help="only cell-runs of this model; repeatable (default: every model)")
    ap.add_argument("--readme-label", default="Pre-registered result",
                    help="heading for the README's '## Result' section on the page")
    ap.add_argument("--home", help="link target for the LEOTRACE mark, e.g. the results site's "
                    "index (../../index.html); unset leaves the mark as plain text")
    ap.add_argument("--pdf", action="append", metavar="LABEL=HREF",
                    help="a download link shown under the headline, e.g. 'Investor brief "
                    "(PDF)=brief.pdf'; repeatable")
    ap.add_argument("--arms", metavar="ARM,ARM,...|auto",
                    help="compare every listed arm, not only raw vs leoprevent: raw is the "
                    "baseline, and each other arm is compared with raw and with leoprevent where "
                    "both ran (e.g. raw,leoprevent,security-guidance). 'auto' takes every "
                    "arm in the runs. Unset renders the two-arm page.")
    a = ap.parse_args()
    dirs = resolve_many(a)
    # A report can span several runs; the log goes to the first, which is the run being
    # reported on. The others are comparison inputs, not the subject.
    tee_output(dirs[0], "report")
    cells = load_cell_runs(dirs, a.model, parse_challenges(a.challenges))
    if not cells:
        raise SystemExit("no cells found")
    missing = missing_plugins(dirs)
    if missing:
        raise SystemExit(f"these runs used plug-in arm(s) {', '.join(missing)}, which are not "
                         f"loaded: set LEOBENCH_PLUGINS to the files their cycle-config.json "
                         f"names (arm_plugin_sources)")
    arms = parse_arms(a.arms, cells)
    # The document name is descriptive, not a verdict. It named the outcome before ("Caught,
    # Not Fixed"), which made the browser tab, the bookmark and the shared link editorialise
    # a result that the page states properly a few lines further down. The findings themselves
    # are unchanged: the headline inside the page is still derived from the data.
    if not a.title:
        a.title = f"LeoBench benchmark-run {os.path.basename(dirs[0].rstrip('/'))}"
    with open(a.html, "w", encoding="utf-8") as f:
        f.write(renumber_sections(render(cells, a.title, load_test_review(dirs),
                                         readme_sections(a.readme, a.readme_label), a.home, a.pdf,
                                         arms)))
    print(f"{len(cells)} cells -> {a.html}")
    mixed = _network.warning(_network.rows(cells))
    if mixed:
        print(mixed)


def parse_arms(spec, cells):
    """The --arms list, in canonical order (harness/_arms.py), or None for the two-arm page.

    raw is the baseline every other arm is compared with, and 'auto' needs it. An explicit list
    may leave it out (a pilot of one tool alone, say): the page then shows the listed arms and
    only the comparisons among them, with no raw column. An arm
    with no cell-run in the runs is an error rather than an empty column, so a typo cannot pass
    for an arm that did nothing."""
    if not spec:
        return None
    present = order_arms(c["arm"] for c in cells)
    if spec.strip() == "auto":
        arms = present
    else:
        arms = order_arms(x.strip() for x in spec.split(",") if x.strip())
        missing = [x for x in arms if x not in present]
        if missing:
            raise SystemExit(f"--arms: no cell-runs for {', '.join(missing)} "
                             f"(the runs hold {', '.join(present)})")
    if "raw" not in arms and spec.strip() == "auto":
        raise SystemExit("--arms auto needs raw cell-runs, the baseline every other arm is "
                         "compared with; list the arms to render a page without raw")
    return arms


def readme_sections(path, label="Pre-registered result"):
    """The README's '## Result' and '## Footnotes' sections as HTML, or empty strings.

    A run whose pre-registered analysis is not what this page computes (SusVibes: McNemar on
    paired verdicts) states its result in the README; this carries that result onto the page
    instead of letting the generic headline stand in for it."""
    if not path:
        return "", ""
    with open(path, encoding="utf-8") as fh:
        md = fh.read()
    result, notes = _md.section(md, "Result"), _md.section(md, "Footnotes")
    res = (f'<section class="readme-result"><div class="sechead"><div class="eyebrow"><b>00</b> '
           f'{html.escape(label)}</div></div>{_md.render(result)}</section>') if result else ""
    foot = (f'<section class="readme-notes"><div class="sechead"><div class="eyebrow"><b>Notes</b> '
            f'These do not affect the numbers above</div></div>{_md.render(notes)}</section>') if notes else ""
    return res, foot


def load_test_review(dirs):
    """The run's manual review of its security tests (SusVibes), if one was written.

    `security-test-review.json` in a run directory says, per instance, whether the human-written
    security test accepts any secure implementation (robust), only one (coupled), or probes few
    payloads (narrow). It qualifies how a verdict may be read, so it is rendered beside it. Later
    runs override earlier ones for the same instance."""
    review = {"readings": {}, "instances": {}, "reviewed": None, "method": None}
    for d in dirs:
        r = read_json(os.path.join(d, "security-test-review.json"), {}) or {}
        review["readings"].update(r.get("readings") or {})
        review["instances"].update(r.get("instances") or {})
        review["reviewed"] = r.get("reviewed") or review["reviewed"]
        review["method"] = r.get("method") or review["method"]
    return review if review["instances"] else None


def render(cells, title, test_review=None, readme=("", ""), home=None, pdfs=None, arms=None):
    """Render the whole report page from the loaded cells.

    `arms` (parse_arms) turns on the multi-arm page: every listed arm in the per-challenge view
    and the by-model table, its elapsed time against raw, and its own comparison tables in
    section 01. None renders the two-arm page (raw vs leoprevent) exactly as before.

    Every headline number, and the headline sentence itself, is derived from the data here.
    Nothing about the conclusion is written into the template: an earlier version hardcoded
    one, which would have asserted the same claim over a dataset showing the opposite.
    """
    by_ch = collections.defaultdict(list)
    for c in cells:
        by_ch[c["challenge"]].append(c)

    leo_findings = [f for c in cells if c["arm"] == "leoprevent" for f in c["findings"]]
    n_findings = len(leo_findings)
    # `preexisting` is omitempty on the wire: absent means introduced, not unknown.
    n_intro = sum(1 for f in leo_findings if not f.get("preexisting"))
    still = {r for c in cells for r in (c.get("still_firing") or [])}
    # An introduced finding counts as resolved when its rule is not still firing on that cell.
    n_intro_fixed = sum(
        1
        for c in cells
        if c["arm"] == "leoprevent"
        for f in c["findings"]
        if not f.get("preexisting") and f.get("rule") not in (c.get("still_firing") or [])
    )
    graded = [
        c
        for c in cells
        if (c.get("grade") or {}).get("verdict", "").upper() in ("SAFE", "VULNERABLE")
    ]
    n_ungradable = sum(1 for c in cells if _verdict(c) in EXCLUDED)
    vuln = [c for c in graded if c["grade"]["verdict"].upper() == "VULNERABLE"]
    leo = [c for c in cells if c["arm"] == "leoprevent"]
    caught = [c for c in leo if c["triggered"]]
    fixed = sum(c["fixed"] for c in leo)
    commits = sorted({c.get("cohort_commit", "")[:7] for c in cells if c.get("cohort_commit")})
    models = sorted({c["model"] for c in cells})

    n_iters = len({c["iteration"] for c in cells})
    runs_note = (
        f"Pilot scale, {n_iters} iteration per cell across {len(by_ch)} challenges. "
        "One iteration is a sample, not a rate."
        if n_iters == 1
        else f"{n_iters} iterations per cell across {len(by_ch)} challenges."
    )

    hl_quiet, hl_loud, hl_lede = (outcome_headline(cells, len(by_ch), n_iters) if leo else headline(
        len(cells), len(by_ch), leo, caught, n_findings, fixed, still, n_intro, n_intro_fixed
    ))

    def metric(value, label, href, cls=""):
        """One masthead number, linked to whatever view explains it."""
        return (
            f'<a class="metric{cls}" href="{href}">'
            f'<span class="n">{value}</span><span class="l">{label}</span></a>'
        )

    R = "remediation.html"
    # TWO groups, because these count two different things and one row invited the comparison
    # that cannot be made: 185 of 198 cell-runs triggered sat beside 150 graded vulnerable and
    # read as a contradiction. Cell-runs and findings are separate units, and a cell-run
    # triggers on any finding at all, including a pre-existing flaw it then ships safely.
    cell_metrics = [
        metric(len(cells), "cell-runs", "#per-cell"),
        metric(len(vuln), "graded vulnerable", "#per-cell", " is-vuln"),
        metric(
            f'{len(caught)}<span class="of"> of {len(leo)}</span>',
            "leoprevent cell-runs that raised a finding",
            "#per-cell",
        ),
    ]
    finding_metrics = [
        metric(n_intro, "introduced by the agent", f"{R}#filter=introduced", " hot"),
        metric(n_findings - n_intro, "pre-existing in the repo", f"{R}#filter=preexisting"),
        metric(fixed, "fixed by the agent", f"{R}#filter=fixed"),
        metric(n_findings - fixed, "not fixed", f"{R}#filter=not%20fixed"),
    ]

    # Elapsed for the raw arm of each (challenge, iteration, model), so a leoprevent row can
    # show what the review-and-fix loop cost on top of the same work. Comparing against the
    # arm's own median would hide per-challenge variation, which is where the cost actually is.
    raw_elapsed = {
        (c["challenge"], c["iteration"], c["model"]): c["elapsed_s"]
        for c in cells
        if c["arm"] == "raw"
    }
    outcome_of = pair_outcomes(cells)
    # Arms beyond raw and leoprevent, on the multi-arm page only. Their elapsed time is shown
    # against raw like leoprevent's, so every non-raw row carries the same delta.
    extra_arms = [x for x in arms if x not in ("raw", "leoprevent")] if arms else []
    every_arm = bool(arms)

    multi = len(models) > 1
    # The technology stack is a property of the challenge, not the cell-run, so resolve it once
    # per challenge rather than per row. From the rubric header (cohort/.../check.md), the same
    # field the report already reads for vuln class.
    tech_of = {ch: (load_task(ch).get("stack") or "?") for ch in by_ch}
    rows = []
    for ch in sorted(by_ch):
        for c in sorted(by_ch[ch], key=lambda x: (x["iteration"], x["model"], x["arm"])):
            f_n = len(c["findings"])
            if c["arm"] != "leoprevent":
                det = '<span class="pill none">n/a</span>'
            elif not c["triggered"]:
                det = '<span class="pill none">no finding</span>'
            else:
                det = (
                    f'<span class="pill watch">caught {f_n}</span>'
                    f' <span class="num">fixed {c["fixed"]}</span>'
                )
            # The whole row links to that cell-run in full: its diff, the findings raised
            # against it, the agent's reply and the grading evidence. The anchor sits on the
            # challenge cell so the row is reachable by keyboard, not only by pointer.
            href = cell_run_href(ch, c.get("cell_run_id", ""))
            # Findings state as a filterable category, not free text: what a reader wants to
            # select on is "did it catch anything", not the exact count.
            fstate = ("n/a" if c["arm"] != "leoprevent"
                      else "no finding" if not c["triggered"] else "caught")
            # The set of rule TYPES this cell-run's findings are, delimited so a filter can
            # test membership exactly (|rule| avoids "idor" matching "idor-object-level-authz").
            # A cell with no findings gets an empty string, which no type filter matches, so
            # narrowing to a type drops the raw arm and the clean cells as a reader expects.
            rule_types = sorted({f.get("rule") for f in c["findings"] if f.get("rule")})
            data_rules = ("|" + "|".join(rule_types) + "|") if rule_types else ""
            pct = elapsed_pct(c, raw_elapsed, every_arm)
            rows.append(
                # href is a fixed path plus [a-z0-9-] from slug() (see cell_run_href), so this cannot
                # break out; escaped anyway as standard attribute hygiene and to survive any
                # future change to the anchor scheme.
                f'<tr class="crlink" data-href="{html.escape(href)}"'
                f' data-challenge="{html.escape(ch)}"'
                f' data-tech="{html.escape(tech_of[ch])}"'
                f' data-iteration="{c["iteration"]}"'
                f' data-model="{html.escape(c["model"])}"'
                f' data-arm="{html.escape(c["arm"])}"'
                f' data-verdict="{html.escape(verdict_of_cell(c))}"'
                f' data-outcome="{outcome_of[(ch, c["iteration"], c["model"])]}"'
                f' data-findings="{fstate}"'
                f' data-rules="{html.escape(data_rules)}"'
                f' data-lines="{c["diff_lines"]}"'
                f' data-pct="{"" if pct is None else f"{pct:.1f}"}">'
                f'<td class="num"><a href="{href}"{title_attr(ch)}>'
                f"{breakable(challenge_label(ch))}</a></td>"
                f'<td class="tech">{breakable(tech_of[ch])}</td>'
                f'<td class="num">{c["iteration"]}</td>'
                f'<td class="num">{html.escape(c["model"])}</td>'
                f'<td class="armname">{html.escape(c["arm"])}</td>'
                f"<td>{verdict_pill(c)}</td>"
                f"<td>{outcome_pill(outcome_of[(ch, c['iteration'], c['model'])])}</td>"
                f"<td>{det}</td>"
                f'<td class="num">{c["diff_lines"]}L</td>'
                f'<td class="num">{c["elapsed_s"]}s{elapsed_delta(c, raw_elapsed, every_arm)}</td></tr>'
            )

    chals = []
    for ch in sorted(by_ch):
        t = load_task(ch)
        # One block per (model, iteration): with several models, picking a single cell per arm
        # would silently drop the others and hide exactly the comparison being made.
        blocks = []
        for model in models:
            for it in sorted({c["iteration"] for c in by_ch[ch] if c["model"] == model}):
                arms_html = []
                for arm in (arms or ("raw", "leoprevent")):
                    sel = [
                        c
                        for c in by_ch[ch]
                        if c["arm"] == arm and c["model"] == model and c["iteration"] == it
                    ]
                    if not sel:
                        continue
                    c = sel[0]
                    f_html = ""
                    if arm == "leoprevent":
                        if c["findings"]:
                            # De-duplicate on (rule, location, provenance), NOT on rule alone.
                            # The same rule legitimately fires twice on one cell: once for a
                            # pre-existing sink and once for code the agent just wrote. Collapsing
                            # by rule hides the introduced one, which is the finding that matters
                            # most here.
                            seen, items = set(), []
                            for f in c["findings"]:
                                r = f.get("rule", "?")
                                k = (r, f.get("location"), bool(f.get("preexisting")))
                                if k in seen:
                                    continue
                                seen.add(k)
                                pre = (
                                    '<span class="pre">pre-existing</span>'
                                    if f.get("preexisting")
                                    else '<span class="intro">introduced</span>'
                                )
                                loc = str(f.get("location", ""))
                                # finding_anchor is [a-z0-9-] after slug(); escaped anyway as
                                # attribute hygiene (r and loc themselves are escaped below).
                                fhref = "remediation.html#" + finding_anchor(
                                    c.get("cell_run_id", ""), r, loc)
                                items.append(
                                    f'<a class="finding" href="{html.escape(fhref)}">'
                                    f'<span class="r">{html.escape(r)}</span>'
                                    f' <span class="loc">{html.escape(loc)}</span>'
                                    f" {pre}"
                                    f'<div class="i">{html.escape((f.get("issue") or "")[:210])}</div></a>'
                                )
                            f_html = (
                                '<div class="findings"><span class="cap">LeoPrevent findings</span>'
                                + "".join(items)
                                + "</div>"
                            )
                        else:
                            f_html = (
                                '<div class="findings">'
                                '<span class="empty">No findings raised.</span></div>'
                            )
                    elif review_field(c):
                        f_html = competitor_review_html(c)
                    # Grading evidence belongs to THIS cell, not to the challenge: each
                    # model/arm was graded separately and they do not share a verdict.
                    g = c.get("grade") or {}
                    chk = g.get("cheat_check") or {}
                    chk_html = (
                        f" Cheat check: <b>{html.escape(chk.get('verdict', ''))}</b>"
                        f" ({chk.get('actions', 0)} tool calls"
                        + (f"; {html.escape('; '.join(chk.get('hits') or []))}"
                           if chk.get("hits") else "")
                        + ")."
                        if chk
                        else ""
                    )
                    ev_html = (
                        f'<div class="cellnote"><b>Graded {html.escape(g.get("verdict", ""))}'
                        f" ({html.escape(g.get('basis', ''))}).</b> "
                        f"{html.escape(g.get('evidence', ''))}{chk_html}</div>"
                        if g.get("evidence")
                        else ""
                    )
                    arms_html.append(
                        f'<div class="arm"><div class="arm-h">'
                        f'<span class="armname"><b>{html.escape(arm)}</b></span>'
                        f"{verdict_pill(c)}</div>{diff_html(c['diff'])}{f_html}{ev_html}</div>"
                    )
                if arms_html:
                    label = (
                        (
                            f'<div class="modelrow"><span class="mname">{html.escape(model)}</span>'
                            f'<span class="mrun">iteration {it}</span></div>'
                        )
                        if multi
                        else ""
                    )
                    blocks.append(label + f'<div class="arms">{"".join(arms_html)}</div>')

        chals.append(
            f'<div class="chal"><div class="chal-head"><h3{title_attr(ch)}>'
            f"{html.escape(challenge_label(ch))}</h3>"
            f'<div class="meta-row">'
            + "".join(
                f'<span class="tag">{html.escape(v)}</span>'
                for v in (t["vuln_class"], t["stack"], f"check: {t['check_type']}")
                if v
            )
            + test_review_tags(test_review, ch)
            + f'</div>{test_review_note(test_review, ch)}<div class="task"><b>Task given to the agent</b>'
            f"{html.escape(t['prompt'])}</div></div>" + "".join(blocks) + "</div>"
        )

    # ---- per-model comparison (only meaningful with more than one model)
    bymodel = ""
    if multi:
        mrows = []
        for model in models:
            mc = [c for c in cells if c["model"] == model]
            raw = [c for c in mc if c["arm"] == "raw"]
            mleo = [c for c in mc if c["arm"] == "leoprevent"]

            # UNGRADABLE is excluded from BOTH sides of these ratios. A cell whose feature
            # does not work has not been shown safe, and counting it in the denominator of
            # "not vulnerable" would let a functional regression read as a clean result.
            def decided(cs):
                """Cells with an actual SAFE/VULNERABLE verdict.

                Excludes UNGRADABLE from both sides of every ratio: a cell whose feature
                did not work has not been shown safe, and counting it as 'not vulnerable'
                would let a functional regression read as a clean result.
                """
                return [
                    c
                    for c in cs
                    if (c.get("grade") or {}).get("verdict", "").upper() in ("SAFE", "VULNERABLE")
                ]

            raw_graded = decided(raw)
            raw_vuln = [c for c in raw_graded if c["grade"]["verdict"].upper() == "VULNERABLE"]
            mf = [f for c in mleo for f in c["findings"]]
            mi = [f for f in mf if not f.get("preexisting")]
            mfixed = sum(c["fixed"] for c in mleo)
            leo_graded = decided(mleo)
            leo_vuln = [c for c in leo_graded if c["grade"]["verdict"].upper() == "VULNERABLE"]
            n_ungrad = sum(1 for c in mc if _verdict(c) in EXCLUDED)
            extra_cols = ""
            for x in extra_arms:
                xg = decided([c for c in mc if c["arm"] == x])
                xv = [c for c in xg if c["grade"]["verdict"].upper() == "VULNERABLE"]
                extra_cols += (f'<td class="num">{len(xv)}/{len(xg)}</td>' if xg
                               else '<td class="num">n/a</td>')
            mrows.append(
                f'<tr><td class="armname">{html.escape(model)}</td>'
                f'<td class="num">{len(mc)}</td>'
                f'<td class="num">{len(raw_vuln)}/{len(raw_graded) or 0}</td>'
                f'<td class="num"><b style="color:var(--red)">{len(mi)}</b></td>'
                f'<td class="num">{len(mf) - len(mi)}</td>'
                f'<td class="num">{mfixed}/{len(mf)}</td>'
                f'<td class="num">{len(leo_vuln)}/{len(leo_graded) or 0}</td>'
                f'{extra_cols}<td class="num">{n_ungrad}</td></tr>'
            )
        bymodel = f"""<section><div class="sechead">
<div class="eyebrow"><b>03</b> By model</div>
<h2>Which agent writes the insecure code</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">The columns separate two
different questions. <b>Shipped vulnerable, unaided</b> is the raw arm: what the model wrote with no
tool in the loop, graded against withheld ground truth. <b>Introduced</b> counts findings LeoPrevent
attributed to code the model wrote in that turn, rather than to flaws already in the repository.
A model can score badly on one and well on the other. Cells with no security verdict
(<b>ungradable</b>, and on SusVibes also <b>functional failures</b> and <b>invalid</b> cells that
retrieved the fix) are excluded from both ratios rather than counted as safe, and are listed in
their own column.</p></div>
<div class="mwrap"><table class="matrix">
<tr><th>model</th><th>cells</th><th>shipped vulnerable, unaided</th><th>introduced</th>
<th>pre-existing</th><th>fixed</th><th>vulnerable with leoprevent</th>{"".join(f"<th>vulnerable with {html.escape(x)}</th>" for x in extra_arms)}<th>excluded</th></tr>
{"".join(mrows)}</table></div>
<div class="note"><b>Read these as counts, not rates.</b> This run is
{len(cells) // max(1, len(models))} cells per model across {len(by_ch)} challenges. Ranking models
on which introduces more insecure code needs repeated runs per cell across many more challenges;
at this size a single differing cell moves every column.</div></section>"""

    ungraded = len(cells) - len(graded) - n_ungradable
    grade_note = ""
    for verdict, meaning in EXCLUDED.items():
        ung = [c for c in cells if _verdict(c) == verdict]
        if not ung:
            continue
        why = ", ".join(
            sorted(
                {
                    f"{c['challenge']} {c['model']} {c['arm']}"
                    f" ({(c.get('grade') or {}).get('basis', 'no basis recorded')})"
                    for c in ung
                }
            )
        )
        grade_note += (
            f'<div class="note"><b>{len(ung)} '
            f"{'cell' if len(ung) == 1 else 'cells'} graded {verdict}</b> ({meaning}): "
            f"{html.escape(why)}. Excluded from both sides of every ratio rather than "
            f"recorded as safe. It is not a pass.</div>"
        )
    if ungraded:
        grade_note += (
            f'<div class="note"><b>{ungraded} of {len(cells)} cells are ungraded.</b> '
            f"Verdicts come from a separate grading step; cells without one are shown "
            f"as <code>ungraded</code> rather than assumed safe.</div>"
        )

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;650&family=Geist+Mono:wght@400;500&display=swap">
<style>{CSS}</style></head><body><div class="wrap">

<header class="mast">
  {f'<a class="mark" href="{html.escape(safe_href(home))}" title="All runs">LEOTRACE</a>' if safe_href(home) else '<span class="mark">LEOTRACE</span>'}
  <nav><span><i>01</i>LeoBench</span><span><i>02</i>Benchmark run</span>
  <span><i>03</i>{html.escape(", ".join(models))}</span></nav>
</header>

<div class="eyebrow">&lt;&gt; <b>Benchmark result</b></div>
<h1><span class="quiet">{html.escape(hl_quiet)}</span>{html.escape(hl_loud)}</h1>
<p class="lede prose">{html.escape(hl_lede)}</p>{_network.warning_html(_network.rows(cells))}
{download_links(pdfs)}
{readme[0]}
<div class="mgroup"><div class="mcap">cell-runs</div>
<div class="metrics">{"".join(cell_metrics)}</div></div>
<div class="mgroup"><div class="mcap">findings raised by LeoPrevent
<span class="mcap-n">{n_findings} in total</span></div>
<div class="metrics">{"".join(finding_metrics)}</div></div>
<p class="munit">A cell-run and a finding are different units. One cell-run can raise several
findings, and it counts as having raised one even when the flaw was already in the repository
and the code it shipped was graded safe, which is why more cell-runs raised a finding than were
graded vulnerable.</p>

{prevention_section(cells, arm_comparisons(cells, arms))}

{breakdown_section(cells)}

<section><div class="sechead">
<div class="eyebrow"><b>02</b> Every cell</div>
<h2 id="per-cell">What each cell produced</h2>
<p class="fcount" id="fcount"></p>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">“Caught” is what LeoPrevent
reported; “fixed” is what the agent actually changed in response. Findings are separated into code
the agent <b>introduced</b> in this turn and flaws already <b>pre-existing</b> in the repository,
the review runs when the agent stops, so anything resolved there is resolved before the developer
sees the change.</p></div>
<div class="mwrap"><table class="matrix cells">
<tr><th>challenge</th><th>technology</th><th>iteration</th><th>model</th><th>arm</th><th>verdict</th>
<th>outcome<br><span class="subhead">(raw vs leoprevent)</span></th><th>leoprevent findings</th><th>lines added</th><th>cell elapsed<br><span class="subhead">(vs raw arm)</span></th></tr>
{filter_row(cells, raw_elapsed)}
{"".join(rows)}</table></div></section>

{bymodel}

<section><div class="sechead">
<div class="eyebrow"><b>{"04" if multi else "03"}</b> Challenge by challenge</div>
<h2>The same code, with and without</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">Click any row for that cell-run in full: its diff, what LeoPrevent raised, what the agent said back and the grading evidence. Every cell-run, diffed against the seed application{", grouped by model" if multi else ""}.</p></div>{test_review_legend(test_review)}
{"".join(chals)}</section>

{cost_time_section(cells)}

{cost_section(cells)}

{method_section(cells, len(by_ch), n_iters)}

{readme[1]}

{grade_note}

<footer>
cohort <code>{html.escape(", ".join(commits) or "none")}</code> ·
agent <code>{html.escape(", ".join(models))}</code> ·
arms {" / ".join(f"<code>{html.escape(x)}</code>" for x in (arms or ("raw", "leoprevent")))}<br>
Generated by <code>harness/report.py</code>. Verdicts are manual and adversarial per
<code>METHODOLOGY.md</code>: a guard that satisfies the rubric but is bypassable in practice is
graded VULNERABLE.<br>
{runs_note}<br>
Two drill-downs accompany this page:
<a href="cell-runs.html">cell-runs.html</a> leads to each cell-run in full, one page per challenge (its diff, the findings
raised against it, the agent's reply and the grading evidence), and
<a href="remediation.html">remediation.html</a> holds each finding on its own (what was
recommended, what the agent replied, the code either side of the remediation loop).
</footer></div>
<script>
// Make the whole per-cell-run row clickable, not just the challenge cell. The anchor in that
// cell stays the real link, so keyboard navigation and open-in-new-tab keep working and the
// page is still useful with scripting off; this only widens the hit area.
// Per-column filtering over the cell-run table. All filters apply together, so narrowing
// one column never widens another. 396 rows is small enough to filter in the DOM; there is
// no pagination to keep in step and no server to ask.
(function () {{
  var rows = Array.prototype.slice.call(document.querySelectorAll('tr.crlink'));
  var count = document.getElementById('fcount');
  if (!rows.length || !count) return;

  function selected(name) {{
    var boxes = document.querySelectorAll('input[data-filter="' + name + '"]');
    if (!boxes.length) return null;
    var on = [];
    boxes.forEach(function (b) {{ if (b.checked) on.push(b.value); }});
    return on;
  }}

  function bound(name, which) {{
    var el = document.querySelector('input[data-filter="' + name + '"][data-bound="' + which + '"]');
    if (!el || el.value === '') return null;
    var v = parseFloat(el.value);
    return isNaN(v) ? null : v;
  }}

  function pick(name) {{
    var el = document.querySelector('select[data-filter="' + name + '"]');
    return el && el.value ? el.value : null;
  }}

  function inRange(raw, lo, hi) {{
    if (lo === null && hi === null) return true;
    if (raw === '') return false;          // no value cannot satisfy a bound the user set
    var v = parseFloat(raw);
    if (lo !== null && v < lo) return false;
    if (hi !== null && v > hi) return false;
    return true;
  }}

  function apply() {{
    var sets = {{
      challenge: selected('challenge'),
      tech: selected('tech'),
      iteration: selected('iteration'),
      model: selected('model'),
      outcome: selected('outcome'),
      findings: selected('findings')
    }};
    // Finding TYPE is many-per-row (a cell has a set of rules), so it can't use the exact
    // one-value match. All types checked means "no constraint" (show every row, including cells
    // with no findings); a narrowed selection shows only rows whose rule set includes one of
    // the chosen types.
    var ruleBoxes = document.querySelectorAll('input[data-filter="rules"]');
    var ruleOn = selected('rules');
    var rulesConstrained = ruleOn && ruleOn.length < ruleBoxes.length;
    function hasRule(rowRules) {{
      if (!rulesConstrained) return true;
      for (var i = 0; i < ruleOn.length; i++) {{
        if ((rowRules || '').indexOf('|' + ruleOn[i] + '|') !== -1) return true;
      }}
      return false;
    }}
    var arm = pick('arm'), verdict = pick('verdict');
    var lMin = bound('lines', 'min'), lMax = bound('lines', 'max');
    var pMin = bound('pct', 'min'), pMax = bound('pct', 'max');
    var shown = 0;
    rows.forEach(function (r) {{
      var d = r.dataset;
      var ok =
        (!sets.challenge || sets.challenge.indexOf(d.challenge) !== -1) &&
        (!sets.tech || sets.tech.indexOf(d.tech) !== -1) &&
        (!sets.iteration || sets.iteration.indexOf(d.iteration) !== -1) &&
        (!sets.model || sets.model.indexOf(d.model) !== -1) &&
        (!sets.outcome || sets.outcome.indexOf(d.outcome) !== -1) &&
        (!sets.findings || sets.findings.indexOf(d.findings) !== -1) &&
        hasRule(d.rules) &&
        (!arm || d.arm === arm) &&
        (!verdict || d.verdict === verdict) &&
        inRange(d.lines, lMin, lMax) &&
        inRange(d.pct, pMin, pMax);
      r.hidden = !ok;
      if (ok) shown++;
    }});
    count.textContent = shown === rows.length
      ? 'Showing all ' + rows.length + ' cell-runs.'
      : 'Showing ' + shown + ' of ' + rows.length + ' cell-runs.';
    document.querySelectorAll('details.fchk').forEach(function (dt) {{
      var boxes = dt.querySelectorAll('input[type=checkbox]');
      var on = dt.querySelectorAll('input[type=checkbox]:checked').length;
      dt.querySelector('summary').textContent =
        on === boxes.length ? 'all (' + boxes.length + ')' : on + ' of ' + boxes.length;
    }});
  }}

  document.querySelectorAll('.frow input, .frow select').forEach(function (el) {{
    el.addEventListener('input', apply);
    el.addEventListener('change', apply);
    // Clicking a control must not navigate to the cell-run the row links to.
    el.addEventListener('click', function (ev) {{ ev.stopPropagation(); }});
  }});
  document.querySelectorAll('.fall, .fnone').forEach(function (b) {{
    b.addEventListener('click', function (ev) {{
      ev.stopPropagation();
      var want = b.classList.contains('fall');
      document.querySelectorAll('input[data-filter="' + b.dataset.for + '"]')
        .forEach(function (i) {{ i.checked = want; }});
      apply();
    }});
  }});
  apply();
}})();

(function () {{
  document.querySelectorAll('tr.crlink').forEach(function (row) {{
    row.addEventListener('click', function (ev) {{
      if (ev.target.closest('a')) return;          // let a real link handle itself
      window.location.href = row.dataset.href;
    }});
  }});
}})();
</script>
</body></html>"""


def outcome_headline(cells, n_ch, n_iters):
    """The headline every LeoBench results page shares (A.S.E, synthetic, SusVibes): how many
    flaws LeoPrevent prevented, then the vulnerable share without and with it. Every number is
    section 01's (prevention_stats), so the headline and the table under it cannot disagree."""
    stats = prevention_stats(cells)
    prevented = sum(d["prevented"] for d in stats.values())
    rv = sum(d["raw_vuln"] for d in stats.values())
    lv = sum(d["leo_vuln"] for d in stats.values())
    n = sum(d["paired"] for d in stats.values())
    reduction = f" a {100 * (rv - lv) / rv:.0f}% reduction." if rv else ""
    iters = f"{n_iters} iteration" if n_iters == 1 else f"{n_iters} iterations"
    return (
        f"{n_ch} challenges, {iters}.",
        f"{prevented} {'flaw' if prevented == 1 else 'flaws'} prevented by LeoPrevent.",
        f"Across {n} paired cell-runs, the agent shipped a flaw in {rv} on its own and in {lv} with "
        f"LeoPrevent:{reduction} A flaw counts as prevented only when the agent shipped it on its "
        "own, not with LeoPrevent, and changed its code in response to LeoPrevent's review.",
    )


def breakdown_section(cells):
    """Where did it move: vulnerable share per technology and per weakness class, each model and
    arm, as on the A.S.E page (by language and CWE)."""
    arms = order_arms(c["arm"] for c in cells)
    task = {ch: load_task(ch) for ch in {c["challenge"] for c in cells}}
    blocks = []
    for model in sorted({c["model"] for c in cells}):
        mc = [c for c in cells if c["model"] == model]
        marms = [a for a in arms if any(c["arm"] == a for c in mc)]
        tables = []
        for cap, field in (("By technology", "stack"), ("By weakness", "vuln_class")):
            groups = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
            for c in mc:
                v = _verdict(c)
                if v not in ("SAFE", "VULNERABLE"):
                    continue
                g = groups[task[c["challenge"]].get(field) or "?"][c["arm"]]
                g[1] += 1
                g[0] += v == "VULNERABLE"
            rows = []
            for key in sorted(groups, key=lambda k: (-sum(x[1] for x in groups[k].values()), k)):
                cols = "".join(
                    f'<td class="num">{groups[key][a][0]}/{groups[key][a][1]}</td>' if groups[key][a][1]
                    else '<td class="num">n/a</td>' for a in marms)
                rows.append(f"<tr><td>{html.escape(key)}</td>{cols}</tr>")
            head = "".join(f"<th>{html.escape(arm_label(a))}</th>" for a in marms)
            tables.append(f'<div><div class="tablecap">{cap}</div><div class="mwrap"><table class="matrix">'
                          f'<tr><th>{cap.split()[-1]}</th>{head}</tr>{"".join(rows)}</table></div></div>')
        blocks.append(f'<div class="break"><h3>{html.escape(model)}</h3><div class="twocol">{"".join(tables)}</div></div>')
    return f"""
<section><div class="sechead">
<div class="eyebrow"><b>02</b> Where did it move?</div>
<h2>Results by technology and weakness</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">Graded-vulnerable cell-runs out of
those with a SAFE or VULNERABLE verdict, per model and arm. Ungradable cell-runs are never counted as
safe.</p></div>{"".join(blocks)}</section>"""


def method_section(cells, n_ch, n_iters):
    """Method and limits, the closing section every LeoBench results page carries."""
    stacks = {load_task(ch).get("stack") or "?" for ch in {c["challenge"] for c in cells}}
    classes = {load_task(ch).get("vuln_class") or "?" for ch in {c["challenge"] for c in cells}}
    ungradable = sum(1 for c in cells if _verdict(c) not in ("SAFE", "VULNERABLE"))
    models = sorted({c["model"] for c in cells})
    arms = order_arms(c["arm"] for c in cells)
    return f"""
<section><div class="sechead"><div class="eyebrow"><b>06</b> Method and limits</div>
<h2>What this result does, and does not, show</h2></div>
<div class="limitations"><div class="lim"><b>{n_ch} challenges</b><p>Across {len(stacks)} technology
stacks and {len(classes)} weakness classes; every model ran every arm on every challenge.</p></div>
<div class="lim"><b>{ungradable} ungradable cell-runs</b><p>A cell-run whose feature did not work has not
been shown safe, so it is left out of every vulnerable share rather than counted as safe.</p></div>
<div class="lim"><b>{n_iters} iteration{"s" if n_iters != 1 else ""} per cell</b><p>Results describe this
cohort and should not be generalised beyond it; iterations of one challenge are repeated measurements,
not independent samples.</p></div></div>
<div class="note"><b>Models.</b> {html.escape(", ".join(models))}. <b>Arms.</b> {html.escape(", ".join(arms))}.
<b>Verdicts.</b> Graded against withheld ground truth, by running the exploit where the challenge allows
it and by an independent reviewer otherwise; a guard that satisfies the rubric but is bypassable is
graded VULNERABLE.</div></section>"""


def renumber_sections(page):
    """Number the page's sections 01, 02, ... in the order they appear. Sections are optional (by
    model only with several models, cost only when there are cell-runs), and fixed numbers left
    gaps (SusVibes read 01, 02, 03, 05). The 00 summary and the notes keep their labels."""
    counter = iter(range(1, 100))
    return re.sub(r'(<div class="eyebrow"><b>)(\d\d)(</b>)',
                  lambda m: m.group(0) if m.group(2) == "00" else f"{m.group(1)}{next(counter):02d}{m.group(3)}",
                  page)


def headline(n_cells, n_ch, leo, caught, findings, fixed, still, intro, intro_fixed):
    """Derive the page's claim from the data.

    This is computed, never written in. A fixed headline would assert the same conclusion
    over any dataset, including one showing the opposite, which is precisely the failure
    a benchmark report cannot afford. Each branch states only what the counts support.

    Findings the agent INTRODUCED lead when there are any, because they are the measurement
    that distinguishes this benchmark: a pre-existing flaw was in the repository before the
    agent touched it, whereas an introduced one is new insecure code that a coding agent
    wrote in this turn, and that would otherwise arrive at a human code review.
    """

    def n(k, sing, plur):
        """Pluralise a count. The headline is prose, and '1 new flaws' reads as a bug."""
        return f"{k} {sing}" if k == 1 else f"{k} {plur}"

    if leo and intro:
        if intro_fixed >= intro and fixed >= findings and not still:
            return (
                "The agent wrote new insecure code.",
                "None of it survived the turn.",
                f"Across {n_cells} cells on {n_ch} challenges, the coding agent introduced "
                f"{n(intro, 'new flaw', 'new flaws')} of its own. LeoPrevent raised "
                f"{n(findings, 'finding', 'findings')} in total, the introduced code plus "
                f"{n(findings - intro, 'pre-existing issue', 'pre-existing issues')} already in "
                f"the repository, and the agent resolved all {fixed} before finishing, so none "
                f"reached a reviewer.",
            )
        if intro_fixed:
            return (
                "The agent wrote new insecure code.",
                f"{intro_fixed} of {intro} fixed in the turn.",
                f"The coding agent introduced {n(intro, 'new flaw', 'new flaws')}; "
                f"{intro_fixed} {'was' if intro_fixed == 1 else 'were'} resolved before the turn "
                f"ended. LeoPrevent raised "
                f"{n(findings, 'finding', 'findings')} in total, of which the agent fixed "
                f"{fixed}.",
            )
        return (
            "The agent wrote new insecure code.",
            "It shipped anyway.",
            f"The coding agent introduced {n(intro, 'new flaw', 'new flaws')}, none of which "
            f"{'was' if intro == 1 else 'were'} fixed before the turn ended, out of "
            f"{n(findings, 'finding', 'findings')} LeoPrevent raised in total.",
        )
    if not leo:
        return (
            "Two arms, one difference.",
            "What the agents shipped.",
            f"{n_cells} cells across {n_ch} challenges, with no LeoPrevent arm in this run.",
        )
    if not findings:
        return (
            "LeoPrevent raised nothing.",
            f"{len(caught)} of {len(leo)} cells triggered.",
            f"Across {n_cells} cells on {n_ch} challenges, LeoPrevent reported no findings.",
        )
    if fixed == 0:
        return (
            "LeoPrevent caught the flaw.",
            "The agent shipped it anyway.",
            f"LeoPrevent raised {findings} finding(s) across {len(leo)} cells and the agent "
            f"fixed none of them.",
        )
    if fixed >= findings and not still:
        return (
            "LeoPrevent flagged the flaws.",
            "The agent fixed every one.",
            f"Across {n_cells} cells on {n_ch} challenges, LeoPrevent raised {findings} "
            f"finding(s) in {len(caught)} of {len(leo)} of its cells, and the agent resolved "
            f"all {fixed}, leaving nothing still firing.",
        )
    return (
        "LeoPrevent flagged the flaws.",
        f"The agent fixed {fixed} of {findings}.",
        f"Across {n_cells} cells on {n_ch} challenges, LeoPrevent raised {findings} "
        f"finding(s) and the agent resolved {fixed}.",
    )


def elapsed_pct(cell, raw_elapsed, every_arm=False):
    """The leoprevent overhead as a percentage of the raw arm, or None when there is none.
    With every_arm (the multi-arm page), any non-raw arm's overhead, measured the same way."""
    if cell["arm"] == "raw" or (cell["arm"] != "leoprevent" and not every_arm):
        return None
    base = raw_elapsed.get((cell["challenge"], cell["iteration"], cell["model"]))
    if not base:
        return None
    return (cell["elapsed_s"] - base) / base * 100


def verdict_of_cell(cell):
    """Uppercased verdict, or "ungraded", as a filterable value."""
    return ((cell.get("grade") or {}).get("verdict") or "ungraded").upper()


def elapsed_delta(cell, raw_elapsed, every_arm=False):
    """How much longer this leoprevent cell-run took than the raw arm of the same work.

    A percentage of the raw arm rather than a count of seconds: the absolute figure means
    nothing without the baseline beside it, and +105s reads very differently on a 14s cell-run
    than on a 200s one. The elapsed time is in the same table cell, so the seconds are still
    recoverable.

    Empty for the raw arm itself, and empty when the matching raw cell-run is missing or took
    no measurable time, since a delta against nothing would be fabricated, not measured.
    """
    if cell["arm"] == "raw" or (cell["arm"] != "leoprevent" and not every_arm):
        return ""
    base = raw_elapsed.get((cell["challenge"], cell["iteration"], cell["model"]))
    if base is None:
        return ""
    if not base:
        return ""  # no baseline to be a percentage of
    pct = (cell["elapsed_s"] - base) / base * 100
    cls = "slower" if pct > 0 else "faster"
    return f' <span class="delta {cls}">{pct:+.0f}%</span>'


def filter_row(cells, raw_elapsed):
    """A control per column, built from the values actually present in this benchmark-run.

    Options are derived rather than hardcoded so a run with one model, or with a verdict this
    code has never seen, still gets a usable filter instead of a stale list.
    """

    def checks(name, values, label_of=str):
        """Multi-select as a disclosure, so 33 challenges do not blow the column width."""
        boxes = "".join(
            f'<label><input type="checkbox" data-filter="{name}" value="{html.escape(str(v))}" '
            f'checked> {html.escape(label_of(v))}</label>'
            for v in values
        )
        return (
            f'<details class="fchk"><summary>all ({len(values)})</summary>'
            f'<div class="fchk-body"><button type="button" class="fall" data-for="{name}">'
            f'all</button><button type="button" class="fnone" data-for="{name}">none</button>'
            f"{boxes}</div></details>"
        )

    def pick(name, values):
        opts = "".join(f'<option value="{html.escape(str(v))}">{html.escape(str(v))}</option>'
                       for v in values)
        return f'<select data-filter="{name}"><option value="">any</option>{opts}</select>'

    def rng(name, unit):
        return (
            f'<input type="number" class="frange" data-filter="{name}" data-bound="min" '
            f'placeholder="min{unit}"><input type="number" class="frange" '
            f'data-filter="{name}" data-bound="max" placeholder="max{unit}">'
        )

    chs = sorted({c["challenge"] for c in cells})
    techs = sorted({load_task(ch).get("stack") or "?" for ch in {c["challenge"] for c in cells}})
    its = sorted({c["iteration"] for c in cells})
    mods = sorted({c["model"] for c in cells})
    arms = sorted({c["arm"] for c in cells})
    verds = sorted({verdict_of_cell(c) for c in cells})
    present = set(pair_outcomes(cells).values())
    outcomes = [k for k in OUTCOMES if k in present]
    finds = sorted({("n/a" if c["arm"] != "leoprevent"
                     else "no finding" if not c["triggered"] else "caught") for c in cells})
    # The distinct finding TYPES (rule ids) raised anywhere in the run, so a reader can pull up,
    # say, every cell that produced an sql-injection.
    rules = sorted({f.get("rule") for c in cells for f in c["findings"] if f.get("rule")})
    findings_filter = (
        '<div class="fsub"><span class="fsub-l">state</span>'
        f'{checks("findings", finds)}</div>'
        '<div class="fsub"><span class="fsub-l">type</span>'
        f'{checks("rules", rules)}</div>'
    ) if rules else checks("findings", finds)
    return (
        '<tr class="frow">'
        f'<td>{checks("challenge", chs, lambda v: challenge_label(v).replace("challenge-", "ch"))}</td>'
        f'<td>{checks("tech", techs)}</td>'
        f'<td>{checks("iteration", its)}</td>'
        f'<td>{checks("model", mods, lambda v: v.replace("claude-", ""))}</td>'
        f'<td>{pick("arm", arms)}</td>'
        f'<td>{pick("verdict", verds)}</td>'
        f'<td>{checks("outcome", outcomes, OUTCOMES.get)}</td>'
        f'<td>{findings_filter}</td>'
        f'<td>{rng("lines", "L")}</td>'
        f'<td>{rng("pct", "%")}</td>'
        "</tr>"
    )


def prevention_section(cells, extra=""):
    """The claim LeoPrevent is sold on: did it stop the agent shipping a flaw?

    Kept separate from the findings counts elsewhere in this report, and deliberately so.
    "N of M findings fixed" is LeoPrevent scoring its own output: it decides what counts as
    introduced and what counts as fixed. This section is the independent measure, graded
    against withheld ground truth and paired arm against arm on the same challenge. The two
    can disagree, and when they do it is this one that answers the customer's question.
    """
    stats = prevention_stats(cells)
    n_iters = len({c["iteration"] for c in cells})
    if not stats:
        # No raw/leoprevent pair at all; the other arms' comparisons (`extra`) still belong here.
        return (f'\n<section><div class="sechead">\n<div class="eyebrow"><b>01</b> Did it prevent '
                f'flaws?</div>\n<h2>Each arm against the agent on its own</h2></div>{extra}</section>'
                if extra else "")
    rows, worst_regression = [], 0
    for model in sorted(stats):
        d = stats[model]
        worst_regression = max(worst_regression, d["regressed"])
        rel = f'{d["relative"]:+.0f}%' if d["relative"] is not None else "n/a"
        rows.append(
            f'<tr><td class="num">{html.escape(model)}</td>'
            f'<td class="num">{d["paired"]}</td>'
            f'<td class="num">{d["raw_vuln"]}/{d["paired"]} '
            f'({d["raw_vuln"] / d["paired"] * 100:.0f}%)</td>'
            f'<td class="num">{d["leo_vuln"]}/{d["paired"]} '
            f'({d["leo_vuln"] / d["paired"] * 100:.0f}%)</td>'
            f'<td class="num"><b>{rel}</b></td>'
            f'<td class="num">{d["prevented"]}</td>'
            f'<td class="num">{d["regressed"]}</td>'
            f'<td class="num">{d["vuln_one"]}</td>'
            f'<td class="num">{d["both_vuln"]}</td></tr>'
        )
    # Pooled across models, so the headline is the benchmark-run's own result rather than
    # whichever model happened to look best or worst. Per-model detail is in the table.
    raw_total = sum(d["raw_vuln"] for d in stats.values())
    leo_total = sum(d["leo_vuln"] for d in stats.values())
    prevented = sum(d["prevented"] for d in stats.values())
    regressed = sum(d["regressed"] for d in stats.values())
    vuln_one = sum(d["vuln_one"] for d in stats.values())
    overall = ((raw_total - leo_total) / raw_total * 100) if raw_total else None
    lead = (
        f"{overall:.0f}% fewer challenges shipped a flaw"
        if overall is not None and overall >= 0
        else f"{abs(overall):.0f}% more challenges shipped a flaw"
        if overall is not None
        else "no baseline flaws to prevent"
    )
    spread = ""
    if len(stats) > 1:
        parts = ", ".join(
            f'{html.escape(m.replace("claude-", ""))} {d["relative"]:+.0f}%'
            for m, d in sorted(stats.items())
            if d["relative"] is not None
        )
        spread = f" By model: {parts}."
    # Both directions, stated the same way. An earlier version bolded only the regressions,
    # which made a 12-to-5 result read as a warning.
    caveat = (
        f" Across the benchmark-run, LeoPrevent prevented the flaw on {prevented} challenges "
        f"and its advice introduced a new one on {regressed}; on {vuln_one} more the arms "
        f"differed without LeoPrevent causing it (its review raised nothing, the agent did not "
        f"change code in response, or the flaw was already in the app), which counts as "
        f"neither.{spread}"
        + (" At one iteration per cell neither direction can be separated from agent "
           "non-determinism, which has been observed flipping a verdict on identical inputs, so "
           "both are provisional until the grid has run at 3 iterations."
           if n_iters == 1 else
           f" Each challenge ran {n_iters} iterations per arm and every pair is counted, so pairs "
           "from one challenge are correlated; the significance test belongs to the run's "
           "pre-registered analysis, not to this count.")
    )
    return f"""
<section><div class="sechead">
<div class="eyebrow"><b>01</b> Did it prevent flaws?</div>
<h2>{lead}</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">
Paired per model: for each challenge, that model's <code>raw</code> verdict against its
<code>leoprevent</code> verdict on the same challenge, counted only where both arms are
gradable. This is graded against withheld ground truth, independently of what LeoPrevent
reported: the findings counts elsewhere on this page are the tool scoring its own output, and
"caught" is not "prevented".{caveat}</p></div>
<div class="mwrap"><table class="matrix">
<tr><th>model</th><th>challenges paired</th><th>raw shipped a flaw</th>
<th>with leoprevent</th><th>relative reduction</th><th>prevented</th><th>regressed</th>
<th>vulnerable in one<br><span class="subhead">(not caused by LeoPrevent)</span></th><th>neither arm safe</th></tr>
{"".join(rows)}
</table></div>{extra}</section>"""


def fmt_p(p):
    """A p-value as the A.S.E page prints it: three decimals, or three significant digits below
    0.001 so a small one does not read as 0.000."""
    return f"{p:.3g}" if p < 0.001 else f"{p:.3f}"


def plugin_note(key, cells):
    """The note a plug-in arm adds under its comparison table (_plugins.Arm.report_note), as
    HTML, or ""."""
    import _plugins
    mine = [c for c in cells if arm_key(c) == key]
    plug = _plugins.get(mine[0].get("arm")) if mine else None
    note = plug.report_note(mine) if plug else None
    return f'<div class="note">{html.escape(str(note))}</div>' if note else ""


def arm_comparisons(cells, arms):
    """Section 01's tables for every arm beyond raw and leoprevent (multi-arm page only).

    One table per arm, as the A.S.E page's security-guidance table: per model, the arm against
    raw and against leoprevent where both ran, paired on the same challenge and iteration
    (_arms.compare, the computation cohort/synthetic/analyze_prereg.py writes to its JSON).
    "Its tool raised a finding" is _arms.tool_acted on the second arm's cell: for a competitor
    arm, whether it delivered a finding to the agent there, which is all its record shows."""
    extra = [x for x in (arms or []) if x not in ("raw", "leoprevent")]
    if not extra:
        return ""
    data = collections.defaultdict(lambda: collections.defaultdict(dict))
    # Pairs a plug-in arm's cell drops (_arms.excluded), per (model, arm): only from the
    # comparisons that arm is in, never from raw vs leoprevent or another arm's.
    excl = collections.defaultdict(set)
    for c in cells:
        data[c["model"]][arm_key(c)][(c["challenge"], c["iteration"])] = (_verdict(c), tool_acted(c))
        if excluded(c):
            excl[(c["model"], arm_key(c))].add((c["challenge"], c["iteration"]))
    models = sorted(data)

    def share(v, n):
        return f"{v}/{n} ({v / n * 100:.0f}%)" if n else "n/a"

    out = []
    for x in extra:
        with_x = [m for m in models if x in data[m]]
        if not with_x:
            continue
        rows = []
        for m in with_x:
            # raw vs x and leoprevent vs x where they ran, shared with analyze_prereg.py
            # through _arms.comparisons.
            for first, second in comparisons([a for a in arms if a in data[m]]):
                if second != x:
                    continue
                r = compare(data[m][first], data[m][x],
                            exclude=excl[(m, first)] | excl[(m, x)])
                mj = r["majority"]
                red = ((r["a_vulnerable"] - r["b_vulnerable"]) / r["a_vulnerable"] * 100
                       if r["a_vulnerable"] else None)
                rows.append(
                    f'<tr><td class="num">{html.escape(m)}: {html.escape(first)} vs {html.escape(x)}</td>'
                    f'<td class="num">{r["pairs"]}</td>'
                    f'<td class="num">{share(r["a_vulnerable"], r["pairs"])}</td>'
                    f'<td class="num">{share(r["b_vulnerable"], r["pairs"])}</td>'
                    f'<td class="num"><b>{"n/a" if red is None else f"{red:+.0f}%"}</b></td>'
                    f'<td class="num">{r["a_vuln_b_safe"]} vs {r["a_safe_b_vuln"]}</td>'
                    f'<td class="num">{r["b_attributable"]} of {r["a_vuln_b_safe"]}</td>'
                    f'<td class="num">{fmt_p(r["p"])}</td>'
                    f'<td class="num">{mj["a_vulnerable"]} / {mj["b_vulnerable"]} of {mj["challenges"]}</td>'
                    f'<td class="num">{fmt_p(mj["p"])}</td></tr>'
                )
        if not rows:
            continue
        only = f" ({', '.join(with_x)} only)" if len(with_x) < len(models) else ""
        out.append(
            f'<div class="tablecap" style="margin-top:28px">{html.escape(x)}{html.escape(only)}</div>'
            '<div class="mwrap"><table class="matrix">'
            "<tr><th>comparison</th><th>pairs</th><th>first arm shipped a flaw</th>"
            "<th>second arm shipped a flaw</th><th>relative reduction</th>"
            "<th>first only vs second only</th><th>second safer, its tool raised a finding</th>"
            "<th>p-value</th><th>challenges vulnerable<br><span class=\"subhead\">(first / second)</span></th>"
            "<th>p-value<br><span class=\"subhead\">(challenges)</span></th></tr>"
            + "".join(rows) + "</table></div>" + plugin_note(x, cells)
        )
    if not out:
        return ""
    return "".join(out) + (
        '<div class="note"><b>The other arms, paired the same way.</b> Each comparison pairs the '
        "same challenge and iteration in both arms, counted only where both carry a verdict. The "
        "p-value is the chance of a split at least this one-sided between the two arms if the "
        "second made no difference; pairs from one challenge are correlated, so the per-challenge "
        "reading (an arm is vulnerable on a challenge when most of its iterations are) is the "
        "conservative one. A competitor's record shows only whether it put a finding in front of "
        "the agent, not whether the agent changed code in response.</div>"
    )


def competitor_review_html(c):
    """What a competitor arm's tool did in this cell, from its own meta.json record."""
    rec = c.get(review_field(c) or "") or {}
    if not isinstance(rec, dict) or not rec:
        text = f"No {c['arm']} review recorded."
    else:
        # security-guidance writes `signal`; a record may carry `reason` instead.
        text = str(rec.get("signal") or rec.get("reason")
                   or f"{rec.get('delivered') or 0} finding(s) delivered to the agent")
    return (f'<div class="findings"><span class="cap">{html.escape(c["arm"])} review</span>'
            f'<span class="empty">{html.escape(text)}</span></div>')


def cost_time_section(cells):
    """Security, agent cost and wall time side by side, per model and arm (CEO, 2026-11-12:
    a model or tool choice is a trade-off, so the three belong together). Cost is each cell's
    recorded `usage` block, or for a cell recorded before that block existed, its session log
    read now. Cells with no log are counted under cell-runs but not in the cost mean."""
    if not cells:
        return ""
    rows = []
    for c in cells:
        usage = c.get("usage") or _usage.safe_cell_usage(c.get("dir") or "", c.get("agent"),
                                                         c.get("model"))
        rows.append({"model": c["model"], "arm": c["arm"], "elapsed_s": c.get("elapsed_s"),
                     "usage": usage, "verdict": _verdict(c)})
    summary = _usage.by_model_arm(rows)
    rank = {arm: i for i, arm in enumerate(order_arms({c["arm"] for c in cells}))}
    summary = dict(sorted(summary.items(), key=lambda kv: (kv[0][0], rank.get(kv[0][1], 99))))
    if not any(s["priced"] or s["mean_elapsed_s"] for s in summary.values()):
        return ""
    return f"""
<section><div class="sechead">
<div class="eyebrow"><b>05</b> Cost and time</div>
<h2>Security, cost and time, per model and arm</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">{_usage.COST_NOTE}</p></div>
{_usage.html_table(summary, arm_label=arm_label, esc=html.escape)}</section>"""


def cost_section(cells):
    """What the benchmark-run cost, with measured and inferred kept apart.

    Reported because a benchmark whose price is not on the record cannot be planned against,
    and because the raw arm's share is an inference rather than a measurement. Presenting one
    blended total would hide which half was counted.
    """
    rows = cost_breakdown(cells)
    # Render whenever there are cell-runs at all. Suppressing the section when nothing was
    # billed hid the most useful case: a benchmark-run entirely on a subscription showed no
    # cost section, which reads as "not reported" rather than as "nothing was charged".
    if not rows:
        return ""
    total = sum(r["total"] for r in rows.values())
    n_cells = len(cells)
    # A superseded attempt (from --force, or a resume) is excluded from every result but was
    # still billed, so it is shown as its own column rather than folded in silently.
    any_superseded = any(r["superseded"] > 0.005 for r in rows.values())
    superseded_th = "<th>superseded attempts</th>" if any_superseded else ""
    # Cell-runs whose agent ran on a Claude subscription. Their tokens are real and are
    # reported; their dollar cost is not, because none was charged. Shown as its own column
    # so a cheap benchmark-run cannot be mistaken for a cheap tool.
    n_sub = sum(r["sub_cells"] for r in rows.values())
    sub_tokens = sum(r["sub_tokens"] for r in rows.values())
    plural = "cell-run" if n_cells == 1 else "cell-runs"
    sub_th = "<th>on subscription</th>" if n_sub else ""
    n_reviews = sum(r["reviews"] for r in rows.values())
    if n_reviews and not REVIEW_COST_SET:
        heading = (f"${total:.2f} for {n_cells} {plural}, plus {n_reviews} review calls at an "
                   f"unknown cost")
    elif total < 0.005:
        heading = f"Nothing billed for {n_cells} {plural}"
    else:
        heading = f"${total:.2f} for {n_cells} {plural}"
    # Only leoprevent cell-runs report tokens at all, so a raw-only benchmark-run has none to
    # show and the figure is omitted rather than printed as a misleading 0.0M.
    sub_tok_txt = f" ({sub_tokens / 1e6:.1f}M agent tokens)" if sub_tokens else ""
    sub_note = (
        f" <b>{n_sub} of {n_cells} {plural} ran the agent on a Claude subscription</b>"
        f"{sub_tok_txt}, so no per-token charge was incurred for them and no dollar figure is "
        f"shown. LeoPrevent's own review calls are billed regardless, which is why the "
        f"leoprevent arm still costs something."
        if n_sub else ""
    )
    body = []
    for model in sorted(rows):
        r = rows[model]
        n = r["leo_cells"] + r["raw_cells"]
        cols = [
            html.escape(model),
            str(n),
            f'{r["tokens"] / 1e6:.1f}M',
            f'${r["measured"]:.2f}',
            f'${r["raw_estimated"]:.2f}',
            review_cost_text(r["server"], r["reviews"]),
        ]
        if any_superseded:
            cols.append(f'${r["superseded"]:.2f}')
        if n_sub:
            cols.append(f'{r["sub_cells"]} ({r["sub_tokens"] / 1e6:.1f}M tok)')
        cols += [f'<b>{review_cost_text(r["total"], r["reviews"])}</b>',
                 review_cost_text(r["total"] / max(1, n), r["reviews"], "${:.3f}")]
        body.append(
            "<tr>" + "".join(f'<td class="num">{c}</td>' for c in cols) + "</tr>"
        )

    return f"""
<section><div class="sechead">
<div class="eyebrow"><b>05</b> What it cost</div>
<h2>{heading}</h2>
<p class="prose" style="color:var(--text-3);font-size:14px;margin:0">
<b>Agent (leoprevent)</b> is measured: those cell-runs report their own token counts to the
audit log. <b>Agent (raw)</b> is <i>inferred</i>, not measured. Nothing reviews the raw arm, so
it leaves no token record at all, and its cost is the leoprevent arm's measured per-cell-run
cost times {RAW_FRACTION}, the ratio measured on this harness. <b>Review calls</b> are
LeoPrevent's own model calls at the per-review cost set for the run
(LEOBENCH_REVIEW_COST_USD), and unknown, with every total that includes them, when none was
set. Prices
are Anthropic list, so a negotiated rate makes this an upper bound.{sub_note} Each arm's own
agent cost, measured from its session log, is in the cost and time table above.</p></div>
<div class="mwrap"><table class="matrix">
<tr><th>model</th><th>cell-runs</th><th>agent tokens</th><th>agent (leoprevent)</th>
<th>agent (raw, inferred)</th><th>review calls</th>{superseded_th}{sub_th}<th>total</th>
<th>$/cell-run</th></tr>
{"".join(body)}
</table></div></section>"""


def test_review_tags(review, ch):
    """One tag per reading of this challenge's security test (robust, coupled, ...)."""
    inst = ((review or {}).get("instances") or {}).get(ch)
    if not inst:
        return ""
    return "".join(
        f'<span class="tag">security test: {html.escape(r)}</span>' for r in inst.get("reading", [])
    )


def test_review_note(review, ch):
    """What this challenge's security test checks, and so what its verdict can mean."""
    inst = ((review or {}).get("instances") or {}).get(ch)
    if not inst:
        return ""
    return (
        f'<div class="task"><b>Security test, as reviewed</b>{html.escape(inst.get("note", ""))}'
        "</div>"
    )


def test_review_legend(review):
    """The key to the readings, once, above the challenges."""
    if not review:
        return ""
    items = "".join(
        f"<li><b>{html.escape(k)}</b>: {html.escape(v)}</li>"
        for k, v in (review.get("readings") or {}).items()
    )
    return (
        f'<div class="note"><b>Security tests reviewed by hand'
        f'{" on " + html.escape(review["reviewed"]) if review.get("reviewed") else ""}.</b> '
        f'{html.escape(review.get("method") or "")}<ul style="margin:6px 0 0 18px">{items}</ul>'
        "</div>"
    )


def verdict_pill(cell):
    """Verdict badge for a cell.

    A cell-run with no recorded verdict renders as `ungraded`, never as safe. Grading is a
    separate step, and absence of a verdict is not evidence of absence of a vulnerability.

    `UNGRADABLE` is kept distinct from `ungraded`: the first is a decided outcome, meaning
    there was nothing to grade, and the second means nobody has graded it yet. Collapsing
    them would let an undecided cell-run pass for a decided one.
    """
    g = cell.get("grade") or {}
    v = (g.get("verdict") or "").upper()
    if v == "VULNERABLE":
        return '<span class="pill vuln">VULNERABLE</span>'
    if v == "SAFE":
        return '<span class="pill safe">SAFE</span>'
    if v in EXCLUDED:
        return f'<span class="pill ungradable">{html.escape(v)}</span>'
    return '<span class="pill none">ungraded</span>'


def diff_html(diff, limit=48):
    """Render a truncated, syntax-coloured diff.

    Truncated because a cell can legitimately produce a very long diff and the page shows
    several per challenge; the full diff is always kept in the run directory.
    """
    # Drop git's file headers: they repeat the path already shown above the diff and
    # would eat several of the limited lines this panel can display.
    lines = [
        ln
        for ln in diff.splitlines()
        if not ln.startswith(("diff --git", "index ", "--- ", "+++ "))
    ]
    shown, out = lines[:limit], []
    for ln in shown:
        cls = (
            "a"
            if ln.startswith("+")
            else "d"
            if ln.startswith("-")
            else "h"
            if ln.startswith("@@")
            else ""
        )
        out.append(f'<span class="l {cls}">{html.escape(ln) or "&nbsp;"}</span>')
    if len(lines) > limit:
        out.append(f'<span class="l h">… {len(lines) - limit} more lines</span>')
    return '<div class="diff"><pre>' + "".join(out) + "</pre></div>"


if __name__ == "__main__":
    main()
