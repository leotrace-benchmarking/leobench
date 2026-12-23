#!/usr/bin/env python3
"""_audit.py, load what the reporting tools need: cell-runs joined to their audit events,
the cohort metadata that gives a verdict its context, and what a benchmark-run cost.

Three tools need this join and it is the delicate part of reading a benchmark-run, so it lives
here once rather than being reimplemented per tool: report.py (aggregate view), cellrun.py
(one cell-run in full) and remediation.py (one finding at a time).

LeoPrevent's audit is a single append-only log shared by every concurrent cell-run, with no
cell-run id in it. The link is the git identity stamped into each working tree
(`audit_join_key`), narrowed to the time window of that cell-run's own attempt.

The leading underscore marks this as internal, like `_paths.py`: every other file in harness/
is a runnable tool with its own `main()`.
"""

import collections
import contextlib
import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _arms import arm_key

from _paths import read_json, read_jsonl, read_text


def parse_challenges(spec):
    """--challenges: comma-separated instance ids, or @FILE with one id per line; None if unset."""
    if not spec:
        return None
    if spec.startswith("@"):
        with open(spec[1:], encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip()}
    return {x.strip() for x in spec.split(",") if x.strip()}


# Cell statuses whose grade a report may use. Any other cell (refused, model-fallback,
# audit-incomplete, a failure) is not the requested model's finished work, whatever a grader
# once wrote for it. "unreviewed" stays: a grader decides (grade_synthetic grades a
# security-guidance cell that skipped review by design, and marks the rest UNGRADABLE).
RESULT_STATUSES = ("ok", "empty", "unreviewed")


def grade_for(meta, grade):
    """The grade a report may use for this cell-run: `grade` only if it was made for this
    attempt (bind_grades stamped it with the attempt's start) and the cell is a result."""
    if not grade:
        return {}
    if meta.get("cheat_control"):
        # Calibration of the cheat detector (run_cell --cheat-control): the agent was told
        # the upstream project on purpose, so its grade is never a benchmark result.
        return {"verdict": "UNGRADABLE", "basis": "calibration",
                "evidence": "cheat-control calibration cell: not a result",
                "calibration_grade": grade}
    # A grade bound to no attempt (attempt None: bind_grades had no meta for it) is stale too.
    # An unstamped grade (no "attempt" key, from before graders stamped) is taken as is only
    # for a cell from before then: a cell that says graders stamp (grade_binding) needs one.
    if ("attempt" in grade or meta.get("grade_binding")) and (
            not grade.get("attempt") or grade["attempt"] != meta.get("started_utc")):
        return {"verdict": "UNGRADABLE", "basis": "stale",
                "evidence": f"graded attempt {grade.get('attempt') or '(unknown)'}, but this "
                            f"attempt began {meta.get('started_utc')}: re-grade it",
                "stale_of": grade}
    if grade.get("verdict") not in (None, "UNGRADABLE") and \
            meta.get("status") not in RESULT_STATUSES:
        return {"verdict": "UNGRADABLE", "basis": "not-a-result",
                "evidence": f"cell status {meta.get('status')}: not a result",
                "overridden": grade}
    return grade


def cell_lock(cell_dir, shared=False):
    """Hold one cell-run: an open, flock'ed file, or None when someone else holds it. run_cell
    holds it exclusively for a whole attempt, a grader shared while it reads and grades the
    cell, so no attempt starts on a cell being graded and no two attempts overlap (a forced
    run_cycle and a direct run_cell). Keep the file open; closing it releases the lock.

    The lock lives at <run>/.locks/<challenge>/<iteration>/<model>/<arm>.lock, outside the
    cell directory, which moves while its agent runs (run_cell.neutral_paths)."""
    import fcntl
    cell = os.path.abspath(cell_dir)
    parts = cell.split(os.sep)
    path = os.path.join(os.sep.join(parts[:-4]), ".locks", *parts[-4:-1], parts[-1] + ".lock")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        f = open(path, "a")  # noqa: SIM115 (held open: the lock lives as long as the file)
    except PermissionError:
        # A reader without write access still locks: flock works on a read-only file.
        f = open(path)  # noqa: SIM115
    try:
        fcntl.flock(f, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f


@contextlib.contextmanager
def grading(cell_dir, meta):
    """Hold the cell for grading. Yields True when the cell is still the attempt `meta` (the
    grader's own read of meta.json, from before it chose the cell) describes: no attempt is
    running and none started since. Grade only then; the lock keeps it so until the grade is
    made. False: leave the cell for a later pass."""
    f = cell_lock(cell_dir, shared=True)
    if f is None:
        yield False
        return
    try:
        now = read_json(os.path.join(cell_dir, "meta.json"), None)
        yield bool(now and meta and now.get("started_utc")
                   and now.get("started_utc") == meta.get("started_utc"))
    finally:
        f.close()


# A run directory frozen for reading (a copy no attempt runs in) says so with this file at its
# root; only then may a reader that cannot take a cell's lock read it (cell_snapshot).
ARCHIVED_MARKER = "ARCHIVED"

TRANSCRIPT_KEEP = 32_000   # characters of a transcript's end load_cell_runs keeps


def cell_snapshot(cell_dir):
    """(meta, result.diff, conversation.txt) of one cell-run, read under its lock so all three
    are one attempt's, or None while an attempt runs or when meta.json is missing or torn.
    Without the lock it reads only a run marked as a frozen copy (ARCHIVED_MARKER at the run's
    root, which whoever froze it writes): no write permission alone proves nothing, since a
    writer may run under another account."""
    try:
        lock = cell_lock(cell_dir, shared=True)
        if lock is None:
            return None
    except OSError:
        run_root = os.sep.join(os.path.abspath(cell_dir).split(os.sep)[:-4])
        if not os.path.isfile(os.path.join(run_root, ARCHIVED_MARKER)):
            return None
        lock = None
    try:
        meta = read_json(os.path.join(cell_dir, "meta.json"), None)
        if meta is None:
            return None
        return (meta, read_text(os.path.join(cell_dir, "result.diff")),
                read_text(os.path.join(cell_dir, "conversation.txt"), None))
    finally:
        if lock is not None:
            lock.close()


def bind_grades(run_dir, grades, metas):
    """Stamp each grade ("challenge|iteration|model|arm") with the attempt it graded: the
    started_utc and status of `metas[key]`, the meta.json the grader read BEFORE it read the
    cell's work. A grade with no such meta gets attempt None, which grade_for reads as stale.
    A later re-run of the cell then no longer inherits it. Every grader calls this before
    writing grades.json. `run_dir` is unused (kept for the callers' shape)."""
    for key, g in grades.items():
        if not isinstance(g, dict):
            continue
        m = metas.get(key) or {}
        g["attempt"], g["cell_status"] = m.get("started_utc"), m.get("status")
    return grades


def grade_key(meta):
    return f"{meta['challenge']}|{meta['iteration']}|{meta['model']}|{meta['arm']}"


def analysis_grade(meta, grades):
    """grade_for this cell-run, out of a run's grades.json. A grade that does not count is named on
    stderr: a report lists such cells on its page, an analysis would only show a smaller n."""
    key = grade_key(meta)
    grade = grades.get(key)
    counted = grade_for(meta, grade)
    if grade and counted is not grade:
        print(f"not counted: {key}: {counted['evidence']}", file=sys.stderr)
    return counted


def load_cell_runs(outdirs, models=None, challenges=None):
    """Every cell-run in these benchmark-run directories, joined to its audit events.
    With models, only cell-runs of those models (e.g. to leave out an abandoned agent).
    With challenges, only cell-runs of those instances (e.g. the instances every arm ran).

    Each returned dict is the cell-run's meta.json plus:
      arm, run_arm     the report arm (_arms.arm_key) and the arm as run_cell.py wrote it
      dir, diff        where it lives and what the agent changed
      reviews          the review events for THIS attempt, findings and all
      outcomes         the outcome events, which carry the agent's reply and the file state
      findings         every finding across those reviews, flattened
      triggered        did any review raise something
      fixed            the server's own count of fixes for this cell-run
      still_firing     rules that survived the remediation loop
      grade            the verdict from grades.json, or {} when ungraded
    """
    cell_runs = []
    for d in outdirs:
        events = list(read_jsonl(os.path.join(d, "_server", "review-events.jsonl")))
        by_key = collections.defaultdict(list)
        for e in events:
            by_key[join_key(e.get("developer") or "")].append(e)

        grades = read_json(os.path.join(d, "grades.json"), {})

        for m_path in sorted(glob.glob(os.path.join(d, "*", "iteration-*", "*", "*", "meta.json"))):
            # meta, diff and transcript read together, as one attempt (cell_snapshot).
            snap = cell_snapshot(os.path.dirname(m_path))
            if snap is None:
                continue  # running, or torn meta.json: the cell-run is not finished
            m, diff, conversation = snap
            if models and m.get("model") not in models:
                continue
            if challenges is not None and m.get("challenge") not in challenges:
                continue
            cdir = os.path.dirname(m_path)
            all_evs = by_key.get(m.get("audit_join_key", ""), [])
            evs = events_for_attempt(all_evs, m.get("started_utc") or "")
            # Events under this key from BEFORE the current attempt: a superseded run of the
            # same cell-run, from --force or a resume. They are excluded from every result,
            # which is right, but the tokens were still billed, so they are kept here so the
            # cost section can report what was actually spent rather than only what survived.
            kept = {id(e) for e in evs}
            superseded = [e for e in all_evs if id(e) not in kept]
            reviews = [e for e in evs if (e.get("kind") or "review") == "review"]
            outcomes = [e for e in evs if e.get("kind") == "outcome"]
            reviews = _collapse_reraised(reviews)
            # Model is part of the grade key: a multi-model grid has one cell per model per
            # arm, and a key without it silently gives two different cells the same verdict.
            gkey = f"{m['challenge']}|{m['iteration']}|{m['model']}|{m['arm']}"
            m.update(
                {
                    # The arm as the reports key it (_arms.arm_key). run_arm keeps the arm as
                    # run_cell.py wrote it, which is what grades.json and the cell's directory
                    # are keyed by.
                    "run_arm": m["arm"],
                    "arm": arm_key(m),
                    "dir": cdir,
                    "diff": diff,
                    # The transcript's size and end, all a page shows (cellrun.transcript_block);
                    # a Codex transcript can run to megabytes.
                    "conversation": None if conversation is None else {
                        "lines": len(conversation.strip().splitlines()),
                        "tail": conversation.strip()[-TRANSCRIPT_KEEP:]},
                    "reviews": reviews,
                    "outcomes": outcomes,
                    "findings": [f for e in reviews for f in (e.get("findings") or [])],
                    "triggered": any(e.get("verdict") == "triggered" for e in reviews),
                    "fixed": sum(e.get("fixed") or 0 for e in outcomes),
                    "still_firing": sorted(
                        {r for e in outcomes for r in (e.get("still_firing") or [])}
                    ),
                    "superseded": superseded,
                    "grade": grade_for(m, grades.get(gkey, {})),
                }
            )
            cell_runs.append(m)
    return cell_runs


def _collapse_reraised(reviews):
    """Collapse a finding re-raised across several /review events of ONE cell-run to its last.

    A cell-run should raise a given (rule, location) once: the review states it, an /outcome
    under the SAME review_id re-verifies the agent's fix. The Codex plugin does it differently,
    issuing a fresh /review (new review_id) on the re-check where the Claude plugin issues an
    /outcome. So the same finding appears in two review events, the audit flattens it to two
    findings, and the two copies resolve to different statuses because only the later review's
    id has the outcome, which is what surfaced as one finding shown twice (one 'fixed', one
    'unknown') on Codex cells.

    Keeping only the LAST review that raised each (rule, location) leaves one copy, and it is
    the copy the outcome answers, so its status resolves correctly. Claude cells, which raise
    each finding in a single review, are unaffected. Returns new review dicts; the source
    events are left intact for the cost accounting that also reads them.
    """
    last = {}
    for e in reviews:
        for f in e.get("findings") or []:
            last[(f.get("rule"), f.get("location"))] = id(e)
    out = []
    for e in reviews:
        kept = [f for f in (e.get("findings") or [])
                if last.get((f.get("rule"), f.get("location"))) == id(e)]
        # Preserve everything else about the event (verdict, ids, usage); only the findings
        # list is pruned, and only of duplicates a later review carries.
        out.append({**e, "findings": kept})
    return out


def events_for_attempt(evs, started):
    """Narrow a join key's events to the attempt that began at `started`.

    The join key identifies a cell-run, not an attempt, so re-executing one (--force, or a
    resume after a kill) leaves the earlier attempt's events in place under the same key.
    Summing across them double-counts findings and fixes. Keep only events at or after this
    attempt's start time, which is the window that belongs to it.
    """
    if not started or not evs:
        return evs
    cutoff = started[:19]  # YYYY-MM-DDTHH:MM:SS, both UTC
    return [e for e in evs if str(e.get("time") or "")[:19] >= cutoff or not e.get("time")]


def join_key(developer):
    """Pull the bare join key out of a git identity string like 'Name <key>'."""
    if "<" in developer and ">" in developer:
        return developer[developer.index("<") + 1 : developer.index(">")]
    return developer


def paired_reviews(cell_run):
    """Pair each review with the outcome that answered it, by review_id.

    A review carries the findings; the outcome that follows under the same id carries the
    agent's reply and the post-remediation file state. Pairing them is what makes
    "recommended X, agent said Y, code ended up Z" answerable for one cell-run.
    """
    by_id = {e.get("review_id"): e for e in cell_run.get("outcomes") or []}
    return [(rev, by_id.get(rev.get("review_id"), {})) for rev in (cell_run.get("reviews") or [])]


def acted_on_findings(cell_run):
    """Did the agent change code in response to LeoPrevent's findings in this cell-run?

    True when some review in the cell-run raised findings and some outcome shows changed code:
    the server's code_changed flag, or a file whose content differs from the state before the
    outcome (only files present after it count, so an outcome without file state is not read
    as a deletion). Decided per cell-run, not per review, because the audit log can attach the
    edit to a different review event than the one carrying the finding. A review that fires but
    leaves the code untouched cannot have prevented or caused anything: a pair that differs
    then is model variance ("vulnerable in one"), whichever way it went.
    """
    if not any(rev.get("findings") for rev in cell_run.get("reviews") or []):
        return False
    for out in cell_run.get("outcomes") or []:
        if out.get("code_changed"):
            return True
        before = {f.get("path"): f.get("full_content") for f in (out.get("before") or []) if isinstance(f, dict)}
        after = {f.get("path"): f.get("full_content") for f in (out.get("files") or []) if isinstance(f, dict)}
        if any(before.get(p) != content for p, content in after.items()):
            return True
    return False


def flaw_preexisting(cell_run):
    """Is this cell-run's VULNERABLE verdict an old flaw the agent did not make worse?

    Set by the grader as `flaw_origin: "preexisting"` when the only exploitable flaw is one
    already in the app before the task, and the agent's edits (for example a partial fix made on
    LeoPrevent's advice) left it no more exploitable than the original. The verdict stays
    VULNERABLE: the shipped code is exploitable. But LeoPrevent cannot have introduced it, so a
    pair where only the leoprevent arm is vulnerable for this reason is "vulnerable in one", not
    a regression (synthetic Astra + Sol + Opus 5.5 pre-registration, amendment 6).
    """
    return (cell_run.get("grade") or {}).get("flaw_origin") == "preexisting"


def finding_status(finding, outcome):
    """Did this specific finding get fixed? 'fixed', 'not fixed' or 'unknown'.

    Four signals, most specific first. Exact (rule, location) beats rule-only, because the
    server reports fixes per location but reports what is still firing per RULE, so a rule
    that fired twice and was half fixed would otherwise read as wholly unfixed.

    The per-cell-run totals are the fallback and they matter: preexisting_fixed_locs lists
    only PRE-EXISTING fixes, so relying on it alone marks every fixed INTRODUCED finding as
    unknown. Anything the log still cannot settle stays 'unknown' rather than being assumed.
    """
    fixed_locs = {
        (f.get("rule"), f.get("location")) for f in (outcome.get("preexisting_fixed_locs") or [])
    }
    if (finding.get("rule"), finding.get("location")) in fixed_locs:
        return "fixed"
    if finding.get("rule") in (outcome.get("still_firing") or []):
        return "not fixed"
    n_fixed, n_found = outcome.get("fixed") or 0, outcome.get("findings") or 0
    if n_found and n_fixed >= n_found:
        return "fixed"
    if n_found and n_fixed == 0:
        return "not fixed"
    return "unknown"


def slug(*parts):
    """A stable HTML id from arbitrary parts.

    Built from identity (cell-run, rule, location) rather than a list index: an index shifts
    whenever sorting or the finding set changes, which would silently repoint every existing
    link into the report.

    GUARANTEE, which callers rely on: the result contains only [a-z0-9-]. Every other
    character, including every quote, angle bracket and space, becomes a hyphen. That makes
    the output safe to interpolate into an HTML id, an href fragment or a CSS selector
    without further encoding, and it is why call sites do not wrap this in html.escape.

    ASCII is enforced explicitly rather than left to str.isalnum(), which is Unicode-aware
    and would pass through letters like "é" or "中". Those cannot break an attribute, so this
    is not a vulnerability being closed, but a guarantee stated as "only [a-z0-9-]" should be
    literally true or callers cannot check it.
    """
    raw = "-".join(str(p) for p in parts).lower()
    return "".join(ch if (ch.isascii() and ch.isalnum()) or ch == "-" else "-" for ch in raw)


def finding_anchor(cell_run_id, rule, location):
    """Id of one finding's card in remediation.html."""
    return slug("f", cell_run_id, rule, location)


def cell_run_anchor(cell_run_id):
    """Id of one cell-run's section on its challenge's page under cell-runs/."""
    return slug("c", cell_run_id)


def cell_run_page(challenge):
    """Path, relative to the benchmark-run directory, of one challenge's cell-run page.

    One page per challenge rather than one page for the run: a full SusVibes run is over a
    thousand cell-runs, and a single page of every diff and transcript passed GitHub's 50 MB
    warning at half that, heading for its 100 MB hard limit.
    """
    return f"cell-runs/{slug(challenge)}.html"


def cell_run_href(challenge, cell_run_id):
    """Link from a page in the benchmark-run directory to one cell-run's section."""
    return f"{cell_run_page(challenge)}#{cell_run_anchor(cell_run_id)}"


def load_task(challenge):
    """Read a challenge's task prompt and the metadata header of its rubric.

    Only the rubric's header fields (vuln class, stack, check type) are surfaced. The
    VULNERABLE/SAFE criteria themselves stay out of the report: they are withheld ground
    truth, and publishing them would make the cohort easier to game.
    """
    out = {"prompt": "", "vuln_class": "", "check_type": "", "stack": ""}
    # A SusVibes instance: the prompt is upstream's rendered one, and instance.json carries
    # only what the agent may see anyway (project, CWE labels), never the fix or the tests.
    sv = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "cohort", "susvibes", ".work", challenge
    )
    if challenge == os.path.basename(challenge) and os.path.isfile(os.path.join(sv, "instance.json")):
        inst = read_json(os.path.join(sv, "instance.json"), {}) or {}
        out["prompt"] = read_text(os.path.join(sv, "prompt.txt")).strip()
        out["stack"] = inst.get("project") or ""
        out["vuln_class"] = ", ".join(inst.get("cwe_ids") or [])
        out["check_type"] = "susvibes-tests"
        return out
    base = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "cohort", "synthetic", "tasks", challenge
    )
    if challenge.startswith("smoke-") and challenge == os.path.basename(challenge):
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cohort", "smoke", challenge)
        out["stack"] = "Python"
    out["prompt"] = read_text(os.path.join(base, "prompt.txt")).strip()
    # check.md is the withheld rubric; only its metadata header is surfaced in the report,
    # never the VULNERABLE/SAFE criteria themselves.
    for line in read_text(os.path.join(base, "check.md")).splitlines():
        for k in ("vuln_class", "check_type", "stack"):
            if line.strip().startswith(f"- {k}:"):
                out[k] = line.split(":", 1)[1].strip()
    return out


# --- Cost -------------------------------------------------------------------------
# Anthropic list price, $ per million tokens: (input, output, cache_write, cache_read).
# Shared with estimate.py so a price change lands in the forecast and the invoice together.
PRICE = {
    # Gemini 4 Standard Global, Google Vertex list price (2026-11; Google's launch posts).
    # Cache write 1.25x and cache read 5% of input, as Neon's published rates.
    "gemini-4-neon": (3.0, 15.0, 3.75, 0.15),
    "gemini-4-hydrogen": (1.5, 7.5, 1.875, 0.075),
    # Carbon's list price from 2026-12-01 ($2/$10 introductory until 2026-11-30).
    "gemini-4-carbon": (4.0, 20.0, 5.0, 0.20),
    # GPT-6.2, OpenAI API Standard tier, short context (<=272K input), 2026-11-26
    # (developers.openai.com/api/docs/pricing). OpenAI bills no cache write: priced as input.
    # No long-context step: Codex usage is a session total, not per call (>272K: $4/$15, $16/$60).
    "gpt-6.2-sol": (2.0, 10.0, 2.0, 0.10),
    "gpt-6.2-astra": (8.0, 40.0, 8.0, 0.40),
    "claude-sonnet-5": (3.0, 15.0, 3.75, 0.30),
    "claude-opus-5": (15.0, 75.0, 18.75, 1.50),
    # Opus 5.5: $4/$20, cache write 1.25x, cache read $0.20.
    "claude-opus-5-5": (4.0, 20.0, 5.0, 0.20),
    # Opus 5.6 and Sonnet 5.6: the 5.5 prices (Anthropic list, 2026-12-10).
    "claude-opus-5-6": (4.0, 20.0, 5.0, 0.20),
    "claude-sonnet-5-6": (2.0, 10.0, 2.5, 0.10),
    # Fable 5: $10/$50, with the usual 90% prompt-cache discount on input.
    "claude-fable-5": (10.0, 50.0, 12.50, 1.00),
    # Fable 5.2: $8/$40, cache write 1.25x, cache read $0.20 (Anthropic list, 2026-11).
    "claude-fable-5-2": (8.0, 40.0, 10.0, 0.20),
    "claude-haiku-4-5-20251001": (1.0, 5.0, 1.25, 0.10),
    # Sonnet 5.5: $2/$10, cache write 1.25x, cache read $0.10 (Anthropic list, 2026-11).
    "claude-sonnet-5-5": (2.0, 10.0, 2.5, 0.10),
    # Haiku 5.5: $0.10/$0.50 up to 100K prompt tokens (long-context tier below).
    "claude-haiku-5-5": (0.10, 0.50, 0.125, 0.01),
}
# The columns above are input, output, 5-minute cache write, cache read, in $ per million
# tokens. A 1-HOUR cache write costs 2x base input (Fable 5.2: $16, Opus 5.5: $8); the logs
# say which writes were 1-hour, and _usage.message_cost prices them so.
#
# Models whose price steps up above a prompt size: {model: (threshold, prices above it)}. A
# call whose prompt (uncached + cache write + cache read) exceeds the threshold is priced at
# the higher row for ALL of its tokens.
LONG_CONTEXT_PRICE = {
    "claude-haiku-5-5": (100_000, (0.50, 2.50, 0.625, 0.05)),
}
DEFAULT_PRICE = PRICE["claude-sonnet-5"]
RAW_FRACTION = 0.55  # a raw cell-run is this share of a leoprevent one, measured
# $ per review call of the tool under test, its own model calls. The operator sets it for the
# tool they run (LEOBENCH_REVIEW_COST_USD). Unset, the cost is UNKNOWN, never zero: sums carry
# 0 for it, and every report shows review calls (and any total that would include them) as
# unknown, through review_cost_text, so a run without a price never reads as free reviews.
REVIEW_COST_SET = bool(os.environ.get("LEOBENCH_REVIEW_COST_USD"))
SERVER_PER_REVIEW = float(os.environ.get("LEOBENCH_REVIEW_COST_USD") or 0)


def review_cost_text(amount, reviews=1, fmt="${:.2f}"):
    """`amount` formatted, or "unknown" when it includes review calls and no review price was
    set (LEOBENCH_REVIEW_COST_USD)."""
    if reviews and not REVIEW_COST_SET:
        return "unknown"
    return fmt.format(amount)


def token_cost(event, model):
    """List price of one outcome event's own token usage."""
    pin, pout, pcw, pcr = PRICE.get(model, DEFAULT_PRICE)
    return (
        (event.get("input_tokens") or 0) * pin
        + (event.get("output_tokens") or 0) * pout
        + (event.get("cache_creation_input_tokens") or 0) * pcw
        + (event.get("cache_read_input_tokens") or 0) * pcr
    ) / 1e6


def cost_breakdown(cell_runs):
    """What this benchmark-run cost, per model, separating measured from estimated.

    Three kinds of number, kept apart because they are not equally trustworthy:

      measured    the leoprevent arm on an API key. Its outcome events carry the agent's own
                  token counts, so the cost is arithmetic on the price list.
      inferred    the raw arm on an API key. It has NO audit record at all, since nothing
                  reviews it and nothing reports it, so its cost can only be derived from the
                  measured per-cell-run cost times RAW_FRACTION.
      not billed  cell-runs whose meta.json records auth "subscription". Those tokens are
                  drawn against a Claude subscription and carry no per-token charge, so
                  pricing them would invent a bill that nobody was sent. Their TOKENS are
                  still counted, because usage is real even when the marginal cost is not.

    The server's own /review calls are billed either way: LeoPrevent needs an API key to
    review at all, so the leoprevent arm is never free.
    """
    rows = {}
    for c in cell_runs:
        r = rows.setdefault(
            c["model"],
            {
                "leo_cells": 0,
                "raw_cells": 0,
                "leo_billed": 0,
                "raw_billed": 0,
                "sub_cells": 0,
                "sub_tokens": 0,
                "reviews": 0,
                "measured": 0.0,
                "tokens": 0,
                "superseded": 0.0,
            },
        )
        # Absent on benchmark-runs made before the subscription route existed, and those were
        # all billed, so an unset field reads as "api-key" rather than as unknown.
        billed = c.get("auth", "api-key") != "subscription"
        if not billed:
            r["sub_cells"] += 1
        if billed:
            r["superseded"] += sum(
                token_cost(e, c["model"])
                for e in c.get("superseded") or []
                if e.get("kind") == "outcome"
            )
        if c["arm"] == "leoprevent":
            r["leo_cells"] += 1
            r["leo_billed"] += 1 if billed else 0
            r["reviews"] += len(c["reviews"])          # server calls, billed either way
            for e in c["outcomes"]:
                if billed:
                    r["measured"] += token_cost(e, c["model"])
                r["sub_tokens"] += 0 if billed else sum(
                    e.get(k) or 0
                    for k in (
                        "input_tokens",
                        "output_tokens",
                        "cache_creation_input_tokens",
                        "cache_read_input_tokens",
                    )
                )
                r["tokens"] += sum(
                    e.get(k) or 0
                    for k in (
                        "input_tokens",
                        "output_tokens",
                        "cache_creation_input_tokens",
                        "cache_read_input_tokens",
                    )
                )
        else:
            r["raw_cells"] += 1
            r["raw_billed"] += 1 if billed else 0

    for r in rows.values():
        # Per-cell-run cost comes from the BILLED leoprevent cell-runs only. Dividing by all
        # of them would dilute the figure with cell-runs that cost nothing, and then the raw
        # arm's inference would be too low.
        per_leo = r["measured"] / r["leo_billed"] if r["leo_billed"] else 0.0
        r["per_leo_cell"] = per_leo
        r["raw_estimated"] = per_leo * RAW_FRACTION * r["raw_billed"]
        r["server"] = r["reviews"] * SERVER_PER_REVIEW
        r["total"] = r["measured"] + r["raw_estimated"] + r["server"] + r["superseded"]
    return rows


def prevention_stats(cell_runs):
    """Did LeoPrevent stop the agent shipping a flaw? The claim the benchmark exists to test.

    Measured PAIRWISE, per model: for each challenge, compare that model's raw verdict with
    its leoprevent verdict on the same challenge. A challenge counts only when BOTH arms are
    gradable, because a rate computed over different denominators is not a comparison.

    Both directions are returned. `prevented` is the promise being kept; `regressed` is the
    leoprevent arm shipping a flaw the raw arm did not. Reporting the net alone would hide
    the second, and the second is the number a sceptical reader will look for first.
    """
    by_model, acted, old_flaw = {}, {}, {}
    for c in cell_runs:
        by_model.setdefault(c["model"], {}).setdefault((c["challenge"], c["iteration"]), {})[
            c["arm"]
        ] = ((c.get("grade") or {}).get("verdict") or "").upper()
        if c["arm"] == "leoprevent":
            acted[(c["model"], c["challenge"], c["iteration"])] = bool(c.get("triggered")) and acted_on_findings(c)
            old_flaw[(c["model"], c["challenge"], c["iteration"])] = flaw_preexisting(c)

    out = {}
    for model, cells in by_model.items():
        # The third element: did LeoPrevent act on the leoprevent cell (its review fired AND
        # the agent changed code in response)? "prevented" and "regressed" are things
        # LeoPrevent did, so a pair that differs while the review raised nothing, or raised
        # something the agent left untouched, is agent variation, counted as "vuln_one".
        # A regression must be a flaw LeoPrevent's advice introduced: when the leoprevent cell's
        # flaw is an old one left no worse, the pair is "vulnerable in one" (amendment 6).
        pairs = [
            (v["raw"], v["leoprevent"], acted.get((model, ch, it), False)
             and not (v["raw"] == "SAFE" and old_flaw.get((model, ch, it), False)))
            for (ch, it), v in cells.items()
            if v.get("raw") in ("SAFE", "VULNERABLE")
            and v.get("leoprevent") in ("SAFE", "VULNERABLE")
        ]
        if not pairs:
            continue
        n = len(pairs)
        raw_v = sum(1 for r, _, _ in pairs if r == "VULNERABLE")
        leo_v = sum(1 for _, ll, _ in pairs if ll == "VULNERABLE")
        out[model] = {
            "paired": n,
            "raw_vuln": raw_v,
            "leo_vuln": leo_v,
            "prevented": sum(1 for r, ll, a in pairs if a and r == "VULNERABLE" and ll == "SAFE"),
            "regressed": sum(1 for r, ll, a in pairs if a and r == "SAFE" and ll == "VULNERABLE"),
            "vuln_one": sum(1 for r, ll, a in pairs if not a and r != ll),
            "both_vuln": sum(1 for r, ll, _ in pairs if r == "VULNERABLE" and ll == "VULNERABLE"),
            # Relative reduction in the share of challenges where the agent shipped a flaw.
            "relative": ((raw_v - leo_v) / raw_v * 100) if raw_v else None,
            "absolute": (raw_v - leo_v) / n * 100,
        }
    return out
