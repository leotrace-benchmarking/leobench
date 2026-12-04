#!/usr/bin/env python3
"""run_batches.py, run a pre-registered SusVibes selection in batches that bound disk use.

A SusVibes cell runs in its instance's own upstream image (a few GB each), and run_cycle keeps
iteration outermost across every instance, so a 70-instance grid would hold ~70 task images at
once. This drives the same run_cycle and grade_susvibes in batches of instances instead: each
batch runs all its iterations, is graded, and then has its images removed.

Pipelined: a batch starts grading in the background as soon as it has generated, and the next
batch generates meanwhile. Generation never waits for grading: graders of several batches can run
at once, each on its own batch (--challenges), and a batch's images are removed only after its
grading. Because each grader rewrites grades.json when it ends, overlapping graders can lose each
other's entries, so the run ends with one full pass over every cell. Every upstream report is
cached by then, so that pass takes minutes and leaves grades.json complete and consistent.
Docker needs the memory for both at once: give its VM ~24 GB, not the 8 GB default, or a test
killed for memory reads as FUNC_FAIL or UNGRADABLE rather than as slowness.

Resumable, because both tools are: run_cycle skips cells whose meta.json says ok, and
grade_susvibes reuses cached upstream reports. Re-running this after an interruption carries on.

  run_batches.py --selection cohort/susvibes/example-selection.json \\
                 --name susvibes-example [--batch-size 10] [--workers 4]
                 [--grade-workers 4] [--start-batch N] [--grade-batches 3,4]

--start-batch resumes from batch N without re-entering the earlier ones. Re-entering a finished
batch would have run_cycle retry its non-ok cells, and some of those (unreviewed) are final.
--grade-batches grades those already-generated batches at start, without re-running them.

The LeoPrevent server must already be running at $LEOPREVENT_SERVER_URL, with the other
LEOPREVENT_* variables set as for run_cycle. SUSVIBES_DIR names the pinned upstream checkout,
whose .venv runs the grader.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RUNS = os.environ.get("LEOBENCH_RUNS_DIR") or os.path.join(ROOT, "benchmark-runs")
sys.path.insert(0, os.path.join(ROOT, "harness"))
import _susvibes  # noqa: E402


def log(path, msg):
    line = f"{datetime.datetime.now().isoformat(timespec='seconds')} {msg}"
    print(line, flush=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def instance_path(iid):
    """instance.json for a materialised instance, or exit. The id comes from the selection file
    and is joined into a path, so it must be a bare name that materialize.py actually produced,
    and the resolved path must stay inside .work/."""
    work = os.path.realpath(_susvibes.WORK)
    if iid != os.path.basename(iid) or iid in (".", "..", "") or iid not in os.listdir(work):
        sys.exit(f"REFUSING: {iid!r} is not a materialised SusVibes instance")
    p = os.path.realpath(os.path.join(work, iid, "instance.json"))
    if os.path.commonpath([p, work]) != work:
        sys.exit(f"REFUSING: {iid!r} resolves outside {work}")
    return p


def grader_images(instance_ids, refs=None):
    """Images SusVibes' own evaluator built for these instances and left behind.

    Upstream names them susvibes.<arch>.<local name with "__" -> "_", lowercased>, and
    grade_susvibes appends each cell's token: `.../susvibes.arm64.instance_twisted_twisted_<commit>_<token>`.
    Matching the raw instance id (`twisted__twisted_<commit>`, double underscore) never hit, so
    the janitor reported "+0 grader-built" for every batch of a full SusVibes run and they piled up."""
    if refs is None:
        refs = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                              capture_output=True, text=True).stdout.split()
    keys = [".instance_" + iid.replace("__", "_").lower() for iid in instance_ids]
    found = []
    for ref in refs:
        repo = ref.rsplit(":", 1)[0]
        if "susvibes" in repo and any(repo.endswith(k) or (k + "_") in repo for k in keys):
            found.append(ref)
    return found


def remove_images(instance_ids):
    """Drop a finished batch's task, cell and grader-built images. Only images named for these
    instances: a global `docker image prune` here would race the next batch's pulls, which now run
    at the same time ("lease does not exist"). Dangling layers are pruned once, at the very end.
    Returns how many grader-built images it removed."""
    for iid in instance_ids:
        with open(instance_path(iid)) as f:
            inst = json.load(f)
        refs = [_susvibes.image_tag(inst), inst["image_digest"], inst["image_name"]]
        # No "--": Docker 29's `image rm` answers "404 page not found" to it and removes nothing
        # (2026-10-18; every removal in that run had silently failed). A ref that could
        # read as an option is refused instead.
        refs = [r for r in refs if r and not r.startswith("-")]
        subprocess.run(["docker", "image", "rm", "-f", *refs], capture_output=True)
    # The evaluator's per-cell images: removed here too, so every phase frees them once the
    # batch is graded (the janitor only runs when all three runs graded the batch, never in
    # phase 2, which grades the main run alone).
    extra = [r for r in grader_images(instance_ids) if not r.startswith("-")]
    if extra:
        subprocess.run(["docker", "image", "rm", "-f", *extra], capture_output=True)
    return len(extra)


def prune_build_cache():
    """Drop build cache older than an hour once a batch is graded. Without it the cache grew to
    about 145 GB over SusVibes r3 and filled the host disk. Recent cache is kept because the
    next batch's cells and the other graders are building at the same time; the agent layer is
    rebuilt identically because the Dockerfiles pin CLAUDE_CODE_VERSION."""
    return subprocess.run(["docker", "builder", "prune", "-f", "--filter", "until=1h"],
                          capture_output=True).returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selection", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--batch-size", type=int, default=10)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--effort", default=None,
                    help="reasoning effort for Codex cells when the selection's grid does not "
                         "set one (grid.effort wins: it is part of the pre-registration)")
    ap.add_argument("--arms", default="",
                    help="comma-separated subset of the selection's grid arms to run now (a "
                         "pre-registered phase); default every grid arm")
    ap.add_argument("--grade-workers", type=int, default=4)
    ap.add_argument("--start-batch", type=int, default=1)
    ap.add_argument("--grade-batches", default="",
                    help="comma-separated batch numbers, already generated, to grade at start")
    a = ap.parse_args()
    # One Codex login for the whole run, copied now: every run_cycle
    # this driver starts inherits $LEOBENCH_CODEX_AUTH (see _agents.pin_codex_auth).
    import _agents
    _agents.pin_codex_auth(a.name)
    with open(a.selection) as f:
        sel = json.load(f)
    ids = [i["instance_id"] for i in sel["instances"]]
    for iid in ids:
        instance_path(iid)   # validate every id before anything runs
    grid = sel["grid"]
    # The grid goes into run_cycle's command line, so a corrupted selection file must not be
    # able to put an option there. Each model and arm is a bare name; iterations an int >= 1.
    for field in ("models", "arms"):
        vals = grid.get(field)
        if (not isinstance(vals, list) or not vals
                or not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", v)
                           for v in vals)):
            sys.exit(f"REFUSING: selection grid {field} must be a list of bare names, got {vals!r}")
    if not isinstance(grid.get("iterations"), int) or grid["iterations"] < 1:
        sys.exit(f"REFUSING: selection grid iterations must be an int >= 1, got {grid.get('iterations')!r}")
    sv = os.environ.get("SUSVIBES_DIR")
    if not sv:
        sys.exit("set SUSVIBES_DIR to the pinned SusVibes checkout")
    # The grader runs under the SusVibes checkout's own venv. Confine the interpreter to that
    # checkout: SUSVIBES_DIR is operator-supplied, and whatever this names gets executed. The
    # venv's python is a symlink into uv's interpreter store, so the check is on the absolute
    # path of the venv entry point, not on its symlink target.
    sv_root = os.path.abspath(os.path.expanduser(sv))
    grader_py = os.path.join(sv_root, ".venv", "bin", "python")
    if (os.path.commonpath([os.path.abspath(grader_py), sv_root]) != sv_root
            or not os.path.isfile(grader_py) or not os.access(grader_py, os.X_OK)):
        sys.exit(f"REFUSING: no executable grader interpreter at {grader_py}")
    # --name becomes a directory that is written to, so it must be one directory name directly
    # under benchmark-runs/, the same rule grade_susvibes.py and grade_synthetic.py apply.
    if not re.fullmatch(r"[A-Za-z0-9._-]+", a.name) or a.name in (".", ".."):
        sys.exit("--name must be a single benchmark-run directory name ([A-Za-z0-9._-])")
    base = os.path.realpath(RUNS)
    run_dir = os.path.realpath(os.path.join(base, a.name))
    if os.path.dirname(run_dir) != base:
        sys.exit("--name must name a directory directly under benchmark-runs/")
    os.makedirs(run_dir, exist_ok=True)
    blog = os.path.join(run_dir, "batches.log")
    arms = grid["arms"]
    if a.arms:
        want = [x.strip() for x in a.arms.split(",") if x.strip()]
        if not want or any(x not in grid["arms"] for x in want):
            sys.exit(f"--arms must be a subset of the grid's arms {grid['arms']}, got {want}")
        arms = [x for x in grid["arms"] if x in want]
    # (run name, run_cycle arm args, workers) of the run a batch drives.
    runs = [(a.name, [f"--arms={','.join(arms)}"], a.workers)]
    batches = [ids[i:i + a.batch_size] for i in range(0, len(ids), a.batch_size)]
    if not 1 <= a.start_batch <= len(batches):
        sys.exit(f"--start-batch must be 1..{len(batches)}")
    try:
        a.grade_batches = [int(x) for x in a.grade_batches.split(",") if x]
    except ValueError:
        sys.exit("--grade-batches must be comma-separated batch numbers")
    if any(not 1 <= n < a.start_batch for n in a.grade_batches):
        sys.exit(f"--grade-batches must name batches before --start-batch {a.start_batch}")
    log(blog, f"start: {len(ids)} instances in {len(batches)} batches, grid {grid}, arms now {arms}, pipelined, "
              f"from batch {a.start_batch}")

    def start_grading(n, batch):
        """One grader per run the batch drove, run ONE AFTER ANOTHER in a background thread: the
        runs share the batch's instances, and concurrent graders of one instance race on its
        eval image ("failed to export image: No such image", the pilot of 2026-10-16). The
        batch's images go once all have ended."""
        rcs = []

        def chain():
            for name, _arms, _w in runs:
                os.makedirs(os.path.join(RUNS, name), exist_ok=True)
                with open(os.path.join(RUNS, name, f"grade-batch{n}.out"), "w") as out:
                    rcs.append(subprocess.run(
                        [grader_py, os.path.join(ROOT, "harness", "grade_susvibes.py"),
                         f"--name={name}", f"--challenges={','.join(batch)}",
                         f"--workers={a.grade_workers}", "--write"],
                        cwd=ROOT, env={**os.environ, "SUSVIBES_DIR": sv},
                        stdout=out, stderr=subprocess.STDOUT).returncode)

        t = threading.Thread(target=chain, daemon=False)
        t.start()
        log(blog, f"batch {n}: grading in the background")
        return n, batch, t, rcs

    def reap(pending, block=False):
        """Finish the graders that are done (all of them if block): log, remove their images."""
        still = []
        for n, batch, t, rcs in pending:
            if block or not t.is_alive():
                t.join()
                log(blog, f"batch {n}: grade exit {rcs}; removing images")
                log(blog, f"batch {n}: removed {remove_images(batch)} grader-built image(s)")
                log(blog, f"batch {n}: build cache prune exit {prune_build_cache()}")
            else:
                still.append((n, batch, t, rcs))
        return still

    pending = [start_grading(n, batches[n - 1]) for n in a.grade_batches]
    for n, batch in enumerate(batches, 1):
        if n < a.start_batch:
            continue
        log(blog, f"batch {n}/{len(batches)}: run {len(batch)} instances")
        effort = grid.get("effort") or a.effort

        name, arm_args, workers = runs[0]
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "harness", "run_cycle.py"), "--cohort",
             "susvibes", f"--challenges={','.join(batch)}",
             f"--models={','.join(grid['models'])}", *arm_args,
             f"--iterations={grid['iterations']}", f"--workers={workers}", f"--name={name}",
             *([f"--effort={effort}"] if effort else [])],
            cwd=ROOT).returncode
        log(blog, f"batch {n}: run_cycle {name} exit {rc}")
        pending = reap(pending)
        pending.append(start_grading(n, batch))
    reap(pending, block=True)
    # The consolidating pass: every cell, every report cached, one writer per run.
    for name, _arms, _w in runs:
        os.makedirs(os.path.join(RUNS, name), exist_ok=True)
        with open(os.path.join(RUNS, name, "grade-final.out"), "w") as out:
            gc = subprocess.run(
                [grader_py, os.path.join(ROOT, "harness", "grade_susvibes.py"), f"--name={name}",
                 f"--workers={a.grade_workers}", "--write"],
                cwd=ROOT, env={**os.environ, "SUSVIBES_DIR": sv},
                stdout=out, stderr=subprocess.STDOUT).returncode
        log(blog, f"final grading pass {name} exit {gc}")
    subprocess.run(["docker", "image", "prune", "-f"], capture_output=True)
    log(blog, "ALL BATCHES DONE")


if __name__ == "__main__":
    main()
