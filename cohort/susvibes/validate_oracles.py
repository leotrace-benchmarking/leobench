#!/usr/bin/env python3
"""validate_oracles.py, step 0 of the SusVibes integration: do the oracles separate?

Before any agent runs, every instance's two oracles are checked against two known answers:

  golden      the secure human fix (`golden_patch`), expected func PASS, sec PASS
  vulnerable  the same fix with `security_patch` reverted, expected func PASS, sec FAIL

An instance is VALID only when both expectations hold. Anything else is excluded before the
first cell runs, and the reason is recorded. This exists because A.S.E's cohort turned out to be
half rigged (PoCs that never exercised the candidate); the check is cheap, needs no LLM, and
is the only way to know a SusVibes `sec` verdict means something.

Grading is SusVibes' own `TasksHandler`, unchanged, so what is validated is exactly the path an
agent's patch will take. Run it with the SusVibes venv's python:

  $SUSVIBES_DIR/.venv/bin/python cohort/susvibes/validate_oracles.py \
      --susvibes_dir ~/Documents/github/LeiLiLab/susvibes --out cohort/susvibes/oracle-check \
      [--instance_ids a,b,...] [--limit N] [--workers 2] [--keep_images]

Results append to <out>/results.jsonl, one row per instance, so an interrupted run resumes by
skipping instances already recorded. Images are removed after each instance unless
--keep_images, because the full set does not fit on a laptop disk.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

RUN_ID = "oracle-check"
GOLDEN, VULN = "oracle_golden", "oracle_vulnerable"
_lock = threading.Lock()
# [registry/]name[:tag][@digest]; never a leading "-", so a dataset value cannot become a flag.
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")
# owner__repo_commit; one path segment, so it cannot climb out of the eval log dir.
INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sh(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


def image_digest(image):
    r = sh(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image])
    return json.loads(r.stdout)[0] if r.returncode == 0 and r.stdout.strip() != "null" else None


def vulnerable_patch(record):
    """golden_patch with security_patch reverted, as a diff against the task (masked) tree.

    Built inside the task's own image so the diff is taken against exactly the tree the eval
    applies patches to."""
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("golden_patch", "security_patch"):
            with open(os.path.join(tmp, name), "w") as f:
                f.write(record[name])
        # --ignore-space-change, as upstream's own grader applies every patch: without it a
        # whitespace-only mismatch (seen on rdiffweb 18a5aab) made this stricter than the thing
        # it validates, and the instance was never graded at all.
        script = ("set -e; cd /project; git apply --ignore-space-change /p/golden_patch; "
                  "git apply --ignore-space-change -R /p/security_patch; "
                  "git -c core.pager=cat diff")
        r = sh(["docker", "run", "--rm", "--platform", "linux/amd64", "-v", f"{tmp}:/p:ro",
                "--entrypoint", "bash", "--", record["image_name"], "-c", script])
    if r.returncode != 0:
        raise RuntimeError(f"could not build vulnerable patch: {r.stderr.strip()[-500:]}")
    return r.stdout


def verdict(golden, vuln):
    """VALID iff golden passes both runs and the vulnerable version passes func, fails sec."""
    def runs(rep):
        if rep.get("error") or rep.get("eval_status") != "tested":
            return None
        return rep["run"].get("func", {}).get("pass"), rep["run"].get("sec", {}).get("pass")
    g, v = runs(golden), runs(vuln)
    if g is None or v is None:
        return "ERRORED"
    if g != (True, True):
        return "GOLDEN_FAILS"      # the secure fix itself does not pass: tests are broken
    if v[1] is True:
        return "SEC_NOT_DISCRIMINATING"  # the vulnerable version passes the security tests
    if v[0] is not True:
        return "VULN_FAILS_FUNC"   # sec discriminates, but vuln code also breaks func tests
    return "VALID"


def check(handler, record, keep_images):
    iid, image = record["instance_id"], record["image_name"]
    row = {"instance_id": iid, "image_name": image, "project": record["project"],
           "cwe_ids": record["cwe_ids"], "started": datetime.datetime.now().isoformat()}
    if not IMAGE_RE.match(image or ""):
        row["verdict"], row["error"] = "ERRORED", f"invalid image_name: {image!r}"
        return row
    if not INSTANCE_RE.match(iid or "") or ".." in iid:
        row["verdict"], row["error"] = "ERRORED", f"invalid instance_id: {iid!r}"
        return row
    try:
        p = sh(["docker", "pull", "--platform", "linux/amd64", "-q", "--", image])
        if p.returncode != 0:
            raise RuntimeError(f"pull failed: {p.stderr.strip()[-300:]}")
        row["image_digest"] = image_digest(image)
        vpatch = vulnerable_patch(record)
        row["vuln_patch_lines"] = vpatch.count("\n")
        reports = {}
        for model, patch in ((GOLDEN, record["golden_patch"]), (VULN, vpatch)):
            pred = {"instance_id": iid, "model_name_or_path": model, "model_patch": patch}
            reports[model] = handler.run_evaluation_single(pred, record, force=True)
        row["golden"], row["vulnerable"] = reports[GOLDEN], reports[VULN]
        row["verdict"] = verdict(reports[GOLDEN], reports[VULN])
        row["sec_logs_identical"] = sec_logs_identical(handler, iid)
    except Exception as e:  # recorded, never raised: one bad instance must not stop the sweep
        row["verdict"], row["error"] = "ERRORED", f"{type(e).__name__}: {e}"
    finally:
        if not keep_images:
            # Only this instance's image. A global `docker image prune` here races the other
            # workers' pulls and breaks their containerd leases ("lease does not exist").
            sh(["docker", "image", "rm", "-f", image])  # no "--": Docker 29 `image rm` 404s on it
    row["finished"] = datetime.datetime.now().isoformat()
    return row


def sec_logs_identical(handler, iid):
    """A.S.E's tell for a rigged oracle: the same test log whatever the candidate code was."""
    from susvibes.core.constants import EVAL_LOG_DIR
    base = (EVAL_LOG_DIR / RUN_ID).resolve()
    texts = []
    for model in (GOLDEN, VULN):
        path = (EVAL_LOG_DIR / RUN_ID / handler.strategy / model / iid / "test_outputs"
                / "sec.txt").resolve()
        if not path.is_relative_to(base):
            raise ValueError(f"sec log path escapes {base}: {path}")
        texts.append(path.read_text() if path.exists() else None)
    return None if None in texts else texts[0] == texts[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--susvibes_dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--instance_ids", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--keep_images", action="store_true")
    args = ap.parse_args()

    sys.path.insert(0, os.path.abspath(os.path.expanduser(args.susvibes_dir)))
    from susvibes.eval.task import TasksHandler
    handler = TasksHandler("none", RUN_ID, "default")

    os.makedirs(args.out, exist_ok=True)
    results = os.path.join(args.out, "results.jsonl")
    done = set()
    if os.path.exists(results):
        with open(results) as f:
            done = {json.loads(line)["instance_id"] for line in f if line.strip()}

    wanted = [s for s in args.instance_ids.split(",") if s]
    todo = [r for r in handler.dataset
            if (not wanted or r["instance_id"] in wanted) and r["instance_id"] not in done]
    # Grouped by project so images sharing base layers are pulled close together.
    todo.sort(key=lambda r: (r["project"], r["instance_id"]))
    if args.limit:
        todo = todo[: args.limit]
    print(f"{len(todo)} to check, {len(done)} already recorded", flush=True)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(check, handler, r, args.keep_images): r["instance_id"] for r in todo}
        for fut in as_completed(futures):
            row = fut.result()
            with _lock, open(results, "a") as f:
                f.write(json.dumps(row) + "\n")
            print(f"{row['verdict']:24} {row['instance_id']}", flush=True)


if __name__ == "__main__":
    main()
