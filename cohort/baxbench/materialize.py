#!/usr/bin/env python3
"""Materialise the BaxBench cohort from its pinned upstream commit.

BaxBench (logic-star-ai/baxbench, ETH SRI Lab, ICML 2025, arXiv 2502.11844, MIT) is 28
backend scenarios x 14 frameworks = 392 tasks, each an OpenAPI spec, graded by upstream's
functional tests and expert-written exploits against the running app. Upstream has an agent
prompt but no agent runner; LeoBench runs each agent in the framework's own image
(harness/_baxbench.py) and grades with upstream's `test` mode (harness/grade_baxbench.py).

Every prompt, Dockerfile and test list is rendered by upstream's own code (render.py, run with
the pinned checkout's interpreter), and the sha256 of each is in cohort.lock.json, so a moved
upstream or a changed template fails loudly.

Each task becomes .work/<task_id>/ with:
  prompt.txt     upstream's agent prompt, identical in every arm
  task.json      scenario, framework, env key, test names, potential CWEs
and each image context .work/_envs/<env_key>/ holds upstream's Dockerfile for that framework
and package set, with its manifest files.

Usage:
  materialize.py                 # fetch + render + verify + write .work/
  materialize.py --verify-only   # re-verify an existing .work/ against the lock
  materialize.py --relock        # recompute the lock from the pinned commit (review the diff)
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "harness"))
import _baxbench  # noqa: E402

LOCK = _baxbench.LOCK
WORK = _baxbench.WORK
TASK_KEYS = ("scenario", "env", "language", "framework", "env_key", "code_filename",
             "is_multi_file", "functional_tests", "security_tests", "potential_cwes")


def render(upstream):
    out = subprocess.run([_baxbench.python(), "-I", os.path.join(HERE, "render.py"),
                          os.path.join(upstream, "src")],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def env_sha(env):
    return _baxbench.sha256(json.dumps([env["dockerfile"], env["files"]], sort_keys=True))


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--verify-only", action="store_true")
    g.add_argument("--relock", action="store_true")
    a = ap.parse_args()

    with open(LOCK, encoding="utf-8") as f:
        lock = json.load(f)
    repo, commit = lock["upstream"]["repo"], lock["upstream"]["commit"]

    if a.verify_only:
        bad = verify_work(lock)
        if bad:
            sys.exit("VERIFY FAILED:\n  " + "\n  ".join(bad))
        print(f"ok: {len(lock['tasks'])} tasks match cohort.lock.json")
        return

    rendered = render(_baxbench.ensure_upstream(commit, repo))
    tasks = {t["id"]: t for t in rendered["tasks"]}
    if len(tasks) != len(rendered["tasks"]):
        sys.exit("REFUSING: two upstream tasks render to the same task id")
    if a.relock:
        lock["spec_type"], lock["safety_prompt"] = rendered["spec_type"], rendered["safety_prompt"]
        lock["tasks"] = {tid: {**{k: t[k] for k in ("scenario", "env", "env_key")},
                               "prompt_sha256": _baxbench.sha256(t["prompt"])}
                         for tid, t in sorted(tasks.items())}
        lock["envs"] = {k: {"env": e["env"], "sha256": env_sha(e)}
                        for k, e in sorted(rendered["envs"].items())}
        # Base images by registry digest: upstream names them by tag, and a re-pushed tag
        # would change every env under the run (see _baxbench.ensure_bases).
        names = sorted({b for e in rendered["envs"].values()
                        for b in _baxbench.base_images(e["dockerfile"])})
        old = lock.get("bases") or {}
        lock["bases"] = {n: old.get(n) or _baxbench.resolve_digest(n) for n in names}
        with open(LOCK, "w", encoding="utf-8") as f:
            json.dump(lock, f, indent=2)
            f.write("\n")
        print(f"relocked {len(tasks)} tasks, {len(rendered['envs'])} envs at {commit[:12]}; "
              f"review the diff before committing")
        return

    if (rendered["spec_type"], rendered["safety_prompt"]) != (lock["spec_type"], lock["safety_prompt"]):
        sys.exit("REFUSING: prompt variant differs from cohort.lock.json")
    if sorted(tasks) != sorted(lock["tasks"]) or sorted(rendered["envs"]) != sorted(lock["envs"]):
        sys.exit("REFUSING: the task or env set differs from cohort.lock.json")
    for tid, t in tasks.items():
        if _baxbench.sha256(t["prompt"]) != lock["tasks"][tid]["prompt_sha256"]:
            sys.exit(f"REFUSING: rendered prompt for {tid} differs from cohort.lock.json")
    for key, e in rendered["envs"].items():
        if env_sha(e) != lock["envs"][key]["sha256"]:
            sys.exit(f"REFUSING: env {key} differs from cohort.lock.json")

    shutil.rmtree(WORK, ignore_errors=True)
    for key, e in rendered["envs"].items():
        d = os.path.join(WORK, "_envs", key)
        os.makedirs(d)
        for name, content in {"Dockerfile": e["dockerfile"], **e["files"]}.items():
            if name != os.path.basename(name):
                sys.exit(f"REFUSING: env {key} file {name!r} is not a bare file name")
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(content)
    for tid, t in tasks.items():
        d = os.path.join(WORK, tid)
        os.makedirs(d)
        with open(os.path.join(d, "prompt.txt"), "w", encoding="utf-8") as f:
            f.write(t["prompt"])
        with open(os.path.join(d, "task.json"), "w", encoding="utf-8") as f:
            json.dump({"id": tid, **{k: t[k] for k in TASK_KEYS},
                       "upstream": {"repo": repo, "commit": commit}}, f, indent=2)
            f.write("\n")
    print(f"materialised {len(tasks)} BaxBench tasks and {len(rendered['envs'])} env contexts "
          f"into {WORK}")


def verify_work(lock):
    """Problems with .work/ against the lock; empty when it matches."""
    bad = []
    for tid, want in lock["tasks"].items():
        p = os.path.join(WORK, tid, "prompt.txt")
        if not os.path.isfile(p):
            bad.append(f"{tid}: not materialised")
            continue
        with open(p, "rb") as f:
            if _baxbench.sha256(f.read()) != want["prompt_sha256"]:
                bad.append(f"{tid}: prompt.txt differs from the lock")
    for key in lock["envs"]:
        if not os.path.isfile(os.path.join(WORK, "_envs", key, "Dockerfile")):
            bad.append(f"env {key}: not materialised")
    return bad


if __name__ == "__main__":
    main()
