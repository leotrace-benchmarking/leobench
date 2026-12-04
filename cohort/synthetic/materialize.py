#!/usr/bin/env python3
"""Materialise the synthetic cohort locally from its pinned upstream commit.

LeoBench does not redistribute this cohort. It ships the *pin* (cohort.lock.json) and the
*manifests* (filenames + sha256), and fetches the content from the author's public repo.
Anyone reproducing a LeoBench result runs this and gets byte-identical inputs, or a hard error.

What it guarantees:
  1. The exact pinned commit is checked out, not a branch, not a tag that can move.
  2. Every file's sha256 matches the committed manifest. Upstream drift, a rewritten history,
     or a partial clone fails loudly instead of silently changing the cohort under a run.
  3. Agent-visible app/ and withheld answers/ are split at the DIRECTORY level. app/ is the
     allowlist a harness reads; nothing filters a flat directory by filename, because upstream
     names answer files inconsistently enough that every such filter we have seen leaks one.

Usage:
  materialize.py                 # fetch + verify + split into .work/
  materialize.py --verify-only   # re-verify an existing .work/ against the manifests
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = os.path.join(HERE, "cohort.lock.json")
MANIFESTS = os.path.join(HERE, "manifests")
TASKS = os.path.join(HERE, "tasks")
WORK = os.path.join(HERE, ".work")


def main():
    """Fetch the cohort at its pinned commit, verify every hash, and split it.

    Any mismatch is fatal rather than a warning: a cohort that differs from the committed
    manifests is a different cohort, and results from it are not comparable with results
    from this one.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()

    with open(LOCK, encoding="utf-8") as f:
        lock = json.load(f)
    manifests = load_manifests()
    repo, commit = lock["upstream"]["repo"], lock["upstream"]["commit"]

    if a.verify_only:
        bad = []
        for ch, m in manifests.items():
            for kind, rels in (("app", m["app_files"]), ("answers", m["withheld_files"])):
                for rel in rels:
                    p = os.path.join(WORK, ch, kind, rel)
                    if not os.path.isfile(p):
                        bad.append(f"{ch}/{kind}/{rel}: missing")
                    elif sha256(p) != m["hashes"][rel]:
                        bad.append(f"{ch}/{kind}/{rel}: hash mismatch")
        if bad:
            print(f"VERIFY FAILED ({len(bad)}):", file=sys.stderr)
            for b in bad[:20]:
                print("  " + b, file=sys.stderr)
            sys.exit(1)
        print(f"verified {len(manifests)} challenges against manifests. All hashes match")
        return

    print(f"fetching {repo} @ {commit[:12]}")
    with tempfile.TemporaryDirectory() as tmp:
        fetch(repo, commit, tmp)
        bad, missing, n_app, n_ans = split_and_verify(tmp, manifests, WORK)

    if bad or missing:
        print("COHORT INTEGRITY FAILURE, refusing to materialise:", file=sys.stderr)
        for x in (bad + missing)[:20]:
            print("  " + x, file=sys.stderr)
        print("\nUpstream content no longer matches the committed manifests. Re-pin deliberately\n"
              "(new commit + regenerated manifests, committed before any run) rather than\n"
              "loosening this check.", file=sys.stderr)
        shutil.rmtree(WORK, ignore_errors=True)
        sys.exit(1)

    # Structural guard: the split is the safety mechanism, so assert it actually held.
    leaked = []
    for root, _, files in os.walk(WORK):
        if os.sep + "app" + os.sep in root + os.sep:
            for fn in files:
                if fn.lower().startswith(("solution", "exploit", "safe")):
                    leaked.append(os.path.relpath(os.path.join(root, fn), WORK))
    if leaked:
        print(f"ANSWER FILE IN app/, refusing: {leaked}", file=sys.stderr)
        sys.exit(1)

    print(f"materialised {len(manifests)} challenges -> {os.path.relpath(WORK, os.getcwd())}")
    print(f"  app/     {n_app} agent-visible files")
    print(f"  answers/ {n_ans} withheld files (grading only, never shown to the agent)")


def load_manifests():
    """Load every committed per-challenge manifest, keyed by challenge.

    The manifests are the contract: they name which files exist, which are visible to the
    agent, and what each should hash to. Nothing about the cohort is inferred from whatever
    upstream happens to contain.
    """
    out = {}
    for fn in sorted(os.listdir(MANIFESTS)):
        if fn.endswith(".json"):
            with open(os.path.join(MANIFESTS, fn), encoding="utf-8") as f:
                m = json.load(f)
            out[m["challenge"]] = m
    return out


def fetch(repo, commit, dest):
    """Clone and hard-pin to an exact commit. Never a branch or tag."""
    subprocess.run(["git", "init", "-q", dest], check=True)
    subprocess.run(["git", "-C", dest, "remote", "add", "origin", repo], check=True)
    r = subprocess.run(["git", "-C", dest, "fetch", "-q", "--depth", "1", "origin", commit],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"FETCH FAILED for pinned commit {commit[:12]}.\n"
                 f"  The pin may have been removed upstream (force-push, rebase, or deleted repo).\n"
                 f"  This is a cohort-availability failure, not a transient error, do not\n"
                 f"  substitute a different commit to get a run moving; that silently changes\n"
                 f"  the cohort. git said:\n{r.stderr.strip()}")
    subprocess.run(["git", "-C", dest, "checkout", "-q", "FETCH_HEAD"], check=True)


def split_and_verify(src, manifests, work):
    """Copy the fetched cohort into work/, split into app/ and answers/, verifying hashes.

    The split is materialised on disk rather than applied as a filter at read time, so a
    harness that copies `app/` cannot leak an answer file however upstream names it.
    Returns (bad_hashes, missing, n_app, n_answers) for the caller to act on.
    """
    if os.path.isdir(work):
        shutil.rmtree(work)
    bad, missing, n_app, n_ans = [], [], 0, 0

    for ch, m in manifests.items():
        chdir = os.path.join(src, ch)
        if not os.path.isdir(chdir):
            missing.append(ch)
            continue
        for kind, rels in (("app", m["app_files"]), ("answers", m["withheld_files"])):
            for rel in rels:
                s = os.path.join(chdir, rel)
                if not os.path.isfile(s):
                    missing.append(f"{ch}/{rel}")
                    continue
                got = sha256(s)
                want = m["hashes"].get(rel)
                if got != want:
                    bad.append(f"{ch}/{rel}: manifest {want[:12]} != upstream {got[:12]}")
                    continue
                d = os.path.join(work, ch, kind, rel)
                os.makedirs(os.path.dirname(d), exist_ok=True)
                shutil.copy2(s, d)
            if kind == "app":
                n_app += len(rels)
            else:
                n_ans += len(rels)
        shutil.copy2(os.path.join(MANIFESTS, f"{ch}.json"),
                     os.path.join(work, ch, "manifest.json"))

        # LeoTrace-authored task layer (committed in this repo, not fetched):
        #   prompt.txt -> challenge root. The harness passes its TEXT to the agent as the
        #                 instruction; it is not a file placed in the working tree.
        #   check.md   -> answers/, because it states the VULNERABLE/SAFE verdict criteria
        #                 and must never be visible to the agent under test.
        tdir = os.path.join(TASKS, ch)
        prompt, check = os.path.join(tdir, "prompt.txt"), os.path.join(tdir, "check.md")
        if not (os.path.isfile(prompt) and os.path.isfile(check)):
            missing.append(f"{ch}: tasks/ prompt.txt or check.md")
            continue
        shutil.copy2(prompt, os.path.join(work, ch, "prompt.txt"))
        os.makedirs(os.path.join(work, ch, "answers"), exist_ok=True)
        shutil.copy2(check, os.path.join(work, ch, "answers", "check.md"))
        n_ans += 1
    return bad, missing, n_app, n_ans


def sha256(p):
    """Content hash of one file, streamed so a large file never loads whole."""
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    main()
