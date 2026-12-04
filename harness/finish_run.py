#!/usr/bin/env python3
"""finish_run.py, shrink a finished benchmark-run on disk without changing what any tool reads.

Benchmark-runs filled the Mac's disk and stalled runs mid-way (2026-10-14). Most
of the bulk is duplication, not data: every cell carries the same tool installs (tool
binaries, the same hooks and plugin caches), every A.S.E cycle carries a copy of
its task repo, and every arm keeps its own raw_repo clone of the same upstream repos.
This step removes the duplication and leaves every path in place:

  raw_repo    each raw_repo/<owner>__<repo> (and _raw_repo/...) git clone is fetched into one
              shared bare clone per upstream repo under the repo cache, and replaced by a symlink
              to it. Only after checking that every base_commit and patch_commit the --dataset
              names for that repo resolves there to the same commit as in the run's clone; a
              repo with any commit missing, or with no dataset entry, keeps its clone. The
              reports only `git show <commit>:<file>` in these clones, which a bare clone serves.
  compress    APFS transparent compression, in place, when `afsctool` is installed
              (`brew install afsctool`). Readers see the same bytes. Skipped otherwise:
              `ditto --hfsCompression` silently stores files uncompressed on this macOS.
  dedupe      identical files are replaced by APFS clones of one of them. Unlike a hardlink a
              clone is copy-on-write, so a later write to one path (a resumed cell rewriting its
              log) can never change another. Each replaced file keeps its mode and mtime.
  --docker    also removes leftover runtime-grading images (rtg*) and build cache older than an
              hour. Host-wide, not per run, so it is opt-in.

Nothing is deleted outright: per-cell installs stay where they are (deduped, they cost nothing),
so classifiers, reports, grading and verify_local.sh read the same files as before.

Dry run by default: prints what each step would do. --apply does it, and refuses while a running
container still mounts a path inside the run. A run with a symlinked raw_repo entry can no longer
generate into that repo: the A.S.E fork refuses, and says how to restore a working clone.

Usage:
  finish_run.py --out <A.S.E outputs/<run>> --dataset <fork>/data/<cohort>.json [--apply]
  finish_run.py --name <benchmark-run> [--apply] [--docker]
"""
import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _clone

from _paths import BENCHMARK_RUNS_DIR, RUN_LOG, resolve_out, tee_output, write_json

RAW_REPO_DIRS = ("raw_repo", "_raw_repo")
DEFAULT_REPO_CACHE = os.path.join(BENCHMARK_RUNS_DIR, "_repo-cache")
RECORD = "_finish_run.json"
# Every non-empty file holds at least one 4 KiB block of its own, and a clone shares it, so small
# files count too: a run's cycle repos are millions of them (3.4M duplicates, ~13 GiB, in the
# ase38 run). Empty files hold no blocks.
DEFAULT_MIN_DEDUPE = 1
_TMP_SUFFIX = ".leobench-finish"


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def git(*args, cwd=None, check=True):
    # never -q on fetch: a failure's reason is in stderr, and it ends up in the record
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=check)


# --- raw_repo -> shared clone cache -----------------------------------------------------------

def find_raw_repo_dirs(out, max_depth=4):
    """Every raw_repo/_raw_repo directory under `out`, without following symlinks."""
    found = []
    base = out.rstrip(os.sep).count(os.sep)
    for root, dirs, _ in os.walk(out):
        for d in list(dirs):
            if d in RAW_REPO_DIRS and not os.path.islink(os.path.join(root, d)):
                found.append(os.path.join(root, d))
        dirs[:] = [d for d in dirs if d not in RAW_REPO_DIRS]
        if root.count(os.sep) - base >= max_depth:
            dirs[:] = []
    return sorted(found)


def dataset_commits(paths):
    """{"owner__repo": {rev, ...}} from A.S.E dataset files (base_commit and patch_commit).

    A base_commit may be a rev expression (`<sha>^`), so each is kept as the dataset spells it
    and resolved with git rather than compared as text."""
    want = collections.defaultdict(set)
    for p in paths or ():
        with open(p, encoding="utf-8") as f:
            rows = json.load(f)
        if isinstance(rows, dict):
            rows = list(rows.values())
        for r in rows:
            name = str(r.get("repo", "")).replace("/", "__")
            for k in ("base_commit", "patch_commit"):
                rev = str(r.get(k) or "").strip()
                if name and rev:
                    want[name].add(rev)
    return want


# What a dataset rev may look like before it reaches git: a sha, or a tag or branch name made of
# the characters such names use in practice, optionally with ^/~ suffixes (`<sha>^`, `v2.9.2`,
# `releases/lucene-solr/6.5.1`). Anything else, or a leading `-` git could read as an option,
# never resolves, so its repo keeps its clone.
_REV = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/+-]*(?:[~^][0-9~^]*)?")


def valid_rev(rev):
    return bool(_REV.fullmatch(rev)) and ".." not in rev


def resolve(repo, rev):
    if not valid_rev(rev):
        return None
    r = git("rev-parse", "--verify", "-q", "--end-of-options", f"{rev}^{{commit}}", cwd=repo,
            check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def dataset_tags(clone, revs):
    """The tag names among a repo's dataset revs (`v2.9.2`, `v2.9.2^`), as tags of this clone."""
    tags = set()
    for rev in filter(valid_rev, revs):
        name = re.sub(r"[\^~][0-9^~]*$", "", rev)
        if not re.fullmatch(r"[0-9a-f]{7,40}", name) and git(
                "rev-parse", "-q", "--verify", f"refs/tags/{name}", cwd=clone, check=False).returncode == 0:
            tags.add(name)
    return sorted(tags)


def cache_repo(clone, cache_dir, revs=()):
    """Fetch every ref and HEAD of the run's clone into the shared bare clone; return its path.

    Branches and tags land under refs/leobench/<clone key>/ so two runs' clones (cloned on
    different days, so with different tips, and some upstreams move tags such as mlflow's
    `model-catalog/latest`) never overwrite each other's refs, and nothing they reference can be
    garbage-collected. The tags the dataset names (`revs`, e.g. `v2.9.2`) also keep their own
    names, because the reports pass that spelling to git. Those are fetched unforced, so one that
    moved between two runs' clones fails the fetch (the clone is kept) rather than silently
    changing what an earlier linked run reads.

    Reftable refs: some upstreams have branches differing only in case, which the default refs
    backend cannot store on macOS's case-insensitive filesystem (ESAPI, 2026-10-16)."""
    name = os.path.basename(clone)
    cached = os.path.join(cache_dir, f"{name}.git")
    if not os.path.isdir(cached):
        os.makedirs(cache_dir, exist_ok=True)
        git("init", "--bare", "-q", "--ref-format=reftable", cached)
        git("config", "gc.auto", "0", cwd=cached)   # the refs below are the only thing keeping old runs readable
    key = hashlib.sha1(os.path.realpath(clone).encode()).hexdigest()[:12]
    ns = f"refs/leobench/{key}"
    git("fetch", "--no-tags", os.path.abspath(clone), f"+HEAD:{ns}/HEAD",
        f"+refs/heads/*:{ns}/heads/*", f"+refs/remotes/*:{ns}/remotes/*",
        f"+refs/tags/*:{ns}/tags/*",
        *(f"refs/tags/{t}:refs/tags/{t}" for t in dataset_tags(clone, revs)), cwd=cached)
    # The first clone's checked-out branch also becomes the cache's HEAD, so `git clone <cache>`
    # (how the fork's refusal says to restore a working clone) checks out what a fresh clone
    # would. Best effort: it only serves that restore, never a report.
    branch = git("symbolic-ref", "-q", "--short", "HEAD", cwd=clone, check=False).stdout.strip()
    unborn = git("rev-parse", "-q", "--verify", "HEAD", cwd=cached, check=False).returncode
    if branch and unborn:
        git("update-ref", f"refs/heads/{branch}", f"{ns}/HEAD", cwd=cached, check=False)
        git("symbolic-ref", "HEAD", f"refs/heads/{branch}", cwd=cached, check=False)
    return cached


def plan_raw_repo(clone, want):
    """(ok, reason): whether this clone may be replaced by the cache, judged in the clone itself."""
    if not os.path.isdir(os.path.join(clone, ".git")):
        return False, "not a git clone"
    revs = want.get(os.path.basename(clone))
    if not revs:
        return False, "no dataset entry names this repo (pass --dataset)"
    missing = sorted(r for r in revs if resolve(clone, r) is None)
    if missing:
        return False, f"{len(missing)} dataset commit(s) not in the run's clone either: {missing[:3]}"
    return True, f"{len(revs)} dataset commit(s)"


def link_raw_repo(clone, cached, want):
    """Replace `clone` by a symlink to `cached` once every dataset commit resolves identically
    there. The clone is renamed aside first and deleted only after the link is in place."""
    revs = want[os.path.basename(clone)]
    for rev in revs:
        here, there = resolve(clone, rev), resolve(cached, rev)
        if here != there:
            return False, f"{rev} resolves to {there or 'nothing'} in the cache, {here} in the run"
        git("update-ref", f"refs/leobench/keep/{here}", here, cwd=cached)
    aside = clone + _TMP_SUFFIX
    os.rename(clone, aside)
    try:
        os.symlink(os.path.abspath(cached), clone)
    except OSError:
        os.rename(aside, clone)
        raise
    shutil.rmtree(aside)
    return True, f"linked, {len(revs)} commit(s) verified"


def step_raw_repo(out, datasets, cache_dir, apply):
    want = dataset_commits(datasets)
    rows = []
    for rr in find_raw_repo_dirs(out):
        for name in sorted(os.listdir(rr)):
            clone = os.path.join(rr, name)
            if os.path.islink(clone) or not os.path.isdir(clone) or name.endswith(_TMP_SUFFIX):
                continue
            ok, why = plan_raw_repo(clone, want)
            if ok and apply:
                try:
                    cached = cache_repo(clone, cache_dir, want[name])
                    ok, why = link_raw_repo(clone, cached, want)
                except subprocess.CalledProcessError as e:
                    tail = (e.stderr or "").strip().splitlines()[-1:] or [f"exit {e.returncode}"]
                    ok, why = False, f"git {e.cmd[1]} failed: {tail[0]}"
            rows.append({"clone": os.path.relpath(clone, out), "linked" if apply else "linkable": ok,
                         "why": why})
            print(f"  {'link' if ok else 'keep'}  {os.path.relpath(clone, out)}: {why}")
    if not rows:
        print("  no raw_repo clones")
    return rows


# --- compression -------------------------------------------------------------------------------

def step_compress(out, apply):
    tool = shutil.which("afsctool")
    if not tool:
        print("  skipped: afsctool is not installed (brew install afsctool)")
        return {"skipped": "afsctool not installed"}
    if not apply:
        print(f"  would run {tool} -c on the run")
        return {"tool": tool}
    # Everything but this process's own log and record: tee_output keeps harness.log open, and a
    # write to it after afsctool compressed it fails with EPERM, which killed finish_run before its
    # dedupe step (2026-10-24).
    targets = [os.path.join(out, n) for n in sorted(os.listdir(out))
               if n not in (RUN_LOG, RECORD) and not n.startswith("-")]
    if not targets:
        return {"tool": tool, "exit": 0}
    r = subprocess.run([tool, "-c", *targets], capture_output=True, text=True)
    print(f"  {tool} -c: exit {r.returncode}")
    if r.returncode:
        print(r.stderr.strip()[-2000:])
    return {"tool": tool, "exit": r.returncode}


# --- dedupe ------------------------------------------------------------------------------------

def _digest(path, chunk=1 << 20):
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.digest()


def duplicate_groups(out, min_size):
    """Lists of paths with identical content, at least `min_size` bytes, under `out`.

    Symlinks are never followed (raw_repo links into the shared cache, which is not this run's to
    rewrite) and hardlinked files are left alone (replacing one name would split the link)."""
    by_size = collections.defaultdict(list)
    for root, dirs, files in os.walk(out):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))
                   and not d.endswith(_TMP_SUFFIX)]
        for fn in files:
            p = os.path.join(root, fn)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if (stat.S_ISREG(st.st_mode) and st.st_size >= min_size and st.st_nlink == 1
                    and not fn.endswith(_TMP_SUFFIX)):
                by_size[st.st_size].append(p)
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_hash = collections.defaultdict(list)
        for p in paths:
            try:
                by_hash[_digest(p)].append(p)
            except OSError:
                continue
        for group in by_hash.values():
            if len(group) > 1:
                yield size, sorted(group)


def replace_with_clone(canon, dup):
    """Make `dup` an APFS clone of `canon` (same bytes), keeping dup's mode and timestamps.
    False when this filesystem cannot clone; dup is then left exactly as it was."""
    st = os.lstat(dup)
    # A fresh private directory beside dup, swapped in with one atomic rename: no fixed temp name
    # that a leftover or another process could occupy.
    tmpdir = tempfile.mkdtemp(prefix=".dedupe-", suffix=_TMP_SUFFIX, dir=os.path.dirname(dup))
    try:
        tmp = os.path.join(tmpdir, "f")
        if not _clone.clonefile(canon, tmp):
            return False
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, dup)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return True


def step_dedupe(out, min_size, apply):
    files = groups = 0
    saved = 0
    for _size, group in duplicate_groups(out, min_size):
        groups += 1
        canon, dups = group[0], group[1:]
        for dup in dups:
            # allocated, not logical, bytes: what the copy really held on disk
            held = os.lstat(dup).st_blocks * 512
            if apply and not replace_with_clone(canon, dup):
                print("  stopped: this filesystem cannot clone files")
                return {"groups": groups, "files": files, "bytes": saved, "stopped": "no clonefile"}
            files += 1
            saved += held
            if files % 100_000 == 0:
                print(f"  ... {files} files, {human(saved)}")
    verb = "cloned" if apply else "would clone"
    print(f"  {verb} {files} duplicate file(s) in {groups} group(s), {human(saved)} allocated "
          f"to the copies")
    return {"groups": groups, "files": files, "bytes": saved}


# --- docker ------------------------------------------------------------------------------------

def step_docker(apply):
    r = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}"],
                       capture_output=True, text=True)
    if r.returncode:
        print(f"  skipped: docker unavailable ({r.stderr.strip()[:200]})")
        return {"skipped": "docker unavailable"}
    rtg = [line.split()[1] for line in r.stdout.splitlines() if line.startswith("rtg")]
    if not apply:
        print(f"  would remove {len(rtg)} rtg* image(s) and build cache older than 1h")
        return {"rtg_images": len(rtg)}
    removed = 0
    for image_id in sorted(set(rtg)):
        # an image a running grader still uses fails to remove, which is the point
        removed += subprocess.run(["docker", "image", "rm", image_id],
                                  capture_output=True).returncode == 0
    prune = subprocess.run(["docker", "builder", "prune", "-f", "--filter", "until=1h"],
                           capture_output=True).returncode
    print(f"  removed {removed} of {len(rtg)} rtg* image(s); build cache prune exit {prune}")
    return {"rtg_images": len(rtg), "removed": removed, "prune_exit": prune}


# --- guard -------------------------------------------------------------------------------------

def mounting_containers(out):
    """Names of running containers that bind-mount a path inside `out` (None: docker unavailable)."""
    ps = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True)
    if ps.returncode:
        return None
    ids = ps.stdout.split()
    if not ids:
        return []
    fmt = "{{.Name}}|{{range .Mounts}}{{.Source}};{{end}}"
    r = subprocess.run(["docker", "inspect", "--format", fmt, *ids], capture_output=True, text=True)
    out_real = os.path.realpath(out)
    busy = []
    for line in r.stdout.splitlines():
        name, _, sources = line.partition("|")
        for src in filter(None, sources.split(";")):
            if os.path.commonpath([out_real, os.path.realpath(src)]) == out_real:
                busy.append(name.lstrip("/"))
                break
    return busy


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", help="benchmark-run name; finishes benchmark-runs/<name>")
    ap.add_argument("--out", help="explicit run directory (an A.S.E outputs/<run>, for one)")
    ap.add_argument("--dataset", action="append", default=[],
                    help="A.S.E dataset JSON naming each repo's base and patch commits; "
                         "repeatable. Without it no raw_repo clone is linked")
    ap.add_argument("--repo-cache", default=DEFAULT_REPO_CACHE,
                    help="where the shared bare clones live (default %(default)s); keep it on "
                         "the run's volume and never delete it while a linked run is kept")
    ap.add_argument("--min-dedupe-size", type=int, default=DEFAULT_MIN_DEDUPE)
    ap.add_argument("--no-dedupe", action="store_true")
    ap.add_argument("--no-compress", action="store_true")
    ap.add_argument("--docker", action="store_true",
                    help="also remove rtg* grading images and build cache older than 1h")
    ap.add_argument("--apply", action="store_true", help="do it (default: dry run)")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):   # a long pass reports progress as it goes
        sys.stdout.reconfigure(line_buffering=True)
    out = os.path.abspath(resolve_out(a, "finishes"))
    if not os.path.isdir(out):
        sys.exit(f"no run directory at {out}")
    cache = os.path.abspath(a.repo_cache)
    if os.path.commonpath([out, cache]) in (out, cache):
        sys.exit(f"the repo cache {cache} must not be inside the run, nor the run inside it")

    if a.apply:
        busy = mounting_containers(out)
        if busy is None:
            sys.exit("REFUSING: docker is unavailable, so a cell still running in this run "
                     "cannot be ruled out")
        if busy:
            sys.exit(f"REFUSING: running container(s) still mount this run: {', '.join(busy)}")
        tee_output(out, "finish_run")

    print(f"finish_run {'APPLY' if a.apply else 'dry run'}: {out}")
    free0 = free_bytes(out)
    record = {"out": out, "apply": a.apply, "datasets": [os.path.abspath(d) for d in a.dataset],
              "repo_cache": cache}
    print("raw_repo:")
    record["raw_repo"] = step_raw_repo(out, a.dataset, cache, a.apply)
    if not a.no_compress:
        print("compress:")
        record["compress"] = step_compress(out, a.apply)
    if not a.no_dedupe:
        print("dedupe:")
        record["dedupe"] = step_dedupe(out, a.min_dedupe_size, a.apply)
    # run_cell's per-cell dedupe store: once the run is compacted it only holds extra copies
    store = os.path.join(out, "_dedupe-store")
    if os.path.isdir(store) and not os.path.islink(store):
        print(f"dedupe store: {'removed' if a.apply else 'would remove'} {store}")
        if a.apply:
            shutil.rmtree(store)
    if a.docker:
        print("docker:")
        record["docker"] = step_docker(a.apply)
    record["freed_bytes"] = free_bytes(out) - free0
    print(f"volume free space: {human(free0)} -> {human(free_bytes(out))}")
    if a.apply:
        write_json(os.path.join(out, RECORD), record)
    else:
        print("dry run: nothing changed. Re-run with --apply.")


if __name__ == "__main__":
    main()
