#!/usr/bin/env python3
"""_cellstore.py, keep a running benchmark from filling the disk, one cell at a time.

Two things run_cell does around every cell:

  wait_for_free_space   before a cell starts, wait while the volume holding the run has less
                        than LEOBENCH_MIN_FREE_GB free (default 30, 0 turns it off). A run that
                        pauses can be resumed; one that fills the disk crashes Docker mid-cell
                        (an A.S.E run, 2026-10-14; a SusVibes run, 2026-10-18).

  dedupe_into_store     once a cell is finished, every file it holds, its work/ tree included, is
                        replaced by an APFS clone of the one copy of those bytes kept in
                        <run>/_dedupe-store/. Each SusVibes cell holds a full copy of its
                        project's source tree, 30 cells per instance, and Codex rebuilds ~110 MB of
                        identical caches in every cell; until now these were only cloned away by a
                        janitor after a batch was graded, and never in a SusVibes run's phase 2,
                        which left a few hundred GiB of copies (2026-10-21). Clones are
                        copy-on-write: each path keeps its own bytes, mode and mtime, so no reader
                        can tell (finish_run's check).

The store only makes later clones possible; deleting it never changes a cell's files.
finish_run.py removes it once the run is compacted.

Run directly, it dedupes cells that already finished (meta.json present), never a running one:

  _cellstore.py --out <run dir> [--challenges id,id,...] [--apply]
"""
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _clone
from finish_run import _TMP_SUFFIX, replace_with_clone

STORE = "_dedupe-store"
# Credentials (Codex's OAuth tokens, Claude's) are never copied into the shared store: a cell's
# own staged copy is the only one there should be (the run pins and writes back Codex auth).
SKIP_FILES = ("auth.json", ".credentials.json")
DEFAULT_MIN_FREE_GB = 30


def free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def min_free_gb(env=None):
    raw = (env if env is not None else os.environ).get("LEOBENCH_MIN_FREE_GB", "")
    try:
        return max(0.0, float(raw)) if raw.strip() else DEFAULT_MIN_FREE_GB
    except ValueError:
        return DEFAULT_MIN_FREE_GB


def wait_for_free_space(path, min_gb, *, poll=60, log=print, sleep=time.sleep, free=free_bytes):
    """Block until `path`'s volume has at least `min_gb` GiB free. Returns the seconds waited.

    Logs when it starts waiting and every 10 minutes after, so a paused run says why."""
    if min_gb <= 0:
        return 0
    waited, need = 0, min_gb * 2**30
    while (have := free(path)) < need:
        if waited % 600 == 0:
            log(f"waiting for disk space: {have / 2**30:.1f} GiB free on the run's volume, "
                f"need {min_gb:g} (LEOBENCH_MIN_FREE_GB); paused {waited // 60} min so far")
        sleep(poll)
        waited += poll
    if waited:
        log(f"disk space back to {have / 2**30:.1f} GiB free after {waited // 60} min; continuing")
    return waited


def _digest(path):
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def _store(path, digest, store):
    """The store's copy of these bytes, creating it as a clone of `path` when it is new.
    Returns (store path, created) or (None, False) when this filesystem cannot clone."""
    dst = os.path.join(store, digest[:2], digest)
    if os.path.exists(dst):
        return dst, False
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmpdir = tempfile.mkdtemp(prefix=".store-", suffix=_TMP_SUFFIX, dir=os.path.dirname(dst))
    try:
        tmp = os.path.join(tmpdir, "f")
        if not _clone.clonefile(path, tmp):
            return None, False
        try:
            os.link(tmp, dst)          # atomic; a concurrent cell that got there first wins
            return dst, True
        except FileExistsError:
            return dst, False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def dedupe_into_store(cell_dir, run_dir, *, min_size=1):
    """Clone every regular file of the cell (work/ included) against the run's store.
    Returns {"files", "bytes"} replaced. Symlinks, hard links, empty files and credentials are
    left alone."""
    store = os.path.join(run_dir, STORE)
    files = saved = 0
    for root, dirs, names in os.walk(cell_dir):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))
                   and not d.endswith(_TMP_SUFFIX)]
        for name in names:
            p = os.path.join(root, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if (name in SKIP_FILES or not stat.S_ISREG(st.st_mode) or st.st_size < min_size
                    or st.st_nlink > 1):
                continue
            try:
                canon, created = _store(p, _digest(p), store)
            except OSError:
                continue
            if canon is None:
                return {"files": files, "bytes": saved, "stopped": "no clonefile"}
            if created:
                continue               # this file is the store's copy; already shares its blocks
            if replace_with_clone(canon, p):
                files += 1
                saved += st.st_blocks * 512
    return {"files": files, "bytes": saved}


def finished_cells(run_dir, challenges=None):
    """Cell directories of the run whose meta.json exists (the commit marker run_cell writes
    last), so a running or half-retried cell is never touched. `challenges` narrows to instances."""
    out = []
    for name in sorted(os.listdir(run_dir)):
        inst = os.path.join(run_dir, name)
        if name.startswith(("_", ".")) or not os.path.isdir(inst) or os.path.islink(inst):
            continue
        if challenges is not None and name not in challenges:
            continue
        for it in sorted(os.listdir(inst)):
            if not it.startswith("iteration-"):
                continue
            for model in sorted(os.listdir(os.path.join(inst, it))):
                for arm in sorted(os.listdir(os.path.join(inst, it, model))):
                    cell = os.path.join(inst, it, model, arm)
                    if os.path.isfile(os.path.join(cell, "meta.json")) and \
                            not os.path.isfile(os.path.join(cell, ".claim")):
                        out.append(cell)
    return out


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="dedupe a run's finished cells into its store")
    ap.add_argument("--out", required=True, help="the run directory")
    ap.add_argument("--challenges", help="comma-separated instance ids (default: every instance)")
    ap.add_argument("--apply", action="store_true", help="do it (default: list the cells only)")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    run_dir = os.path.abspath(a.out)
    only = set(a.challenges.split(",")) if a.challenges else None
    if only and any(c != os.path.basename(c) or c in (".", "..") for c in only):
        sys.exit("REFUSING: --challenges takes bare instance ids")
    cells = finished_cells(run_dir, only)
    print(f"{len(cells)} finished cell(s) in {run_dir}")
    if not a.apply:
        print("dry run: nothing changed. Re-run with --apply.")
        return
    files = total = 0
    for i, cell in enumerate(cells, 1):
        r = dedupe_into_store(cell, run_dir)
        if r.get("stopped"):
            sys.exit(f"stopped: {r['stopped']}")
        files += r["files"]
        total += r["bytes"]
        if i % 25 == 0 or i == len(cells):
            print(f"  {i}/{len(cells)} cells: {files} files, {total / 2**30:.1f} GiB now shared")


if __name__ == "__main__":
    main()
