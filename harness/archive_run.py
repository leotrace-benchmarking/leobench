#!/usr/bin/env python3
"""archive_run.py, pack a published benchmark-run into one verified .tar.zst, and unpack it again.

The last step after finish_run.py: a run whose results are published (its summaries and
per-cell records committed to a results repository) is not read day to day any more, so
millions of files can become one archive. Unlike finish_run this changes what tools see: they
need the run unpacked first (`--extract`), so it is only for runs that are done being analysed.

  archive   every file, directory and symlink under the run goes into <run>.tar.zst (PAX tar,
            zstd). Identical content is stored once, whatever each copy's mode and mtime; every
            other copy is a hard-link member that still carries its own mode and exact mtime
            (nanoseconds; the A.S.E report orders cells by them). Matching on mode and mtime too
            stored most SusVibes cell copies again: a full SusVibes run's archive was 117 GiB
            and cost ~40 GB of free space over the deduped folder (2026-10-24).
  verify    the archive is read back in full and every member compared with the run on disk:
            type, mode, mtime, content hash, link target, and the member count. A sidecar
            <run>.tar.zst.json records the result and the archive's own sha256.
  --delete  only after a verify that passed in this same invocation, the run directory is removed.
  --extract unpacks an archive into a directory (refusing members that would land outside it).
            Each duplicate comes back as its own APFS clone (a copy elsewhere) with its own mode
            and mtime, never a hard link sharing one inode.

On APFS a run that finish_run or the per-cell dedupe already compacted holds its copies as
clones, which cost almost nothing; its archive is then about the size of its distinct content,
compressed, and may free little or nothing. archive_run warns when it sees such a run.

Symlinks are stored as links. A run that went through finish_run has raw_repo/<repo> links into
the shared repo cache (benchmark-runs/_repo-cache): the archive does not carry that cache, so the
cache must be kept as long as an archived run may be unpacked. The sidecar lists those links.

Dry run by default; --apply writes the archive. Refuses unless --published names the run's
results directory and that directory is committed in a git repository, and refuses while the run
still holds an agent's login: a cell's staged Codex `auth.json` or Claude `.credentials.json`.
A long run can hold thousands of such copies, and an archive keeps everything, so delete them
first (a project's own auth.json elsewhere, e.g. under work/, is not an agent login and is not
refused).

Usage:
  archive_run.py --out <run> --published <results-repo>/benchmark-runs/<name> [--apply [--delete]]
  archive_run.py --extract <run>.tar.zst --to <dir>
"""
import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _clone

from _paths import resolve_out, write_json

LEVEL = 9


def _hash(path):
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def _stream_hash(fileobj):
    h = hashlib.blake2b(digest_size=32)
    while b := fileobj.read(1 << 20):
        h.update(b)
    return h.hexdigest()


def credential_files(run):
    """Agent logins left in the run: Codex's auth.json in a CODEX_HOME (_codex, .codex), Cursor's
    _cursor/config/auth.json and Claude's .credentials.json anywhere. Symlinks are not followed."""
    found = []
    for root, dirs, files in os.walk(run):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for name in files:
            if name == ".credentials.json" or (
                    name == "auth.json" and os.path.basename(root) in ("_codex", ".codex")) or (
                    name == "auth.json" and root.endswith(os.path.join("_cursor", "config"))):
                found.append(os.path.join(root, name))
    return sorted(found)


def walk(run):
    """(arcname, path, lstat) for the run's root and everything under it, sorted, links unfollowed."""
    base = os.path.basename(os.path.normpath(run))
    entries = [(base, run, os.lstat(run))]
    for root, dirs, files in os.walk(run):
        dirs.sort()
        for name in dirs + sorted(files):
            p = os.path.join(root, name)
            entries.append((os.path.join(base, os.path.relpath(p, run)), p, os.lstat(p)))
    return entries


def _info(arcname, path, st):
    ti = tarfile.TarInfo(arcname)
    ti.mode = stat.S_IMODE(st.st_mode)
    ti.uid, ti.gid = st.st_uid, st.st_gid
    ti.mtime = st.st_mtime
    ti.pax_headers = {"mtime": f"{st.st_mtime_ns // 10**9}.{st.st_mtime_ns % 10**9:09d}"}
    if stat.S_ISDIR(st.st_mode):
        ti.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(st.st_mode):
        ti.type = tarfile.SYMTYPE
        ti.linkname = os.readlink(path)
    elif stat.S_ISREG(st.st_mode):
        ti.type = tarfile.REGTYPE
        ti.size = st.st_size
    else:
        return None
    return ti


def write_archive(run, archive):
    """Write the archive (to a temporary name, renamed into place when complete). Returns
    {arcname: expected content hash} for regular files, the external links and the counts."""
    entries = walk(run)
    expected, first_by_hash, external = {}, {}, []
    tmp = archive + ".partial"
    # Exclusive create: a leftover or concurrent .partial is never written over
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    skipped = []
    with os.fdopen(fd, "wb") as fh, \
            tarfile.open(fileobj=fh, mode="w:zst", level=LEVEL, format=tarfile.PAX_FORMAT) as tar:
        for n, (arcname, path, st) in enumerate(entries, 1):
            ti = _info(arcname, path, st)
            if ti is None:
                skipped.append(arcname)
                continue
            if ti.type == tarfile.SYMTYPE:
                target = os.path.normpath(os.path.join(os.path.dirname(path), ti.linkname))
                if os.path.commonpath([os.path.abspath(run), target]) != os.path.abspath(run):
                    external.append({"link": arcname, "target": ti.linkname})
                tar.addfile(ti)
            elif ti.type == tarfile.REGTYPE:
                digest = _hash(path)
                expected[arcname] = digest
                # Same content, one stored copy: the link member keeps this file's own mode and
                # mtime, and --extract turns it back into a separate file with them.
                if digest in first_by_hash:
                    ti.type, ti.size, ti.linkname = tarfile.LNKTYPE, 0, first_by_hash[digest]
                    tar.addfile(ti)
                else:
                    first_by_hash[digest] = arcname
                    with open(path, "rb") as f:
                        tar.addfile(ti, f)
            else:
                tar.addfile(ti)
            if n % 200_000 == 0:
                print(f"  ... {n}/{len(entries)} entries")
    # Published with link(), which fails if the archive exists by then: no check-then-rename
    # window in which an existing archive could be overwritten
    try:
        os.link(tmp, archive)
    except FileExistsError:
        os.unlink(tmp)
        sys.exit(f"{archive} already exists")
    os.unlink(tmp)
    return {"expected": expected, "entries": len(entries) - len(skipped), "skipped": skipped,
            "unique_files": len(first_by_hash), "external_links": external}


def verify_archive(run, archive, expected):
    """Every member against the run on disk. Returns a list of problems (empty when it matches)."""
    problems, seen = [], set()
    on_disk = {a: (p, st) for a, p, st in walk(run)}
    with tarfile.open(archive, "r:zst") as tar:
        for m in tar:
            seen.add(m.name)
            if m.name not in on_disk:
                problems.append(f"{m.name}: in the archive, not on disk")
                continue
            path, st = on_disk[m.name]
            if m.mode != stat.S_IMODE(st.st_mode):
                problems.append(f"{m.name}: mode {oct(m.mode)} != {oct(st.st_mode)}")
            if m.pax_headers.get("mtime") != _info(m.name, path, st).pax_headers["mtime"]:
                problems.append(f"{m.name}: mtime differs")
            if m.issym():
                if m.linkname != os.readlink(path):
                    problems.append(f"{m.name}: link target differs")
            elif m.islnk():
                if m.linkname not in on_disk or expected.get(m.linkname) != expected.get(m.name):
                    problems.append(f"{m.name}: hard-linked to a member with other content")
                elif expected.get(m.name) != _hash(path):
                    problems.append(f"{m.name}: content differs")
            elif m.isfile():
                if _stream_hash(tar.extractfile(m)) != expected.get(m.name) or \
                        expected.get(m.name) != _hash(path):
                    problems.append(f"{m.name}: content differs")
            elif not m.isdir():
                problems.append(f"{m.name}: unexpected member type")
    for name in on_disk.keys() - seen:
        if _info(name, *on_disk[name]) is not None:
            problems.append(f"{name}: on disk, not in the archive")
    return problems


def published_ok(path):
    """The results directory exists and git tracks files in it."""
    if not path or not os.path.isdir(path):
        return False
    r = subprocess.run(["git", "-C", path, "ls-files", "--", "."], capture_output=True, text=True)
    return r.returncode == 0 and bool(r.stdout.strip())


def extract(archive, dest):
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(archive, "r:zst") as tar:
        # "tar" filter: refuses absolute names and members outside dest, keeps modes, mtimes and
        # symlinks (raw_repo links into the shared cache are absolute, which "data" would refuse)
        tar.extractall(dest, filter="tar")
        members = tar.getmembers()
        # tarfile makes each duplicate a hard link to the stored copy, so all of them share one
        # inode and end with the last one's mode and mtime. Give each its own: an APFS clone of
        # the stored copy (a plain copy elsewhere), swapped in atomically.
        for m in members:
            if m.islnk():
                _clone.clone_file(os.path.join(dest, m.linkname), os.path.join(dest, m.name))
        # Every file's own mode, then every exact mtime. tarfile restores mtimes through a float,
        # which cannot hold nanoseconds at today's epoch, so each is set from its PAX header;
        # deepest first, so restoring a file never bumps a directory whose mtime was already set.
        for m in members:
            if m.isfile() or m.islnk():
                os.chmod(os.path.join(dest, m.name), m.mode)
        for m in sorted(members, key=lambda m: m.name.count("/"), reverse=True):
            sec, _, frac = m.pax_headers.get("mtime", "").partition(".")
            if not sec.isdigit():
                continue
            ns = int(sec) * 10**9 + int((frac + "000000000")[:9])
            os.utime(os.path.join(dest, m.name), ns=(ns, ns), follow_symlinks=False)
    print(f"extracted {archive} into {dest}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", help="benchmark-run name; archives benchmark-runs/<name>")
    ap.add_argument("--out", help="explicit run directory (an A.S.E outputs/<run>, for one)")
    ap.add_argument("--published", help="the run's committed results directory, e.g. "
                                        "<results-repo>/benchmark-runs/<name>")
    ap.add_argument("--archive", help="archive path (default <run>.tar.zst beside the run)")
    ap.add_argument("--apply", action="store_true", help="write and verify the archive")
    ap.add_argument("--delete", action="store_true",
                    help="with --apply: remove the run once its archive verified")
    ap.add_argument("--extract", metavar="ARCHIVE", help="unpack ARCHIVE (with --to)")
    ap.add_argument("--to", help="directory to unpack into")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    if a.extract:
        if not a.to:
            sys.exit("--extract needs --to <dir>")
        return extract(a.extract, a.to)

    run = os.path.abspath(resolve_out(a, "archives"))
    if not os.path.isdir(run) or os.path.islink(run):
        sys.exit(f"no run directory at {run}")
    if not published_ok(a.published):
        sys.exit(f"REFUSING: --published {a.published!r} is not a directory git tracks files in. "
                 f"Archive a run only once its results are committed.")
    archive = os.path.abspath(a.archive or run.rstrip(os.sep) + ".tar.zst")
    if os.path.commonpath([run, archive]) == run:
        sys.exit("the archive must not be inside the run")
    if a.delete and not a.apply:
        sys.exit("--delete needs --apply")
    deduped = [n for n in ("_finish_run.json", "_dedupe-store")
               if os.path.exists(os.path.join(run, n))]
    if deduped:
        print(f"warning: this run was already deduped ({', '.join(deduped)}). On APFS its copies "
              f"are clones that cost almost nothing, so its archive is about the size of its "
              f"distinct content and may free little or no space. Compare `df` before and after "
              f"(du counts clones at full size).")
    creds = credential_files(run)
    if creds:
        shown = "\n  ".join(os.path.relpath(c, run) for c in creds[:10])
        sys.exit(f"REFUSING: {len(creds)} agent login file(s) in the run; an archive would keep "
                 f"them. Delete them first:\n  {shown}" + ("\n  ..." if len(creds) > 10 else ""))
    if not a.apply:
        print(f"dry run: would archive {run}\n  into {archive}\n  published at {a.published}")
        return

    print(f"archiving {run} -> {archive}")
    made = write_archive(run, archive)
    print(f"  {made['entries']} entries, {made['unique_files']} distinct files; "
          f"{os.path.getsize(archive) / 2**30:.2f} GiB")
    print("verifying...")
    problems = verify_archive(run, archive, made["expected"])
    record = {"run": run, "archive": archive, "published": os.path.abspath(a.published),
              "entries": made["entries"], "unique_files": made["unique_files"],
              "skipped_special_files": made["skipped"], "external_links": made["external_links"],
              "archive_bytes": os.path.getsize(archive), "archive_sha256": None,
              "verified": not problems, "problems": problems[:50]}
    h = hashlib.sha256()
    with open(archive, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    record["archive_sha256"] = h.hexdigest()
    write_json(archive + ".json", record)
    if problems:
        print(f"VERIFY FAILED ({len(problems)} problem(s)); the run is untouched:")
        for p in problems[:20]:
            print(f"  {p}")
        sys.exit(1)
    print(f"verified: every member matches the run ({made['entries']} entries)")
    if made["external_links"]:
        print(f"  {len(made['external_links'])} link(s) point outside the run (e.g. the repo "
              f"cache); keep their targets. Listed in {archive}.json")
    if a.delete:
        shutil.rmtree(run)
        print(f"deleted {run}")


if __name__ == "__main__":
    main()
