#!/usr/bin/env python3
"""buildcache_report.py, what holds Docker's build cache: read-only, safe during a live run.

Groups `docker buildx du --verbose` by who made each record and whether Docker counts it in use,
so one question can be answered: does the cache that `docker builder prune` cannot free
come from SusVibes' grader (docker-py's legacy build API: records with no description) or from
the cell images (susvibes.Dockerfile through `docker build`)? Runs no mutating Docker command.

  buildcache_report.py            # summary table
  buildcache_report.py --file X   # read a saved `docker buildx du --verbose` output instead
"""
import argparse
import collections
import re
import subprocess
import sys

UNITS = {"B": 1, "kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}


def records(text):
    out = []
    for block in text.split("\n\n"):
        d = {}
        for line in block.splitlines():
            k, sep, v = line.partition(":")
            if sep:
                d[k.strip()] = v.strip()
        if "ID" in d:
            out.append(d)
    return out


def size(s):
    m = re.match(r"([\d.]+)\s*([kMGT]?B)$", s or "")
    return float(m.group(1)) * UNITS[m.group(2)] if m else 0.0


def kind(desc):
    if not desc:
        return "no description (legacy-API build: SusVibes grader)"
    if desc.startswith("pulled from"):
        return "pulled base layers"
    if desc.startswith("local source"):
        return "build context"
    return "described build step (docker build: cell images)"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--file", help="saved `docker buildx du --verbose` output")
    a = ap.parse_args()
    if a.file:
        with open(a.file, encoding="utf-8") as f:
            text = f.read()
    else:
        r = subprocess.run(["docker", "buildx", "du", "--verbose"], capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"docker buildx du failed: {r.stderr.strip()[:300]}")
        text = r.stdout
    rows = records(text)
    agg = collections.defaultdict(lambda: [0, 0.0])
    for d in rows:
        in_use = "IN USE" if d.get("In use", "").lower() == "true" or \
            d.get("Reclaimable", "true").lower() == "false" else "reclaimable"
        key = (in_use, kind(d.get("Description", "")))
        agg[key][0] += 1
        agg[key][1] += size(d.get("Size"))
    print(f"{len(rows)} build cache records")
    for (in_use, k), (n, b) in sorted(agg.items(), key=lambda x: -x[1][1]):
        print(f"  {b / 1e9:8.2f} GB  {n:5} records  {in_use:11}  {k}")


if __name__ == "__main__":
    main()
