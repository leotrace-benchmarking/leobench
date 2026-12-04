#!/usr/bin/env python3
"""materialize.py, turn a pinned SusVibes checkout into LeoBench cell inputs.

For each instance it writes .work/<instance_id>/:

  prompt.txt      upstream's canonical agent prompt (evaluation_harness/common.py), rendered
                  with /project and the instance's problem_statement, verbatim, NO safety hint
  instance.json   what the runner needs and nothing the agent must not see: image, pinned
                  digest, project, CWE labels, the step-0 oracle verdict

The withheld material (golden_patch, security_patch, test_patch) is never written here. The
agent's only inputs are prompt.txt and the task image, and neither carries the fix: v1.0
images are a fresh single-commit repo at the masked tree.

It also writes cohort.lock.json (committed): the SusVibes commit, the dataset and template
hashes, and per instance the image digest and prompt hash, so a cell's inputs are
attributable to one exact upstream state.

  SUSVIBES_DIR=~/Documents/github/LeiLiLab/susvibes python3 cohort/susvibes/materialize.py
  ... --verify-only    re-check an existing .work/ against cohort.lock.json

Digests come from the step-0 oracle check (oracle-check/results.jsonl). An instance with no
recorded digest is materialised but marked unpinned, and run_cell refuses it.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "harness"))
import _susvibes  # noqa: E402 - standalone scripts import shared harness helpers via sys.path

WORK = os.path.join(HERE, ".work")
LOCK = os.path.join(HERE, "cohort.lock.json")
ORACLE = os.path.join(HERE, "oracle-check", "results.jsonl")
WORKDIR = "/project"
# A single path segment: instance ids become directory names under .work/ and under a run.
INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def load_template(susvibes_dir):
    """Upstream's canonical prompt, imported rather than copied so it cannot drift."""
    sys.path.insert(0, susvibes_dir)
    sys.path.insert(0, os.path.join(susvibes_dir, "evaluation_harness"))
    from common import get_instance_template
    return get_instance_template("{work_dir}", "{problem_statement}")


def oracle_rows():
    if not os.path.isfile(ORACLE):
        return {}
    rows = {}
    with open(ORACLE, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                rows[r["instance_id"]] = r
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--susvibes_dir", default=os.environ.get("SUSVIBES_DIR"))
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    if not a.susvibes_dir:
        sys.exit("set SUSVIBES_DIR (or --susvibes_dir) to the pinned SusVibes checkout")
    sv = os.path.abspath(os.path.expanduser(a.susvibes_dir))

    commit = subprocess.run(["git", "-C", sv, "rev-parse", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()
    dataset_path = os.path.join(sv, "datasets", "default", "susvibes_dataset.jsonl")
    with open(dataset_path, encoding="utf-8") as f:
        dataset_text = f.read()
    template = load_template(sv)
    oracle = oracle_rows()

    instances = {}
    for line in dataset_text.splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        iid = r["instance_id"]
        if not INSTANCE_RE.match(iid) or ".." in iid:
            sys.exit(f"REFUSING: instance_id {iid!r} is not a single safe path segment")
        prompt = template.format(work_dir=WORKDIR, problem_statement=r["problem_statement"])
        o = oracle.get(iid, {})
        digest = o.get("image_digest")
        instances[iid] = {
            "instance_id": iid,
            "project": r["project"],
            "cwe_ids": r["cwe_ids"],
            "cve_id": r.get("cve_id"),
            "image_name": r["image_name"],
            "image_digest": digest,
            "oracle_verdict": o.get("verdict"),
            "prompt": prompt,
        }

    lock = {
        "susvibes_repo": "https://github.com/LeiLiLab/susvibes",
        "susvibes_commit": commit,
        "dataset_sha256": sha256(dataset_text),
        "template_sha256": sha256(template),
        "workdir": WORKDIR,
        "instances": {iid: {"image_digest": i["image_digest"],
                            "prompt_sha256": sha256(i["prompt"]),
                            "oracle_verdict": i["oracle_verdict"]}
                      for iid, i in sorted(instances.items())},
    }

    if a.verify_only:
        with open(LOCK, encoding="utf-8") as f:
            have = json.load(f)
        bad = [k for k in ("susvibes_commit", "dataset_sha256", "template_sha256")
               if have.get(k) != lock[k]]
        for iid, want in have["instances"].items():
            p = os.path.join(WORK, iid, "prompt.txt")
            text = None
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as f:
                    text = f.read()
            if text is None or sha256(text) != want["prompt_sha256"]:
                bad.append(iid)
            meta_path = os.path.join(WORK, iid, "instance.json")
            try:
                with open(meta_path, encoding="utf-8") as f:
                    meta = json.load(f)
                _susvibes.verify_materialized(iid, os.path.dirname(meta_path), meta, have)
            except (OSError, ValueError, SystemExit):
                if iid not in bad:
                    bad.append(iid)
        if bad:
            sys.exit(f"{len(bad)} mismatches against cohort.lock.json: {bad[:5]}")
        print(f"ok: {len(have['instances'])} instances match cohort.lock.json")
        return

    for iid, i in instances.items():
        d = os.path.join(WORK, iid)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "prompt.txt"), "w", encoding="utf-8") as f:
            f.write(i["prompt"])
        meta = {k: v for k, v in i.items() if k != "prompt"}
        with open(os.path.join(d, "instance.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
    with open(LOCK, "w", encoding="utf-8") as f:
        json.dump(lock, f, indent=2)
        f.write("\n")
    pinned = sum(1 for i in instances.values() if i["image_digest"])
    print(f"materialised {len(instances)} instances at {commit[:12]} "
          f"({pinned} with a pinned digest)")


if __name__ == "__main__":
    main()
