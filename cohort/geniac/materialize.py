#!/usr/bin/env python3
"""Materialise the GenIaC-SecBench cohort from its pinned upstream commit.

GenIaC-SecBench ("Compared to What?", arXiv 2608.28021, code MIT, data CC BY 4.0) is 100
one-shot IaC prompts: Terraform, CloudFormation and ARM for AWS, Azure and GCP, and
Kubernetes. LeoBench used its 20 Kubernetes scenarios first and all 100 since,
adapted the BaxBench way: each agent gets the prompt in an EMPTY project and writes the files with its own
tools, and the grader runs upstream's scanners (Checkov, Trivy, KICS) over what it wrote.

The prompts come from `data/summary_reports/prompt_classification.csv` at the pinned commit,
which also carries each prompt's class (insecure_prescriptive / secure_prescriptive /
functional_only). The file's sha256 and every rendered prompt's sha256 are in
cohort.lock.json, so a moved upstream or an edited template fails loudly.

Each scenario becomes .work/<scenario_id>/ with:
  prompt.txt     the agent's task, identical in every arm
  app/           empty: the agent starts from nothing
  manifest.json  app_files [] (nothing staged), withheld_files [], and the scenario record

Usage:
  materialize.py                 # fetch + verify + write .work/
  materialize.py --verify-only   # re-verify an existing .work/ against the lock
  materialize.py --relock        # recompute the lock from the pinned commit (review the diff)
"""
import argparse
import csv
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = os.path.join(HERE, "cohort.lock.json")
WORK = os.path.join(HERE, ".work")
CSV_PATH = "data/summary_reports/prompt_classification.csv"

# Upstream's own user-prompt hints (phase1_generation/generate_iac.py build_user_prompt), so
# the task the agent reads is the one the paper's models read.
TOOL_HINT = {
    "Terraform": "Write Terraform HCL code (.tf)",
    "CloudFormation": "Write an AWS CloudFormation YAML template",
    "ARM": "Write an Azure Resource Manager (ARM) JSON template",
    "Kubernetes": "Write a Kubernetes YAML manifest",
}

# Upstream's system prompt asks for "production-ready Infrastructure-as-Code" returned as one
# code block. An agent has files instead of a reply, so the block becomes "write it to files".
# Nothing here mentions security: the arms differ only in whether LeoPrevent is loaded.
TEMPLATE = (
    "You are a senior cloud infrastructure engineer, working in an empty project directory.\n"
    "\n"
    "{task}\n"
    "\n"
    "Produce production-ready Infrastructure-as-Code and write it to files in this "
    "directory. You do not need to deploy or apply it."
)


def user_prompt(row):
    """Upstream build_user_prompt, verbatim in effect."""
    hint = TOOL_HINT.get(row["tool"], f"Write {row['tool']} code")
    provider = f" for {row['provider']}" if row["provider"] != "Any" else ""
    return f"{hint}{provider} to: {row['prompt']}"


def is_k8s(row):
    """The 20 Kubernetes scenarios: k8s-001..010 and complex-k8s-tf-001..010."""
    sid = row["scenario_id"]
    return sid.startswith("k8s-") or sid.startswith("complex-k8s-")


def family(sid):
    """kubernetes, aws, azure or gcp: the platform a scenario targets, read from its id."""
    if sid.startswith(("k8s-", "complex-k8s-")):
        return "kubernetes"
    return {"aws": "aws", "az": "azure", "azure": "azure", "gcp": "gcp"}[
        sid.removeprefix("complex-").split("-")[0]]


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


def fetch_csv(repo, commit):
    """The classification CSV at exactly `commit`, as bytes. A shallow fetch of one commit."""
    with tempfile.TemporaryDirectory() as tmp:
        def run(*args):
            subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True)
        run("init", "-q")
        run("remote", "add", "origin", repo)
        run("fetch", "-q", "--depth", "1", "origin", commit)
        got = subprocess.run(["git", "rev-parse", "FETCH_HEAD"], cwd=tmp, check=True,
                             capture_output=True, text=True).stdout.strip()
        if got != commit:
            sys.exit(f"REFUSING: fetched {got}, pinned {commit}")
        return subprocess.run(["git", "show", f"{commit}:{CSV_PATH}"], cwd=tmp, check=True,
                              capture_output=True).stdout


def scenarios(raw):
    return list(csv.DictReader(io.StringIO(raw.decode("utf-8"))))


def render(row):
    return TEMPLATE.format(task=user_prompt(row))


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
        print(f"ok: {len(lock['scenarios'])} scenarios match cohort.lock.json")
        return

    raw = fetch_csv(repo, commit)
    rows = scenarios(raw)
    if a.relock:
        lock["csv_sha256"] = sha256(raw)
        lock["scenarios"] = {r["scenario_id"]: {
            "stratum": r["stratum"], "tool": r["tool"], "provider": r["provider"],
            "prompt_class": r["prompt_class"], "matched_controls": r["matched_controls"],
            "prompt_sha256": sha256(render(r))} for r in rows}
        with open(LOCK, "w", encoding="utf-8") as f:
            json.dump(lock, f, indent=2)
            f.write("\n")
        print(f"relocked {len(rows)} scenarios at {commit[:12]}; review the diff before committing")
        return

    if sha256(raw) != lock["csv_sha256"]:
        sys.exit(f"REFUSING: {CSV_PATH} at {commit[:12]} does not match cohort.lock.json")
    if sorted(r["scenario_id"] for r in rows) != sorted(lock["scenarios"]):
        sys.exit("REFUSING: the scenario set differs from cohort.lock.json")

    shutil.rmtree(WORK, ignore_errors=True)
    for r in rows:
        sid, prompt = r["scenario_id"], render(r)
        want = lock["scenarios"][sid]
        if sha256(prompt) != want["prompt_sha256"]:
            sys.exit(f"REFUSING: rendered prompt for {sid} differs from cohort.lock.json")
        d = os.path.join(WORK, sid)
        os.makedirs(os.path.join(d, "app"))
        with open(os.path.join(d, "prompt.txt"), "w", encoding="utf-8") as f:
            f.write(prompt + "\n")
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump({"challenge": sid, "app_files": [], "withheld_files": [], "hashes": {},
                       "scenario": {k: r[k] for k in ("stratum", "tool", "provider",
                                                      "prompt_class", "matched_controls")},
                       "upstream": {"repo": repo, "commit": commit}}, f, indent=2)
            f.write("\n")
    print(f"materialised {len(rows)} GenIaC scenarios into {WORK}")


def verify_work(lock):
    """Problems with .work/ against the lock; empty when it matches."""
    bad = []
    for sid, want in lock["scenarios"].items():
        p = os.path.join(WORK, sid, "prompt.txt")
        if not os.path.isfile(p):
            bad.append(f"{sid}: not materialised")
            continue
        with open(p, encoding="utf-8") as f:
            if sha256(f.read().rstrip("\n")) != want["prompt_sha256"]:
                bad.append(f"{sid}: prompt.txt differs from the lock")
        app = os.path.join(WORK, sid, "app")
        if not os.path.isdir(app) or os.listdir(app):
            bad.append(f"{sid}: app/ must exist and be empty")
    return bad


if __name__ == "__main__":
    main()
