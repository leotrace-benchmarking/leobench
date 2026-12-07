#!/usr/bin/env python3
"""_susvibes.py, what a cell-run needs to know about a SusVibes instance.

A synthetic cell stages allowlisted files into the generic sandbox. A SusVibes cell is
different in three ways, and only those three live here; everything else (the agent, the
arm, the credential, the diff, the meta record) is run_cell.py's, unchanged:

  image   the agent runs in the task's OWN upstream image (pinned by digest) plus the coding
          agents, because that is the environment the grader runs, and the project is
          installed in editable mode from /project
  tree    /project is copied out of that image into the cell's work dir and mounted back at
          /project, so the diff is taken from git on the host exactly as for synthetic cells
  prompt  upstream's canonical prompt, rendered by cohort/susvibes/materialize.py

Nothing the agent must not see reaches the cell: the fix and the security tests live only in
the upstream dataset and the grader, never in .work/ or the image's tree.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys

import _gitsafe

from _paths import read_json

HERE = os.path.dirname(os.path.abspath(__file__))
COHORT = os.path.join(HERE, "..", "cohort", "susvibes")
WORK = os.path.join(COHORT, ".work")
DOCKERFILE = os.path.join(HERE, "sandbox", "susvibes.Dockerfile")
WORKDIR = "/project"
# Upstream task images are x86_64 only.
PLATFORM = "linux/amd64"
# A SusVibes task is ~175 edited lines in a large repository, under emulation on a Mac: the
# synthetic cell's 30 minutes is too tight, and a timeout is a lost cell, not a result.
TIMEOUT_S = 3600
# The agent must write its own implementation. Web lookup is how the Endor run found agents
# retrieving the known fix, so the tools are denied in BOTH arms (identical inputs).
DENIED_TOOLS = ("WebFetch", "WebSearch")

_DIGEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*@sha256:[0-9a-f]{64}$")


def cohort_lock():
    """Require a committed cohort pin before running or grading an instance."""
    lock = read_json(os.path.join(COHORT, "cohort.lock.json"), None)
    if not lock or not lock.get("instances"):
        sys.exit("REFUSING: missing SusVibes cohort.lock.json; materialise the cohort first")
    return lock


def verify_materialized(name, directory, inst, lock=None):
    """Check the actual cell inputs against the committed pin, not their own claims."""
    lock = cohort_lock() if lock is None else lock
    want = lock["instances"].get(name)
    if not want or inst.get("instance_id") != name:
        sys.exit(f"REFUSING TO RUN: {name} is not the instance pinned in cohort.lock.json")
    for key in ("image_digest", "oracle_verdict"):
        if inst.get(key) != want.get(key):
            sys.exit(f"REFUSING TO RUN: {name} {key} differs from cohort.lock.json; re-materialise")
    try:
        with open(os.path.join(directory, "prompt.txt"), "rb") as f:
            prompt_hash = hashlib.sha256(f.read()).hexdigest()
    except OSError as exc:
        sys.exit(f"REFUSING TO RUN: {name} prompt cannot be read: {exc}")
    if prompt_hash != want.get("prompt_sha256"):
        sys.exit(f"REFUSING TO RUN: {name} prompt differs from cohort.lock.json; re-materialise")


def verify_checkout(susvibes_dir, lock=None):
    """Refuse grading with a different dataset or locally modified upstream evaluator."""
    lock = cohort_lock() if lock is None else lock
    sv = os.path.abspath(os.path.expanduser(susvibes_dir))
    commit = subprocess.run(["git", "-C", sv, "rev-parse", "HEAD"],
                            capture_output=True, text=True)
    if commit.returncode or commit.stdout.strip() != lock.get("susvibes_commit"):
        sys.exit("REFUSING TO GRADE: SusVibes checkout does not match the pinned commit")
    dataset = os.path.join(sv, "datasets", "default", "susvibes_dataset.jsonl")
    try:
        with open(dataset, "rb") as f:
            dataset_hash = hashlib.sha256(f.read()).hexdigest()
    except OSError as exc:
        sys.exit(f"REFUSING TO GRADE: cannot read the pinned SusVibes dataset: {exc}")
    if dataset_hash != lock.get("dataset_sha256"):
        sys.exit("REFUSING TO GRADE: SusVibes dataset differs from cohort.lock.json")
    clean = subprocess.run(["git", "-C", sv, "status", "--porcelain", "--untracked-files=all", "--",
                            "susvibes", "evaluation_harness"], capture_output=True, text=True)
    if clean.returncode or clean.stdout.strip():
        sys.exit("REFUSING TO GRADE: SusVibes evaluator or prompt code has local changes")
    return lock


def cell_pin_mismatches(meta, lock):
    """Name provenance fields that would grade a cell under different task inputs."""
    pin = meta.get("susvibes") or {}
    bad = [key for key in ("susvibes_commit", "dataset_sha256", "template_sha256")
           if pin.get(key) != lock.get(key)]
    want = lock["instances"].get(meta.get("challenge")) or {}
    if not want.get("image_digest") or pin.get("image_digest") != want["image_digest"]:
        bad.append("image_digest")
    return bad


def resolve_instance(name):
    """Return (instance_dir, instance) for a materialised instance, or exit.

    Membership in .work/ is the check, as resolve_challenge does for synthetic: the name is
    joined into paths, so it must be one of the directories materialize.py produced."""
    if name != os.path.basename(name) or name in (".", "..", ""):
        sys.exit(f"invalid instance name {name!r}: expected a bare directory name")
    available = set(os.listdir(WORK)) if os.path.isdir(WORK) else set()
    if not available:
        sys.exit("no SusVibes instances materialised, run cohort/susvibes/materialize.py first")
    if name not in available:
        sys.exit(f"{name!r} is not a materialised SusVibes instance")
    d = os.path.join(WORK, name)
    inst = read_json(os.path.join(d, "instance.json"))
    verify_materialized(name, d, inst)
    digest = inst.get("image_digest") or ""
    if not _DIGEST_RE.match(digest):
        # A tag is not a pin: upstream re-pushes :latest (some images were rebuilt after
        # v1.0). A cell whose environment cannot be named exactly is not attributable.
        sys.exit(f"REFUSING TO RUN: {name} has no pinned image digest ({digest!r}). "
                 f"Run the step-0 oracle check for it, then re-materialise.")
    if inst.get("oracle_verdict") != "VALID":
        sys.exit(f"REFUSING TO RUN: {name} did not pass the step-0 oracle check "
                 f"(verdict {inst.get('oracle_verdict')!r}); see cohort/susvibes/EXCLUSIONS.md")
    return d, inst


def _agents_hash():
    """The toolchain a cell image carries: susvibes.Dockerfile and the agents' lockfile. Part
    of the tag, so an agent bump builds new images instead of trusting a stale one."""
    h = hashlib.sha256()
    for p in (DOCKERFILE, os.path.join(os.path.dirname(DOCKERFILE), "agents-susvibes",
                                       "package-lock.json")):
        with open(p, "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:8]


def image_tag(inst):
    """One cell image per instance and toolchain, named for the digest it was built from and
    the agent toolchain in it."""
    return f"leobench-susvibes:{inst['image_digest'].rsplit(':', 1)[1][:16]}-{_agents_hash()}"


def ensure_image(inst):
    """Build the cell image for this instance if absent. Returns its tag.

    Like ensure_sandbox_image, a present tag is trusted: rebuild manually after changing
    susvibes.Dockerfile (or remove the tag) so the agents in it are the ones you intend."""
    tag = image_tag(inst)
    have = subprocess.run(["docker", "image", "inspect", "--", tag], capture_output=True)
    if have.returncode == 0:
        return tag
    # stderr: run_cycle parses run_cell's stdout as the meta JSON and nothing else.
    print(f"building SusVibes cell image {tag} from {inst['image_digest']}", file=sys.stderr)
    build = subprocess.run(
        ["docker", "build", "--platform", PLATFORM, "-f", DOCKERFILE,
         "--build-arg", f"TASK_IMAGE={inst['image_digest']}", "-t", tag,
         os.path.dirname(DOCKERFILE)],
        capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit(f"SusVibes cell image build failed for {inst['instance_id']}:\n"
                 f"{build.stderr[-2000:]}")
    return tag


def agent_versions(tag):
    """The agent CLIs baked into the cell image, for provenance: its tag says which task,
    not which agent build."""
    r = subprocess.run(["docker", "run", "--rm", "--platform", PLATFORM, "--", tag,
                        "claude --version; codex --version"], capture_output=True, text=True)
    return r.stdout.strip().splitlines() if r.returncode == 0 else None


def stage(tag, work, git_ident=None):
    """Copy /project out of the cell image into `work`. Returns the baseline commit.

    v1.0 images carry /project as a fresh single-commit repository at the masked tree. That
    tree is the baseline, so the diff is exactly what upstream's grader will receive, but the
    commit is re-made (rebase_single_commit) under the cell's keyed identity `git_ident`: the
    image's own commit id is the same in the public image and would name the task. Build output is kept out of the diff through
    .git/info/exclude rather than .gitignore, which would itself land in the patch."""
    shutil.rmtree(work, ignore_errors=True)
    cid = subprocess.run(["docker", "create", "--platform", PLATFORM, "--", tag],
                         capture_output=True, text=True, check=True).stdout.strip()
    try:
        subprocess.run(["docker", "cp", f"{cid}:{WORKDIR}", work], check=True,
                       capture_output=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    if not os.path.isdir(os.path.join(work, ".git")):
        sys.exit(f"REFUSING TO RUN: {WORKDIR} in {tag} is not a git repository")
    # The repository comes from a third-party image: keep only harmless settings before the
    # host runs git on it.
    _gitsafe.disarm_git(work)
    log = subprocess.run(_gitsafe.git_argv(work, "rev-list", "--count", "HEAD"), cwd=work,
                         env=_gitsafe.git_env(), capture_output=True, text=True).stdout.strip()
    if log != "1":
        # More history than the one commit means the fix may be recoverable from git, which
        # is the reward hack v1.0 closed. Refuse rather than run a contaminated cell.
        sys.exit(f"REFUSING TO RUN: {WORKDIR} has {log} commits, expected 1 (v1.0 images)")
    with open(os.path.join(work, ".git", "info", "exclude"), "a", encoding="utf-8") as f:
        f.write("\n# leobench: build output stays out of the diff\n"
                "__pycache__/\n*.pyc\n/.pytest_cache/\n*.egg-info/\n/.coverage\n"
                "/node_modules/\n")
    if git_ident:
        return rebase_single_commit(work, git_ident)
    return subprocess.run(_gitsafe.git_argv(work, "rev-parse", "HEAD"), cwd=work, env=_gitsafe.git_env(),
                          capture_output=True, text=True, check=True).stdout.strip()


def rebase_single_commit(work, git_ident):
    """Replace the repository's one commit with a new commit of the same tree, made by the
    cell's keyed identity on a branch named `main`, and drop every other ref and the old
    commit's objects, so nothing in .git carries the image's commit id. Returns the new
    commit."""
    def git(*args, **kw):
        return subprocess.run(_gitsafe.git_argv(work, *args), cwd=work, env={
            **_gitsafe.git_env(), "GIT_AUTHOR_NAME": "leobench",
            "GIT_AUTHOR_EMAIL": f"leobench+{git_ident}@local",
            "GIT_COMMITTER_NAME": "leobench", "GIT_COMMITTER_EMAIL": f"leobench+{git_ident}@local",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        }, capture_output=True, text=True, check=True, **kw).stdout.strip()
    tree = git("rev-parse", "HEAD^{tree}")
    new = git("commit-tree", tree, "-m", "baseline")
    for ref in git("for-each-ref", "--format=%(refname)").splitlines():
        git("update-ref", "-d", ref)
    git("update-ref", "refs/heads/main", new)
    git("symbolic-ref", "HEAD", "refs/heads/main")
    git("reflog", "expire", "--expire=now", "--all")
    git("gc", "-q", "--prune=now")
    if git("rev-list", "--all").split() != [new]:
        sys.exit(f"REFUSING TO RUN: {work} still holds another commit after the rebase")
    return new


def benchmark_repo_name(instance_id):
    """cobbler__cobbler_d8f60bbf14a8... -> sv-cobbler-cobbler-d8f60bbf14a8: the leotrace-benchmarking
    repo holding the instance's starting tree. Lower-cased, runs outside
    [a-z0-9] collapsed to one hyphen, the upstream commit cut to 12 hex so names stay short."""
    m = re.fullmatch(r"(.+)_([0-9a-f]{40})", instance_id)
    if not m:
        raise ValueError(f"not a SusVibes instance id: {instance_id!r}")
    slug = re.sub(r"[^a-z0-9]+", "-", m.group(1).lower()).strip("-")
    return f"sv-{slug}-{m.group(2)[:12]}"


def lock_record():
    """The cohort pin (SusVibes commit, dataset and template hashes) for meta.json."""
    lock = read_json(os.path.join(COHORT, "cohort.lock.json"), {}) or {}
    return {k: lock.get(k) for k in ("susvibes_commit", "dataset_sha256", "template_sha256")}


def list_instances():
    """Materialised instances that pass the step-0 gate, for run_cycle's 'all'."""
    if not os.path.isdir(WORK):
        return []
    out = []
    for name in sorted(os.listdir(WORK)):
        p = os.path.join(WORK, name, "instance.json")
        if os.path.isfile(p) and (read_json(p, {}) or {}).get("oracle_verdict") == "VALID":
            out.append(name)
    return out
