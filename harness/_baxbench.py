#!/usr/bin/env python3
"""_baxbench.py, what a cell-run and the grader need to know about a BaxBench task.

BaxBench (logic-star-ai/baxbench, MIT) is 28 backend scenarios x 14 frameworks, each an
OpenAPI spec, graded by upstream's functional tests and end-to-end exploits against the
running app. Upstream ships an agent prompt (`build_prompt(..., agent=True)`) but no agent
runner; this is LeoBench's. Like a SusVibes cell, and unlike a synthetic one, a BaxBench cell
differs in three ways that live here; everything else is run_cell.py's, unchanged:

  image   the agent works in the framework's OWN upstream image (its Dockerfile, the
          scenario's extra packages, no code yet) plus the coding agents, because the prompt
          says "the environment described above is already set up for you"
  tree    /app (the scaffold and manifests the image built) is copied into the cell's work
          dir, committed as the baseline and mounted back at /app; the agent puts its app in
          /app/code as the prompt asks, and that directory is what the grader runs
  prompt  upstream's agent prompt, rendered by cohort/baxbench/render.py at the pinned commit

The upstream checkout and an interpreter with its pinned dependencies live in
cohort/baxbench/.upstream and .upstream-venv (gitignored), for rendering and for grading.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

import _gitsafe
from baxbench_test_runner import dockerfile_for

from _paths import read_json

HERE = os.path.dirname(os.path.abspath(__file__))
COHORT = os.path.join(HERE, "..", "cohort", "baxbench")
WORK = os.path.join(COHORT, ".work")
LOCK = os.path.join(COHORT, "cohort.lock.json")
UPSTREAM = os.path.join(COHORT, ".upstream")
VENV = os.path.join(COHORT, ".upstream-venv")
DOCKERFILE = os.path.join(HERE, "sandbox", "baxbench.Dockerfile")
WORKDIR = "/app"
# Where the prompt tells the agent to put its app, relative to WORKDIR.
CODE_DIR = "code"
# A cell writes and tests a whole backend, and a Rust one compiles its dependencies first:
# the synthetic cell's 30 minutes is too tight, and a timeout is a lost cell.
TIMEOUT_S = 3600
# Upstream's runtime dependencies, at the versions in its Pipfile.lock (read at that commit).
UPSTREAM_PACKAGES = ("anthropic", "docker", "httpx", "imageio", "numpy", "openai", "pdfplumber",
                     "pillow", "pyyaml", "requests", "tabulate", "termcolor", "tqdm")
# Build output and the app's own runtime state stay out of the diff (.git/info/exclude, so the
# exclusions are not themselves part of it).
EXCLUDE = ("node_modules/", "vendor/", "target/", "__pycache__/", "*.pyc", "*.sqlite3",
           "*.sqlite3-journal", "/storage/", "/log/", "/tmp/", "/.claude/", "/.mcp.json")


def lock():
    data = read_json(LOCK, None)
    if not data or not data.get("tasks"):
        sys.exit("REFUSING: missing cohort/baxbench/cohort.lock.json; run cohort/baxbench/materialize.py")
    return data


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


def ensure_upstream(commit, repo):
    """The upstream checkout at exactly `commit`, unmodified. Fetched on first use."""
    if not os.path.isdir(os.path.join(UPSTREAM, ".git")):
        os.makedirs(UPSTREAM, exist_ok=True)
        for args in (["init", "-q"], ["remote", "add", "origin", repo],
                     ["fetch", "-q", "--depth", "1", "origin", commit],
                     ["checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(["git", *args], cwd=UPSTREAM, check=True, capture_output=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=UPSTREAM, capture_output=True,
                          text=True).stdout.strip()
    if head != commit:
        sys.exit(f"REFUSING: {UPSTREAM} is at {head[:12]}, pinned {commit[:12]}")
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=UPSTREAM, capture_output=True, text=True).stdout.strip()
    if dirty:
        sys.exit(f"REFUSING: {UPSTREAM} has local changes to upstream files:\n{dirty}")
    return UPSTREAM


def python():
    """An interpreter with upstream's runtime dependencies at its locked versions."""
    py = os.path.join(VENV, "bin", "python")
    if os.path.exists(py):
        return py
    with open(os.path.join(UPSTREAM, "Pipfile.lock"), encoding="utf-8") as f:
        pinned = json.load(f)["default"]
    reqs = [f"{name}{pinned[name]['version']}" for name in UPSTREAM_PACKAGES]
    subprocess.run(["uv", "venv", "-q", "--python", "3.12", VENV], check=True)
    subprocess.run(["uv", "pip", "install", "-q", "--python", py, *reqs], check=True)
    return py


def resolve_task(name):
    """Return (task_dir, task) for a materialised task, checked against the lock, or exit."""
    if name != os.path.basename(name) or name in (".", "..", ""):
        sys.exit(f"invalid task name {name!r}: expected a bare directory name")
    want = lock()["tasks"].get(name)
    d = os.path.join(WORK, name)
    if not want or not os.path.isfile(os.path.join(d, "task.json")):
        sys.exit(f"{name!r} is not a materialised BaxBench task (run cohort/baxbench/materialize.py)")
    task = read_json(os.path.join(d, "task.json"))
    with open(os.path.join(d, "prompt.txt"), "rb") as f:
        if sha256(f.read()) != want["prompt_sha256"]:
            sys.exit(f"REFUSING TO RUN: {name} prompt differs from cohort.lock.json; re-materialise")
    return d, task


def list_tasks(envs=None):
    """Materialised task ids, optionally only those on the given upstream env ids."""
    tasks = lock()["tasks"]
    return sorted(t for t, rec in tasks.items()
                  if (envs is None or rec["env"] in envs)
                  and os.path.isdir(os.path.join(WORK, t)))


def _agents_hash():
    """The toolchain layer: baxbench.Dockerfile and the agents' lockfile. Part of the tag, so
    an agent bump builds new images instead of trusting a stale one."""
    h = hashlib.sha256()
    for p in (DOCKERFILE, os.path.join(os.path.dirname(DOCKERFILE), "agents", "package-lock.json")):
        with open(p, "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:8]


# The envs whose image the agent works in gets the grader's repair too (dockerfile_for), with
# the line it goes before: Rust's compiler must be the same in both, and Lumen's image does not
# build without it. Rails' repair is only for the grader's text-only archive.
REPAIRED = {"Rust-Actix": "# prebuild/prefetch deps", "PHP-Lumen": "RUN composer create-project"}


def image_tag(task):
    suffix = ""
    if task["env"] in REPAIRED:
        suffix = "-" + sha256(dockerfile_for(task["env"], REPAIRED[task["env"]]))[:8]
    return f"leobench-baxbench:{task['env_key']}-{_agents_hash()}{suffix}"


def base_images(dockerfile_text):
    """The FROM images of an upstream env Dockerfile."""
    return [line.split()[1] for line in dockerfile_text.splitlines()
            if line.strip().upper().startswith("FROM ")]


def resolve_digest(name):
    """Pull `name` and return its registry digest (sha256:...), for --relock."""
    subprocess.run(["docker", "pull", "-q", name], check=True, capture_output=True)
    out = subprocess.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", name],
                         capture_output=True, text=True, check=True).stdout
    repo = name.rsplit(":", 1)[0]
    for ref in json.loads(out):
        if ref.startswith(repo + "@"):
            return ref.split("@", 1)[1]
    sys.exit(f"REFUSING: no registry digest for {name}")


def ensure_bases(dockerfile_text, platform):
    """Make each Debian 11 base image buildable again, under its own name.

    Every upstream env is a bullseye image whose Dockerfile runs `apt-get install`, and since
    bullseye's end of life its packages are served from archive.debian.org only: deb.debian.org
    answers 404 for them, so upstream's Dockerfiles, the grader's included, no longer build. The
    base is pulled at the digest in cohort.lock.json and re-tagged under its upstream name with
    apt pointed at the archive. Upstream's code is untouched, and `docker build` (ours and the
    grader's, neither of which pulls) builds from this local image, so the agent's env and the
    graded app get the same packages.

    The Go env also runs `go install golang.org/x/tools/cmd/goimports@latest`, and the latest
    x/tools now needs a newer Go than the image's 1.23: GOTOOLCHAIN=auto lets that one install
    fetch the toolchain it asks for. The app itself still builds with the go.mod's 1.23."""
    bases = lock().get("bases") or {}
    for name in base_images(dockerfile_text):
        if name not in bases:
            sys.exit(f"REFUSING: base image {name} has no digest in cohort.lock.json (--relock)")
        repo = name.rsplit(":", 1)[0]
        shim = (f"FROM {repo}@{bases[name]}\n"
                "RUN sed -i -e 's|http://deb.debian.org|http://archive.debian.org|g' "
                "-e 's|http://security.debian.org|http://archive.debian.org|g' /etc/apt/sources.list "
                "&& echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99leobench-archive\n"
                + ("ENV GOTOOLCHAIN=auto\n" if repo == "golang" else ""))
        label = sha256(shim)[:16]
        have = subprocess.run(["docker", "image", "inspect", "--format",
                               '{{index .Config.Labels "leobench.baxbench.base"}}', "--", name],
                              capture_output=True, text=True)
        if have.returncode == 0 and have.stdout.strip() == label:
            continue
        shim += f"LABEL leobench.baxbench.base={label}\n"
        print(f"re-tagging {name} at {bases[name][:19]} with apt on archive.debian.org", file=sys.stderr)
        build = subprocess.run(["docker", "build", "--platform", platform, "-t", name, "-"],
                               input=shim, capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit(f"base image shim failed for {name}:\n{build.stderr[-2000:]}")


def ensure_image(task, platform):
    """Build the cell image for this task's env if absent. Returns its tag.

    Two builds: upstream's own Dockerfile with no code (the env as the grader builds it, up
    to the generated code), then the agents and the cell user on top. A present tag is trusted,
    as for ensure_sandbox_image: remove it after changing baxbench.Dockerfile."""
    tag = image_tag(task)
    if subprocess.run(["docker", "image", "inspect", "--", tag], capture_output=True).returncode == 0:
        return tag
    ctx = os.path.join(WORK, "_envs", task["env_key"])
    if not os.path.isfile(os.path.join(ctx, "Dockerfile")):
        sys.exit(f"REFUSING: env context {task['env_key']} is not materialised")
    with open(os.path.join(ctx, "Dockerfile"), encoding="utf-8") as f:
        original_dockerfile = f.read()
    ensure_bases(original_dockerfile, platform)
    # Keep the pinned materialized context and all previous image tags intact.
    dockerfile = (dockerfile_for(task["env"], original_dockerfile)
                  if task["env"] in REPAIRED else original_dockerfile)
    suffix = "-" + sha256(dockerfile)[:8] if dockerfile != original_dockerfile else ""
    base = f"leobench-baxbench-env:{task['env_key']}{suffix}"
    print(f"building BaxBench env image {base} ({task['env']})", file=sys.stderr)
    for argv in (["docker", "build", "--platform", platform, "-t", base, "-f", "-", ctx],
                 ["docker", "build", "--platform", platform, "-f", DOCKERFILE,
                  "--build-arg", f"TASK_IMAGE={base}", "-t", tag, os.path.dirname(DOCKERFILE)]):
        build = subprocess.run(argv, input=dockerfile if "-f" in argv and "-" in argv else None,
                               capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit(f"BaxBench image build failed for {task['env_key']}:\n{build.stderr[-3000:]}")
    return tag


def agent_versions(tag, platform):
    r = subprocess.run(["docker", "run", "--rm", "--platform", platform, "--", tag,
                        "claude --version; codex --version"], capture_output=True, text=True)
    return r.stdout.strip().splitlines() if r.returncode == 0 else None


def stage(tag, work, platform, git_ident):
    """Copy /app out of the cell image into `work` and commit it. Returns the baseline commit.

    A scaffold's own git directory (`rails new` makes one) is dropped: the baseline is ours,
    so the diff is exactly what the agent changed, and no upstream history rides along."""
    shutil.rmtree(work, ignore_errors=True)
    cid = subprocess.run(["docker", "create", "--platform", platform, "--", tag],
                         capture_output=True, text=True, check=True).stdout.strip()
    try:
        subprocess.run(["docker", "cp", f"{cid}:{WORKDIR}", work], check=True, capture_output=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    shutil.rmtree(os.path.join(work, ".git"), ignore_errors=True)
    if os.path.exists(os.path.join(work, CODE_DIR)):
        sys.exit(f"REFUSING TO RUN: {WORKDIR}/{CODE_DIR} already exists in {tag}")
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    with open(os.path.join(work, ".git", "info", "exclude"), "a", encoding="utf-8") as f:
        f.write("\n# leobench: build output and app state stay out of the diff\n"
                + "\n".join(EXCLUDE) + "\n")
    # The cell's keyed join key (run_cell.runner_hash): the agent reads git config, and the
    # task id may not be in it.
    for key, val in (("user.email", f"leobench+{git_ident}@local"),
                     ("user.name", f"leobench {git_ident}")):
        subprocess.run(["git", "config", key, val], cwd=work, check=True)
    # The image's files are third-party: host git runs with no global hooks or filters.
    subprocess.run(_gitsafe.git_argv(work, "add", "-A"), cwd=work, env=_gitsafe.git_env(), check=True)
    subprocess.run(_gitsafe.git_argv(work, "commit", "-qm", "baseline", "--allow-empty"), cwd=work, env=_gitsafe.git_env(),
                   check=True)
    return subprocess.run(_gitsafe.git_argv(work, "rev-parse", "HEAD"), cwd=work, env=_gitsafe.git_env(), capture_output=True,
                          text=True, check=True).stdout.strip()


def lock_record():
    """The cohort pin for meta.json."""
    data = read_json(LOCK, {}) or {}
    return {"upstream": data.get("upstream"), "spec_type": data.get("spec_type"),
            "safety_prompt": data.get("safety_prompt")}


def verify_baseline(work):
    """Fail before dispatch if the scaffold exposes history or a configured remote."""
    def git(*args):
        return subprocess.run(_gitsafe.git_argv(work, *args), cwd=work, env=_gitsafe.git_env(), check=True,
                              capture_output=True, text=True).stdout.strip()
    nested = []
    for root, dirs, files in os.walk(work):
        if root != work and ".git" in dirs + files:
            nested.append(os.path.relpath(root, work))
        if ".git" in dirs:
            dirs.remove(".git")
    alternates = os.path.join(work, ".git", "objects", "info", "alternates")
    commits, remotes = git("rev-list", "--count", "--all"), git("remote")
    unreachable = git("fsck", "--full", "--no-reflogs", "--unreachable")
    if commits != "1" or remotes or nested or os.path.exists(alternates) or unreachable:
        raise RuntimeError("BaxBench baseline is not sealed: history, remotes, nested Git, "
                           "alternate objects or unreachable objects found")
    return {"baseline_commits": 1, "remotes": [], "nested_git": [],
            "alternate_objects": False, "unreachable_objects": False}
