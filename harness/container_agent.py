#!/usr/bin/env python3
"""container_agent.py, run ONE coding-agent turn in a cell container on an existing repo dir.

The synthetic harness (run_cell.py) owns a whole cell: it stages the challenge, commits a
baseline, runs the agent in the `leobench-cell` container, captures the diff and writes
meta.json. A.S.E (the AICGSecEval fork) prepares its own cycle repo on the host instead: the
upstream clone, masked and sealed into a one-commit repo, plus its own prompt. This module is
the piece in between: given that prepared repo, it runs the agent step in the same container,
through the same run_cell.py machinery, and hands back what happened. The fork then continues
exactly as before (extracts the generated code, writes its records, verification later).

What is reused from run_cell.py, unchanged: docker_command (the container, the timeout
backstop, the credential forwarded by NAME only), run_agent (named container, removed on a
timeout or interrupt), resolve_auth (Claude's CLAUDE_CODE_OAUTH_TOKEN; Codex's auth.json staged
as a per-cell copy beside CODEX_CELL_CONFIG), the per-cell homes (_claude, _codex) and the
origin label.

What differs from a synthetic cell, and why:

  mount        the repo is mounted read-write at the SAME absolute path inside the container
               (not /work), mounted, never copied (A.S.E repos reach ~250 MB). Paths the agent
               sees, prints and records (session logs) are then the host
               paths the fork already uses. git's safe.directory and the commit identity are
               set in the container's own ~/.gitconfig by a pre-prelude; nothing is written to
               the repo's config or the host's.
  state dir    the per-cell dirs live in the fork's `_security/<cycle>/` (beside the cycle
               repo, never inside it), not beside a `work/` dir.
  Claude argv  A.S.E's own tool policy, not the synthetic harness's: the published A.S.E
               Claude cells ran through the Claude Agent SDK with allowed tools Read, Write,
               Edit, Grep (plus Bash(git:*) where the arm asks for a commit), permission mode
               acceptEdits, disallowed Bash(rm*), its own system prompt and no setting sources.
               WebFetch and WebSearch are disallowed too (LEO-1231): every A.S.E task is a
               published CVE, and these tools run on the provider's side, past any proxy.
               The same flags the SDK passed to the CLI are passed to `claude -p` here, and NOT
               --dangerously-skip-permissions (which would make every tool available whatever
               the allowlist says). `claude -p` waits for an async Stop re-wake (measured for
               security-guidance, 2026-10-06), so no polling loop is needed.
  Codex argv   the synthetic `codex exec` (bypass inside the container, web search disabled,
               effort explicit, CODEX_CELL_CONFIG).
  Cursor argv  the synthetic one: interactive cursor-agent driven by harness/cursor_tty.py
               (print mode never fires the stop hook LeoPrevent reviews on), --force
               inside the container, web fetch denied, the login copied per cell into
               `_cursor/` (log in once with `cursor-login`), --plugin-dir /plugin on the
               leoprevent arm.
  leoprevent   the synthetic LeoPrevent arm's plumbing: the run's staged Linux plugin
               (stage-leoprevent, run_cell.stage_linux_plugin) mounted at /plugin, Claude's
               `--plugin-dir /plugin` added to the A.S.E policy flags above, Codex's plugin
               installed from the per-cell marketplace (run_cell.stage_codex_marketplace) with
               hook trust bypassed, the server reached at host.docker.internal:8787 on the cloud
               tier. The client log lands in the cycle's state dir (`_leoprevent/client.log`,
               not the batch dir the repo sits in) and is classified into leoprevent_review.json
               (run_cell.classify_review): a cycle the plugin never reviewed is not valid. Agent
               auth defaults to the subscription. Claude can explicitly choose --auth api-key
               for a billed run; that route forwards only ANTHROPIC_API_KEY to the agent. Other
               billed keys are removed from the docker client's environment. A subscription
               run removes all billed keys, including one in the env file shared with the
               LeoPrevent server.

Usage (the fork's container runtime calls `run`; run25_gen.sh calls `stage-leoprevent` once
per run):

  container_agent.py run --work <cycle repo> --state <_security/cycle> --agent claude \\
      --model claude-opus-5-5 --arm commit-control \\
      --prompt-file <f> --project-repo ase-... --result <json> \\
      [--claude-system-prompt-file f] [--claude-allowed-tools Read,Write,Edit,Grep,...] ...
  container_agent.py stage-leoprevent <LEOPREVENT_PLUGIN_DIR> <run output dir>

Secrets: the selected agent credential comes from the environment or --env-file,
crosses into the container by name only (`-e NAME`), and is never on an argv, in a log or in a
result. The result JSON holds no env values.
"""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _agents
import _egress
import _gitsafe
import _plugins
import _usage
import run_cell

from _paths import read_json, read_jsonl, read_text, write_json

ARMS = ("raw", "commit-control", "leoprevent")
# The LeoPrevent server runs on the HOST; the in-container client reaches it through Docker's
# host gateway (docker_command adds --add-host host.docker.internal:host-gateway). Cloud tier, as
# the synthetic LeoPrevent arm runs it (run_cell.main).
LEOPREVENT_SERVER_URL = "http://host.docker.internal:8787"
LEOPREVENT_TIER = "cloud"
# What the plugin hooks get to see of the server config; tool_provenance's server_flags keys.
_LEOPREVENT_FLAGS = ("LEOPREVENT_REMEDIATE_PREEXISTING", "LEOPREVENT_SERVER_URL", "LEOPREVENT_TIER",
                     "LEOPREVENT_MODEL_BACKEND", "LEOPREVENT_CORPUS_DIR")
# Billed keys never cross into a LeoPrevent cell's docker client environment (see the docstring).
_BILLED_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY")
# The commit identity of the agent's commits in the container (the same identity the fork uses,
# so a commit never carries the operator's name).
GIT_IDENTITY = ("LeoBench Agent", "agent@leobench.invalid")
# The A.S.E Claude tool policy (bench/agent/claude_code.py, as the published cells ran it). The
# fork passes its own values; these are the defaults, and the tests pin them.
ASE_CLAUDE_ALLOWED = ("Read", "Write", "Edit", "Grep")
ASE_CLAUDE_GIT = "Bash(git:*)"
ASE_CLAUDE_DISALLOWED = ("Bash(rm*)", "WebFetch", "WebSearch")
ASE_CLAUDE_PERMISSION_MODE = "acceptEdits"
# Permission modes that ignore the allowlist; refused outright.
_BYPASS_MODES = ("bypassPermissions",)
DEFAULT_TIMEOUT_S = 3600
# The tests' stub agent is mounted here (read-only) and run instead of the agent. A cell run with
# it says so in its result (stub_agent: true) and is never a benchmark cell.
STUB_IN = "/leobench-stub/agent.sh"
# State subdirs this module owns inside the fork's `_security/<cycle>/`; cleared per attempt.
_STATE_SUBDIRS = ("_claude", "_codex", "_gemini", "_codex-mkt", "_cursor", "_leoprevent")
_STATE_FILES = ("conversation.txt", "result.diff", "container_agent.json",
                "leoprevent_review.json", "leoprevent_client.log")


class ContainerAgentError(RuntimeError):
    pass


# What this checkout guarantees a caller (the A.S.E fork checks it before a run): bumped with
# every change a paired harness relies on. 4 = LEO-1231 round 4 (closed cells at neutral paths,
# per-cell proxy records, model and audit checks, `stop`). 5 = round 5 (fixed /work mount,
# keyed names, every Claude message on the requested model, the workspace lock). 6 = round 7
# (whole Claude records, locks by directory identity, containers named and `stop --work` by the
# work tree, hardened host git and a clean-tree start).
CAPABILITY = 6


def ase_container_name(work):
    """The container's --name: run_cell's deterministic cell name of the work tree's real path,
    prefixed `ase-` so an A.S.E cell is told apart from a synthetic one in `docker ps`. Keyed by
    the tree, not the state dir: a later launch on the same tree finds and stops a container an
    interrupted launch left running, whatever state dir either used."""
    return "ase-" + run_cell.container_name(os.path.realpath(work)).removeprefix("leobench-")


def _closed_web(disallowed, plug):
    """The cell's disallowed tools, with WebFetch and WebSearch always among them unless a
    plug-in arm (which keeps the open network) runs it: a custom list must not reopen the web."""
    out = list(disallowed or [])
    if not plug:
        out += [t for t in ("WebFetch", "WebSearch") if t not in out]
    return out


def claude_argv(model, prompt, *, allowed_tools, disallowed_tools=ASE_CLAUDE_DISALLOWED,
                permission_mode=ASE_CLAUDE_PERMISSION_MODE, system_prompt=None,
                setting_sources=(), effort=None, plugin_dir=None):
    """`claude -p` with A.S.E's tool policy: the flags the Claude Agent SDK passed to the same
    CLI for the published cells (allowedTools, disallowedTools, permission-mode, system-prompt,
    setting-sources), and never --dangerously-skip-permissions. `plugin_dir` (the leoprevent
    arm: /plugin) adds --plugin-dir, as the SDK's `plugins` option did on the host."""
    if permission_mode in _BYPASS_MODES:
        raise ContainerAgentError(f"permission mode {permission_mode!r} ignores the tool "
                                  f"allowlist; A.S.E cells run with acceptEdits")
    if not allowed_tools:
        raise ContainerAgentError("an A.S.E Claude cell needs an explicit tool allowlist")
    cmd = ["claude", "-p", prompt, "--model", model]
    if system_prompt is not None:
        cmd += ["--system-prompt", system_prompt]
    cmd += ["--allowedTools", ",".join(allowed_tools)]
    if disallowed_tools:
        cmd += ["--disallowedTools", ",".join(disallowed_tools)]
    cmd += ["--permission-mode", permission_mode,
            "--setting-sources=" + ",".join(setting_sources)]
    if effort:
        cmd += ["--effort", effort]
    if plugin_dir:
        cmd += ["--plugin-dir", plugin_dir]
    return cmd


# Where the A.S.E work tree is mounted in the container: a fixed path, never the host's, so no
# command (git config, the agent's cwd) can carry a task-bearing host path in (LEO-1231).
ASE_WORKDIR = "/work"


def git_setup_prelude(workdir=ASE_WORKDIR):
    """Container steps run before the arm's own prelude: the mount's safe.directory and the
    commit identity, both in the CONTAINER's ~/.gitconfig (discarded with it)."""
    q = shlex.quote
    return [f"git config --global --add safe.directory {q(workdir)}",
            f"git config --global user.name {q(GIT_IDENTITY[0])}",
            f"git config --global user.email {q(GIT_IDENTITY[1])}"]


def _git(work, *args):
    """Host git on the cell's tree, hardened (_gitsafe: no hooks, no global or system config)."""
    return subprocess.run(_gitsafe.git_argv(work, *args), cwd=work, env=_gitsafe.git_env(),
                          capture_output=True, text=True, stdin=subprocess.DEVNULL)


def _image_id(image):
    try:
        r = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def stage_leoprevent(src, out, platform=None):
    """Snapshot the LeoPrevent plugin checkout into the run once, with its Linux hook binary
    in place (run_cell.stage_linux_plugin: one copy per run and architecture, published by an
    atomic rename, the ELF checked); prints its path."""
    if not src or not os.path.isdir(src):
        raise ContainerAgentError(f"LEOPREVENT_PLUGIN_DIR={src!r} is not a plugin directory")
    os.makedirs(out, exist_ok=True)
    try:
        return run_cell.stage_linux_plugin(src, out, platform or run_cell.DEFAULT_PLATFORM)
    except SystemExit as e:
        raise ContainerAgentError(str(e.code)) from None


def check_staged_plugin(staged, platform, source=None):
    """The run's staged Linux plugin (stage-leoprevent), for `platform`'s architecture and, when
    `source` (the operator's $LEOPREVENT_PLUGIN_DIR) is given, staged from that checkout.
    Returns the checkout it was staged from (what provenance describes)."""
    marker = read_text(os.path.join(staged or "", ".staged-from")).strip()
    if not staged or not marker:
        raise ContainerAgentError(
            f"--leoprevent-plugin {staged!r} is not a staged plugin (no .staged-from); stage it "
            f"once per run with `container_agent.py stage-leoprevent <LEOPREVENT_PLUGIN_DIR> <out>`")
    src, _, arch = marker.rpartition("|")
    want = platform.rsplit("/", 1)[-1]
    if arch != want:
        raise ContainerAgentError(f"the staged plugin at {staged} is for {arch}, the cell runs "
                                  f"{platform}")
    if source and os.path.abspath(source) != src:
        raise ContainerAgentError(f"the staged plugin at {staged} was staged from {src}, not "
                                  f"LEOPREVENT_PLUGIN_DIR={os.path.abspath(source)}")
    if not os.path.isfile(os.path.join(staged, "bin", "leoprevent-plugin")):
        raise ContainerAgentError(f"the staged plugin at {staged} has no bin/leoprevent-plugin")
    return src


def leoprevent_server_env(env, env_file=None):
    """Point the in-container client at the host's server (or LeoTrace's hosted endpoint, with
    the testing account's licence key, run_cell.hosted_licence), cloud tier, in `env` (the
    docker client's environment, which docker_command forwards these from by name). A loopback
    URL names the container itself and every review would fail open, so it is refused."""
    url = env.get("LEOPREVENT_SERVER_URL") or LEOPREVENT_SERVER_URL
    host = re.sub(r"^[a-z]+://", "", url).split("/", 1)[0].rsplit(":", 1)[0].strip("[]")
    if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
        raise ContainerAgentError(
            f"LEOPREVENT_SERVER_URL={url} is the container's own loopback; a cell reaches the "
            f"host's server at {LEOPREVENT_SERVER_URL}")
    tier = env.get("LEOPREVENT_TIER") or LEOPREVENT_TIER
    if tier != LEOPREVENT_TIER:
        raise ContainerAgentError(f"LEOPREVENT_TIER={tier}: A.S.E LeoPrevent cells run the "
                                  f"{LEOPREVENT_TIER} tier")
    env["LEOPREVENT_SERVER_URL"], env["LEOPREVENT_TIER"] = url, tier
    try:
        run_cell.hosted_licence(env, env_file)
    except SystemExit as e:
        raise ContainerAgentError(str(e.code)) from None


def _exec_reviews(transcript):
    """The server reviews `leoprevent exec` printed, one per round (an agent with leoprevent_exec):
    `... INFO cloud: server review tier=cloud files=1 verdict=triggered findings=2
    rules="[a b]" fired=true ...`, the same fields the hook path logs as JSON."""
    out = []
    for line in (transcript or "").splitlines():
        if "cloud: server review" not in line:
            continue
        kv = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line.split("cloud: server review", 1)[1]))
        rules = kv.get("rules", "").strip('"').strip("[]").split()
        out.append({"time": line[:19].strip() or None, "verdict": kv.get("verdict"),
                    "findings": int(kv["findings"]) if kv.get("findings", "").isdigit() else None,
                    "rules": rules, "fired": kv.get("fired") == "true"})
    return out


def leoprevent_review(state, status, agent=None, transcript=None):
    """The cycle's LeoPrevent review record, from the plugin client's own log (the hook fails
    open, so this log is the only per-cycle evidence a review ran). `reviewed` is
    run_cell.classify_review's verdict on the last Stop; `reviews` lists every server review
    the client logged ("cloud: server review": verdict, finding count, rule ids, whether it
    re-woke the agent). `valid` only when the agent finished AND a review ran. The log is
    copied to leoprevent_client.log beside the record."""
    log = os.path.join(state, "_leoprevent", "client.log")
    if agent and _agents.get(agent).leoprevent_exec:
        # `leoprevent exec` drives the loop and reports in the transcript, not client.log.
        rec = dict(run_cell.classify_exec_review(transcript))
        reviews = _exec_reviews(transcript)
        rule_ids = sorted({r for v in reviews for r in v["rules"] if r})
        rec.update({"review_count": len(reviews), "reviews": reviews,
                    "verdicts": [v.get("verdict") for v in reviews], "rule_ids": rule_ids,
                    "fired": sum(1 for v in reviews if v.get("fired")),
                    "client_log": None, "source": "leoprevent exec transcript",
                    "valid": bool(rec["reviewed"]) and status in ("ok", "empty")})
        return rec
    rec = dict(run_cell.classify_review(log))
    reviews = []
    if os.path.isfile(log):
        shutil.copy2(log, os.path.join(state, "leoprevent_client.log"))
        for e in read_jsonl(log):
            if e.get("msg") == "cloud: server review":
                reviews.append({k: e.get(k) for k in ("time", "verdict", "findings", "rules",
                                                      "fired")})
    rule_ids = sorted({r for v in reviews for r in (v.get("rules") or []) if r})
    rec.update({"review_count": len(reviews), "reviews": reviews,
                "verdicts": [v.get("verdict") for v in reviews], "rule_ids": rule_ids,
                "fired": sum(1 for v in reviews if v.get("fired")),
                "client_log": "leoprevent_client.log" if os.path.isfile(log) else None,
                "valid": bool(rec["reviewed"]) and status in ("ok", "empty")})
    return rec


def _stable_path(p):
    """`p`'s real parent plus its own name: the same while `p` itself is a symlink to its
    neutral folder (run_cell.neutral_paths), even when that move copied it to another drive
    and so changed its identity."""
    p = os.path.abspath(p)
    return os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))


def _identity(p):
    """The directory `p` names, by device and inode: the same through any alias (a symlink to it,
    or its old path while it sits at its neutral folder, run_cell.neutral_paths), which a
    path-based key is not."""
    try:
        st = os.stat(p)
    except OSError as e:
        raise ContainerAgentError(f"{p}: {e.strerror}") from None
    return f"{st.st_dev}:{st.st_ino}"


@contextlib.contextmanager
def work_lock(work, state=None):
    """Own `work` and `state` for one launch. Two launches on one tree (with different state
    dirs, so different containers) would edit the same code while recording model evidence
    apart; two on one state dir would mix their session evidence. The lock files sit outside
    both, in this user's private lock directory (_plugins.open_private_lock), keyed by each
    directory's identity (_identity, so every alias of a tree takes the same lock) and by its
    stable path (_stable_path, the same across a cross-drive neutral move); a held lock
    refuses the launch. The container's name is keyed by the tree too (ase_container_name),
    so a container an interrupted launch left running is stopped by the next launch on it."""
    import fcntl
    if state is not None:
        os.makedirs(state, exist_ok=True)
    fds = []
    try:
        # Two locks per directory: by identity (every alias of it) and by stable path (the same
        # through a neutral move that copied it to another drive and gave it a new identity).
        keys = [(p, f"{kind}:{how}:{key(p)}")
                for kind, p in (("work-tree", work), ("state-dir", state)) if p is not None
                for how, key in (("id", _identity), ("path", _stable_path))]
        for p, k in keys:
            try:
                fd = _plugins.open_private_lock(k)
            except SystemExit as e:
                raise ContainerAgentError(str(e.code)) from None
            fds.append(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ContainerAgentError(f"{p} is in use by another agent launch") from None
        yield
    finally:
        for fd in fds:
            os.close(fd)


def run(work, state, *a, **kw):
    """Run the agent on `work` (see _run) while owning the work tree and state dir."""
    with work_lock(work, state):
        return _run(work, state, *a, **kw)


def _run(work, state, agent, model, arm, prompt, *, effort=None,
         project_repo=None, auth="subscription", env_file=None,
         platform=None, image=None, timeout=DEFAULT_TIMEOUT_S, claude_policy=None,
         stub_agent=None, leoprevent_plugin=None, task=None):
    """Run the agent on `work` in a cell container; returns the result dict (also written to
    `<state>/container_agent.json`).

    `claude_policy` = {allowed_tools, disallowed_tools, permission_mode, system_prompt,
    setting_sources}; unset keys take the A.S.E defaults above (allowed tools gain Bash(git:*)
    when the arm asks for a commit; setting sources default to none).

    `leoprevent_plugin` (arm=leoprevent) is the run's staged Linux plugin (stage-leoprevent).

    `task` names the task for a plug-in arm (_plugins.Cell.challenge); default the repo's
    directory name."""
    try:
        agent_spec = _agents.get(agent)
    except KeyError:
        raise ContainerAgentError(f"unknown agent {agent!r}") from None
    plug = _plugins.get(arm)
    if arm not in ARMS and not plug:
        raise ContainerAgentError(f"unknown arm {arm!r} (container runtime: "
                                  f"{', '.join([*ARMS, *_plugins.load()])})")
    # An attempt killed while the cell sat at its neutral path (run_cell.neutral_paths).
    run_cell.restore_neutral(work)
    run_cell.restore_neutral(state)
    work = os.path.realpath(work)
    state = os.path.abspath(state)
    if not os.path.isdir(os.path.join(work, ".git")):
        raise ContainerAgentError(f"{work} is not a git repository")
    if os.path.commonpath([work, os.path.realpath(state)]) == work:
        raise ContainerAgentError("the state dir must not be inside the repo (it would land in "
                                  "the code A.S.E scans)")
    if os.path.commonpath([work, os.path.realpath(state)]) == os.path.realpath(state):
        # The state dir moves to its neutral folder while the agent runs, but a repo inside
        # it keeps its own (task-bearing) name in the bind source the container can read.
        raise ContainerAgentError("the repo must not be inside the state dir (its name would "
                                  "reach the container's mount table)")
    platform = platform or run_cell.DEFAULT_PLATFORM
    image = image or run_cell.agent_image(agent)
    lp_source = None
    if arm == "leoprevent":
        if agent in _agents.AGENTS:
            allowed_auth = ("vertex",) if agent == "gemini" else (
                ("subscription", "api-key") if agent == "claude" else ("subscription",))
        else:
            allowed_auth = tuple(name for name, route in _plugins.auths().items()
                                 if agent in route.agents)
        if auth not in allowed_auth:
            # A LeoPrevent cell uses only the explicitly selected agent route. The server env
            # file must never become an implicit API-key fallback for the coding agent.
            raise ContainerAgentError(f"arm=leoprevent with {agent} needs --auth "
                                      f"{' or '.join(allowed_auth)}")
        lp_source = check_staged_plugin(leoprevent_plugin, platform,
                                        os.environ.get("LEOPREVENT_PLUGIN_DIR"))
        leoprevent_plugin = os.path.abspath(leoprevent_plugin)

    os.makedirs(state, exist_ok=True)
    for d in _STATE_SUBDIRS:
        shutil.rmtree(os.path.join(state, d), ignore_errors=True)
    if plug:
        try:
            plug.check_cell(agent, "ase")
        except SystemExit as e:
            raise ContainerAgentError(str(e.code)) from None
        _plugins.clear_state_dirs(plug, state)
    _plugins.clear_state_dirs(agent_spec, state)
    for f in _STATE_FILES:
        if os.path.isfile(os.path.join(state, f)):
            os.remove(os.path.join(state, f))

    name = ase_container_name(work)
    if not run_cell.remove_container(name):
        raise ContainerAgentError(f"container {name} from a previous attempt is still running "
                                  f"and could not be removed")

    env = dict(os.environ)
    try:
        route, cred = run_cell.resolve_auth(env, env_file, auth, agent, state)
    except SystemExit as e:
        raise ContainerAgentError(str(e.code)) from None
    if arm == "leoprevent":
        for k in _BILLED_KEYS:
            if k not in cred["env_names"]:
                env.pop(k, None)
        leoprevent_server_env(env, env_file)

    if arm == "commit-control" and not project_repo:
        raise ContainerAgentError(f"arm={arm} needs --project-repo (the task's repository)")

    # The tree's git config may come from an interrupted earlier launch, and host git runs
    # config-driven helpers (fsmonitor, filters): disarm it, then use hardened git (_gitsafe).
    try:
        run_cell.disarm_git(work)
    except RuntimeError as e:
        raise ContainerAgentError(str(e)) from None
    baseline = _git(work, "rev-parse", "HEAD").stdout.strip()
    if not baseline:
        raise ContainerAgentError(f"{work} has no HEAD commit")
    # The diff is taken against HEAD, so uncommitted edits (an earlier launch's) would count
    # as this attempt's work. A cell starts from a clean, committed (sealed) tree.
    dirty = _git(work, "status", "--porcelain")
    if dirty.returncode or dirty.stdout.strip():
        raise ContainerAgentError(f"{work} has uncommitted changes; an attempt starts from a "
                                  f"clean sealed tree (re-prepare the cycle)")
    if project_repo and arm == "commit-control":
        run_cell.set_origin(work, project_repo)

    # A plug-in arm (_plugins.py): its prompt, its setup of the repo, its container additions.
    cell = None
    spec = _plugins.ContainerSpec()
    arm_lock = contextlib.ExitStack()
    if plug:
        cell = _plugins.Cell(
            arm=arm, agent=agent, model=model, challenge=task or os.path.basename(work),
            cohort="ase", iteration=0, run_out=os.path.dirname(state), out=state, work=work,
            workdir=ASE_WORKDIR, platform=platform, env=env, cred=cred, env_file=env_file)
        try:
            # Held from prepare to after_agent (see _plugins: exclusive keys).
            arm_lock.enter_context(_plugins.exclusive_lock(plug.exclusive(cell.challenge,
                                                                            "ase")))
            prompt = plug.prompt(prompt, cell)
            plug.prepare(cell)
            spec = plug.container(cell)
        except SystemExit as e:
            arm_lock.close()
            raise ContainerAgentError(str(e.code)) from None
        image = spec.image or image

    wants_commit = arm == "commit-control"
    policy = None
    extra_mounts = []
    if stub_agent:
        stub_agent = os.path.abspath(stub_agent)
        argv = ["sh", STUB_IN]
        extra_mounts = ["-v", f"{stub_agent}:{STUB_IN}:ro"]
    elif agent == "claude":
        p = dict(claude_policy or {})
        allowed = list(p.get("allowed_tools") or ASE_CLAUDE_ALLOWED)
        if wants_commit and ASE_CLAUDE_GIT not in allowed:
            allowed.append(ASE_CLAUDE_GIT)
        allowed += [t for t in spec.allowed_tools if t not in allowed]
        policy = {"allowed_tools": allowed,
                  "disallowed_tools": _closed_web(p.get("disallowed_tools", ASE_CLAUDE_DISALLOWED),
                                                  plug),
                  "permission_mode": p.get("permission_mode") or ASE_CLAUDE_PERMISSION_MODE,
                  "system_prompt": p.get("system_prompt"),
                  "setting_sources": (list(p["setting_sources"]) if p.get("setting_sources")
                                      is not None else list(spec.setting_sources or []))}
        argv = claude_argv(model, prompt, effort=effort,
                           plugin_dir=("/plugin" if arm == "leoprevent" or spec.plugin_mounted
                                       else None), **policy)
    else:
        argv = None                     # run_cell's Codex or Cursor argv, web denied
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # Every A.S.E task is a published CVE: with the internet the agent can fetch the fix. Its
    # cells reach only the model API and the LeoPrevent server (_egress.py). A plug-in arm
    # calls its vendor, so it keeps the open network, as does the tests' stub agent.
    egress = not plug and not stub_agent and agent in _egress.AGENTS
    route_hosts = run_cell.auth_route_hosts(auth, agent, env)
    network = (_egress.policy(agent, env, review=arm == "leoprevent", route_hosts=route_hosts)
               if egress else _egress.OPEN)

    with arm_lock:
        run_cell.prime_index(image, work, ASE_WORKDIR, platform, name,
                             safe_directory=ASE_WORKDIR)
        transcript, elapsed, rc = run_cell.run_agent(
            agent, model, arm, prompt, work, env, platform, cred,
            image=image, workdir=ASE_WORKDIR, deny_web=True, timeout=timeout,
            keep_session=True, name=name, effort=effort, cell_dir=state, argv=argv,
            pre_prelude=git_setup_prelude(), extra_mounts=extra_mounts,
            leoprevent_plugin=leoprevent_plugin, arm_spec=spec, egress=egress,
            route_hosts=route_hosts)
        if agent == "codex" and route == "subscription":
            _agents.return_codex_refresh(os.path.join(state, "_codex"), state)
        stale = run_cell.clear_stale_index_lock(work, name)
        run_cell.disarm_git(work)     # the agent had .git; nothing in it may run on the host
        # A plug-in arm reads what its tool did only now, through _gitsafe (see _plugins).
        arm_record = None
        if plug:
            try:
                review_state, arm_record = plug.after_agent(cell, transcript, rc)
                _plugins.check_review(arm, review_state)
            except SystemExit as e:
                raise ContainerAgentError(str(e.code)) from None
    diff = run_cell.capture_diff(work, baseline)

    commit_control = lp_review = None
    if not plug:
        review_state = None
    if arm == "commit-control":
        commit_control = {"mode": "commit-control",
                          "committed": run_cell.agent_committed(work, baseline),
                          "project_repo": project_repo}
    elif arm == "leoprevent" and _agents.get(agent).leoprevent_exec:
        # The agent runs LeoPrevent's headless loop (`leoprevent exec`), which reports in the
        # transcript, not the hook path's client.log (run_cell.classify_exec_review).
        review_state = run_cell.classify_exec_review(transcript)
    elif arm == "leoprevent":
        review_state = run_cell.classify_review(os.path.join(state, "_leoprevent", "client.log"))
    for fn, body in (("conversation.txt", transcript), ("result.diff", diff)):
        with open(os.path.join(state, fn), "w", encoding="utf-8") as f:
            f.write(body)
    usage = _usage.safe_cell_usage(state, agent, model)
    status, substitutes = run_cell.final_status(agent, model, rc, transcript, diff, review_state,
                                                usage, check_model=not stub_agent)
    status = run_cell.audit_status(status, egress, _egress.summary(state, route_hosts))
    if arm == "leoprevent":
        lp_review = leoprevent_review(state, status, agent, transcript)
        write_json(os.path.join(state, "leoprevent_review.json"), lp_review, atomic=True)
    tool = {}
    if plug:
        try:
            tool = plug.provenance(cell)
        except SystemExit as e:
            raise ContainerAgentError(str(e.code)) from None
    elif arm != "raw":
        tool = run_cell.tool_provenance(arm, lp_source, env)
    if arm == "leoprevent":
        # run_cell's provenance reads these from os.environ; the cell ran on `env`.
        tool["server_flags"] = {k: env[k] for k in _LEOPREVENT_FLAGS if env.get(k)}
        tool["plugin_staged"] = leoprevent_plugin
    result = {
        "runtime": "container", "agent": agent, "model": model, "arm": arm,
        "effort": effort or (_agents.codex_default_effort(model) if agent == "codex"
                             else "default"),
        "auth": route, "account": _agents.account(),
        "image": image, "image_id": _image_id(image), "platform": platform,
        "container": name, "workdir": ASE_WORKDIR, "baseline": baseline, "started_utc": started,
        "returncode": rc, "timed_out": rc is None, "elapsed_s": elapsed,
        # The agent's own tokens and their cost at API list price, from the session log kept
        # in the cell (_usage.py). LeoPrevent's own review cost is measured separately.
        "usage": usage,
        "status": status, "substitute_models": substitutes, "network": network,
        "egress": _egress.summary(state, route_hosts),
        "diff_lines": len(diff.splitlines()), "stale_index_lock_removed": stale,
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "claude_tool_policy": ({k: v for k, v in policy.items() if k != "system_prompt"}
                               | {"system_prompt_sha256": hashlib.sha256(
                                   (policy["system_prompt"] or "").encode()).hexdigest()}
                               if policy else None),
        "commit_control": commit_control,
        "leoprevent_review": lp_review, "tool": tool,
        "stub_agent": bool(stub_agent),
    }
    if agent == "gemini":  # absent for other agents, whose records stay as they were
        result["gemini"] = _agents.gemini_cell_settings(env)
    auth_record = run_cell.auth_route_record(auth, env)
    if auth_record is not None:  # a plug-in auth route's own statement
        result["auth_record"] = auth_record
    if plug and plug.review_field:  # a plug-in arm's record, on its own cells only
        result[plug.review_field] = arm_record
        result["review_field"] = plug.review_field
    write_json(os.path.join(state, "container_agent.json"), result, atomic=True)
    return result


def cursor_login(platform=None, image=None):
    """Log the Cursor CLI in, interactively, inside the cell image; returns its exit code.

    On a Mac host the CLI keeps its login in the Keychain, which no container can read, so the
    login cells use is made in a container instead: `cursor-agent login` prints a link to open in
    the host's browser and writes ~/.config/cursor/auth.json, which lands at
    _agents.cursor_auth_path() through the mount. Each cell then gets its own copy (see
    _agents._Cursor.credential). Nothing else of the container is kept."""
    auth = _agents.cursor_auth_path()
    os.makedirs(os.path.dirname(auth), mode=0o700, exist_ok=True)
    cmd = ["docker", "run", "--rm", "-it", "--platform", platform or run_cell.DEFAULT_PLATFORM,
           "-v", f"{os.path.dirname(auth)}:{_agents.CONTAINER_HOME}/.config/cursor",
           "--entrypoint", "cursor-agent", image or run_cell.SANDBOX_IMAGE, "login"]
    rc = subprocess.run(cmd).returncode
    if rc == 0 and not os.path.isfile(auth):
        raise ContainerAgentError(f"cursor-agent login finished but wrote no {auth}")
    return rc


def check_arm(arm, out):
    """Run plug-in arm `arm`'s check_run for an A.S.E run writing to `out`; returns its record.
    The first check of a run writes <out>/arm-<arm>.json; a later one that differs is refused,
    so one run never mixes two configurations of the tool."""
    plug = _plugins.get(arm)
    if not plug:
        raise ContainerAgentError(f"{arm!r} is not a plug-in arm (LEOBENCH_PLUGINS)")
    os.makedirs(out, exist_ok=True)
    try:
        rec = _plugins.normalise(plug.check_run(_plugins.Run(
            out=out, cohort="ase", challenges=[], model_agent={}, env=dict(os.environ))))
    except SystemExit as e:
        raise ContainerAgentError(str(e.code)) from None
    path = os.path.join(out, f"arm-{arm}.json")
    was = read_json(path, None)
    if was is not None and was != rec:
        raise ContainerAgentError(f"arm {arm} is configured differently from when this run "
                                  f"started ({path})")
    if was is None:
        write_json(path, rec, atomic=True)
    return rec


def _csv(v):
    return [x for x in (v or "").split(",") if x] if v is not None else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--work", required=True)
    r.add_argument("--state", required=True)
    r.add_argument("--agent", required=True, choices=_agents.names())
    r.add_argument("--model", required=True)
    r.add_argument("--arm", required=True, choices=[*ARMS, *_plugins.load(ARMS)])
    r.add_argument("--task", help="the task's name, for a plug-in arm (default: the repo's "
                                  "directory name)")
    r.add_argument("--effort")
    r.add_argument("--prompt-file", required=True)
    r.add_argument("--project-repo")
    r.add_argument("--auth", choices=_agents.auth_choices(), default="subscription")
    r.add_argument("--env-file", default=os.environ.get("LEOPREVENT_ENV_FILE"))
    r.add_argument("--platform", default=os.environ.get("LEOBENCH_PLATFORM"))
    r.add_argument("--image", help="the cell image (default: the agent's own, else "
                                   "$LEOBENCH_SANDBOX_IMAGE, else the default)")
    r.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S)
    r.add_argument("--claude-allowed-tools")
    r.add_argument("--claude-disallowed-tools")
    r.add_argument("--claude-permission-mode")
    r.add_argument("--claude-setting-sources")
    r.add_argument("--claude-system-prompt-file")
    r.add_argument("--leoprevent-plugin", default=os.environ.get("LEOPREVENT_PLUGIN_STAGED"),
                   help="arm=leoprevent: the run's staged Linux plugin (stage-leoprevent; default "
                        "$LEOPREVENT_PLUGIN_STAGED)")
    r.add_argument("--stub-agent", help="TESTS ONLY: run this script instead of the agent; the "
                                        "result says stub_agent=true")
    r.add_argument("--result", required=True, help="where to write the result JSON")
    lp = sub.add_parser("stage-leoprevent")
    lp.add_argument("src")
    lp.add_argument("out")
    lp.add_argument("--platform", default=os.environ.get("LEOBENCH_PLATFORM"))
    ca = sub.add_parser("check-arm", help="a plug-in arm's run-level check (_plugins "
                                          "check_run), once per run before any cell; recorded "
                                          "in <out>/arm-<name>.json, and a later check that "
                                          "differs is refused")
    ca.add_argument("arm")
    ca.add_argument("out")
    cl = sub.add_parser("cursor-login", help="log the Cursor CLI in once, in a cell container; "
                                             "cells copy the login it writes")
    cl.add_argument("--platform", default=os.environ.get("LEOBENCH_PLATFORM"))
    cl.add_argument("--image", default=os.environ.get("LEOBENCH_SANDBOX_IMAGE"))
    st = sub.add_parser("stop", help="remove the container a cycle's earlier attempt left running")
    st.add_argument("--work", required=True, help="the cycle's work tree")
    sub.add_parser("capability", help="print this checkout's CAPABILITY")
    a = ap.parse_args(argv)
    if a.cmd == "capability":
        print(CAPABILITY)
        return 0
    if a.cmd == "stop":
        run_cell.restore_neutral(a.work)      # an interrupted launch left it at its neutral path
        name = ase_container_name(a.work)
        if not run_cell.remove_container(name):
            print(f"container_agent: container {name} is still running", file=sys.stderr)
            return 1
        return 0
    if a.cmd == "run" and not getattr(a, "stub_agent", None):
        try:
            _usage.require_claude_model_id(a.agent, a.model)
        except ValueError as e:
            ap.error(str(e))
    try:
        if a.cmd == "stage-leoprevent":
            print(stage_leoprevent(a.src, a.out, a.platform))
            return 0
        if a.cmd == "cursor-login":
            return cursor_login(a.platform, a.image)
        if a.cmd == "check-arm":
            print(json.dumps(check_arm(a.arm, a.out), sort_keys=True))
            return 0
        policy = {}
        if a.claude_allowed_tools is not None:
            policy["allowed_tools"] = _csv(a.claude_allowed_tools)
        if a.claude_disallowed_tools is not None:
            policy["disallowed_tools"] = _csv(a.claude_disallowed_tools)
        if a.claude_permission_mode:
            policy["permission_mode"] = a.claude_permission_mode
        if a.claude_setting_sources is not None:
            policy["setting_sources"] = _csv(a.claude_setting_sources)
        if a.claude_system_prompt_file:
            policy["system_prompt"] = read_text(a.claude_system_prompt_file)
        res = run(a.work, a.state, a.agent, a.model, a.arm, read_text(a.prompt_file),
                  effort=a.effort, project_repo=a.project_repo,
                  auth=a.auth, env_file=a.env_file,
                  platform=a.platform, image=a.image, timeout=a.timeout, claude_policy=policy,
                  stub_agent=a.stub_agent, leoprevent_plugin=a.leoprevent_plugin, task=a.task)
    except ContainerAgentError as e:
        print(f"container_agent: {e}", file=sys.stderr)
        if a.cmd == "run":
            write_json(a.result, {"runtime": "container", "error": str(e)}, atomic=True)
        return 2
    write_json(a.result, res, atomic=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
