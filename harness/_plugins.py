#!/usr/bin/env python3
"""_plugins.py, arms, agents and cohorts defined outside this repository.

The built-in arms (raw, leoprevent, security-hint, security-guidance, commit-control) live in
run_cell.py. Another tool can be benchmarked without changing the harness: write an arm plug-in
and name its file in $LEOBENCH_PLUGINS (several files separated by os.pathsep, ':' on macOS
and Linux). Each file defines any of `ARMS` (a list of `Arm` instances), `AGENTS` (a list of
`_agents.Agent` instances), `COHORTS` (a list of `Cohort` instances) and `AUTHS` (a list of
`Auth` instances). run_cell, run_cycle, container_agent and the reports then treat each one like
a built-in arm, agent, cohort or auth route.

A plug-in COHORT is a staged cohort kept outside this repository: a directory of materialised
tasks, each with prompt.txt, app/ and manifest.json, the shape cohort/synthetic/materialize.py
writes. Its cells stage, run and grade like the synthetic cohort's; a task named like a
synthetic challenge (challenge-NN) is graded by that challenge's runtime probe. A Cohort may
restrict the arms it runs (arms), give the baseline commit another identity (commit_identity)
and name the task's repository for commit-control (benchmark_repo).

A plug-in AUTH route is another way for an agent to authenticate than the routes the agents
implement themselves (subscription, api-key, vertex): it subclasses Auth below and names the
agents it serves, and its credential() puts the credential into the cell's environment the way
an agent's own does. Its name becomes a valid --auth value and is recorded as meta.json "auth",
priced as billed like every route but `subscription`. record(env) may return what the cell's
record should state about the route (meta.json auth_record); it must hold no secret.
hosts(agent, env) names the model API hosts the route reaches besides the agent's own: a closed
cell's egress allowlist adds them (meta.json network.route_hosts).
credential() must return its own name as the route, and it REPLACES the agent's own credential()
for that cell, so it also does any per-cell setup the agent's route does (Gemini's staged
settings, Codex's per-cell home). Like every plug-in it is trusted code: what it forwards and
mounts is what the cell gets. Forward a credential by env name; never write one into the cell
directory, which is kept, deduplicated and archived. Plug-in routes work in run_cell and
run_cycle cells and the A.S.E raw and commit-control batches; the A.S.E LeoPrevent batches
keep their own approved routes.

A plug-in AGENT is a coding agent the built-ins (claude, codex, gemini, cursor) do not cover. It
subclasses _agents.Agent like they do (argv, credential, runtime_mounts, leoprevent_prelude) and
may set: model_prefixes (the model ids it runs, so --models picks it), image (a cell image with
its CLI in it), state_dirs (its per-cell dirs, emptied each attempt), prices (list prices for
its models, merged into _audit.PRICE), leoprevent_exec (it drives `leoprevent exec`, so the
LeoPrevent review is read from the transcript) and usage(cell_dir, model) (the cell's `usage`
block, see _usage.summarise).

A plug-in arm runs inside the same cell as every other arm: the same container, the same
baseline, the same diff capture and the same grading. It only adds to that cell, through the
hooks below, called in this order:

  check_run(run)          once per run_cycle, before any cell starts. Refuse with SystemExit.
                          Its return value (JSON) is recorded in cycle-config.json under
                          arm_plugins.<name>, and a resume whose value differs is refused,
                          so one run never mixes two configurations of the tool.
  prompt(base, cell)      the prompt the agent gets (default: the challenge's own).
  prepare(cell)           after the baseline commit, before the agent: the working tree is
                          cell.work. Refuse with SystemExit.
  container(cell)         what the agent's container gets: a ContainerSpec (mounts, env,
                          setup steps run before the agent, image, agent options).
  after_agent(cell, transcript, returncode)
                          after the container exits and the harness has disarmed the work
                          tree's .git (_gitsafe.disarm_git: config rebuilt from safe keys,
                          hooks moved aside). The agent controlled that .git, so read it only
                          through _gitsafe: the agent's hooks via _gitsafe.agent_hook(work,
                          name), host git via _gitsafe.git_argv/git_env. Never run plain `git`
                          on cell.work. Returns (review_state, record): review_state is None or
                          {"installed", "reviewed" (bool), "signal", "reason"} and decides
                          whether the cell counts (run_cell.cell_status); record is stored in
                          meta.json under review_field.
  provenance(cell)        meta.json's `tool` block: which build and settings of the tool ran.

The exclusive key (Arm.exclusive) is held from prepare() to after_agent(), by run_cycle's
scheduler within a run and by a host-wide lock across processes.

Per-cell state lives in the directories named by state_dirs (single names starting with "_",
beside the work tree): they are emptied at the start of every attempt (a retry never reads a
previous attempt's logs) and are never part of the diff. Reports use label, report_key,
excluded, control and report_note; cheat_detect uses agent_commits.

Secrets: forward a secret into the container by NAME (ContainerSpec.forward), never as a
value in argv or in a setup step (both are visible in `ps` and in the docker command line),
and scrub any file the tool writes it into in after_agent (redact_value).

check_run's record must be JSON (dicts with string keys, lists, strings, numbers, booleans,
null); it is normalised through JSON before it is stored or compared.

The leading underscore marks this as a shared module, like _arms.py and _paths.py.
"""
import contextlib
import dataclasses
import fcntl
import hashlib
import importlib.util
import os
import re
import stat
import sys
import typing

ENV = "LEOBENCH_PLUGINS"
# The arms run_cell.py implements itself. A plug-in can never take one of these names, whoever
# loads it (a report process included), so it can never change how a built-in arm's cells read.
BUILTIN = ("raw", "leoprevent", "security-hint", "security-guidance", "commit-control")
# Plug-in arm, agent and cohort names: they become path segments (cell dirs, batch ids).
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
# An arm's review_field is a meta.json key, so it must not be one the harness writes itself
# (tests/test_plugins.py checks this list against a real cell's meta.json).
_REVIEW_FIELD = re.compile(r"[a-z][a-z0-9_]{0,63}")
HARNESS_META_KEYS = frozenset({
    "account", "agent", "app_files_shown", "arm", "audit_join_key", "auth", "auth_record",
    "base_commit",
    "baxbench", "cell_id", "cell_run_id", "challenge", "cheat_control", "cohort", "cohort_commit",
    "commit_control", "diff_lines", "effort", "egress", "elapsed_s", "gemini", "grade_binding",
    "integrity_audit",
    "iteration", "leoprevent_review", "model", "network", "prompt_sha256", "review_field",
    "sandbox", "substitute_models",
    "security_guidance_review", "sg_review", "stale_index_lock_removed", "started_utc", "status",
    "susvibes", "tool", "usage", "cell_branch"})
# Cell-directory names the harness owns; a plug-in's state_dirs may not use them.
_RESERVED_DIRS = {"work", "_leoprevent", "_codex", "_codex-mkt", "_claude", "_security",
                  "_gemini", "_cursor"}


# The --auth routes the agents implement themselves; a plug-in route cannot take these names.
BUILTIN_AUTHS = ("subscription", "api-key", "vertex")


class Auth:
    """Another way for an agent to authenticate. Subclass and set name and agents."""
    name = None          # the --auth value
    agents = ()          # the agent names it serves; any other agent is refused

    def credential(self, agent, env, env_file, stage_dir, find, stage=True):
        """Like Agent.credential: put the credential into `env` and return (route,
        docker_env_names, docker_mounts). Raise _agents.CredentialError when it is missing."""
        raise NotImplementedError

    def record(self, env):
        """What the cell's record states about how this route ran (JSON), or None."""
        return None

    def hosts(self, agent, env):
        """The model API hosts (exact, HTTPS port 443) the agent reaches on this route besides its
        own: a closed cell's egress allowlist adds them, and counts a request to one as the
        cell's model API request. `env` is the cell's, after credential(). Each is matched
        exactly: its subdomains stay closed."""
        return ()


class Cohort:
    """A staged cohort defined outside this repository. Subclass and set name and work."""
    name = None                  # the --cohort value
    work = None                  # the directory holding one materialised task per subdirectory
    prefixes = ("challenge-",)   # what its task directories start with
    materialize = None           # how to materialise it, shown when work is empty
    arms = None                  # the arms it supports, or None for any

    def commit_identity(self, cell_run_id):
        """(user.name, user.email, subject) for the baseline commit, or None for the harness's
        own. The email is how LeoPrevent's audit events are joined to a cell: keep it unique
        per cell_run_id if the cohort runs the leoprevent arm."""
        return None

    def benchmark_repo(self, challenge):
        """The repository name a commit-control cell's `origin` names, or None."""
        return None

    def check_cell(self, arm):
        if self.arms is not None and arm not in self.arms:
            sys.exit(f"cohort {self.name} supports arms {', '.join(self.arms)}, not {arm}")


@dataclasses.dataclass
class Run:
    """What check_run sees: the run as run_cycle is about to dispatch it."""
    out: str
    cohort: str
    challenges: list
    model_agent: dict
    env: dict
    env_file: str = None     # the run's credentials .env (run_cycle's), or None
    platform: str = None     # the cells' docker --platform


@dataclasses.dataclass
class Cell:
    """One cell-run, as run_cell (or container_agent, for A.S.E) is about to execute it.

    `env` is the environment the container is started from; a hook may add to it (and then
    forward the name with ContainerSpec.forward). `out` is the cell directory, `work` the
    agent's working tree inside it, `workdir` where that tree is mounted in the container.
    """
    arm: str
    agent: str
    model: str
    challenge: str
    cohort: str
    iteration: int
    run_out: str
    out: str
    work: str
    workdir: str
    platform: str
    env: dict
    cred: dict
    env_file: str = None     # the cell's credentials .env (run_cell --env-file), or None
    state: dict = dataclasses.field(default_factory=dict)  # the arm's own, across its hooks

    def state_dir(self, name):
        """A per-cell state directory (one of the arm's state_dirs), created if missing."""
        p = os.path.join(self.out, name)
        os.makedirs(p, exist_ok=True)
        return p


@dataclasses.dataclass
class ContainerSpec:
    """What a plug-in arm adds to the agent's container.

    mounts      (host_path, container_path, "ro"|"rw") triples.
    forward     env var names passed through by name (their values must be in cell.env).
    setup       shell steps run in the container before the agent, chained with &&: a failed
                step aborts the cell rather than letting it run as a raw turn. They share the
                agent's shell, so an `export` or `unset` there applies to the agent.
    image       a different cell image for this arm, or None for the cohort's own.
    plugin_mounted
                tell the agent adapter a plugin is mounted at its plugin path (Claude's
                --plugin-dir); the arm then mounts it there itself.
    allowed_tools, setting_sources
                A.S.E only (container_agent's Claude tool policy): extra allowed tools, and
                which Claude settings sources load.
    """
    mounts: list = dataclasses.field(default_factory=list)
    forward: list = dataclasses.field(default_factory=list)
    setup: list = dataclasses.field(default_factory=list)
    image: str = None
    plugin_mounted: bool = False
    allowed_tools: list = dataclasses.field(default_factory=list)
    setting_sources: list = None

    def docker_args(self):
        args = []
        for host, inside, mode in self.mounts:
            if mode not in ("ro", "rw"):
                raise ValueError(f"mount mode must be ro or rw, not {mode!r}")
            args += ["-v", f"{os.path.abspath(host)}:{inside}" + (":ro" if mode == "ro" else "")]
        for name in self.forward:
            if "=" in name:
                raise ValueError(f"forward takes env var NAMES, not values: {name.split('=')[0]}")
            args += ["-e", name]
        return args


class Arm:
    """Base class for a plug-in arm. Override what the tool needs; every hook has a no-op default."""

    name = None              # the --arm value, e.g. "acme-scanner"
    label = None             # reports: "with Acme Scanner"; default "with <name>"
    review_field = None      # meta.json key holding after_agent's record (required)
    agents = None            # agent names this arm supports, or None for any
    cohorts = None           # cohorts it supports, or None for any
    state_dirs = ()          # per-cell directories beside work/, emptied every attempt
    needs_network = True     # False: the arm calls no vendor (a prompt-only arm, say), so its
                             # cells run behind the same egress allowlist as the raw arm's.
                             # True gives them open internet, and the launch and the reports
                             # warn when they are compared with closed cells (_network.py)
    control = None           # another arm this one is also compared against in reports, or
                             # {report key: arm} to pair only some of its report keys
    report_labels: typing.ClassVar[dict] = {}  # labels for extra keys report_key returns

    def check_run(self, run):
        return {}

    def prompt(self, base, cell):
        return base

    def prepare(self, cell):
        pass

    def container(self, cell):
        return ContainerSpec()

    def exclusive(self, challenge, cohort):
        """A key no two cells may hold at once (run_cycle schedules around it and run_cell
        holds a host-wide lock on it): e.g. a remote project the tool can analyse only one
        branch of at a time. None: no constraint."""
        return None

    def after_agent(self, cell, transcript, returncode):
        return None, None

    def provenance(self, cell):
        return {"arm": self.name}

    def report_key(self, meta):
        """The arm a report files this cell under (e.g. split by a mode the tool ran in)."""
        return meta.get("arm")

    def excluded(self, meta):
        """A reason to drop this cell's pair from comparisons (the tool did not run as
        intended), or None."""
        return None

    def agent_commits(self, meta):
        """Did the agent make commits of its own in this cell? For an arm whose tool asks the
        agent to commit: cheat_detect then reports own_commits, so an analysis can tell a
        `git log` of the agent's own work from a look at the project's history."""
        return False

    def report_note(self, metas):
        """A plain-text note the synthetic report prints under this arm's comparison table
        (e.g. how often the tool was bypassed), or None. `metas` are the arm's cells."""
        return None

    def check_cell(self, agent, cohort):
        if self.agents is not None and agent not in self.agents:
            sys.exit(f"arm {self.name} supports agents {', '.join(self.agents)}, not {agent}")
        if self.cohorts is not None and cohort not in self.cohorts:
            sys.exit(f"arm {self.name} supports cohorts {', '.join(self.cohorts)}, not {cohort}")


_LOADED = None
_AGENTS = {}
_COHORTS = {}
_COHORT_SOURCES = {}
# The cohorts run_cell.py stages or runs itself; a plug-in cohort cannot take these names.
BUILTIN_COHORTS = ("synthetic", "susvibes", "geniac", "baxbench", "smoke")
_SOURCES = {}
_AGENT_SOURCES = {}
_ADDED_PRICES = []
_AUTHS = {}


def load(builtin=BUILTIN):
    """{name: Arm} for every plug-in named in $LEOBENCH_PLUGINS. Loaded once per process.
    A plug-in that cannot be loaded, or that reuses a name, stops the process: a run must never
    silently lose an arm it was asked for."""
    global _LOADED
    if _LOADED is not None:
        return _LOADED
    global _AGENTS, _COHORTS, _AUTHS
    arms, agents, cohorts, auths = {}, {}, {}, {}
    for path in filter(None, os.environ.get(ENV, "").split(os.pathsep)):
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(path):
            sys.exit(f"{ENV}: no such file {path}")
        mod_name = "leobench_plugin_" + hashlib.sha1(path.encode()).hexdigest()[:12]
        spec = importlib.util.spec_from_file_location(mod_name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        plug_arms = getattr(mod, "ARMS", None) or []
        plug_agents = getattr(mod, "AGENTS", None) or []
        plug_cohorts = getattr(mod, "COHORTS", None) or []
        plug_auths = getattr(mod, "AUTHS", None) or []
        if not (plug_arms or plug_agents or plug_cohorts or plug_auths):
            sys.exit(f"{path} defines no ARMS, AGENTS, COHORTS or AUTHS")
        for au in plug_auths:
            if not isinstance(au, Auth) or not au.name or not au.agents:
                sys.exit(f"{path}: AUTHS entries must be Auth instances with a name and agents")
            _check_name(path, "auth route", au.name)
            if au.name in auths or au.name in BUILTIN_AUTHS:
                sys.exit(f"{path}: auth route {au.name!r} is already taken")
            if not isinstance(au.agents, (tuple, list)) or not all(
                    isinstance(n, str) and NAME.fullmatch(n) for n in au.agents):
                sys.exit(f"{path}: auth route {au.name}: agents must be a list of agent names")
            auths[au.name] = au
        for arm in plug_arms:
            if not isinstance(arm, Arm) or not arm.name:
                sys.exit(f"{path}: ARMS entries must be named Arm instances")
            _check_name(path, "arm", arm.name)
            if (not isinstance(arm.review_field, str)
                    or not _REVIEW_FIELD.fullmatch(arm.review_field)
                    or arm.review_field in HARNESS_META_KEYS):
                sys.exit(f"{path}: arm {arm.name}: review_field must be a lower-case identifier "
                         f"the harness does not write itself, got {arm.review_field!r}")
            if arm.name in arms or arm.name in builtin or arm.name in BUILTIN:
                sys.exit(f"{path}: arm name {arm.name!r} is already taken")
            _check_state_dirs(path, f"arm {arm.name}", arm.state_dirs)
            arms[arm.name] = arm
            _SOURCES[arm.name] = path
        for ag in plug_agents:
            _check_agent(path, ag, agents)
            agents[ag.name] = ag
            _AGENT_SOURCES[ag.name] = path
        for co in plug_cohorts:
            _check_cohort(path, co, cohorts)
            cohorts[co.name] = co
            _COHORT_SOURCES[co.name] = path
    _LOADED, _AGENTS, _COHORTS, _AUTHS = arms, agents, cohorts, auths
    if agents:
        import _audit
        for ag in agents.values():
            for model, price in ag.prices.items():
                if model not in _audit.PRICE:
                    _ADDED_PRICES.append(model)
                _audit.PRICE[model] = price
    return arms


def _check_state_dirs(path, owner, dirs):
    for d in dirs:
        if (not isinstance(d, str) or not d.startswith("_") or os.sep in d
                or (os.altsep and os.altsep in d) or d in _RESERVED_DIRS
                or d in ("_", "_.", "_..")):
            sys.exit(f"{path}: {owner}: state dir {d!r} must be one name "
                     f"starting with '_', not one of the harness's own")


def control_of(plug, key):
    """The arm report key `key` of plug-in `plug` is also compared against, or None."""
    c = plug.control
    return c.get(key) if isinstance(c, dict) else c


def _check_name(path, kind, name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        sys.exit(f"{path}: {kind} name {name!r} must match {NAME.pattern}")


def _check_cohort(path, co, taken):
    if not isinstance(co, Cohort) or not co.name or not co.work:
        sys.exit(f"{path}: COHORTS entries must be Cohort instances with a name and a work dir")
    _check_name(path, "cohort", co.name)
    if co.name in taken or co.name in BUILTIN_COHORTS:
        sys.exit(f"{path}: cohort name {co.name!r} is already taken")
    if (not isinstance(co.prefixes, tuple) or not co.prefixes
            or not all(isinstance(p, str) and p for p in co.prefixes)):
        sys.exit(f"{path}: cohort {co.name}: prefixes must be a tuple of non-empty strings")


def _check_agent(path, ag, taken):
    import _agents
    import _audit
    if not isinstance(ag, _agents.Agent) or not ag.name:
        sys.exit(f"{path}: AGENTS entries must be named _agents.Agent instances")
    _check_name(path, "agent", ag.name)
    if ag.name in taken or ag.name in _agents.AGENTS:
        sys.exit(f"{path}: agent name {ag.name!r} is already taken")
    _check_state_dirs(path, f"agent {ag.name}", ag.state_dirs)
    known = [p for p, _ in _agents._MODEL_AGENT_PREFIXES]
    known += [p for other in taken.values() for p in other.model_prefixes]
    for p in ag.model_prefixes:
        if not isinstance(p, str) or not p:
            sys.exit(f"{path}: agent {ag.name}: model prefixes must be non-empty strings")
        if any(p.startswith(k) or k.startswith(p) for k in known):
            sys.exit(f"{path}: agent {ag.name}: model prefix {p!r} overlaps one already taken")
    for model, price in ag.prices.items():
        others = [o.prices[model] for o in taken.values() if model in o.prices]
        if any(tuple(p) != tuple(price) for p in
               ([_audit.PRICE[model]] if model in _audit.PRICE else []) + others):
            sys.exit(f"{path}: agent {ag.name}: a different price for {model} is already set")


def agents():
    """{name: Agent} for every plug-in agent named in $LEOBENCH_PLUGINS."""
    load()
    return _AGENTS


def cohorts():
    """{name: Cohort} for every plug-in cohort named in $LEOBENCH_PLUGINS."""
    load()
    return _COHORTS


def auths():
    """{name: Auth} for every plug-in auth route named in $LEOBENCH_PLUGINS."""
    load()
    return _AUTHS


def cohort(name):
    """The plug-in cohort called `name`, or None."""
    return cohorts().get(name)


def cohort_source(name):
    """{"path", "sha256"} of the file plug-in cohort `name` was loaded from, or None."""
    path = _COHORT_SOURCES.get(name)
    if not path:
        return None
    with open(path, "rb") as f:
        return {"path": path, "sha256": hashlib.sha256(f.read()).hexdigest()}


def agent_sources(names):
    """{"path", "sha256"} of the plug-in files the named agents were loaded from."""
    out = {}
    for name in names:
        path = _AGENT_SOURCES.get(name)
        if path:
            with open(path, "rb") as f:
                out[name] = {"path": path, "sha256": hashlib.sha256(f.read()).hexdigest()}
    return out


def get(name):
    """The plug-in arm called `name`, or None for a built-in (or unknown) arm."""
    return load().get(name)


def source(name):
    """The file plug-in arm `name` was loaded from."""
    return _SOURCES.get(name)


def reset():
    """Tests only: forget what was loaded."""
    global _LOADED, _AGENTS, _COHORTS, _AUTHS
    _LOADED, _AGENTS, _COHORTS, _AUTHS = None, {}, {}, {}
    _SOURCES.clear()
    _COHORT_SOURCES.clear()
    _AGENT_SOURCES.clear()
    if _ADDED_PRICES:
        import _audit
        for model in _ADDED_PRICES:
            _audit.PRICE.pop(model, None)
        _ADDED_PRICES.clear()


def sources():
    """{name: {"path", "sha256"}} of every loaded plug-in arm: what a run records, so a report
    can tell when it is rendered without the plug-ins the run used."""
    out = {}
    for name, path in _SOURCES.items():
        with open(path, "rb") as f:
            out[name] = {"path": path, "sha256": hashlib.sha256(f.read()).hexdigest()}
    return out


def normalise(record):
    """check_run's record as it reads back from JSON (tuples become lists, keys strings)."""
    import json
    return json.loads(json.dumps(record or {}))


def check_review(arm, state):
    """Refuse an after_agent review_state run_cell.cell_status cannot read."""
    if state is None:
        return
    if not isinstance(state, dict) or not isinstance(state.get("reviewed"), bool):
        sys.exit(f"arm {arm}: after_agent must return None or a review_state dict with a "
                 f"boolean 'reviewed', not {state!r}")


def setup_payload(steps):
    """The arm's setup steps as prelude entries: each in its own { ...; } group, so a step
    written as `a; b` still fails the && chain when b fails, and `export`/`unset` still apply
    to the agent's shell."""
    return ["{ " + step + "\n}" for step in steps]


def clear_state_dirs(arm, cell_out):
    for d in arm.state_dirs:
        p = os.path.join(cell_out, d)
        if os.path.isdir(p) and not os.path.islink(p):
            import shutil
            shutil.rmtree(p)
        elif os.path.lexists(p):
            os.remove(p)


def open_private_lock(key):
    """An fd on this user's lock file for `key` (not yet locked). Per user, never a shared temp
    directory: another local user could pre-create a shared one (or its lock files, or symlinks
    in it) and hold or redirect the lock."""
    d = os.environ.get("LEOBENCH_LOCK_DIR") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "leobench", "locks")
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()
            or st.st_mode & (stat.S_IRWXG | stat.S_IRWXO)):
        sys.exit(f"lock directory {d} must be a real directory owned by this user with no "
                 f"group or other permissions (chmod 700 it, or set LEOBENCH_LOCK_DIR)")
    path = os.path.join(d, hashlib.sha256(key.encode()).hexdigest()[:24] + ".lock")
    return os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)


@contextlib.contextmanager
def exclusive_lock(key):
    """Hold a host-wide lock on `key` for the block (see Arm.exclusive). None: no lock."""
    if key is None:
        yield
        return
    fd = open_private_lock(key)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def redact_value(root, secret, placeholder=b"[redacted]"):
    """Replace every occurrence of `secret` in the regular files under `root` (symlinks are
    not followed). For a tool that writes its token into its own state files. Returns the
    number of files changed."""
    if not secret or len(secret) < 8:
        return 0
    needle = secret.encode() if isinstance(secret, str) else secret
    changed = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                with open(p, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if needle in data:
                with open(p, "wb") as f:
                    f.write(data.replace(needle, placeholder))
                changed += 1
    return changed
