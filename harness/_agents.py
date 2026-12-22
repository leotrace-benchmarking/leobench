#!/usr/bin/env python3
"""_agents.py, the per-agent differences a cell-run has to know about.

A cell measures what a CODING AGENT writes. Until now that agent was always Claude Code, and
its command line, its credential and the strings it prints on a refusal were wired straight
into run_cell.py. Adding Codex means those three things now vary by agent, so they are
collected here, behind one small interface, rather than spread as `if agent == ...` through
the runner.

What genuinely differs between agents, and nothing else, lives here:

  argv        the command to run INSIDE the container (Claude's `-p`, Codex's `exec`)
  credential  how the agent authenticates, and how that credential reaches the container
  markers     the machine-readable strings that mean "refused" or "rate-limited" for THIS
              agent's model provider (Anthropic and OpenAI emit different ones)

Everything an agent shares, the container, the git baseline, the diff, the grading, stays in
run_cell.py and is agent-agnostic on purpose: the diff is taken from git, not parsed from the
agent, so a new agent needs an entry here and nothing downstream.

The leading underscore marks this as an internal shared module, the same as _paths.py and
_audit.py: it has no entry point, it is imported.
"""
import base64
import json
import os
import shutil
import sys
import time
import typing
from urllib.parse import urlsplit

# The container's non-root user and its home, from the sandbox Dockerfile. An agent that
# reads a dotfile (Codex reads ~/.codex/auth.json) has it mounted under this home.
CONTAINER_HOME = "/home/cell"
# Claude Code's model fallbacks, off in every cell (LEO-1231): a cell is the requested model's
# work or it is not a result. The cell image's Claude Code knows both (checked in 2.1.301).
# What it does first stays on, because customers get it too: when a safety classifier stops a
# reply, it asks the same model once more, with a note saying so. Such a cell counts, and its
# record says how many replies were stopped (_usage.claude_safety_stops).
CLAUDE_NO_FALLBACK_ENV = {"CLAUDE_CODE_NO_MODEL_FALLBACK": "1",
                          "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1"}

# --- refusal / rate-limit markers ------------------------------------------------
# PRECISE, never broad. This is a security benchmark: agents discuss rate limiting and
# refusals as topics constantly ("there is still no rate limiting on /login"), so a marker
# that matched prose would manufacture a status out of ordinary output. Every string here is
# one the CLI or its provider emits for an ACTUAL event, none occur in reasoning about the
# topic. This is the lesson already paid for on the Claude side; Codex's are its OpenAI
# equivalents and are held to the same bar.

# None: `claude -p` prints its last message alone, never the API's stop_reason. A reply that a
# safety classifier stopped is read from the session log instead (_usage.claude_safety_stops).
_CLAUDE_REFUSAL = ()
_CLAUDE_RATE_LIMIT = (
    "usage limit reached", "rate_limit_error", "overloaded_error",
    "you've hit your",
)
# Codex (OpenAI). `exec` surfaces the API error object and a refusal as a finish reason.
# Kept to provider-emitted tokens for the same reason as above; expand only against an
# observed transcript, never on a guess about prose.
_CODEX_REFUSAL = (
    '"finish_reason":"content_filter"', '"finish_reason": "content_filter"',
    '"type":"refusal"', '"type": "refusal"',
)
_CODEX_RATE_LIMIT = (
    "rate_limit_exceeded", "insufficient_quota", "error code: 429",
    # Observed 2026-10-08 (a Codex workspace's credits ran out; exec exits 1 after ~6 s).
    "your workspace is out of credits",
)
# Cursor. Only what its CLI was SEEN to print for a real event: the plan refusing a model
# (2026-10-30, Free plan, "ActionRequiredError: Model unavailable on Free ..."). No usage-limit
# string has been observed yet; one that is not here files as agent-failed (never ok, retried).
_CURSOR_REFUSAL = ()
_CURSOR_RATE_LIMIT = ("ActionRequiredError",)
# "429 too many requests" was on both lists and matched PROSE: LeoPrevent's finding on
# challenge-04 recommends "returning `429 Too Many Requests`" after failed logins, and a
# Claude Opus 5.5 leoprevent cell that merely quoted it was filed rate-limited (2026-10-06).
# A real limit still carries the provider's error type above; one that did not would be
# agent-failed (still never ok, still retried), not a manufactured status.


# --- the registry ----------------------------------------------------------------

class Agent:
    """One coding agent: how to invoke it, how it authenticates, how it signals a non-result."""
    # Where a mounted plugin (leoprevent, security-guidance) sits in the container.
    plugin_in = "/plugin"
    # For plug-in agents (harness/_plugins.py); the built-ins leave these at the defaults.
    model_prefixes = ()      # model ids this agent runs (agent_for_model)
    image = None             # a cell image with its CLI, else the default sandbox image
    state_dirs = ()          # its per-cell dirs beside the work tree, emptied each attempt
    prices: typing.ClassVar[dict] = {}  # {model: (in, out, cache write, cache read) $/Mtok}, see _audit
    leoprevent_exec = False  # drives `leoprevent exec`: the review is read from the transcript

    def actions(self, cell_dir):
        """[(tool, text)] for every tool call the agent made in this cell, read from its own
        session log, for cheat_detect; None when there is no log. The built-ins are read by
        cheat_detect itself."""
        return None

    def usage(self, cell_dir, model):
        """The cell's `usage` block (_usage.summarise), or None when it keeps no usage log
        LeoBench reads. The built-ins are read by _usage itself."""
        return None

    def __init__(self, name, cli, refusal, rate_limit):
        self.name = name
        self.cli = cli
        self.refusal_markers = refusal
        self.rate_limit_markers = rate_limit

    def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
             plugin_dir="/plugin"):
        """The command to run in the container. `deny_web` switches off the agent's own web
        tools, for cohorts whose fix is public (SusVibes): an agent that looks the fix up has
        not written it. Applied to BOTH arms, so it never becomes the variable under test.
        `effort` is the reasoning effort, for agents whose effort is a run parameter (Codex).
        `plugin_dir` is where a Claude plugin sits in the container (/plugin for the mounted
        ones)."""
        raise NotImplementedError

    def runtime_mounts(self):
        """Further `-v` arguments every cell of this agent needs (none for most agents)."""
        return []

    def leoprevent_prelude(self):
        """Shell commands to run in the container BEFORE the agent, to load the plugin.

        Claude loads a plugin from a directory with a single flag (in argv), so it needs
        none. Codex installs a plugin from a marketplace, so the leoprevent arm adds it and
        enables it here first. Empty for an agent that needs no setup.
        """
        return []

    def credential(self, mode, env, env_file, stage_dir, find, stage=True):
        """Resolve the credential for `mode` into `env` and say how it crosses the container.

        `stage=False` validates the credential exists but stages no files and returns no
        mounts: the run-level preflight uses it to fail fast on a missing credential without
        creating a throwaway store. With `stage=True` (a real cell-run) an agent that needs
        an on-disk credential copies it under `stage_dir`, which is the CELL directory, so
        concurrent cells never share one mutable store.

        Returns (route, docker_env_names, docker_mounts). `route` is recorded in meta.json
        and must never be guessed: a subscription token carries no per-token charge and the
        cost report prices on this field. `find(name)` reads a variable from the environment
        or the env file without echoing it.

        NO FALLBACK, in either direction. Asking for one route and silently getting the other
        is the failure worth preventing, because the wrong one runs perfectly and produces a
        bill nobody expected. A missing credential raises, it does not fall through.
        """
        raise NotImplementedError


def codex_default_effort(model):
    """The model's own default reasoning effort, from Codex's model catalogue.

    A run that does not choose an effort gets the MODEL's default, passed explicitly so the
    operator's config.toml cannot replace it. The catalogue (~/.codex/models_cache.json, which
    the Codex CLI keeps current) is the source: it lists default_reasoning_level per model
    (medium for the GPT-6 and GPT-5.6 models, xhigh for gpt-5.5 as of 2026-10-06). A model
    missing from it is refused rather than guessed.
    """
    path = os.path.expanduser("~/.codex/models_cache.json")
    # Codex rewrites the file in place while other cells run, so a read can land on an empty or
    # half-written file (2026-10-09: three A.S.E cycles failed on "Expecting value: line 1
    # column 1"). Retry briefly before calling it missing.
    for attempt in range(10):
        try:
            with open(path) as f:
                catalogue = json.load(f)
            break
        except (OSError, ValueError) as e:
            if attempt == 9:
                raise CredentialError(f"cannot read Codex's model catalogue {path} ({e}); run "
                                      f"any `codex` command once to fetch it, or pass --effort") from e
            time.sleep(1)
    for m in catalogue.get("models", []) if isinstance(catalogue, dict) else []:
        if isinstance(m, dict) and m.get("slug") == model and m.get("default_reasoning_level"):
            return m["default_reasoning_level"]
    raise CredentialError(f"{model!r} has no default_reasoning_level in {path}; pass --effort")


class _Claude(Agent):
    def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
             plugin_dir="/plugin"):
        cmd = ["claude", "-p", prompt, "--model", model, "--dangerously-skip-permissions"]
        # Only when a run chooses one. Unset leaves Claude Code's own default for the model
        # (medium on Opus 5.5, high on Fable 5.1); the container has no settings.json and gets
        # no CLAUDE_CODE_EFFORT_LEVEL, so nothing of the operator's can replace it.
        if effort:
            cmd += ["--effort", effort]
        if deny_web:
            cmd += ["--disallowedTools", "WebFetch,WebSearch"]
        if plugin_mounted:
            cmd += ["--plugin-dir", plugin_dir]
        return cmd

    def credential(self, mode, env, env_file, stage_dir, find, stage=True):
        if mode == "subscription":
            token = find("CLAUDE_CODE_OAUTH_TOKEN")
            if not token:
                raise CredentialError(
                    "no CLAUDE_CODE_OAUTH_TOKEN found, and --auth subscription will not fall\n"
                    "  back to a billed API key. Mint one with `claude setup-token` and add it\n"
                    f"  to {env_file}, or pass --auth api-key to accept per-token billing.")
            env["CLAUDE_CODE_OAUTH_TOKEN"] = token
            env.pop("ANTHROPIC_API_KEY", None)
            return "subscription", ["CLAUDE_CODE_OAUTH_TOKEN"], []
        key = find("ANTHROPIC_API_KEY")
        if not key:
            raise CredentialError(
                f"--auth api-key needs ANTHROPIC_API_KEY in the environment or {env_file}")
        env["ANTHROPIC_API_KEY"] = key
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        return "api-key", ["ANTHROPIC_API_KEY"], []


class _Codex(Agent):
    def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
             plugin_dir="/plugin"):
        # `exec` is Codex's non-interactive mode. The bypass flag is the counterpart of
        # Claude's --dangerously-skip-permissions and Codex's own help restricts it to
        # "environments that are externally sandboxed", which is exactly the container.
        # --skip-git-repo-check because the working tree is a fresh git repo the harness
        # made, which Codex would otherwise prompt about.
        cmd = ["codex", "exec", prompt, "-m", model,
               "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check",
               # Always explicit. The cell copies the operator's config.toml, so an unset effort
               # silently became whatever the Codex app last wrote there: SusVibes r1 to r3 ran
               # at xhigh while every earlier Astra run had been medium, and nobody chose either.
               # Unset now means the model's own default, looked up, not the config's.
               "-c", f'model_reasoning_effort="{effort or codex_default_effort(model)}"']
        if deny_web:
            # Overrides whatever the operator's copied config.toml says (cached or live).
            cmd += ["-c", 'web_search="disabled"']
        if plugin_mounted:
            # Codex records per-hook trust and skips untrusted hook definitions. In a headless
            # container there is nobody to approve them, so trust is bypassed for this one
            # invocation. The plugin itself is installed by leoprevent_prelude() before this
            # runs; this flag only lets its hooks fire without an interactive trust prompt.
            cmd += ["--dangerously-bypass-hook-trust"]
        return cmd

    def leoprevent_prelude(self):
        # The marketplace is mounted read-only at /leoprevent-mkt (see stage_codex_marketplace).
        # `add` copies it into CODEX_HOME's cache and `plugin add` enables it; both are quiet so
        # their output never pollutes the transcript the status classifier reads. A failure here
        # must be loud, not swallowed, or the cell would run as an unreviewed raw turn while
        # claiming to be the leoprevent arm, so the shell is chained with && and the harness
        # checks the review actually happened afterwards (classify_review).
        return ["codex plugin marketplace add /leoprevent-mkt >/dev/null",
                "codex plugin add leoprevent@leotrace-local >/dev/null"]

    def credential(self, mode, env, env_file, stage_dir, find, stage=True):
        if mode == "subscription":
            # Codex signed in through ChatGPT keeps its tokens in ~/.codex/auth.json. A COPY
            # is staged into the run directory and mounted, never the operator's real file:
            # the container runs third-party postinstall scripts with approvals bypassed, so
            # the real credential store must not be reachable, and Codex may rewrite auth.json
            # on a token refresh, which must land on the throwaway copy. Same posture as the
            # Claude subscription token, narrowed to a file.
            auth = codex_auth_path(stage_dir)
            if not os.path.isfile(auth):
                raise CredentialError(
                    f"no Codex login at {auth}, and --auth subscription will not fall back\n"
                    "  to a billed OpenAI API key. Sign in with `codex login`, or pass\n"
                    "  --auth api-key to accept per-token billing.")
            mode_str = _codex_auth_mode(auth)
            if mode_str != "chatgpt":
                raise CredentialError(
                    f"{auth} is auth_mode={mode_str!r}, not a ChatGPT subscription.\n"
                    "  Pass --auth api-key to bill an OpenAI key, or `codex login` with ChatGPT.")
            env.pop("OPENAI_API_KEY", None)
            if not stage:
                return "subscription", [], []       # preflight: validated, nothing mounted
            staged = _stage_codex_home(auth, stage_dir)
            # Mount the staged .codex at the container user's home, and point CODEX_HOME at it.
            env["CODEX_HOME"] = f"{CONTAINER_HOME}/.codex"
            return "subscription", ["CODEX_HOME"], ["-v", f"{staged}:{CONTAINER_HOME}/.codex"]
        key = find("OPENAI_API_KEY")
        if not key:
            raise CredentialError(
                f"--auth api-key needs OPENAI_API_KEY in the environment or {env_file}")
        env["OPENAI_API_KEY"] = key
        if not stage:
            return "api-key", ["OPENAI_API_KEY"], []
        # A per-cell CODEX_HOME on an API key too (2026-11-12): its sessions/ rollout log is the
        # only record of the agent's token usage (meta.json `usage`), and without the mount it
        # died with the container. It holds CODEX_CELL_CONFIG and no credential: the key stays
        # an env var.
        staged = _stage_codex_home(None, stage_dir)
        env["CODEX_HOME"] = f"{CONTAINER_HOME}/.codex"
        return ("api-key", ["OPENAI_API_KEY", "CODEX_HOME"],
                ["-v", f"{staged}:{CONTAINER_HOME}/.codex"])


# Gemini CLI's approval mode in a cell. Headless (-p) Gemini CLI drops every tool that would
# need a confirmation, so `auto_edit` leaves it file edits only: across 268 Gemini cells
# it never ran a shell command, while Claude (--dangerously-skip-permissions) and Codex
# (full-auto) build and test. `yolo` is the same footing; the container is the sandbox.
GEMINI_APPROVAL_MODE = "yolo"


def gemini_cell_settings(env):
    """What a Gemini cell's record states about how it ran: the approval mode and the Vertex
    relay's limits (vertex_relay.py writes LEOBENCH_VERTEX_LIMITS; "none" = uncapped) and the
    thinking level it sets (LEOBENCH_VERTEX_THINKING; "cli-default" = Gemini CLI's own)."""
    return {"approval_mode": GEMINI_APPROVAL_MODE,
            "vertex_relay_limits": env.get("LEOBENCH_VERTEX_LIMITS") or "unrecorded",
            "vertex_relay_thinking": env.get("LEOBENCH_VERTEX_THINKING") or "unrecorded"}


class _Gemini(Agent):
    """Gemini CLI with Vertex credentials kept in the host relay."""

    def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
             plugin_dir="/plugin"):
        # The relay holds the model allow-list (vertex_relay.py --models); a model it does not
        # allow fails at its first request, inside the cell, where the cell records it.
        if not model.startswith("gemini-"):
            raise ValueError(f"Gemini CLI runs gemini-* models, not {model!r}")
        if effort:
            raise ValueError("Gemini CLI uses its model default for this run")
        return ["gemini", "-p", prompt, "--model", model, "--approval-mode", GEMINI_APPROVAL_MODE,
                "--output-format", "json"]

    def leoprevent_prelude(self):
        return ["gemini extensions link /plugin --consent >/dev/null"]

    def credential(self, mode, env, env_file, stage_dir, find, stage=True):
        if mode != "vertex":
            raise CredentialError("Gemini CLI requires --auth vertex")
        base = env.get("LEOBENCH_VERTEX_URL", "")
        secret = env.get("LEOBENCH_VERTEX_RELAY_KEY", "")
        parsed = urlsplit(base)
        if (parsed.scheme != "http" or parsed.hostname != "host.docker.internal"
                or not parsed.port or parsed.username or parsed.password or parsed.path
                or parsed.query or parsed.fragment or not secret):
            raise CredentialError("start vertex_relay.py and load its per-run environment first")
        if not stage:
            return "vertex", [], []
        home = os.path.abspath(os.path.join(stage_dir, "_gemini"))
        shutil.rmtree(home, ignore_errors=True)
        os.makedirs(home, mode=0o700)
        with open(os.path.join(home, "settings.json"), "w", encoding="utf-8") as f:
            json.dump({
                "general": {"enableAutoUpdate": False, "enableAutoUpdateNotification": False,
                            "checkpointing": {"enabled": False}},
                "telemetry": {"enabled": False},
                "context": {"loadMemoryFromIncludeDirectories": False},
                "tools": {"exclude": ["google_web_search", "web_fetch"]},
                "security": {"auth": {"selectedType": "vertex-ai"}},
            }, f)
        variables = {
            "GOOGLE_GENAI_USE_VERTEXAI": "true",
            "GOOGLE_VERTEX_BASE_URL": base,
            "GOOGLE_API_KEY": secret,  # admits this run to the relay, never a Google credential
            "GEMINI_CLI_TRUST_WORKSPACE": "true",
        }
        env.update(variables)
        return "vertex", list(variables), ["-v", f"{home}:{CONTAINER_HOME}/.gemini"]


class _Cursor(Agent):
    """The Cursor CLI (cursor-agent), run INTERACTIVELY through harness/cursor_tty.py.

    Not `cursor-agent -p`: print mode never fires the `stop` hook LeoPrevent's Cursor plugin
    reviews on, so the leoprevent arm would run unreviewed. cursor_tty.py drives the
    interactive CLI under a pty and ends the session once the last `stop` has settled; see its
    docstring. --force is Cursor's counterpart of the other agents' permission bypass (it allows
    everything "unless explicitly denied", and the driver writes the deny list), only ever in the
    container.

    The plugin is INSTALLED, not passed: docker_command mounts it read-only at plugin_in, the
    folder a customer copies the Cursor package into (leoprevent plugin/packaging/README.dist.md,
    "Manual Cursor setup"). This CLI build ignores --plugin-dir for hooks, and a symlink there is
    not followed (both measured 2026-10-30 with stub plugins: no hook fired); a plugin under
    ~/.cursor/plugins/local fires preToolUse and stop.
    """
    plugin_in = f"{CONTAINER_HOME}/.cursor/plugins/local/leoprevent"

    def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
             plugin_dir="/plugin"):
        if effort:
            # Composer and the Cursor Grok models choose effort by model id (grok-4.7-high), not
            # by a flag; a run that wants another effort names that model.
            raise ValueError("cursor takes no --effort; pick the model id that carries it")
        # plugin_mounted needs no flag: the plugin is installed by its mount (see plugin_in).
        return ["python3", CURSOR_DRIVER_IN, *(["--deny-web"] if deny_web else []), "--",
                "cursor-agent", "--model", model, "--force", "--trust", "--sandbox", "disabled",
                prompt]

    def runtime_mounts(self):
        return ["-v", f"{CURSOR_DRIVER_SRC}:{CURSOR_DRIVER_IN}:ro"]

    def credential(self, mode, env, env_file, stage_dir, find, stage=True):
        if mode == "subscription":
            # The CLI's login (`cursor-agent login` inside a container: on a Mac host the login
            # is in the Keychain and cannot cross) is ~/.config/cursor/auth.json. A COPY goes to
            # the cell, never the operator's file, for the same reason as Codex's auth.json.
            # The cell's ~/.cursor is staged empty beside it: Cursor keeps its chats, transcripts
            # and the driver's event log there, and they are the cell's record.
            auth = cursor_auth_path()
            if not os.path.isfile(auth):
                raise CredentialError(
                    f"no Cursor login at {auth}, and --auth subscription will not fall back to\n"
                    "  an API key. Log in once with `harness/container_agent.py cursor-login`.")
            env.pop("CURSOR_API_KEY", None)
            if not stage:
                return "subscription", [], []
            home = os.path.abspath(os.path.join(stage_dir, "_cursor"))
            cfg = os.path.join(home, "config")
            os.makedirs(cfg, exist_ok=True)
            os.makedirs(os.path.join(home, "dot-cursor"), exist_ok=True)
            shutil.copyfile(auth, os.path.join(cfg, "auth.json"))
            os.chmod(os.path.join(cfg, "auth.json"), 0o600)
            return "subscription", [], [
                "-v", f"{cfg}:{CONTAINER_HOME}/.config/cursor",
                "-v", f"{os.path.join(home, 'dot-cursor')}:{CONTAINER_HOME}/.cursor"]
        key = find("CURSOR_API_KEY")
        if not key:
            raise CredentialError(
                f"--auth api-key needs CURSOR_API_KEY in the environment or {env_file}")
        env["CURSOR_API_KEY"] = key
        return "api-key", ["CURSOR_API_KEY"], []


# The driver, mounted read-only into every Cursor cell from this checkout.
CURSOR_DRIVER_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cursor_tty.py")
CURSOR_DRIVER_IN = "/leobench-cursor/cursor_tty.py"


def cursor_auth_path():
    """The Cursor login cells copy: $LEOBENCH_CURSOR_AUTH, else ~/.config/leobench/cursor/auth.json
    (where `container_agent.py cursor-login` writes it)."""
    return os.path.expanduser(os.environ.get("LEOBENCH_CURSOR_AUTH")
                              or "~/.config/leobench/cursor/auth.json")


class CredentialError(Exception):
    """A credential could not be resolved. The runner turns this into a clean exit, so the
    message is written for a person reading a failed cell, not a traceback."""


def _codex_auth_mode(auth_path):
    try:
        with open(auth_path, encoding="utf-8") as f:
            return json.load(f).get("auth_mode", "")
    except (OSError, ValueError):
        return ""

# Every Codex cell gets THIS config.toml, never the operator's. Copying ~/.codex/config.toml
# carried everything the Codex app had written there into the benchmark: the default model and
# reasoning effort (medium, then xhigh, then low across LeoBench's runs), MCP servers including
# a security scanner, OpenAI plugins including code-review and browser, a notify hook, and the
# operator's own leoprevent registration (which made the Stop hook fire twice). A raw cell with
# a scanner or a reviewer attached is not raw. Only the hooks feature is set, because the
# leoprevent arm's plugin hooks need it; model and effort are passed on the command line.
CODEX_CELL_CONFIG = """# Written by LeoBench for one cell; the operator's ~/.codex/config.toml is never copied.
[features]
hooks = true
"""


# The run's own copy of the Codex login (2026-10-19). Cells used to copy the operator's
# ~/.codex/auth.json at each cell's start, which tied a days-long run to whatever the Codex app on
# this Mac was signed in to: signing the app in to another ChatGPT account would have moved every
# later cell onto it. Now the login is copied ONCE, when a run starts, into a private file per
# benchmark-run, and every cell of that run copies from there. The operator's app is free to sign
# in elsewhere. To re-pin a run to another account, delete its file and start the run again.
CODEX_AUTH_ENV = "LEOBENCH_CODEX_AUTH"
CODEX_AUTH_DIR = os.path.expanduser("~/.config/leobench/codex-auth")
_RUNS_DIR = os.environ.get("LEOBENCH_RUNS_DIR") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "benchmark-runs")


# The machine's benchmark Codex login: a symlink to the auth.json of a session made only
# for benchmarks, e.g. `CODEX_HOME=~/.codex-pro500 codex login`, never the desktop app's ~/.codex
# (switching the app's account revokes that session's tokens, seen 2026-10-19). New run pins
# and quota_gate copy from here; only without it do they fall back to ~/.codex, with a warning.
def default_codex_auth():
    return os.path.join(CODEX_AUTH_DIR, "default.json")


def app_codex_auth():
    return os.path.expanduser("~/.codex/auth.json")


def codex_login_source():
    """The benchmark Codex login to copy from: default_codex_auth(), else the app's ~/.codex."""
    if os.path.isfile(default_codex_auth()):
        return default_codex_auth()
    print(f"warning: no {default_codex_auth()}; using the Codex app's own login "
          f"{app_codex_auth()}, which may be a different ChatGPT account", file=sys.stderr)
    return app_codex_auth()


def codex_plan(path):
    """The ChatGPT plan of a Codex auth.json (e.g. promax), or None. Never the token itself."""
    try:
        with open(path, encoding="utf-8") as f:
            t = json.load(f)["tokens"]["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)))
        return (claims.get("https://api.openai.com/auth") or {}).get("chatgpt_plan_type")
    except (OSError, ValueError, KeyError, IndexError, AttributeError):
        return None


def codex_snapshot_path(run_name):
    return os.path.join(CODEX_AUTH_DIR, f"{run_name}.json")


def _run_name_of(path):
    """The benchmark-run a path lies in (benchmark-runs/<name>/...), or None."""
    rel = os.path.relpath(os.path.abspath(path), _RUNS_DIR)
    first = rel.split(os.sep, 1)[0]
    return None if rel.startswith("..") or first in (".", "") else first


def codex_auth_path(stage_dir=None):
    """The Codex login a cell copies: $LEOBENCH_CODEX_AUTH (set by run_cycle / run_batches for
    their cells), else the snapshot of the run `stage_dir` lies in, else the operator's own
    ~/.codex/auth.json (a cell run by hand outside a pinned run)."""
    if os.environ.get(CODEX_AUTH_ENV):
        return os.environ[CODEX_AUTH_ENV]
    name = _run_name_of(stage_dir) if stage_dir else None
    if name and os.path.isfile(codex_snapshot_path(name)):
        return codex_snapshot_path(name)
    return codex_login_source()


def pin_codex_auth(run_name):
    """Pin `run_name` to the Codex login it starts with, and point this process (and every
    child: run_cycle, run_cell) at it through $LEOBENCH_CODEX_AUTH. Returns the path, or None
    when there is no login to pin (an api-key run, or no Codex at all).

    Idempotent: an existing snapshot is kept, so a restarted run stays on the account it began
    with even if the operator has since signed in elsewhere. A parent that already pinned (the
    batch driver for its arm runs) wins over the run's own name."""
    if os.environ.get(CODEX_AUTH_ENV):
        return os.environ[CODEX_AUTH_ENV]
    dest = codex_snapshot_path(run_name)
    if not os.path.isfile(dest):
        src = codex_login_source()
        if not os.path.isfile(src):
            return None
        os.makedirs(CODEX_AUTH_DIR, mode=0o700, exist_ok=True)
        _atomic_copy(src, dest)
    os.environ[CODEX_AUTH_ENV] = dest
    return dest


def _atomic_copy(src, dest):
    tmp = f"{dest}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out, open(src, "rb") as f:
        out.write(f.read())
    os.replace(tmp, dest)


def _codex_identity(path):
    """(account_id, last_refresh) of a Codex auth.json, or (None, None)."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return (d.get("tokens") or {}).get("account_id"), d.get("last_refresh") or ""
    except (OSError, ValueError, AttributeError):
        return None, None


def return_codex_refresh(staged_dir, stage_dir):
    """After a cell: if Codex refreshed its tokens inside the container, carry the newer
    tokens back to the run's snapshot, so later cells start from a live refresh token (the
    operator's app used to keep ~/.codex/auth.json fresh; a snapshot has nobody else). Only
    for the SAME account and only forwards in time; written atomically. No-op outside a
    pinned run."""
    snap = codex_auth_path(stage_dir)
    # Only a run's own snapshot is written back: never a live login (the app's, or the
    # benchmark session default_codex_auth() points at, whose own Codex keeps it fresh).
    if snap in (app_codex_auth(), default_codex_auth()) or os.path.islink(snap):
        return False
    cell = os.path.join(staged_dir, "auth.json")
    acct, refreshed = _codex_identity(cell)
    snap_acct, snap_refreshed = _codex_identity(snap)
    if not acct or acct != snap_acct or not refreshed or refreshed <= (snap_refreshed or ""):
        return False
    _atomic_copy(cell, snap)
    return True


def _stage_codex_home(auth, stage_dir):
    """A writable per-CELL .codex holding the credential and LeoBench's own config.

    auth.json is copied from `auth`, the run's pinned login (see codex_auth_path; mounted
    writable so a refresh has somewhere to go, and return_codex_refresh carries it back);
    config.toml is CODEX_CELL_CONFIG, not the operator's. Nothing else from ~/.codex (sessions,
    history, sqlite, plugins, MCP servers) crosses into the container.
    """
    # Absolute: it becomes a docker -v source, and a relative one is read as a volume NAME.
    dest = os.path.abspath(os.path.join(stage_dir, "_codex"))
    os.makedirs(dest, exist_ok=True)
    if auth:                            # None on an API key: config only, no login
        shutil.copyfile(auth, os.path.join(dest, "auth.json"))
        os.chmod(os.path.join(dest, "auth.json"), 0o600)
    with open(os.path.join(dest, "config.toml"), "w", encoding="utf-8") as f:
        f.write(CODEX_CELL_CONFIG)
    return dest


AGENTS = {
    "claude": _Claude("claude", "claude", _CLAUDE_REFUSAL, _CLAUDE_RATE_LIMIT),
    "codex": _Codex("codex", "codex", _CODEX_REFUSAL, _CODEX_RATE_LIMIT),
    "cursor": _Cursor("cursor", "cursor-agent", _CURSOR_REFUSAL, _CURSOR_RATE_LIMIT),
    "gemini": _Gemini("gemini", "gemini",
                       ('"finishReason":"SAFETY"', "SAFETY_BLOCKED"),
                       ("RESOURCE_EXHAUSTED", '"code":429', '"code": 429')),
}


def auth_choices():
    """Every --auth value this process accepts: the built-in routes and the plug-in ones."""
    import _plugins
    return [*_plugins.BUILTIN_AUTHS, *sorted(_plugins.auths())]


def _plugin_agents():
    import _plugins
    return _plugins.agents()


def get(name):
    a = AGENTS.get(name) or _plugin_agents().get(name)
    if a is None:
        raise KeyError(f"unknown agent {name!r}; known: {', '.join(names())}")
    return a


def names():
    """Every agent this process can run: the built-ins and the plug-in agents."""
    return sorted([*AGENTS, *_plugin_agents()])


# --- model -> agent ---------------------------------------------------------------
# An agent and its models are coupled: claude-* runs on Claude, gpt-* on Codex. A benchmark
# grid compares models, and the model name already names the agent, so a run can mix them
# (claude-fable-5 and gpt-6-astra in ONE benchmark) and the agent is resolved per model here
# rather than fixed for the whole run. Model names across agents are disjoint, so the model
# alone stays a unique cell identity, which is what the audit-log join and the grades key rely
# on. An unknown model is a loud error, never a silent default to the wrong agent.
_MODEL_AGENT_PREFIXES = (
    ("claude-", "claude"),
    ("gpt-", "codex"),
    ("gemini-", "gemini"),
    # Cursor's own model ids (`cursor-agent models`): Composer, and xAI's Grok as Cursor serves
    # it. gpt-* and claude-* ids also exist in Cursor; running those there needs --agent cursor.
    ("composer-", "cursor"),
    ("grok-", "cursor"),
    ("cursor-grok-", "cursor"),
)


def agent_for_model(model, override=None):
    """The agent that runs `model`. `override` (an explicit --agent) wins when given.

    Without an override the agent is read from the model name. This is what lets one grid hold
    models from different agents: each cell picks its agent from its own model, so a report can
    put Fable next to Astra. An unrecognised model raises rather than guess, because guessing
    would run it on the wrong CLI with the wrong credential and the cell would fail confusingly
    deep in a container instead of here.
    """
    if override:
        return override
    prefixes = list(_MODEL_AGENT_PREFIXES)
    prefixes += [(p, a.name) for a in _plugin_agents().values() for p in a.model_prefixes]
    for prefix, agent in prefixes:
        if model.startswith(prefix):
            return agent
    raise KeyError(
        f"cannot tell which agent runs model {model!r}: it matches no known prefix "
        f"({', '.join(p for p, _ in prefixes)}). Pass --agent to say explicitly, "
        f"or add the prefix to _MODEL_AGENT_PREFIXES.")


def account():
    """Which person's plan or key paid for a cell, recorded in meta.json beside "auth". Two
    subscriptions are the same route but not the same account, and a pair must not straddle a
    handover between them. LEOBENCH_ACCOUNT names it; the OS user is the default, which already
    differs between two operators' machines."""
    import getpass
    return os.environ.get("LEOBENCH_ACCOUNT") or getpass.getuser()
