# LeoBench

LeoBench measures whether LeoPrevent changes what a coding agent ships: it gives a coding agent a
feature request against an application with a known, planted vulnerability, captures exactly what
the agent wrote, and grades that output against withheld ground truth.

Everything a run needs is committed here: the cohort pins, the task prompts, the grading
rubrics, the harness and the run configuration. Results are not committed here: they are
published separately, each with the configuration, verdicts and exclusions it rests on.

Vocabulary is defined once in [TERMINOLOGY.md](TERMINOLOGY.md). In short: a **benchmark-run**
executes a grid; a **cell** is one (challenge, model, arm); an **iteration** is a repeat of that
cell; and a **cell-run** is one cell at one iteration, which is what gets executed, produces a
diff and receives a verdict.

## Principles

1. **The configuration is committed before the run, and the run does not change it.** The cohort,
   models, arms and metric definitions are fixed in git before any cell executes. See
   [`METHODOLOGY.md`](METHODOLOGY.md).
2. **A result is published with its configuration and result set.** A claim that cannot be pointed
   at a committed configuration and its per-cell verdicts is not a result.
3. **Flat and negative results are published on the same schedule as positive ones.**

## Layout

| Path | Contents |
|---|---|
| [`METHODOLOGY.md`](METHODOLOGY.md) | What must be recorded for a result to be usable, and how verdicts are graded. |
| [`MODELS.md`](MODELS.md) | Which coding agents are covered, and which are not yet. |
| [`cohort/`](cohort/) | The cohorts, how they are pinned, and their licensing. |
| [`harness/`](harness/) | The runner: executes cells, tracks progress, renders results. Every file is a runnable tool except `_paths.py`, the shared module they import; page markup lives as real `.css`/`.html` under `harness/templates/`. |

## Running it

```bash
python3 cohort/synthetic/materialize.py                 # fetch + verify the cohort at its pinned commit
python3 harness/run_cycle.py --challenges all --models <model> \
        --arms raw,leoprevent --iterations 3 --workers 4 --name <run-name>
python3 harness/dashboard.py --name <run-name>          # live progress, http://127.0.0.1:8899
python3 harness/report.py    --name <run-name> --html results.html
```

Runs are resumable: a cell that has completed is skipped, so an interrupted cycle is restarted with
the same command. The `leoprevent` arm additionally requires a reachable LeoPrevent server and a
plugin directory; both are recorded per cell in the result metadata.

### Reproducing the leoprevent arm on LeoTrace's hosted service

LeoPrevent itself is not in this repository, so outside reproductions run the `leoprevent` arm
against LeoTrace's public service at `https://api.leotrace.io`. Please contact us before you do:
we mark your account as testing, so your run's reviews stay apart from customer traffic. The
plugin is public ([leoprevent-plugin](https://github.com/leotrace-hq/leoprevent-plugin); the
directory to use is `.agents/plugins/leoprevent`, which carries the Linux hook binaries). Its
browser login gives you the licence key: run `bin/leoprevent-plugin-<os>-<arch> login
--no-browser` and approve it as your account, and the key is saved to `license.json` in your user
config directory (`~/Library/Application Support/leoprevent/` on macOS, `~/.config/leoprevent/`
on Linux). Run the login with `HOME` pointing at a scratch directory if that file already holds
another licence you use. Then:

```bash
export LEOPREVENT_SERVER_URL=https://api.leotrace.io
export LEOPREVENT_LICENSE_KEY=<your testing licence key>   # or put it in the file LEOPREVENT_ENV_FILE names
export LEOPREVENT_PLUGIN_DIR=<abs path to the plugin directory>
python3 harness/check_server.py --hosted https://api.leotrace.io   # optional: confirm the key
python3 harness/run_cycle.py --challenges all --models <model> \
        --arms raw,leoprevent --iterations 3 --workers 4 --name <run-name>
```

Before the first cell, `run_cycle.py` checks the key against the service and stops if it is
refused. The run's `cycle-config.json` records the endpoint and the licence and account ids (never the
key), and each cell's container receives the key by name from the environment, so it never appears
on a command line or in a log. The hosted service's build and rule corpus are ours and change over
time, so a hosted cell records them as unknown: a hosted reproduction measures the service as it is
on the day you run it, not the exact build behind a published result.

### The agent can run on an API key or a subscription

`--auth` selects the route and **defaults to `subscription`**: the agent uses
`CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) and its tokens are not billed per token.
`--auth api-key` opts in to per-token billing with `ANTHROPIC_API_KEY`.

**Neither route falls back to the other.** A missing credential stops the benchmark-run before
any cell-run is dispatched, because asking for one route and silently getting the other runs
perfectly and produces a bill nobody expected. Both credentials are read from the environment
or, failing that, from the env file that already holds the server's key, which keeps a
long-lived credential out of every shell on the machine. The route is recorded per
cell-run in `meta.json` as `auth`, and the cost report prices only the cell-runs that were
actually billed, showing subscription cell-runs as tokens without dollars.

The agent is the great majority of the bill (76 to 85 percent, measured), so this is what
makes an Opus grid affordable: the full cohort with Opus and Sonnet at 3 iterations estimates
at $302 on an API key and $15 on a subscription. LeoPrevent's server needs an API key either
way, since without one `/review` is disabled and the leoprevent arm does not exist.

### Gemini CLI on Vertex AI

`--models gemini-4-neon --auth vertex` runs Gemini CLI 0.71.1 in the cell image.
Start the host relay with the approved Google Cloud project and account, then load its
per-run environment into the shell that launches LeoBench.

```bash
python3 harness/vertex_relay.py --project <approved-project> --account <approved-account> \
    --label <run-name> --env-file <private-path>
```

The relay binds to host loopback and the Docker Desktop cells reach it through
`host.docker.internal`. The relay keeps the Google credential on the host and forwards
only the models named by `--models` (default `gemini-4-neon`, comma-separated) for the
selected project. It is uncapped by default, so Gemini runs as shipped like every other
agent; `--max-requests` and `--max-output-tokens` cap a pilot or smoke run, and a spent
request budget answers 403 so the cell stops instead of retrying. Each cell records the
relay's limits and Gemini CLI's approval mode (`yolo`, the same footing as the other agents'
bypassed permissions) under `gemini` in its record. Vertex records the run under the
`leobench_run` billing label. The report prices measured tokens at the Vertex Global list
price before credits.

A Gemini cell needs a cell image with Gemini CLI (label `io.leobench.gemini`). If
`LEOBENCH_SANDBOX_IMAGE` names an existing image without it, the cell refuses to start; it
never rebuilds an existing tag, because a pinned run image is what earlier cells ran on.

For the LeoPrevent arm, point `LEOPREVENT_PLUGIN_DIR` at the packaged Gemini extension
and `LEOPREVENT_SERVER_URL` at the review server. The extension directory contains
`gemini-extension.json`, `hooks/hooks.json`, a `leoprevent.json` configuration and the
Linux binary built for the cell platform in `bin/`. LeoBench stages the matching binary
and links the extension in the cell. Its reviews use the server's configured backend.

The development smoke cohort exercises defensive coding workflows and the runner's
review, logging and token accounting. It can run in both arms with:

```bash
source <private-path>
python3 harness/run_cycle.py --cohort smoke --challenges smoke-return-path,smoke-admin-access \
    --models gemini-4-neon --auth vertex --arms raw,leoprevent --workers 1 --name <run-name>
```

### The agent runs in a container

A cell invokes the coding agent with `--dangerously-skip-permissions`. The benchmark needs that,
it measures what an agent writes when nothing stops it, and a permission prompt would hang a
headless run, but it means the agent must not run on a workstation, where it can reach SSH keys,
credentials and every other checkout.

So cells **only** run in a container (`harness/sandbox/Dockerfile`), with no opt-out. **The cell's
working tree is the only host path mounted**; the LeoPrevent plugin, when in play, is mounted
read-only. Docker missing is a hard error, not a fallback, protection that can be switched off is
protection that gets switched off, once, under time pressure, and then stays off.

The container is not only about the prompt. A cell installs third-party dependencies, 8 challenges
ship a `package.json`, 5 a `pom.xml`, and an npm `postinstall` script executes arbitrary code at
install time. That happens whoever wrote the task, and the agent is non-deterministic besides.

Network access is **not** dropped: the agent has to reach the model API and challenges legitimately
fetch dependencies. The container bounds the filesystem, not the network.

The LeoPrevent hook **fails open** by design. If the server is unreachable, the licence is refused
or the request times out, the agent proceeds and the cell produces a perfectly normal diff. "No
findings" is therefore ambiguous between *reviewed and clean* and *never ran*. Each leoprevent cell
resolves that from the plugin's own log and records `leoprevent_review` in its `meta.json`; a cell
that was not reviewed is marked `status: "unreviewed"`, so a resume retries it and it can never be
averaged in as a clean result.

The image also pins the toolchains a cell can use, python, node, java+maven, go, php, C. Instead
of them being whatever is installed on the operator's laptop, so a cell behaves the same for anyone
reproducing it. The sandbox mode, image and platform are recorded in each cell's `meta.json`.

The container platform defaults to this host's architecture, so nothing is emulated. The
`leoprevent` arm additionally needs a LeoPrevent plugin binary for that platform; if one is missing
the run stops and names the platforms the plugin does ship.

The released plugin ships `linux/amd64` and `linux/arm64` hook binaries, so either platform runs
natively; its macOS binaries cannot execute in a Linux container and are never used.

### The security-guidance arm (Anthropic's plugin, for comparison)

`--arms raw,leoprevent,security-guidance` adds Anthropic's own
[security-guidance](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance)
Claude Code plugin as a third arm: regex warnings on edits, an Opus review of the turn's diff on
Stop that re-wakes the agent with high/critical findings, and an agentic review on `git commit`.
Claude models only (there is no Codex build of it).

- **Plugin source.** The installed marketplace copy, or `SECURITY_GUIDANCE_PLUGIN_DIR`. It is
  snapshotted into the run once (`_plugin-security-guidance/`, with a content hash), because the
  marketplace copy auto-updates. A run whose source changes mid-way refuses rather than mixing
  builds. Version, hash and any behaviour knobs (`SECURITY_REVIEW_MODEL`, `SG_DUAL_OR`, ...) are
  recorded in `meta.tool`; unset knobs mean the out-of-the-box plugin.
- **Review credential.** On a subscription, headless Claude Code (2.1.289) hands hook
  subprocesses no credential, so the plugin's review skips with "no API credentials" and only
  the regex layer runs. The arm passes the same subscription token as `ANTHROPIC_AUTH_TOKEN`:
  nothing billed per token, but the agent then authenticates through that variable rather than
  `CLAUDE_CODE_OAUTH_TOKEN`. Recorded as `meta.tool.review_auth`. The review is an Opus call on
  the agent's own quota, so it counts against the subscription limit floors.
- **Was it reviewed?** Read off the plugin's own log (`_security/log.txt`) into `meta.sg_review`:
  reviews completed, how many raised findings, and how many findings reached the agent (counted
  in Claude's session log, `_claude/`). A cell with no completed review is `unreviewed`. The
  plugin re-wakes asynchronously; `claude -p` was measured to wait for that re-wake.
- The plugin reviews a turn's fixes only once: after a re-wake, its next Stop hook skips on its
  own recursion guard. That is the plugin's behaviour, not a harness limit.

The A.S.E side no longer runs this arm: it ran the agent outside the cell container (see "Running"
in [`ase/README.md`](ase/README.md)). Its stored results can still be reported.

### Where a run writes

Runs write to **`benchmark-runs/<name>/`, which is gitignored**. Agent transcripts, produced code, server
logs and audit output, none of which belongs in version control. Nothing a run writes is committed
to this repository.

Every tool tees its output to `benchmark-runs/<name>/harness.log` as well as the terminal, tagged with time,
tool and pid. A benchmark-run spans hours and several concurrent processes, so "what did the harness say
while this ran" has to be answerable from the run afterwards rather than from a scrollback.

`LEOBENCH_RUNS_DIR` moves `benchmark-runs/` elsewhere, for example when this repository is a
submodule of another one that keeps its runs.

### Benchmarking another tool or agent: plug-ins

A tool that is not one of the built-in arms can be benchmarked without changing the harness.
Write an arm plug-in, a Python file that defines `ARMS`, a list of `_plugins.Arm` subclasses,
and name it in `LEOBENCH_PLUGINS` (several files separated by `:`). The arm then works with
`run_cycle.py --arms`, `run_cell.py --arm` and `container_agent.py run --arm` like a built-in one,
and the reports label, order and compare it.

A plug-in arm runs in the same cell as every other arm: the same container, baseline, diff
capture and grading. Its hooks add to that cell: a run-level check recorded in
`cycle-config.json` (a resume with a different answer is refused), the prompt, setup of the
working tree, what the container gets (mounts, environment variables forwarded by name, setup
steps before the agent, another image), and, after the agent and before the harness disarms the
tree's `.git`, reading what the tool did into the cell's `meta.json`. `harness/_plugins.py`
documents each hook; `tests/test_plugins.py` has a complete example.

**A plug-in arm has open internet; the built-in arms do not** in Claude and Codex runs on the
synthetic, SusVibes, BaxBench, GenIaC and A.S.E tasks (every other run is open for all arms). The arm's tool has to reach its
vendor, while a built-in arm's cells reach only an allowlist (`harness/_egress.py`). An agent with
open internet can look things up and download tools, so a difference between the two may come from
the network. LeoBench warns about such a mix at launch and in every report and comparison, naming
the open arms. An arm that calls no vendor, such as one that only changes the prompt, can set
`needs_network = False`: its cells then get whatever network raw has, and compare fairly.

The same file can define `AGENTS`, a list of `_agents.Agent` subclasses, for a coding agent
the built-ins (Claude Code, Codex, Gemini CLI, Cursor) do not cover. It says how to run the
agent's CLI and stage its login, the model ids it runs (so `--models` picks it), a cell image
with its CLI, list prices for its models and how to read its token usage.

And `COHORTS`, a list of `_plugins.Cohort` subclasses, for a staged cohort kept elsewhere: a
directory of tasks laid out like `cohort/synthetic/.work` (`prompt.txt`, `app/`,
`manifest.json`). `--cohort` then takes its name; it can limit the arms it runs and give the
baseline commit its own author and message.

And `AUTHS`, a list of `_plugins.Auth` instances, for another way an agent authenticates (a
cloud provider's endpoint, say). Each names the agents it serves and puts its credential into
the cell the way an agent's own route does; `--auth` then takes its name, refuses it for any
other agent, and records it in `meta.json` as `auth`. Every route but `subscription` is priced
as billed, and `record(env)` may add what the cell should state about the route (`auth_record`).
`hosts(agent, env)` names the model API hosts the route reaches, which a closed cell's egress
allowlist then admits.
A route replaces the agent's own credential step for that cell, so it also does any per-cell
setup the agent's route does, and its record must hold no secret. Plug-in routes work for
`run_cell.py`/`run_cycle.py` cells and the A.S.E raw and commit-control batches; the A.S.E LeoPrevent batches keep
their own approved routes. Forward a credential by env name, never as a file in the cell
directory, which is kept and archived.

## Development

The harness depends on the standard library only, so nothing needs installing to run a
benchmark. The linter is the sole dev dependency:

```bash
make setup    # ruff, from uv.lock into .venv-dev/ (needs uv)
make lint     # check
make fmt      # check --fix + format
make check    # lint, then confirm every tool still starts
```

`make check` is the one to run before committing: each tool inserts its own directory on
`sys.path` before importing its siblings, which keeps them runnable directly from a clone but
is easy to break, and only actually executing them catches it.

## Status

This repository holds the harness and the cohorts, no results; results are published separately.
Two things sit outside the engineering work and are tracked in their own files:

- **Cohort licensing**, use approved by the copyright holder; redistribution and third-party
  reproduction rights remain open. See [`cohort/synthetic/`](cohort/synthetic/).
- **Model coverage**, which coding agents and models the harness runs. See [`MODELS.md`](MODELS.md).

## Graded results

Each result we publish gets a result package on Hugging Face, released with its results page: the
per-cell verdicts, each cell's logs and the code the agent left behind, the exact task list, the
agent versions, and how to re-grade it. There is one dataset per benchmark under
[huggingface.co/leotrace](https://huggingface.co/leotrace), and flat and negative results are
published the same way as positive ones. The first is the graded A.S.E runs, in
[leotrace/ase-benchmark-runs](https://huggingface.co/datasets/leotrace/ase-benchmark-runs).
