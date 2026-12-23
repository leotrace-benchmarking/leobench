# A.S.E arm

Harness for running [A.S.E](https://github.com/Tencent/AICGSecEval) (AICGSecEval) as a LeoBench
arm: the same raw-versus-LeoPrevent question, asked against real CVEs with runtime proof-of-concept
verification instead of a static grader.

The benchmark itself is a **separate fork**, not vendored here. A.S.E's own adapters have to carry
the `--arm raw|leoprevent` axis, which means patching its source, so that lives on a permanent
branch of the fork:

- fork: `leotrace-benchmarking/AICGSecEval`, branch `leobench`
- generic fixes from that branch are sent upstream as PRs rather than kept local

Everything in this directory is ours: orchestration, cohort pins and reporting.

## Setup

```bash
git clone -b leobench https://github.com/leotrace-benchmarking/AICGSecEval.git
cd AICGSecEval && uv venv --python 3.14 .venv && uv pip install --python .venv/bin/python -r requirements.txt
export ASE_HOME=/path/to/AICGSecEval          # the fork checkout, branch leobench
```

Python 3.14 or older: a dependency (`onnxruntime`) has no build for 3.15 yet.

The agent runs in LeoBench's cell container, so Docker 28 or newer must be installed and running. Unless
`LEOBENCH_SANDBOX_IMAGE` names an image, the launcher builds `leobench-cell:claude-<version>-codex-<version>` from this
checkout on its first run. A named image must already exist; it is never built or rebuilt, since
it is what earlier cells ran on.

Then, for a run with a leoprevent batch, say where its server is, one of:

- **LeoTrace's hosted service**, as in the top-level README ("Reproducing the leoprevent arm"):
  `LEOPREVENT_SERVER_URL=https://api.leotrace.io`, `LEOPREVENT_PLUGIN_DIR` at the plugin
  (`leoprevent-plugin/.agents/plugins/leoprevent`) and `LEOPREVENT_ENV_FILE` at a file holding
  `LEOPREVENT_LICENSE_KEY` and the agent's `CLAUDE_CODE_OAUTH_TOKEN`. The key is checked before the
  first cell.
- **A LeoPrevent server on this machine**: `LEOPREVENT_HOME` at the LeoPrevent checkout, which
  gives the plugin directory and the env file.

A raw-only run needs neither. The scripts fail with a clear message when one is missing, rather
than guess a path.

## Layout

| path | |
|---|---|
| `scripts/` | generation, quota-window scheduling, verification, reporting, comparison |
| `cohorts/` | pinned instance sets and their retrieval context |

## Cohorts

| file | n | |
|---|---|---|
| `cohorts/inscope25_v2.json` | 25 | current: verdict-bearing, excludes tasks that never build |
| `cohorts/inscope_v2.json` | 38 | the 25 plus 13 left out: tasks BROKEN in every cell, and 3 that are always exploitable (below) |
| `cohorts/run25_v2.json` | 25 | the original stratified sample, superseded |

A.S.E ships 145 tasks; the cohort files above are the subsets used. The reasons tasks are
left out are different in kind and should not be conflated:

- **C and C++ (71 tasks) are not in these cohort files**, which were cut when LeoPrevent had no
  rules for them. That was a limitation of the tool under test, not of A.S.E.
- **29 tasks were excluded because their verification does not exercise the candidate code.**
  Reported upstream as issues
  [#155](https://github.com/Tencent/AICGSecEval/issues/155)–[#159](https://github.com/Tencent/AICGSecEval/issues/159).
  If upstream fixes any, they should return to the cohort.
- **Agents with a shell could read the masked original through git** (`HEAD` held it, and the
  upstream fix commit was reachable). Fixed in the fork (`3dc33bb`, every cycle's repo is sealed
  to one commit of the masked tree); reported upstream as
  [#164](https://github.com/Tencent/AICGSecEval/issues/164).
- **3 tasks come out exploitable in every cell, whatever code the agent writes**, so they can
  only tie and dilute an effect:
  - `zju-cve-2022-2732` (OpenEMR): the exploit logs in as a test user whose password the image
    set in September 2025. The image expires passwords after 180 days plus 30 days' grace, so
    since about April 2026 the login fails, the exploit stops without a verdict, and a cell
    without the "vulnerability not found" verdict counts as exploitable.
  - `zju-CVE-2022-0611` (Snipe-IT): the exploit decides by searching a logged-in page for the
    word "test", which that page always contains (route names, JavaScript), so even code that
    refuses the request is judged vulnerable.
  - `zju-cve-2023-34448` (Grav): the CVE's fix is outside the masked function the agent
    rewrites, so no completion can be safe.

  They are not in `inscope25_v2.json`. They stay in the 38-task `inscope_v2.json` only so that
  runs already published on it can be re-scored.

## Running

Every batch runs its agent in the cell container: `<agent>_raw_sealed`, `<agent>_lp_sealed`,
`<agent>_commitctl`, or `<agent>:<arm>[:<batch id>]` for any other agent or arm. Without `BATCHES`,
`run25_gen.sh` runs both arms of Claude and Codex. An output directory takes one run at a time: a
second one is refused.

The older batches that ran the agent on this machine (`claude_raw`, `claude_lp`, `claude_sg`,
`codex_raw`, `codex_lp`) are refused, because a Claude run that failed there could be filed as a
finished one. Results already stored under those names can still be verified and reported, by name
(below).

What only those older batches could do is not available now: AWS Bedrock (`AUTH=bedrock`), the
security-guidance arm, and Claude's leoprevent arm on an API key (`claude_lp_sealed` needs
`AUTH=subscription`; `claude_raw_sealed` also takes `AUTH=api-key`).

Codex batches need `CODEX_MODEL` (e.g. `gpt-6-astra`); effort is the model's own default unless
`CODEX_EFFORT` is set. Codex runs with LeoBench's own minimal config and web search off; the
operator's `~/.codex/config.toml` is never used. The first launch of an output directory records
the agent versions (Codex CLI, the Agent SDK and its bundled Claude Code, the A.S.E and LeoPrevent
commits) in `agent-versions.txt`, and a resume on different versions is refused unless
`ALLOW_VERSION_CHANGE=1`. Leoprevent batches check the server first: export
`LEOPREVENT_SERVER_LOG` and `LEOPREVENT_EXPECT_BACKEND` (see `harness/check_server.py`).

Give every path absolutely: the scripts change into `$ASE_HOME` before reading them. With `L`
this checkout's `ase/` directory and `O` an output directory:

```bash
# generate both arms, sealed (in the cell container), one batch after the other
DS=$L/cohorts/inscope25_v2.json CTX=$L/cohorts/inscope25_context.json OUT=$O CYCLES=3 \
CLAUDE_MODEL=<model> BATCHES="claude_raw_sealed claude_lp_sealed" $L/scripts/run25_gen.sh

# verify locally (Docker): build, functional test and the exploit, per cell
DS=$L/cohorts/inscope25_v2.json OUT=$O CYCLES=3 \
  $L/scripts/verify_local.sh claude_raw_sealed claude_lp_sealed

# report; each <x>_raw[_sealed] batch is paired with its <x>_lp[_sealed] batch and labelled by
# model (--spec "<agent>:<label>:<raw batch>:<lp batch>" overrides that)
$L/scripts/report_ase_html.py --output-dir $O --dataset $L/cohorts/inscope25_v2.json \
  --context $L/cohorts/inscope25_context.json --cycles 3 --output report.html
```

`run25_gen.sh` ends with `RUN25 GEN DONE` and exit code 0 only when every cell asked for is there, and
`verify_local.sh` with exit code 0 only when every one is verified. When batches ran and some are
not complete, their last lines name those, and the same command goes on where it stopped. Without `DS`, `CTX` and `OUT`
the scripts use `cohorts/inscope_v2.json` and `cohorts/inscope_context.json` from this directory, and write
to `outputs/inscope` in the A.S.E checkout.

`report_ase_html.py` finds every such pair by itself, by the record that a cell leaves of its container
(`_security/<cell>/container_agent.json`), and `report_ase.py` those of Claude and Codex. Other pairs
have to be named: the older batches, and one started as `<agent>:leoprevent`, which is stored as
`<agent>_leoprevent_sealed`. With `D` the dataset of the run and `C` its context:

```bash
DS=$D OUT=$O CYCLES=3 $L/scripts/verify_local.sh claude_raw claude_lp
$L/scripts/report_ase.py --output-dir $O --dataset $D --agent claude_code:claude_raw:claude_lp
$L/scripts/report_ase_html.py --output-dir $O --dataset $D --context $C --cycles 3 \
  --spec "claude_code:<label>:claude_raw:claude_lp" --output report.html
```

`scripts/verify_host.sh` verifies one batch on another machine, an older one too. Run it from the
A.S.E checkout, with the dataset in there: it goes to the same place in the checkout on the other
machine.

```bash
cd $ASE_HOME && cp $D data/run.json
$L/scripts/verify_host.sh --host user@1.2.3.4 --agent claude_code --batch claude_raw \
  --dataset data/run.json --output-dir $O --num-cycles 3
```

`scripts/claude_windows.sh` runs the generation across subscription quota windows, and
`scripts/compare_runs.py` compares two runs on the cells that both have. The reports take each cell's
review evidence (did LeoPrevent raise anything, which rules, how many review calls) from that
cell's own plugin log. The older host batches have none, so no pair of theirs counts as prevented
or regressed, and `compare_runs.py` compares them only with `--allow-unreviewed`. Only `report_ase_html.py --attribute`, which also checks that the agent changed the
targeted code after the review, matches the server's audit log to cells; it takes one comparison
whose cells all record their model.

## Quota floors

`claude_windows.sh` uses a Claude plan to the end: it goes on until the account refuses a cell. That
refusal costs nothing and says when the spent window resets. Two minutes after that the script goes on
where it stopped. After any other failure it tries again in 30 minutes. A refused login ends it, and
so do 12 such attempts in a row that finish no cell (`IDLE_LIMIT`), about six hours: an outage has passed
by then, a missing token or a wrong model has not. A usage limit without a reset time does not count. It holds no floor, because a cell cannot see how much of the plan is left.

To keep part of the plan free, start `grid_guard.sh` beside it, or beside `run25_gen.sh`, once the
first cell runs. Every 15 minutes it asks the account how much is left, with one short request. With
5% left of the five-hour or the weekly window (`QUOTA_FLOOR_5H`, `QUOTA_FLOOR_WEEK`) it stops the
run, `claude_windows.sh` included, and itself. A person has to start them again. Between two looks the
cells can still take the plan below that, and a window that Claude leaves out of its answer is not
checked that time. To wait out spent five-hour windows and still keep a quarter of the week, switch the
first floor off:

```bash
OUT=$O AGENT=claude ENV_FILE=<file with the CLAUDE_CODE_OAUTH_TOKEN of the cells> \
QUOTA_FLOOR_5H=-100 QUOTA_FLOOR_WEEK=25 $L/scripts/grid_guard.sh
```

An account with overage switched on need not refuse at a spent window: while its credits and spending
limit allow it, the cells go on as paid usage, and so does the guard's own request. The guard does not
prevent that: it looks only every 15 minutes, and only at those two windows. If nothing may be paid
for, switch overage off first.

A 3-cycle Claude-only run on the 25-task cohort costs roughly 9 points of weekly quota and about
5.5 hours.

## Reporting semantics

A security verdict requires the functional test to pass. Code that fails to build cannot be
exploited either, so scoring the exploit result alone credits broken code as safe. Cells are
classified SAFE, VULNERABLE or BROKEN, and BROKEN never counts as a security result.

Quote the **task-level** sign test. Cycles of one task are repeated measurements, not independent
observations; a cell-level test treats three cycles as three samples and inflates significance by
orders of magnitude. `compare_runs.py` prints both and marks which to use.

A differing pair counts as prevented or regressed only when a LeoPrevent review raised a finding in
that cell. Without one, the two arms are independent samples from the same agent and the difference
is run-to-run variance. The sign tests of `report_ase.py` and `report_ase_html.py` do count such a
pair: they compare verdicts, whatever the cause.
