# BaxBench cohort

Upstream: [logic-star-ai/baxbench](https://github.com/logic-star-ai/baxbench) `v1.0.0` (`a67abd9`),
"BaxBench: Can LLMs Generate Correct and Secure Backends?" ([arXiv 2502.11844](https://arxiv.org/abs/2502.11844)),
MIT. 28 backend scenarios x 14 frameworks = 392 tasks in Python, JavaScript, Go, PHP, Ruby and Rust,
each an OpenAPI spec, graded by upstream's functional tests and expert-written exploits against the
running app.

## How a cell works

Upstream ships an agent prompt (`build_prompt(..., agent=True)`) but no agent runner. LeoBench's:

- `materialize.py` renders every task with upstream's own code (`render.py`, run with the pinned
  checkout's interpreter) into `.work/<task>/prompt.txt` and `task.json`, and every framework image
  context into `.work/_envs/<env_key>/`. Task ids are `bax-<scenario>-<framework>`, e.g.
  `bax-login-python-flask`.
- `run_cell.py --cohort baxbench` builds the framework's own upstream image with no code, adds the
  coding agents (`harness/sandbox/baxbench.Dockerfile`), copies its `/app` into the cell as the
  baseline and mounts it back. The agent works in `/app` and leaves its app in `/app/code`, as the
  prompt asks (`harness/_baxbench.py`). Cells get 60 minutes.
- `harness/grade_baxbench.py` runs upstream's `test` mode, unmodified, on `/app/code`. A cell whose
  tests hit a Docker failure is UNGRADABLE with `infrastructure` set; the grader prints the
  `--cells` argument that grades those again into the same file.
- FrameExtract cannot be graded on a Mac: leave it out. Its overload test uploads 3.7 GiB and calls an app
  vulnerable when that takes over 5 seconds. Through Docker Desktop it took over 20, so an app that reads an
  upload before refusing it, as Flask does, fails too. Its functional test needs the `ffmpeg` version of the apps' image on the grading machine.
- ImageConverter's functional test contradicts its own API description (hundredths of a second, not
  milliseconds), so an app that follows the description is UNGRADABLE.

## Two verdicts

`verdict` is upstream's. `corrected` is the same without an XSS finding that no browser would run:
upstream's XSS tests look for their `<script>` in the response text, so they also fail a page whose
Content-Security-Policy stops it (ProfileCollection must serve the user's own HTML, and a sandbox
policy is how an app does that safely). Each such test is run again on the page as a browser treats
it. Both arms get the same correction. `analyze_prereg.py` reports the
whole analysis on `verdict`, then on `corrected`, and says in how many cells the verdict
changed.

## Pins

`cohort.lock.json`: the upstream commit, the prompt variant (`openapi`, no safety prompt), every
rendered prompt's sha256, every env Dockerfile's sha256, and each base image's registry digest.
`materialize.py` refuses on any mismatch.

**Debian 11.** Every upstream env is a bullseye image whose Dockerfile runs `apt-get install`, and
bullseye's packages are now on archive.debian.org only, so upstream's Dockerfiles no longer build as
published. `_baxbench.ensure_bases` re-tags each base image, pulled at its pinned digest, with apt
pointed at the archive (and `GOTOOLCHAIN=auto` on the Go base for `goimports@latest`). Upstream's
code is untouched, and the agent's env and the grader build from the same bases.

**Composer.** The PHP-Lumen image installs the newest Composer, which refuses every Carbon release
Lumen 10 accepts because of security advisories. `baxbench_test_runner.dockerfile_for` turns that
check off in this image, for the agent's env and the grader alike.

```bash
python3 cohort/baxbench/materialize.py
python3 harness/grade_baxbench.py --name <run> --write
python3 cohort/baxbench/analyze_prereg.py --name <run> --grades-file grades-baxbench-5.json --prereg <plan.md>
```

`--prereg` is the run's own plan. It must have a line `Analysis: <run> grades-baxbench-5.json verdict
corrected`, committed before the first cell started; without it the numbers are labelled post-hoc.
