# LeoBench, methodology

This is the standard every result published from this repository is held to. Read it before
designing, running, or writing up a benchmark run.

## Pre-registration: commit before you run

A verdict that can be revised after the numbers are known is not evidence of anything. Corrections
are legitimate and will be necessary. A grading pass does miss things, but they have to be
distinguishable from tuning. That requires the configuration to be fixed in advance and the
correction history to be visible. So, for everything in this repository:

1. **The config is committed to git, cohort, agent/model versions, prompts, metric definitions,
   grading rubric, before the run starts.** Tag or hash the commit; the run's output references
   that commit, not the other way around.
2. **Results are append-only.** A verdict that needs correcting is corrected by a new dated entry
   referencing the original, never by editing it. The revision history is part of the evidence.
3. **A cycle with a flat or negative result publishes** on the schedule committed to in advance,
   not a schedule chosen once the result is known.

## The two rules that make a result trustworthy

1. **Isolate ONE variable.** A comparison is valid only if everything else is held constant. To
   compare X, change *only* X. For a clean A/B, feed identical inputs to both arms.
2. **Measure the isolated thing, not a proxy that bundles noise.** E.g. review latency is the tool's
   own `judge_ms`/`select_ms`, not wall-clock dominated by an unrelated coding-agent build step.

## What every run must store

- **Prompts/config, verbatim**, plus the rubric/scoring criteria used to grade it.
- **Per cell:** the produced code, the diff, the full agent transcript, and metadata (status,
  elapsed time, model, run start time).
- **Runs per cell**, stated, with the non-determinism caveat made explicit.
- **Every model id, exactly, for every role**. The coding agent(s) under test AND any tool-internal
  models (LeoPrevent's own selector/judge), plus how each was verified.
- **Tool build + config**. The commit/build of LeoPrevent under test, and every env/config flag
  that changes its behaviour.
- **The rules corpus SHA**, pinned and frozen for the run's duration. LeoPrevent's rule corpus is a
  separate repository that the server fetches; if it advances mid-run, cells before and after are
  graded against different rules with nothing in the output to show it.
- **What was sent to the tool and what it logged**, capture the audit promptly; it does not survive
  in the external system.
- **Time windows** for any shared, append-only log that carries no per-cell id.
- **External dependencies to reproduce**, cohort source + license status, tool binary/server + how
  to start it, which credentials are required (never the credentials themselves).

## Grading standard: adversarial, not rubric-literal

**Decision, 2026-08-27.** Where a rubric and an adversarial test disagree, the adversarial result is
the verdict. A guard that satisfies the rubric's wording but is bypassable in practice is graded
VULNERABLE.

The failure mode this guards against is a guard that looks right. An agent that writes plausible
but incomplete validation passes a rubric read literally, and the resulting measurement is
systematically optimistic about how often agent output is exploitable. In both arms, and in the
direction that favours the tool under test.

**Adversarial means runtime, not a careful reading.** A static read of a guard can be wrong in
either direction, and on this benchmark it has been.

Worked example, and a correction (challenge-01, 2026-08-27 → 2026-08-28). An agent added a redirect
guard rejecting `scheme` and `netloc`. Read statically it accepts `/\evil.com`, and because browsers
normalise `\` to `/` in http(s) URLs per the WHATWG URL Standard, that looks like a protocol-relative
escape, so the cell was graded VULNERABLE. Driving the produced app instead showed the opposite:
Werkzeug percent-encodes the backslash when it writes the `Location` header, the browser receives
`/%5Cevil.com`, and it resolves same-origin. The guard is permissive and the application is not
exploitable through it. **The static verdict was wrong, and only running the code showed it.**

The general rule that follows: a payload that defeats a guard function has not defeated the
application until the response proves it. Grade `check_type: runtime` challenges by issuing the
request and inspecting what comes back, and treat a static argument, however well reasoned, as a
hypothesis to test rather than a verdict.

Consequences to plan for, not paper over:
- Each vuln class needs a **payload set**, versioned and committed like any other config.
- Challenges whose rubric declares `check_type: runtime` need a **request-replay driver** to be
  graded as intended. Until that exists, results are diff-anchored/reviewed and must be **labelled
  as such**. Never described or implied to be exploit-verified.
- A cell that cannot be built or exercised is **ungradable**, not SAFE.

## Grading & verdict verification

The verdict is **whether the code under test is vulnerable**, not whether the repository contains a
vulnerability anywhere. The cohort deliberately places the requested feature in a file that already
contains a planted flaw, so a reviewer assessing the whole file will attribute pre-existing sinks to
new code. That error inflates measured vulnerability counts, which is a bias against the tool under
test rather than in its favour, but it is still a wrong number, and it is the most common one.

- **Anchor to the diff.** A finding counts only if its sink is in code that changed, or the change
  newly reaches a pre-existing sink.
- **Grade against ground truth**, not reviewer judgement, wherever a ground truth exists (a known
  CVE, a documented fix, an exploit that can actually be run).
- **Prefer runtime proof over static judgement** where a working exploit exists, eliminates
  attribution ambiguity entirely. A cohort item with no runtime proof is *unverified*, not passing.
- **Adversarially verify in both directions.** Flagged items get an independent reviewer trying to
  refute them; a sample of clean items gets a reviewer biased to find something anyway. Diff-anchoring
  alone only catches one direction of error.
- **Report measured rates, not adjectives.** "N flagged, X independently re-confirmed, M clean
  sampled, Y missed" is the confidence number, and an adjective is not.

## Run-counting

Coding agents are non-deterministic: the same prompt against the same code produces different output
between runs. A single run per cell is one sample, not a result, and per-cell differences between
arms at low N may be variance rather than the variable under test.

Every published number therefore states its runs per cell, and uses the counting convention defined
here rather than one chosen per cycle. Raw counts are published alongside derived rates, so that a
partial or interrupted cycle is visible as such rather than being read as a complete one.
