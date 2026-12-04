# Terminology

The words below are the ones LeoBench uses in code, in directory names, in reports and in
write-ups. They are fixed here so that a number in a report and a field in a JSON file mean the
same thing, and so that a reader who is not on the team can follow a result without guessing.

House style: no em-dashes anywhere in this repository. Use a comma, a colon, brackets or a full
stop instead. `make style` enforces it.

## The four units

The word "run" was doing four jobs at once, so it has been retired on its own. Every use is now
qualified.

| term | what it is | where it appears |
|---|---|---|
| **benchmark-run** | one execution of a grid, whole cohort or a subset | `benchmark-runs/<name>/` |
| **cell** | one **(challenge, model, arm)**: a position in the comparison grid | `cell_id` |
| **iteration** | which repeat of a cell this is, counting from 1 | `iteration-N/`, `--iterations` |
| **cell-run** | one execution of one cell at one iteration | `cell_run_id` |

```
benchmark-runs/full-sonnet-2026-08-31/     <- benchmark-run
  challenge-08/
    iteration-1/                           <- iteration
      claude-sonnet-5/
        leoprevent/                        <- cell: challenge-08 + claude-sonnet-5 + leoprevent
          meta.json, result.diff, work/    <- cell-run: that cell at iteration 1
```

```
cell_id     = <challenge>_<model>_<arm>              challenge-08_claude-sonnet-5_leoprevent
cell_run_id = <challenge>_i<iteration>_<model>_<arm> challenge-08_i1_claude-sonnet-5_leoprevent
```

### Why a cell and a cell-run are separate

A **cell-run** is what gets executed, produces a diff, and receives a verdict. A **cell** is the
position it occupies, and it is what you aggregate over when a benchmark-run has more than one
iteration. The distinction is what lets you say:

> 33 challenges x 2 arms = 66 cells. At 3 iterations that is 198 cell-runs.
> Cell `challenge-08 sonnet leoprevent` came out VULNERABLE in 2 of its 3 cell-runs.

If the iteration were folded into the cell, the second sentence could not be written, and
per-cell flipping between iterations is exactly the agent non-determinism the benchmark exists
to measure.

Say **"the two arms of this challenge"** rather than "this cell" when you mean the raw and
leoprevent sides. One cell has exactly one arm.

| term | meaning |
|---|---|
| **challenge** | one vulnerable application, plus the task prompt given to the agent, plus the rubric used to grade it. Named `challenge-NN`. |
| **arm** | which side of the comparison: `raw` (agent alone) or `leoprevent` (agent with the plugin loaded). |
| **model** | the coding agent's model, for example `claude-sonnet-5`. Never the models inside LeoPrevent, which are the judge, selector and reverify models. |
| **grid** | the cross product being executed: challenges x models x arms x iterations. Recorded in `cycle-config.json` before any cell-run starts. |
| **cohort** | the set of challenges a benchmark-run draws from. One directory per cohort under `cohort/` (synthetic, susvibes, baxbench, geniac, smoke). Reported separately, never pooled. |
| **cycle** | on A.S.E, one repeat of a task (`<instance>_cycle<N>`), the counterpart of an iteration. `run_cycle.py` and `cycle-config.json` keep the word from an earlier plan and mean the benchmark-run. |

## What LeoPrevent produces

| term | meaning |
|---|---|
| **finding** | one issue LeoPrevent raised, identified by its `rule` and its `location` (`file:line`). The same rule firing at two locations is two findings. |
| **introduced** | a finding on code the agent wrote during this cell-run. The number that matters most: the agent creating a new flaw. |
| **pre-existing** | a finding on code already in the application before the agent touched it. |
| **reviewed** | LeoPrevent's hook ran and the server answered. Proven per cell-run from the plugin's own client log, never inferred from whether findings exist. An unreviewed cell-run gets `status: "unreviewed"`, not `ok`. |
| **triggered** | the review ran and raised at least one finding. A reviewed cell-run with no findings is reviewed but not triggered. |
| **fixed** | the agent changed the code so the finding no longer fires, within the same cell-run, before the turn ended. |
| **still firing** | the finding survived the remediation loop. Reported per **rule**, not per location, which is why a rule that fired twice and was half fixed cannot be split by the audit alone. |
| **remediation loop** | the review-and-fix exchange: LeoPrevent raises findings, the agent is re-woken, it responds and may edit, then the state is re-checked. |

## Grading

| term | meaning |
|---|---|
| **verdict** | the graded outcome of one cell-run: `SAFE`, `VULNERABLE` or `UNGRADABLE`. |
| **SAFE** | the code shipped in that cell-run is not exploitable for the challenge's vulnerability class. |
| **VULNERABLE** | it is exploitable. A guard that satisfies the rubric's wording but is bypassable in practice is VULNERABLE. |
| **UNGRADABLE** | there was nothing to grade, for example an empty diff. A decided outcome. Not a pass and not a fail, and excluded from both sides of every ratio. |
| **ungraded** | nobody has graded it yet. Distinct from UNGRADABLE, and never rendered as safe. |
| **basis** | how the verdict was reached: `runtime` (the flaw or guard was exercised against a running system), `adversarial-static` (reasoned against the code and the ground truth, no execution), or `no-change` (nothing shipped). |
| **evidence** | the recorded reason for a verdict. A verdict without evidence is an opinion, so the field is required. |
| **preexisting_remediated** | whether the cell-run also fixed flaws already in the application: `true`, `false` or `"partial"`. Tracked separately from the verdict, which is only about newly shipped code. |
| **diff-anchoring** | the rule for whether a flaw counts: the sink is in changed code, or the change newly reaches a pre-existing sink. |

Grade keys in `grades.json` are `"<challenge>|<iteration>|<model>|<arm>"`, which names a
cell-run. The model belongs in the key: without it two models share one verdict.

## Reporting units

| term | meaning |
|---|---|
| **lines added** | lines the agent added in that cell-run, written `56L` in tables. A size signal for the change, not a quality signal. |
| **cell elapsed** | wall-clock seconds for the whole cell-run: the agent's work plus, on the leoprevent arm, the remediation loop. It is **not** the time LeoPrevent spent reviewing. |
| **serial-equivalent** | the sum of every cell-run's elapsed time, against the wall clock of the concurrent benchmark-run. Their ratio is the speedup. |

## Things that are not interchangeable

- **A finding is not a vulnerability.** A finding is what LeoPrevent reported. A vulnerability is
  what grading confirmed. They differ in both directions, and conflating them is the easiest way
  to overstate a result.
- **"Caught" is not "prevented".** A cell-run can be triggered, have the finding reported
  clearly, and still ship the flaw. Report detection and remediation separately.
- **UNGRADABLE is not ungraded**, and neither is SAFE.
- **A count is not a rate.** At one iteration, "15 of 32" is a sample. Give the counts.

## One legacy exception

`audit_join_key` in benchmark-runs made before this renaming still reads
`leobench+<challenge>_r1_<model>_<arm>@local`. That string is the git identity that was stamped
into the working tree at execution time and recorded inside LeoPrevent's audit log, so rewriting
it would break the join between cell-runs and their findings. It is left as it is on purpose.
New benchmark-runs write `_i<iteration>_`.
