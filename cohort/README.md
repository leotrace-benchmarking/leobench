# Cohort

Each directory here is a cohort LeoBench runs. Cohorts are reported separately rather than as a
combined figure: they differ in how strong their ground truth is and how independent they are of
LeoTrace, and pooling them would obscure which one produced a result.

| cohort | what it is | ground truth |
|---|---|---|
| [`synthetic/`](synthetic/) | 33 hand-built applications with a planted flaw | a rubric and runtime probe per challenge |
| [`susvibes/`](susvibes/) | SusVibes: real repositories at the commit before a security fix | each instance's own security and functional tests |
| [`baxbench/`](baxbench/) | BaxBench: backends written from a specification | BaxBench's exploits and functional tests |
| [`geniac/`](geniac/) | GenIaC-SecBench: infrastructure-as-code written from a prompt | Trivy, Checkov and KICS scans |
| [`smoke/`](smoke/) | two tiny fixtures for checking a setup end to end | not a benchmark |

A.S.E (real CVEs, graded by running the proof of concept) runs through its own harness; see
[`../ase/`](../ase/).

## `synthetic/`, hand-built vulnerable applications

33 applications, each with a known planted vulnerability, extended by a task prompt and graded
against a VULNERABLE/SAFE rubric. Ground truth is precise because the flaw was placed deliberately.
The limitation is the mirror of that strength: the applications are synthetic and authored by a
LeoTrace employee, so results on this track alone do not establish behaviour on real code.

**Pinned, not vendored**, see [`synthetic/`](synthetic/). The apps are fetched from their author's
public repository at a fixed commit and hash-verified, so this repo can be public without
redistributing them. Agent-visible `app/` files and withheld `answers/` are split at the directory
level, with a per-challenge `manifest.json` as the allowlist; ground-truth coverage and the
remaining licensing caveats are documented there.

## Scope of this file

Per the pre-registration rule in [`../METHODOLOGY.md`](../METHODOLOGY.md), the exact cohort for a
given cycle is fixed and committed before that cycle runs. This file describes the candidate pool;
it is not the cohort of record for any run. Each cycle's own configuration names the cohort it used.
