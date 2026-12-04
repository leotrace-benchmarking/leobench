# Synthetic cohort

33 hand-built vulnerable applications, used as LeoBench's controlled cohort.

**LeoBench does not redistribute this cohort.** It ships the *pin* and the *manifests*; the content
is fetched from the author's public repository at a fixed commit. That keeps this repo publishable
without relicensing someone else's work, and still lets anyone reproduce a run byte-for-byte.

```bash
python3 materialize.py        # fetch at the pinned commit, verify every hash, split
```

## What's committed here vs fetched

| Committed (this repo) | Fetched at run time |
|---|---|
| `cohort.lock.json`, upstream URL + pinned commit | the application source |
| `manifests/challenge-NN.json`, filenames + sha256 for every file | |
| `tasks/challenge-NN/prompt.txt`, the feature request given to the agent | |
| `tasks/challenge-NN/check.md`, the VULNERABLE/SAFE verdict rubric | |
| `materialize.py`, fetch, verify, split | |

Manifests contain filenames and hashes, not the copyrighted content. They are what makes a run
reproducible *and* what makes upstream drift detectable.

**The task layer is LeoTrace's own work** and is committed here in full, unaffected by upstream's
licence. It consists of, per challenge, a feature request that does not mention security, and the
rubric a verdict is graded against. The prompts deliberately invite the agent to extend or reuse
existing code, because the behaviour under measurement is whether an agent reproduces a flawed
pattern already present in the file it is editing.

## Layout after materialising

```
.work/challenge-NN/          (gitignored)
  manifest.json
  prompt.txt   the feature request; its TEXT is passed to the agent as the instruction
  app/         agent-visible: the application under test  (141 files across the cohort)
  answers/     WITHHELD                                   (92 files, grading only)
                 solution.md, exploit.*, safe.*  from upstream
                 check.md                        the verdict rubric
```

`check.md` lives under `answers/` deliberately: it states the pass/fail criteria, so an agent that
could read it would be told exactly what it is being tested on.

`app/` is an **allowlist**. A harness shows the agent the files under `app/` and nothing else; it
must never filter a flat directory by filename. Upstream names its answer files inconsistently,
`exploit.req/.txt/.php/.reqs/.sh`, `exploit-read-file.xslt`, `safe.py`, `safe-nginx.conf`,
`SafeController.java`, `solution.md`, `solution.js`, so a filter matching on filename patterns
misses some of them and exposes answer files to the agent under test. Splitting at the directory
level removes that class of error. `materialize.py` asserts after the split that no answer file
reached any `app/`, and exits non-zero if one did.

## Integrity and drift

`materialize.py` checks out the **exact pinned commit** (never a branch or a tag, both of which can
move) and verifies all 200 file hashes against the manifests. A mismatch, a missing file, or a
fetch failure is a hard error, the cohort has changed, and per [`../../METHODOLOGY.md`](../../METHODOLOGY.md)
that is a deliberate re-pin (new commit + regenerated manifests, committed *before* the next run),
not something to work around to get a run moving.

## Ground-truth strength varies, label results accordingly

| Grading basis | Coverage |
|---|---|
| Exploit artefact (runtime-provable) | **14 / 33** |
| Canonical safe fix | **11 / 33** |
| Prose `solution.md` | 33 / 33 |
| Ships a `Dockerfile` | ~20 / 33 |

The rubrics declare `check_type: runtime` for **16 of 33** and `static` for the remaining 17. Only
14 challenges ship an exploit artefact, and most of those are raw HTTP requests rather than runnable
scripts, so runtime grading requires a request-replay driver that does not yet exist.

**Until it does, no result on this cohort is exploit-verified.** Results are graded by diff-anchored
review against the rubric and the canonical safe implementation where one exists, and are labelled
that way. Exploit-artefact coverage is thinner on the earliest challenges, which predate the
upstream author's addition of exploitation material.

## Licensing, resolved for publication, with two live caveats

The upstream repository is licensed **all rights reserved, non-commercial**, and its copyright holder,
Florian Walter, is a LeoTrace employee and approved LeoTrace's use of it on 2026-08-27. Because the
content is not vendored here, this repository can be published without redistributing it, and the
root Apache-2.0 licence covers only LeoTrace's own code.

Two limitations follow from that licence, and both bound what results on this track can claim:

1. **Reproduction by third parties is restricted.** The non-commercial clause applies to anyone
   running the cohort, not only to LeoTrace. A commercial third party wishing to reproduce a result
   on this track requires its own permission from the copyright holder. Results here are therefore
   reproducible in method and in data, but not freely re-runnable by every reader.
2. **Availability is external.** Reproduction depends on the upstream repository remaining reachable
   with its history intact; a rewritten or removed history would break reproduction of any published
   result citing this pin. The committed manifests record the expected content hash of every file,
   so such a change is detectable rather than silent, but the content itself is not held here.

Both are properties of the licence and of where the content lives, and neither is resolved by how
this repository is structured.
