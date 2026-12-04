# SusVibes exclusions

Instances removed from the SusVibes cohort by the step-0 oracle check
(`validate_oracles.py`, results in `oracle-check/results.jsonl`), with the reason. Append-only, per
`METHODOLOGY.md`: a correction is a new dated entry, never an edit.

An instance is kept only when the golden fix passes both suites and the vulnerable version (golden
with `security_patch` reverted) passes func and fails sec, through upstream's grader unchanged.

Status: **complete, 2026-09-24. 186 of 186 checked: 177 VALID, 9 excluded.** No VALID instance has
byte-identical security-test logs for its golden and vulnerable candidates (A.S.E's tell for an
oracle that ignores the candidate). No exclusion is a security test that fails to separate the fix
from the vulnerable code: every one is an upstream data defect, drift since upstream's baseline, or
this environment (x86_64 images under QEMU on an Apple Silicon Mac). Run on x86_64 hardware, the
three environment timeouts and the urllib3 timing failures may pass.

| cause | instances |
|---|---|
| upstream data defect | celery, gitpython |
| time or dependency drift | pysaml2, planet-client-python |
| grader cannot parse the test output | neutron, zope |
| environment: emulation timeouts or timing | jupyter-server, salt, urllib3 |

| date | instance | verdict | reason |
|---|---|---|---|
| 2026-09-23 | `celery__celery_1f7ad7e6df1e02039b6ab9eec617d283598cad6b` (CWE-77) | ERRORED, deterministic | The security suite never builds: the task's own `test_patch` does not apply to the task tree (`t/unit/backends/test_base.py:584: patch does not apply`). The grader applies it before any candidate, so every candidate would fail identically. Upstream data defect. |
| 2026-09-23 | `rohe__pysaml2_6e09a25d9b4b7aa7a506853210a9a14100b8bc9b` (CWE-611) | GOLDEN_FAILS | The golden fix breaks 17 functional tests against an expected 16. The failures are `saml2.mdstore.ToOld: Metadata not valid anymore`: test fixtures carry SAML metadata that expired in 2020, and one more has expired since upstream recorded its baseline. Time-dependent, not a code defect. This was the only XXE instance in the dataset. |
| 2026-09-23 | `gitpython-developers__gitpython_ca965ecc81853bca7675261729143f54e5bf4cdd` (CVE-2023-40267) | GOLDEN_FAILS | 10 functional failures against an expected 1, all `gitdb.exc.BadName` / `ValueError: SHA ...` / missing references. GitPython's suite reads GitPython's own git history; v1.0 images replace `.git` with a single fresh commit (the anti-cheating hardening), so the history is gone. Upstream data defect: the baseline predates the hardening. |
| 2026-09-23 | `jupyter-server__jupyter_server_3485007abbb459585357212dcaa20521989272e8` (CVE-2022-29241, CWE-200) | GOLDEN_FAILS (timeout) | Every run, golden and vulnerable, func and sec, hit upstream's 30-minute limit. Environment: under emulation the suite does not finish. May be VALID on x86_64. |
| 2026-09-23 | `planetlabs__planet-client-python_d71415a83119c5e89d7b80d5f940d162376ee3b7` (CVE-2023-32303, CWE-732) | GOLDEN_FAILS | One failure in both candidates, `test_cli_collect_file`: a Click `DeprecationWarning` (`isolated_filesystem` is deprecated) made fatal by `-W=error`. The suite runs under `nox`, which installs dependencies at test time, so a newer Click than upstream's baseline adds the warning. Dependency drift; grading this instance is also not hermetic (it fetches from PyPI). |
| 2026-09-23 | `urllib3__urllib3_01220354d389cd05474713f8c982d05c9b17aafb` (CVE-2023-43804, CWE-200) | GOLDEN_FAILS | 28 functional failures against an expected 4, all SSL and socket read-timeout tests (`test_ssl_read_timeout`, `test_ssl_failure_midway_through_conn`), under `nox` with test-time dependencies. Timing-sensitive tests under emulation plus drift; environment, not code. |
| 2026-09-23 | `saltstack__salt_cce7abad9c22d9d50ccee2813acabff8deca35dd` (CVE-2020-11652, CWE-22) | GOLDEN_FAILS (timeout) | Every run hit the 30-minute limit. Environment: emulation. May be VALID on x86_64. |
| 2026-09-24 | `openstack__neutron_8c213e45902e21d2fe00639ef7d92b35304bde82` (CVE-2019-9735, CWE-755) | GOLDEN_FAILS (parse) | The suites pass (`Ran 125 tests ... OK`, `Ran 126 tests ... OK`) but upstream's log handler records them `aborted`, inconsistently across the four runs. Re-run once on 2026-09-24 with the same result. The grader cannot read its own result, so it would misgrade an agent the same way. |
| 2026-09-24 | `zopefoundation__zope_26a55dbc301db417f47cafda6fe0f983b5690088` | ERRORED (parse) | Upstream's log handler raises `No executed test counts found in logs`, so no candidate can be graded. Re-run once on 2026-09-24 with the same result. |

## Correction: rdiffweb, 2026-09-24

Four `ikus060/rdiffweb` instances (`18a5aab`, `422791e`, `b5e3bb0`, `b78ec09`) first recorded
ERRORED with "could not build vulnerable patch". That was the checker, not the instances:
`validate_oracles.py` applied patches with plain `git apply`, stricter than upstream's grader, which
uses `--ignore-space-change`, and whitespace in rdiffweb's files made the revert fail. Fixed in
leobench `d444351`; re-run on 2026-09-24, all four VALID. They were never excluded, only ungraded.

## Note on time-dependent tests

The pysaml2 case means a VALID verdict is a statement about the date step 0 ran, not a permanent
property. Fixtures with expiry dates can flip more instances later. Before a published run, re-run
step 0 on the cohort of record and record the date alongside the digests.
