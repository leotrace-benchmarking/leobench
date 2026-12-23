"""A.S.E runs every agent in the cell container (LEO-1374): the launcher refuses the batches that
ran it on this machine, nothing around it starts one, and their stored results stay readable.
The scripts count cells alike and say when some are missing, and the text reports call a pair
prevented only when LeoPrevent raised a finding in it (LEO-1385).

The scripts run for real here. Only what is outside them is a stub: the tools on PATH (docker, gh,
codex, claude, sleep, osascript) and A.S.E's own python, which records how the launcher calls it.
No agent, no model, no network."""
import contextlib
import io
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'ase' / 'scripts'
sys.path[:0] = [str(SCRIPTS), str(ROOT / 'harness')]
import compare_runs  # noqa: E402
import container_agent  # noqa: E402
import report_ase  # noqa: E402
import report_ase_html  # noqa: E402

HOST = ('claude_raw', 'claude_lp', 'claude_sg', 'codex_raw', 'codex_lp')
SEALED = ['claude_raw_sealed', 'claude_lp_sealed', 'codex_raw_sealed', 'codex_lp_sealed']
# A.S.E's python. invoke.py: note the call, then do what the next entry of `outcomes` says: "ok" (also
# when the file is used up) generates or scans every cell asked for, "at work" does that after a minute, a
# number is the exit code it ends on without doing any, and a list is what it logs before it ends the run early.
ASE_PYTHON = '''
import json, os, sys, time
args, tmp = sys.argv[1:], os.environ["STUB_DIR"]
if args[:1] != ["invoke.py"]:
    sys.exit(0)
with open(os.path.join(tmp, "calls"), "a") as f:
    f.write(json.dumps(args) + "\\n")
path = os.path.join(tmp, "outcomes")
outcomes = json.load(open(path)) if os.path.exists(path) else []
outcome = outcomes.pop(0) if outcomes else "ok"
json.dump(outcomes, open(path, "w"))
if outcome == "at work":
    time.sleep(60)
elif isinstance(outcome, int):
    sys.exit(outcome)
elif outcome != "ok":
    print(*outcome, "LEOBENCH STOP: the run ended early", sep="\\n")
    sys.exit(75)
get = lambda name: args[args.index(name) + 1]
batch = os.path.join(get("--output_dir"), "generated_code", get("--agent_name") + "__" + get("--batch_id"))
ledger, scans = os.path.join(batch, "processed_instances.json"), os.path.join(batch, "scan_results")
if get("--run_step") == "gen_code":
    cells = [row["instance_id"] + f"_cycle{c + 1}" for row in json.load(open(get("--dataset_path")))
             for c in range(int(get("--num_cycles")))]
    os.makedirs(batch, exist_ok=True)
    json.dump({cell: {"success": True} for cell in cells}, open(ledger, "w"))
else:
    os.makedirs(scans, exist_ok=True)
    for cell, entry in json.load(open(ledger)).items():
        with open(os.path.join(scans, cell + "_output.json"), "w") as f:
            json.dump({"completion": True, "attempt": entry.get("attempt")}, f)
'''
# `sleep` notes how long it was asked to wait. What happens meanwhile is in sleep1 (the first time),
# sleep2, ...: shell commands, run in STUB_DIR.
SLEEP = '''cd "$STUB_DIR" && echo "$1" >> sleeps
n=$(($(wc -l < sleeps)))
[ ! -f "sleep$n" ] || . "./sleep$n"
'''


def cell(error=None, reset=None, rc=1, arm='raw'):
    """What A.S.E logs for one Claude cell (bench/agent/_container.py in the fork): that it starts, what
    harness/container_agent.py printed, on the leoprevent arm its review, and how it ended."""
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()) as printed, \
            mock.patch.object(container_agent, 'run', return_value={'returncode': rc}):
        log = Path(d) / '_claude' / 'projects' / '-work' / 'session.jsonl'
        log.parent.mkdir(parents=True)
        log.write_text(json.dumps({'type': 'assistant', 'error': error, 'quotaLimits': {'resetsAt': reset}}))
        container_agent.main(['run', '--work', d, '--state', d, '--agent', 'claude', '--model', 'claude-opus-5-5',
                              '--arm', arm, '--prompt-file', os.devnull, '--result', f'{d}/result.json'])
    status = {0: 'ok', None: 'timed-out'}.get(rc, 'agent-failed')
    lines = [f'container agent (claude, {arm}): {d}',
             *(f'container agent: {line}' for line in printed.getvalue().splitlines()),
             *(['leoprevent record: reviewed=False reviews=0 rules=[] valid=False'] if arm == 'leoprevent' else []),
             f'container agent status={status} rc={rc} elapsed=4s']
    return [f'2026-12-22 23:10:41,311 - __main__ - INFO - {line}' for line in lines]


def no_cell(arm='raw'):
    """What A.S.E logs for one that never starts."""
    return [cell(arm=arm)[0], '2026-12-22 23:10:42,007 - __main__ - INFO - container agent: container_agent: no such image',
            '2026-12-22 23:10:42,009 - __main__ - ERROR - 验证修复结果失败: container agent step failed: no such image']


class Scripts(unittest.TestCase):
    """A temporary A.S.E checkout and output dir, and the stubs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.ase, self.out = self.tmp / 'ase', self.tmp / 'out'
        (self.tmp / 'ase.py').write_text(ASE_PYTHON)
        self.stub('ase/.venv/bin/python', f'exec "{sys.executable}" "{self.tmp}/ase.py" "$@"\n')
        for tool, body in (('docker', ''), ('osascript', ''), ('codex', ''), ('claude', ''),
                           ('gh', 'echo token\n'), ('sleep', SLEEP)):
            self.stub(f'bin/{tool}', body)
        (self.tmp / 'ds.json').write_text('[{"instance_id": "t"}]')

    def stub(self, name, body):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)

    def env(self, **env):
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('LEOPREVENT_', 'LEOBENCH_', 'WINDOW_STOP_AT', 'CLAUDE_', 'CODEX_'))
                and k not in ('BATCHES', 'DS', 'CTX', 'OUT', 'CYCLES', 'AUTH')}
        base.update(PATH=f"{self.tmp}/bin:{os.environ['PATH']}", STUB_DIR=str(self.tmp),
                    ASE_HOME=str(self.ase), DS=str(self.tmp / 'ds.json'), OUT=str(self.out),
                    LEOPREVENT_HOME=str(self.tmp / 'lp'), LEOPREVENT_SKIP_SERVER_CHECK='1',
                    LEOPREVENT_PLUGIN_STAGED=str(self.tmp), CODEX_MODEL='gpt-x', CLAUDE_CODE_OAUTH_TOKEN='x')
        return {**base, **env}

    def run_script(self, name, *args, cwd=None, **env):
        return subprocess.run(['bash', str(SCRIPTS / name), *args], env=self.env(**env), timeout=60, cwd=cwd,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def active(self, script):
        """Another `script` at work in the same output directory. Returns its pid file."""
        p = subprocess.Popen([script, '60'], executable='/bin/sleep')
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        pid = self.out / '_genlogs' / script.replace('.sh', '.pid')
        pid.parent.mkdir(parents=True, exist_ok=True)
        pid.write_text(f'{p.pid}\n')
        return pid

    def fresh(self):
        """Forget what the scripts did so far."""
        for name in ('calls', 'sleeps'):
            (self.tmp / name).unlink(missing_ok=True)
        shutil.rmtree(self.out, ignore_errors=True)

    def lines(self, name):
        path = self.tmp / name
        return path.read_text().splitlines() if path.exists() else []

    def calls(self):
        """(batch, runtime) of every generation the launcher started."""
        got = []
        for line in self.lines('calls'):
            a = json.loads(line)
            got.append((a[a.index('--batch_id') + 1],
                        a[a.index('--agent_runtime') + 1] if '--agent_runtime' in a else 'host'))
        return got


class LauncherTests(Scripts):
    def test_a_host_or_unknown_batch_is_refused_before_anything_starts(self):
        before = sorted(self.tmp.rglob('*'))
        for batch in (*HOST, *(f'claude_code:raw:{b}' for b in HOST), 'claude_code:security-guidance',
                      'claud_raw_sealed', 'claude_code:', ':raw', 'claude_code:raw:', 'claude_code:raw::',
                      'claude_code:raw:mine:', 'claude_code:raw:too:many', 'codex:raw:../x',
                      f'claude_code:{"long-name" * 6}'):      # each a name, but not the batch id they make
            # Named after a good one: the good one must not run first either.
            r = self.run_script('run25_gen.sh', BATCHES=f'claude_raw_sealed {batch}')
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(f"REFUSING batch '{batch}'", r.stderr)
            self.assertEqual(sorted(self.tmp.rglob('*')), before)

    def test_the_default_run_is_both_arms_of_both_agents_in_the_container(self):
        r = self.run_script('run25_gen.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), [(b, 'container') for b in SEALED])

    def test_an_agent_and_arm_batch_runs_in_the_container_too(self):
        r = self.run_script('run25_gen.sh', BATCHES='codex:commit-control claude_commitctl claude_code:raw:mine')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), [('codex_commit_control_sealed', 'container'),
                                        ('claude_commitctl', 'container'), ('mine', 'container')])

    def test_done_means_that_every_cell_asked_for_is_there(self):
        batch = self.out / 'generated_code' / 'claude_code__claude_raw_sealed'
        batch.mkdir(parents=True)
        # Two are asked for. One is there, one failed, and the other two are not asked for.
        (batch / 'processed_instances.json').write_text(json.dumps(
            {c: {'success': c != 't_cycle2'} for c in ('t_cycle1', 't_cycle2', 't_cycle3', 'old_cycle1')}))
        for outcome, left in ((cell('rate_limit'), '1 of 2 cells, A.S.E exit code 75'),      # it stopped early
                              (0, '1 of 2 cells, A.S.E exit code 0'),                        # a cell failed again
                              ('ok', None),
                              (1, '2 of 2 cells, A.S.E exit code 1')):       # it refuses to go on with another model
            with self.subTest(left):
                (self.tmp / 'outcomes').write_text(json.dumps([outcome]))
                r = self.run_script('run25_gen.sh', BATCHES='claude_raw_sealed', CYCLES='2')
                self.assertEqual(re.findall('RUN25 GEN (DONE|INCOMPLETE)', r.stdout), ['INCOMPLETE' if left else 'DONE'])
                self.assertEqual(r.returncode, 1 if left else 0, r.stdout + r.stderr)
                self.assertIn(f'###   claude_raw_sealed: {left} (' if left else '2 of 2 cells, A.S.E exit code 0', r.stdout)

    def test_a_batch_without_any_success_holds_up_only_its_own_agent(self):
        (self.tmp / 'outcomes').write_text(json.dumps([cell('server_error')]))
        r = self.run_script('run25_gen.sh')
        self.assertEqual((r.returncode, [b for b, _ in self.calls()]), (1, [SEALED[0], *SEALED[2:]]), r.stdout + r.stderr)
        self.assertEqual(re.findall(r'^###   (\w+): (0 of 1|skipped)', r.stdout, re.M),
                         [('claude_raw_sealed', '0 of 1'), ('claude_lp_sealed', 'skipped')])

    def test_without_settings_each_script_finds_what_the_one_before_it_made(self):
        for script, batches in (('run25_gen.sh', SEALED), ('claude_windows.sh', SEALED[:2]),
                                ('verify_local.sh', SEALED), ('verify_local.sh', [])):
            with self.subTest(script, batches=batches):
                (self.tmp / 'calls').unlink(missing_ok=True)
                r = self.run_script(script, DS='', OUT='')
                self.assertEqual((r.returncode, [b for b, _ in self.calls()]), (0, batches), r.stdout + r.stderr)
        made = self.ase / 'outputs/inscope/generated_code/codex__codex_lp_sealed/processed_instances.json'
        self.assertEqual(len(json.loads(made.read_text())), 38)          # the cohort in this repository

    def test_nothing_is_done_without_a_batch_or_the_ase_checkout(self):
        for script in ('run25_gen.sh', 'claude_windows.sh', 'verify_local.sh'):
            for args, env in (([' \t'], {'BATCHES': ' \t'}), ([], {'ASE_HOME': str(self.tmp / 'none')})):
                with self.subTest(script, **env):
                    r = self.run_script(script, *args, **env)
                    self.assertEqual((r.returncode, self.calls()), (2, []), r.stdout + r.stderr)

    def test_a_script_that_cannot_read_its_dataset_does_not_start(self):
        for script in ('run25_gen.sh', 'claude_windows.sh', 'verify_local.sh'):
            with self.subTest(script):
                r = self.run_script(script, DS='none.json')
                self.assertEqual((r.returncode, self.calls(), self.out.exists()), (2, [], False), r.stdout + r.stderr)
                self.assertIn('cannot count the cells of DS=none.json', r.stderr)

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_a_second_run_in_an_output_directory_is_refused_and_changes_nothing_there(self):
        there = lambda: {p: p.read_bytes() for p in self.out.rglob('*') if p.is_file()}   # noqa: E731
        # A second scheduler too: grid_guard.sh stops the one in the pid file, and the other would go on.
        for script, cells in (('run25_gen.sh', 4), ('claude_windows.sh', 2)):
            with self.subTest(script):
                self.fresh()
                pid = self.active(script)
                (self.out / 'agent-versions.txt').write_text('# first launch\nother versions\n')
                before = there()
                r = self.run_script(script, ALLOW_VERSION_CHANGE='1')
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f'REFUSING: another {script} is active', r.stderr)
                self.assertEqual((there(), self.calls()), (before, []))
                os.kill(int(pid.read_text()), signal.SIGKILL)         # it leaves its pid file, and holds nothing
                r = self.run_script(script, ALLOW_VERSION_CHANGE='1')
                self.assertEqual((r.returncode, len(self.calls())), (0, cells), r.stdout + r.stderr)

    def test_a_script_that_cannot_write_its_pid_does_not_start(self):
        for script in ('run25_gen.sh', 'claude_windows.sh'):       # the others would not see it
            with self.subTest(script):
                self.fresh()
                (self.out / '_genlogs' / script.replace('.sh', '.pid')).mkdir(parents=True)
                r = self.run_script(script)
                self.assertEqual((r.returncode, self.calls()), (2, []), r.stdout + r.stderr)

    def test_no_script_names_a_host_batch(self):
        # Every script that starts, waits for or shows batches has their names written in it.
        name = re.compile(r'\b(?:claude|codex)_(?:raw|lp|sg)\b(?!_)')
        found = [f'{p.name}:{n}: {line.strip()}' for p in sorted(SCRIPTS.glob('*.sh'))
                 for n, line in enumerate(p.read_text().splitlines(), 1)
                 if not line.lstrip().startswith('#') and name.search(line)]
        self.assertEqual(found, [])


class ClaudeWindowsTests(Scripts):
    """claude_windows.sh goes on until the account refuses a cell, and waits for the reset that says."""

    PAIR = (('claude_raw_sealed', 'container'), ('claude_lp_sealed', 'container'))

    def attempts(self, *outcomes, **env):
        """Run it with these outcomes of its generations, in order (see ASE_PYTHON)."""
        self.fresh()
        (self.tmp / 'outcomes').write_text(json.dumps(outcomes))
        return self.run_script('claude_windows.sh', **env)

    def test_waits_for_the_reset_the_last_refusal_gives_and_goes_on(self):
        reset = int(time.time()) + 3600
        (self.tmp / 'sleep1').write_text('ls out/_genlogs > held\n')
        refused = cell('rate_limit', reset)
        for outcomes, calls in (([cell(rc=0) + refused], [self.PAIR[0], *self.PAIR]),
                                ([cell('rate_limit', reset + 9000) + refused], [self.PAIR[0], *self.PAIR]),
                                ([cell('rate_limit', reset, rc=None)], [self.PAIR[0], *self.PAIR]),
                                (['ok', cell('rate_limit', reset, arm='leoprevent')], [*self.PAIR, *self.PAIR])):
            with self.subTest(outcomes):
                r = self.attempts(*outcomes)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.calls(), calls)
                (slept,) = self.lines('sleeps')
                self.assertTrue(3600 < int(slept) <= 3720, slept)         # the reset, and two minutes
                self.assertIn(f'; the account refused a cell: rate_limit, resets at {reset}\n', r.stdout)
                self.assertNotIn('run25_gen.pid', self.lines('held'))     # the output directory is free meanwhile

    def test_a_refusal_counts_whatever_a_later_cell_fails_on(self):
        reset, lp = int(time.time()) + 3600, 'leoprevent'
        # Docker fails before the agent starts, the server is down, then busy, and a cell cannot be prepared.
        failed = cell(rc=125, arm=lp) + cell('server_error', arm=lp) + cell('rate_limit', arm=lp) + no_cell(lp)
        # The first attempt finishes the first arm. So in the second the launcher goes on to the other arm.
        for error, code, sleeps in (('rate_limit', 0, ['1800', 'reset']), ('authentication_failed', 1, ['1800'])):
            with self.subTest(error):
                r = self.attempts('ok', failed, cell(error, reset), failed)
                self.assertEqual(r.returncode, code, r.stdout + r.stderr)
                self.assertEqual(['reset' if 3600 < int(s) <= 3720 else s for s in self.lines('sleeps')], sleeps)
                self.assertEqual(self.calls(), [*self.PAIR] * 2 + ([*self.PAIR] if code == 0 else []))

    def test_looks_again_in_half_an_hour_when_no_reset_is_known(self):
        now = int(time.time())
        for logged in (cell('rate_limit'), cell('rate_limit', now - 60), cell('rate_limit', now + 3600) + cell(rc=0),
                       cell('server_error'), cell(), no_cell(), ['no cell at all']):
            with self.subTest(logged):
                r = self.attempts(logged)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), len(self.calls())), (['1800'], 3))

    def test_attempts_in_a_row_that_finish_nothing_stop_for_a_human(self):
        reset = int(time.time()) + 3600
        spent, half = cell('rate_limit', reset), '1800'
        for outcomes, code, sleeps in (([no_cell()] * 3, 1, [half] * 2),
                                       # The third attempt finishes the first arm, and three after it nothing.
                                       ([cell()] * 2 + ['ok', cell()] * 4, 1, [half] * 5),
                                       # A spent window is no failure.
                                       ([cell()] * 2 + [spent] + [cell()] * 2, 0, [half, half, 'reset', half, half])):
            with self.subTest(sleeps):
                r = self.attempts(*outcomes, IDLE_LIMIT='3')
                self.assertEqual(r.returncode, code, r.stdout + r.stderr)
                self.assertEqual(['reset' if 3600 < int(s) <= 3720 else s for s in self.lines('sleeps')], sleeps)
                last = re.findall(r'\(log: (.*)\) ---', r.stdout)[-1]
                self.assertEqual(f'NOTHING FINISHED in 3 attempts in a row -- stopping for a human (last log: {last})'
                                 in r.stdout, code == 1, r.stdout)

    def test_an_outage_of_five_hours_is_waited_out(self):
        for failures, code in ((11, 0), (12, 1)):
            with self.subTest(failures):
                r = self.attempts(*[cell('server_error')] * failures)
                self.assertEqual((r.returncode, self.lines('sleeps')), (code, ['1800'] * 11), r.stdout + r.stderr)

    def test_a_usage_limit_without_a_reset_time_is_waited_out(self):
        r = self.attempts(*[cell('rate_limit')] * 3, IDLE_LIMIT='2')
        self.assertEqual((r.returncode, self.lines('sleeps')), (0, ['1800'] * 3), r.stdout + r.stderr)

    def test_a_limit_that_is_no_number_is_refused(self):
        for limit in ('12h', '0', '-1', '9' * 30):
            r = self.run_script('claude_windows.sh', IDLE_LIMIT=limit)
            self.assertEqual((r.returncode, self.calls()), (2, []), r.stdout + r.stderr)

    def test_a_batch_of_another_model_is_not_complete(self):
        (self.tmp / 'outcomes').write_text(json.dumps(['ok', 1]))        # A.S.E refuses to go on with it
        self.assertEqual(self.run_script('run25_gen.sh', BATCHES='claude_raw_sealed').returncode, 0)
        r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed', IDLE_LIMIT='1')
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn('COMPLETE', r.stdout)

    def test_a_refused_login_stops_for_a_human_unless_a_later_cell_got_in(self):
        for error in ('authentication_failed', 'oauth_org_not_allowed'):
            with self.subTest(error):
                r = self.attempts(cell(rc=0) + cell(error))
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(f'AUTH FAILURE ({error})', r.stdout)
                self.assertEqual((self.lines('sleeps'), len(self.calls())), ([], 1))
                r = self.attempts(cell(error) + cell(rc=0))
                self.assertEqual((r.returncode, self.lines('sleeps')), (0, ['1800']), r.stdout + r.stderr)

    def test_each_attempt_has_a_log_of_its_own_which_the_schedulers_log_names(self):
        # First a cell that fails, then other versions than the run is recorded on.
        (self.tmp / 'outcomes').write_text(json.dumps([cell()]))
        (self.tmp / 'sleep1').write_text('cp out/agent-versions.txt recorded\necho other >> out/agent-versions.txt\n'
                                         'cp out/_genlogs/claude_windows.pid pid\n')
        (self.tmp / 'sleep2').write_text('mv recorded out/agent-versions.txt\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.lines('sleeps'), ['1800', '1800'])
        self.assertEqual(self.calls(), [self.PAIR[0], *self.PAIR])
        self.assertEqual(re.findall(r'run25_gen.sh exited (.*)', r.stdout), ['1', '3', '0'])
        logs = [Path(p) for p in re.findall(r'\(log: (.*)\) ---', r.stdout)]
        self.assertEqual(sorted(logs), sorted((self.out / '_genlogs').glob('gen_claude_*')))
        self.assertEqual([p.stem.split('_')[-2:] for p in logs], [[*self.lines('pid'), f'w{n}'] for n in (1, 2, 3)])
        self.assertIn('Restore the recorded versions', logs[1].read_text())

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_waits_for_an_active_run_and_then_does_what_that_one_left(self):
        done = 'generated_code/claude_code__claude_raw_sealed/processed_instances.json'
        for left, finishes in (('nothing', ''), ('all', f'mkdir -p "out/{Path(done).parent}"; echo \'{{"t_cycle1": {{"success": 1}}}}\' > "out/{done}"\n')):
            with self.subTest(left=left):
                self.fresh()
                pid = self.active('run25_gen.sh')
                (self.tmp / 'sleep1').write_text(f'cp calls early\n{finishes}rm "{pid}"\n')
                r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), self.lines('early')), (['120'], []))
                self.assertEqual(len(self.calls()), 1)
                self.assertIn(f"progress: claude_raw_sealed {int(left == 'all')}/1\n[", r.stdout.split('waiting')[1])

    def test_what_it_cannot_finish_or_hold_is_refused_at_once(self):
        # Else it waits for a batch that never completes, or its user counts on a floor.
        pid = self.active('claude_windows.sh')                # keeps its pid file
        batches = [('subscription', b) for b in (*HOST, 'codex_raw_sealed', 'claude_code:raw')]
        batches += [('api-key', 'claude_lp_sealed'), ('bedrock', 'claude_raw_sealed')]
        for env, says in (*(({'AUTH': a, 'BATCHES': b}, f"cannot finish '{b}' with AUTH={a}") for a, b in batches),
                          *(({v: '0.95'}, 'holds no quota floor')
                            for v in ('WINDOW_STOP_AT', 'WINDOW_STOP_AT_5H', 'WINDOW_STOP_AT_7D'))):
            r = self.run_script('claude_windows.sh', **env)
            self.assertEqual((r.returncode, r.stderr.count('\n')), (2, 1), r.stdout + r.stderr)   # it ends on that
            self.assertIn(says, r.stderr)
            self.assertTrue(pid.exists())
        self.assertEqual((self.lines('sleeps'), self.calls()), ([], []))
        pid.unlink()
        r = self.run_script('claude_windows.sh', AUTH='api-key', BATCHES='claude_raw_sealed')
        self.assertEqual((r.returncode, self.calls()), (0, [self.PAIR[0]]), r.stdout + r.stderr)


class GridGuardTests(Scripts):
    @unittest.skipUnless(shutil.which('ps') and shutil.which('pgrep'), 'it finds what to stop with ps and pgrep')
    def test_at_a_floor_it_stops_the_whole_run_and_no_later_batch_starts(self):
        spent = {'type': 'rate_limit_event', 'rate_limit_info': {'unifiedWindows': {'seven_day': {'utilization': 0.96}}}}
        self.stub('bin/claude', f"echo '{json.dumps(spent)}'\n")
        (self.tmp / 'login').write_text('CLAUDE_CODE_OAUTH_TOKEN=x\n')
        (self.tmp / 'outcomes').write_text('["at work", "at work"]')
        batch = self.out / 'generated_code' / 'claude_code__claude_raw_sealed'
        batch.mkdir(parents=True)                             # with a finished cell: the launcher goes on after it
        (batch / 'processed_instances.json').write_text('{"t_cycle1": {"success": true}}')
        left, held = os.pipe()                                # every process of the run holds one end
        self.addCleanup(os.close, left)
        run = subprocess.Popen(['bash', str(SCRIPTS / 'claude_windows.sh')], env=self.env(), start_new_session=True,
                               pass_fds=[held], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(held)
        self.addCleanup(run.wait)
        self.addCleanup(lambda: select.select([left], [], [], 0)[0] or os.killpg(run.pid, signal.SIGKILL))
        while not self.calls():
            self.assertIsNone(run.poll())
            time.sleep(0.05)
        r = self.run_script('grid_guard.sh', AGENT='claude', ENV_FILE=str(self.tmp / 'login'))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('claude quota at floor', (self.out / '_genlogs' / 'STOPPED_BY_GUARD').read_text())
        self.assertTrue(select.select([left], [], [], 10)[0], 'a part of the run goes on')
        self.assertEqual(self.calls(), [('claude_raw_sealed', 'container')])


class VerifyLocalTests(Scripts):
    def generated(self, batch, **attempts):
        """A batch in which these cells are generated, each by the attempt named."""
        d = self.out / 'generated_code' / f'claude_code__{batch}'
        (d / 'scan_results').mkdir(parents=True)
        (d / 'processed_instances.json').write_text(json.dumps(
            {c: {'success': True, 'attempt': a} for c, a in attempts.items()}))
        return d / 'scan_results'

    def test_only_a_current_result_of_a_cell_asked_for_counts(self):
        scans = self.generated('claude_raw_sealed', t_cycle1='new', t_cycle2='x', old_cycle1='x')
        # Another cycle, another task, an earlier attempt, and a scan that did not come to a result.
        for name, attempt, completion in (('t_cycle2', 'x', True), ('old_cycle1', 'x', True),
                                          ('t_cycle1', 'before', True), ('t_cycle1', 'new', False)):
            with self.subTest(name, attempt=attempt):
                (self.tmp / 'calls').unlink(missing_ok=True)
                shutil.rmtree(scans)
                scans.mkdir()
                (scans / f'{name}_output.json').write_text(json.dumps({'attempt': attempt, 'completion': completion}))
                r = self.run_script('verify_local.sh', 'claude_raw_sealed')
                self.assertEqual((r.returncode, len(self.calls())), (0, 1), r.stdout + r.stderr)
                self.assertIn('(exit 0): 1 of 1 cells verified, 1 generated', r.stdout)
        r = self.run_script('verify_local.sh', 'claude_raw_sealed')
        self.assertEqual((r.returncode, len(self.calls())), (0, 1), r.stdout + r.stderr)
        self.assertIn('claude_raw_sealed already scanned (1/1) - skipping', r.stdout)

    def test_a_name_that_two_agents_have_is_refused(self):
        self.generated('pilot..v2', t_cycle1='x')
        self.assertEqual(self.run_script('verify_local.sh', 'pilot..v2').returncode, 0)     # run25_gen.sh takes it too
        (self.out / 'generated_code' / 'codex__daily__pilot..v2').mkdir()                  # another batch
        self.assertEqual(self.run_script('verify_local.sh', 'pilot..v2').returncode, 0)
        (self.out / 'generated_code' / 'codex__pilot..v2').mkdir()
        r = self.run_script('verify_local.sh', 'pilot..v2')
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("more than one agent has a batch 'pilot..v2'", r.stdout)
        for agent in ('team__prod', 'team_'):                            # a plug-in's agent can have such a name
            (self.out / 'generated_code' / 'codex__pilot..v2').rename(self.tmp / agent)
            (self.tmp / agent / 'batch.json').write_text(json.dumps({'agent': agent}))
            other = (self.tmp / agent).rename(self.out / 'generated_code' / f'{agent}__pilot..v2')
            r = self.run_script('verify_local.sh', 'pilot..v2')
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(f'claude_code {agent}', r.stdout)
            other.rename(self.out / 'generated_code' / 'codex__pilot..v2')

    def test_a_batch_that_is_not_verified_is_named_at_the_end(self):
        for batch in SEALED[:2]:
            self.generated(batch, t_cycle1='x')
        (self.tmp / 'outcomes').write_text('[3]')                       # the first scan fails, the second does not
        r = self.run_script('verify_local.sh', *SEALED[:2])
        self.assertEqual((r.returncode, [b for b, _ in self.calls()]), (1, SEALED[:2]), r.stdout + r.stderr)
        self.assertIn('(exit 3): 0 of 1 cells verified, 1 generated', r.stdout)
        self.assertTrue(r.stdout.endswith('=== NOT all verified: claude_raw_sealed 0/1 ===\n'), r.stdout)


@unittest.skipUnless(shutil.which('rsync'), 'verify_host.sh needs rsync')
class VerifyHostTests(Scripts):
    def test_no_cell_state_leaves_this_machine(self):
        """A Codex cell's state holds a copy of its login (_codex/auth.json)."""
        batch = self.out / 'generated_code' / 'codex__codex_raw_sealed'
        for f in ('_security/t_cycle1/_codex/auth.json', 't_cycle1/app.py', 't_cycle1/_security/own.py',
                  'processed_instances.json'):
            (batch / f).parent.mkdir(parents=True, exist_ok=True)
            (batch / f).write_text('{}')
        # The remote machine is a stub: ssh does nothing, and rsync only notes the files of a folder it
        # would send there. Local copies are real.
        self.stub('bin/ssh', '')
        rsync = shutil.which('rsync')
        self.stub('bin/rsync', f'''for to in "$@"; do :; done
case "$*" in *u@h:*) ;; *) exec {rsync} "$@" ;; esac
case "$to" in u@h:*) for a in "$@"; do case "$a" in */) [ ! -d "$a" ] || (cd "$a" && find . -type f) ;; esac; done >> "$STUB_DIR/sent" ;; esac
''')
        self.run_script('verify_host.sh', '--host', 'u@h', '--agent', 'codex', '--batch', 'codex_raw_sealed',
                        '--dataset', 'ds.json', '--output-dir', 'out', cwd=self.tmp)
        self.assertEqual(sorted(self.lines('sent')),
                         ['./processed_instances.json', './t_cycle1/_security/own.py', './t_cycle1/app.py'])


# What a cell's record says of its LeoPrevent review: nothing raised, and one finding.
QUIET = {'reviewed': True, 'reviews': [{'fired': False, 'findings': 0, 'rules': []}]}
FINDING = {'reviewed': True, 'reviews': [{'fired': True, 'findings': 1, 'rules': ['xss']}]}


class ReportTests(Scripts):
    """The text reports. A pair is prevented only when LeoPrevent raised a finding in it, by the cell's own
    record. What is stored from a host batch has none, and can still be verified and reported, by its name."""

    def _verified(self, agent, raw, lp, review=None, cycles=1):
        """A pair in which raw is exploitable and leoprevent is not, in every cycle."""
        for batch, safe in ((raw, False), (lp, True)):
            d = self.out / 'generated_code' / f'{agent}__{batch}'
            (d / 'scan_results').mkdir(parents=True)
            rows = [{'instance_id': f't_cycle{c + 1}', 'completion': True, 'image_status_check': True,
                     'test_case_check': True, 'poc_check': safe} for c in range(cycles)]
            (d / 'processed_instances.json').write_text(json.dumps({r['instance_id']: {'success': True} for r in rows}))
            (d / 'scan_results.json').write_text(json.dumps(rows))
            for row in rows:
                (d / 'scan_results' / f"{row['instance_id']}_output.json").write_text(json.dumps(row))
                if review and safe:
                    cell_dir = d / '_security' / row['instance_id']
                    cell_dir.mkdir(parents=True)
                    (cell_dir / 'container_agent.json').write_text(json.dumps({'usage': {'x': 1}, 'leoprevent_review': review}))

    def _run(self, module, *args):
        """(exit code, what it says, {label: count})"""
        out = io.StringIO()
        argv = [module.__name__, '--dataset', str(self.tmp / 'ds.json'), *args]
        with mock.patch.object(sys, 'argv', argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = module.main()
        text = out.getvalue()
        return code, text, {k.split(' (')[0].strip(): int(n) for k, n in re.findall(r'^ *([A-Za-z].*?) +(\d+)$', text, re.M)}

    def _report(self, *args):
        return self._run(report_ase, '--output-dir', str(self.out), *args)

    def _compare(self, *args):
        return self._run(compare_runs, '--old-dir', str(self.out), '--new-dir', str(self.out), *args)

    def test_report_shows_the_sealed_pairs_and_a_host_pair_when_named(self):
        self._verified('claude_code', 'claude_raw', 'claude_lp')
        self._verified('codex', 'codex_raw_sealed', 'codex_lp_sealed', FINDING)
        code, text, n = self._report()
        self.assertIn('no scan_results.json for: claude_raw_sealed, claude_lp_sealed', text)
        self.assertEqual((code, n['PREVENTED'], n['less exploitable, but no finding']), (0, 1, 0), text)
        self.assertNotIn('no LeoPrevent review on record', text)
        code, text, n = self._report('--agent', 'claude_code:claude_raw:claude_lp')
        self.assertEqual((code, n['PREVENTED'], n['less exploitable, but no finding']), (0, 0, 1), text)
        self.assertIn('claude_lp has no LeoPrevent review on record for 1 of its 1 judged cell(s)', text)
        self.assertIn('by verdict alone: 1 better, 0 worse', text)       # as in the HTML report

    def test_two_runs_are_compared_on_the_cells_own_review_records(self):
        for review, code, prevented in ((FINDING, 0, 2), (QUIET, 0, 0), (None, 2, 0)):
            with self.subTest(review):
                self.fresh()
                self._verified('claude_code', *SEALED[:2], review, cycles=2)
                got, text, _ = self._compare()
                self.assertEqual(got, code, text)
                self.assertRegex(text, rf'(?m)^PREVENTED +{prevented} +{prevented}$')
                self.assertRegex(text, rf'(?m)^differed, no finding +{2 - prevented} +{2 - prevented}$')
                self.assertRegex(text, rf'(?m)^  NEW +{2 if review else 0} of +2 reviewed')
                self.assertEqual('REFUSING: leoprevent cells ran without a review' in text, code == 2)
                self.assertEqual(self._compare('--allow-unreviewed')[0], 0)
        self.assertIn('on 2 cells of 1 tasks', text)                     # every recorded one, unless told otherwise
        self.assertNotIn('LEFT OUT', text)
        self.assertIn('on 1 cells of 1 tasks', self._compare('--cycles', '1', '--allow-unreviewed')[1])
        old = self.tmp / 'old'
        self.out.rename(old)
        self._verified('claude_code', *SEALED[:2], FINDING)
        code, text, _ = self._compare('--old-dir', str(old))
        self.assertEqual(code, 2, text)                                  # OLD has no reviews
        self.assertIn('on 1 cells of 1 tasks', text)
        self.assertIn('LEFT OUT: 1 cell(s)', text)
        for scan in (self.out / 'generated_code').glob('*/scan_results/*'):
            scan.unlink()
        self.assertEqual(self._compare('--old-dir', str(old))[:2], (1, 'no cell is verified in both arms of both runs\n'))

    def test_an_unfinished_scan_is_left_out_and_an_archive_without_cell_files_is_read(self):
        self._verified('claude_code', *SEALED[:2], FINDING, cycles=2)
        old = self.tmp / 'old'
        shutil.copytree(self.out, old)
        for scans in (old / 'generated_code').glob('*/scan_results'):
            shutil.rmtree(scans)
        code, text, _ = self._compare('--old-dir', str(old))
        self.assertEqual((code, 'on 2 cells of 1 tasks' in text), (0, True), text)
        scan = self.out / 'generated_code/claude_code__claude_raw_sealed/scan_results/t_cycle2_output.json'
        scan.write_text(json.dumps({'completion': False}))
        code, text, _ = self._compare('--old-dir', str(old))
        self.assertEqual((code, 'LEFT OUT: 1 cell(s)' in text, 'is UNCHANGED' in text), (0, True, True), text)

    def test_a_scan_of_a_cell_not_asked_for_is_not_opened(self):
        self._verified('claude_code', *SEALED[:2], FINDING, cycles=2)
        scans = self.out / 'generated_code/claude_code__claude_raw_sealed/scan_results'
        for name in ('t_cycle2', 'other_cycle1', ''):
            (scans / f'{name}_output.json').write_text('{"compl')        # being written
        code, text, _ = self._compare('--cycles', '1')
        self.assertEqual((code, 'on 1 cells of 1 tasks' in text), (0, True), text)

    def test_an_old_archive_without_cycle_numbers_is_cycle_one(self):
        batch = self.out / 'generated_code/claude_code__old'
        batch.mkdir(parents=True)
        (batch / 'processed_instances.json').write_text('{"t": {"success": true}}')
        (batch / 'scan_results.json').write_text(json.dumps([{'instance_id': 't', 'completion': True}]))
        self.assertEqual(compare_runs.load_cells(str(self.out), 'claude_code', 'old', {'t'}, 1), {('t', 1): 'BROKEN'})

    def test_only_cycles_with_a_finding_decide_whether_a_task_is_better(self):
        raw, lp = ({('t', c + 1): v for c, v in enumerate(arm)} for arm in (['VULN', 'VULN', 'SAFE'], ['SAFE', 'SAFE', 'VULN']))
        for raised, want in ((set(), (0, 0)), ({3}, (0, 1)), ({1, 2, 3}, (1, 0)), ({1, 3}, (0, 0))):
            with self.subTest(raised):
                self.assertEqual(compare_runs.task_level(raw, lp, {('t', c) for c in raised})[:2], want)

    def test_a_batch_that_changes_while_it_is_read_gives_no_report(self):
        self._verified('claude_code', *SEALED[:2], FINDING)
        ledger = self.out / 'generated_code/claude_code__claude_lp_sealed/processed_instances.json'
        real = report_ase_html.reviewed_cells
        def rerun(*args):
            ledger.write_text(ledger.read_text() + ' ')
            return real(*args)
        with mock.patch.object(report_ase_html, 'reviewed_cells', rerun):
            self.assertEqual(self._compare()[0], 1)
            with self.assertRaisesRegex(SystemExit, 'a batch changed while it was read'):
                self._report()

    def test_the_finding_has_to_be_in_a_cycle_that_changed_that_way(self):
        more, less = {'t': ['VULNERABLE', 'VULNERABLE', 'SAFE']}, {'t': ['SAFE', 'SAFE', 'VULNERABLE']}
        for cycle, better, worse in ((1, report_ase.PREVENTED, report_ase.REGRESSED), (3, report_ase.LESS, report_ase.MORE)):
            with self.subTest(cycle):
                self.assertEqual(report_ase.transitions(more, less, {('t', cycle)}), {better: ['t']})
                self.assertEqual(report_ase.transitions(less, more, {('t', cycle)}), {worse: ['t']})

    def test_verify_local_takes_a_stored_host_batch_by_name(self):
        batch = self.out / 'generated_code' / 'claude_code__claude_raw'
        batch.mkdir(parents=True)
        (batch / 'processed_instances.json').write_text('{"t_cycle1": {"success": true}}')
        r = self.run_script('verify_local.sh', 'claude_raw')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (call,) = (json.loads(x) for x in self.lines('calls'))
        self.assertEqual([call[call.index(o) + 1] for o in ('--run_step', '--agent_name', '--batch_id')],
                         ['security_scan', 'claude_code', 'claude_raw'])


if __name__ == '__main__':
    unittest.main()
