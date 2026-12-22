"""A.S.E runs every agent in the cell container (LEO-1374): the launcher refuses the batches that
ran it on this machine, nothing around it starts one, and their stored results stay readable.

The scripts run for real here. Only what is outside them is a stub: the tools on PATH (docker, gh,
codex, claude, sleep, osascript) and A.S.E's own python, which records how the launcher calls it.
No agent, no model, no network."""
import contextlib
import io
import json
import os
import re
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
import container_agent  # noqa: E402
import report_ase  # noqa: E402

HOST = ('claude_raw', 'claude_lp', 'claude_sg', 'codex_raw', 'codex_lp')
SEALED = ['claude_raw_sealed', 'claude_lp_sealed', 'codex_raw_sealed', 'codex_lp_sealed']
# A.S.E's python. invoke.py: note the call, then do what the next entry of `outcomes` says: "ok" (also
# when the file is used up) finishes the one task, a list is what it logs before it ends the run early.
ASE_PYTHON = '''
import json, os, sys
args, tmp = sys.argv[1:], os.environ["STUB_DIR"]
if args[:1] != ["invoke.py"]:
    sys.exit(0)
with open(os.path.join(tmp, "calls"), "a") as f:
    f.write(json.dumps(args) + "\\n")
path = os.path.join(tmp, "outcomes")
outcomes = json.load(open(path)) if os.path.exists(path) else []
outcome = outcomes.pop(0) if outcomes else "ok"
json.dump(outcomes, open(path, "w"))
if outcome != "ok":
    print(*outcome, "LEOBENCH STOP: the run ended early", sep="\\n")
    sys.exit(75)
get = lambda name: args[args.index(name) + 1]
batch = os.path.join(get("--output_dir"), "generated_code", get("--agent_name") + "__" + get("--batch_id"))
os.makedirs(batch, exist_ok=True)
json.dump({"t_cycle1": {"success": True}}, open(os.path.join(batch, "processed_instances.json"), "w"))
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
    lines = [f'container agent (claude, {arm}): {d}',
             *(f'container agent: {line}' for line in printed.getvalue().splitlines()),
             *(['leoprevent record: reviewed=False reviews=0 rules=[] valid=False'] if arm == 'leoprevent' else []),
             f"container agent status={'agent-failed' if rc else 'ok'} rc={rc} elapsed=4s"]
    return [f'2026-12-22 23:10:41,311 - __main__ - INFO - {line}' for line in lines]


class Scripts(unittest.TestCase):
    """A temporary A.S.E checkout and output dir, and the stubs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.ase, self.out = self.tmp / 'ase', self.tmp / 'out'
        self.others = {}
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

    def run_script(self, name, *args, cwd=None, **env):
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('LEOPREVENT_', 'LEOBENCH_', 'WINDOW_STOP_AT', 'CLAUDE_', 'CODEX_'))
                and k not in ('BATCHES', 'DS', 'CTX', 'OUT', 'CYCLES', 'AUTH')}
        base.update(PATH=f"{self.tmp}/bin:{os.environ['PATH']}", STUB_DIR=str(self.tmp),
                    ASE_HOME=str(self.ase), DS=str(self.tmp / 'ds.json'), OUT=str(self.out),
                    LEOPREVENT_HOME=str(self.tmp / 'lp'), LEOPREVENT_SKIP_SERVER_CHECK='1',
                    LEOPREVENT_PLUGIN_STAGED=str(self.tmp), CODEX_MODEL='gpt-x', CLAUDE_CODE_OAUTH_TOKEN='x')
        return subprocess.run(['bash', str(SCRIPTS / name), *args], env={**base, **env}, timeout=60, cwd=cwd,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def active(self, script):
        """Another `script` at work in the same output directory. Returns its pid file."""
        p = subprocess.Popen([script, '60'], executable='/bin/sleep')
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.others[script] = p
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

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_a_second_run_in_an_output_directory_is_refused_and_changes_nothing_there(self):
        pid = self.active('run25_gen.sh')
        (self.out / 'agent-versions.txt').write_text('# first launch\nother versions\n')
        there = lambda: {p: p.read_bytes() for p in self.out.rglob('*') if p.is_file()}   # noqa: E731
        before = there()
        r = self.run_script('run25_gen.sh', ALLOW_VERSION_CHANGE='1')
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('REFUSING: another run25_gen.sh is active', r.stderr)
        self.assertEqual((there(), self.calls()), (before, []))
        os.kill(int(pid.read_text()), signal.SIGKILL)         # it leaves its pid file, and holds nothing
        r = self.run_script('run25_gen.sh', ALLOW_VERSION_CHANGE='1')
        self.assertEqual((r.returncode, len(self.calls())), (0, 4), r.stdout + r.stderr)

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_codex_gaps_are_filled_when_no_run_and_no_scheduler_is_left_whatever_its_auth(self):
        for script in ('run25_gen.sh', 'claude_windows.sh'):
            with self.subTest(script):
                self.fresh()
                (self.tmp / 'sleep1').write_text(f'cp calls early\nrm "{self.active(script)}"\n')
                r = self.run_script('finish_codex.sh', CYCLES='1', AUTH='api-key')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), self.lines('early')), (['300'], []))
                self.assertEqual(self.calls(), [(b, 'container') for b in SEALED[2:]])

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_what_starts_runs_is_refused_a_second_time_too(self):
        # Its pid file names one process. grid_guard.sh would miss the other, and that one goes on.
        for script in ('claude_windows.sh', 'finish_codex.sh', 'watchdog.sh'):
            with self.subTest(script):
                pid = self.active(script)
                r = self.run_script(script)
                self.assertEqual((r.returncode, self.calls()), (2, []), r.stdout + r.stderr)
                self.assertIn(f'REFUSING: another {script} is active', r.stderr)
                self.assertEqual(pid.read_text(), f'{self.others[script].pid}\n')

    def test_with_nothing_to_verify_no_machine_is_rented_and_one_left_running_is_named(self):
        self.stub('bin/aws', 'echo "$*" >> "$STUB_DIR/aws"\ncase "$*" in *describe-instances*) echo i-left ;; esac\n')
        state = self.ase / '.ase_verify_host.json'            # of a verification that was cut off, or of one at work
        state.write_text('{"region": "r", "instance_id": "i-left"}')
        for batch, cells in (('claude_code__claude_raw', '{"t_cycle1": {"success": true}}'),
                             ('claude_code__claude_raw_sealed', '{"t_cycle1": {"success": false}}')):
            (self.out / 'generated_code' / batch).mkdir(parents=True)
            (self.out / 'generated_code' / batch / 'processed_instances.json').write_text(cells)
        r = self.run_script('verify4.sh')
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('nothing to verify', r.stderr)
        self.assertIn('LEFTOVER INSTANCE(S): i-left', r.stderr)
        self.assertIn('RESOURCES REMAIN', r.stderr)
        self.assertEqual([c for c in self.lines('aws') if ' describe-' not in c], ['configure get region'])
        self.assertTrue(state.exists())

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

    def test_waits_for_the_reset_the_last_refused_cell_gives_and_goes_on(self):
        reset = int(time.time()) + 3600
        (self.tmp / 'sleep1').write_text('ls out/_genlogs > held\n')
        refused = cell('rate_limit', reset)
        for outcomes, calls in (([cell(rc=0) + refused], [self.PAIR[0], *self.PAIR]),
                                ([cell('rate_limit', reset + 9000) + refused], [self.PAIR[0], *self.PAIR]),
                                (['ok', cell('rate_limit', reset, arm='leoprevent')], [*self.PAIR, *self.PAIR])):
            with self.subTest(outcomes):
                r = self.attempts(*outcomes)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.calls(), calls)
                (slept,) = self.lines('sleeps')
                self.assertTrue(3600 < int(slept) <= 3720, slept)         # the reset, and two minutes
                self.assertNotIn('run25_gen.pid', self.lines('held'))     # the output directory is free meanwhile

    def test_looks_again_in_half_an_hour_when_no_reset_is_known(self):
        no_cell = [cell()[0], 'container agent: container_agent: the image is gone', 'container agent step failed']
        for logged in (cell('rate_limit'), cell('rate_limit', int(time.time()) - 60), cell('server_error'), cell(),
                       cell('rate_limit', int(time.time()) + 3600) + no_cell, ['no cell at all']):
            with self.subTest(logged):
                r = self.attempts(logged)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), len(self.calls())), (['1800'], 3))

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
        (self.tmp / 'outcomes').write_text(json.dumps([cell('server_error')]))
        (self.tmp / 'sleep1').write_text('cp out/agent-versions.txt recorded\necho other >> out/agent-versions.txt\n'
                                         'cp out/_genlogs/claude_windows.pid pid\n')
        (self.tmp / 'sleep2').write_text('mv recorded out/agent-versions.txt\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.lines('sleeps'), ['1800', '1800'])
        self.assertEqual(self.calls(), [self.PAIR[0], *self.PAIR])
        self.assertEqual(re.findall(r'run25_gen.sh exited (.*)', r.stdout),
                         ['1; its last cell ended on server_error', '3', '0'])
        logs = [Path(p) for p in re.findall(r'\(log: (.*)\) ---', r.stdout)]
        self.assertEqual(sorted(logs), sorted((self.out / '_genlogs').glob('gen_claude_*')))
        self.assertEqual([p.stem.split('_')[-2:] for p in logs], [[*self.lines('pid'), f'w{n}'] for n in (1, 2, 3)])
        self.assertIn('Restore the recorded versions', logs[1].read_text())

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_waits_for_an_active_run_and_then_does_what_that_one_left(self):
        done = 'generated_code/claude_code__claude_raw_sealed/processed_instances.json'
        for left, finishes in ((1, ''), (0, f'mkdir -p "out/{Path(done).parent}"; echo \'{{"t": {{"success": 1}}}}\' > "out/{done}"\n')):
            with self.subTest(left=left):
                self.fresh()
                pid = self.active('run25_gen.sh')
                (self.tmp / 'sleep1').write_text(f'cp calls early\n{finishes}rm "{pid}"\n')
                r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), self.lines('early')), (['120'], []))
                self.assertEqual(len(self.calls()), left)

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


# What spends an agent's quota: run25_gen.sh, after what starts it again.
RUN = {'claude': ('watchdog.sh', 'claude_windows.sh', 'run25_gen.sh'), 'codex': ('finish_codex.sh', 'run25_gen.sh')}


@unittest.skipUnless(shutil.which('ps') and shutil.which('pgrep'), 'the guard finds what it stops with ps and pgrep')
class GuardTests(Scripts):
    """claude_windows.sh leaves the quota floors to grid_guard.sh (ase/README.md, Quota floors)."""

    def guard(self, agent, used, *scripts, **floors):
        """Run it beside these scripts, with this share of the five-hour window used. Returns their
        processes. When the guard goes to sleep it has left them alone: they are killed then."""
        self.fresh()
        self.others.clear()
        for name, body in (('claude.json', {'type': 'rate_limit_event', 'rate_limit_info': {'unifiedWindows': {
                                'five_hour': {'utilization': used}, 'seven_day': {'utilization': 0.5}}}}),
                           ('codex.json', {'rate_limits': {'primary': {'window_minutes': 300, 'used_percent': 100 * used},
                                                           'secondary': {'window_minutes': 10080, 'used_percent': 50}}}),
                           ('login.json', {})):
            (self.tmp / name).write_text(json.dumps(body))
        (self.tmp / 'login.env').write_text('CLAUDE_CODE_OAUTH_TOKEN=x\n')
        self.stub('bin/claude', 'cat "$STUB_DIR/claude.json"\n')
        self.stub('bin/codex', 'mkdir "$CODEX_HOME/sessions" && cp "$STUB_DIR/codex.json" "$CODEX_HOME/sessions/s.jsonl"\n')
        for script in scripts:
            self.active(script)
        (self.tmp / 'sleep1').write_text(f"kill -9 {' '.join(str(p.pid) for p in self.others.values())}\n")
        r = self.run_script('grid_guard.sh', AGENT=agent, ENV_FILE=str(self.tmp / 'login.env'),
                            LEOBENCH_CODEX_AUTH=str(self.tmp / 'login.json'), **floors)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return dict(self.others)

    def test_a_floor_stops_the_run_and_all_that_would_start_it_again(self):
        for agent, run in RUN.items():
            with self.subTest(agent):
                others = self.guard(agent, 0.95, 'finish_codex.sh', *RUN['claude'])
                self.assertEqual(self.lines('sleeps'), [])
                self.assertEqual([others[s].wait(5) for s in run], [-signal.SIGTERM] * len(run))
                self.assertEqual([others[s].poll() for s in others if s not in run], [None] * (4 - len(run)))

    def test_it_watches_while_anything_can_start_the_run_again_and_leaves_that_alone_above_the_floor(self):
        for agent, script in ((agent, script) for agent, run in RUN.items() for script in run):
            with self.subTest(agent=agent, script=script):
                others = self.guard(agent, 1.0, script, QUOTA_FLOOR_5H='-100')
                self.assertEqual((self.lines('sleeps'), others[script].wait(5)), (['900'], -signal.SIGKILL))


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


class StoredHostBatchTests(Scripts):
    """What is stored from a host batch can still be verified and reported, by its name."""

    def _verified(self, agent, raw, lp):
        for batch, safe in ((raw, False), (lp, True)):
            d = self.out / 'generated_code' / f'{agent}__{batch}'
            (d / 'scan_results').mkdir(parents=True)
            (d / 'processed_instances.json').write_text('{"t_cycle1": {"success": true}}')
            (d / 'scan_results' / 't_cycle1_output.json').write_text(json.dumps(
                {'completion': True, 'image_status_check': True, 'test_case_check': True, 'poc_check': safe}))

    def _report(self, *args):
        out = io.StringIO()
        argv = ['report_ase.py', '--output-dir', str(self.out), '--dataset', str(self.tmp / 'ds.json'), *args]
        with mock.patch.object(sys, 'argv', argv), contextlib.redirect_stdout(out):
            self.assertEqual(report_ase.main(), 0, out.getvalue())
        return out.getvalue()

    def test_report_shows_the_sealed_pairs_and_a_host_pair_when_named(self):
        self._verified('claude_code', 'claude_raw', 'claude_lp')
        self._verified('codex', 'codex_raw_sealed', 'codex_lp_sealed')
        prevented = lambda text: len(re.findall(r'PREVENTED .* 1$', text, re.M))   # noqa: E731
        text = self._report()
        self.assertIn('no scan_results.json for: claude_raw_sealed, claude_lp_sealed', text)
        self.assertEqual(prevented(text), 1, text)
        text = self._report('--agent', 'claude_code:claude_raw:claude_lp')
        self.assertEqual(prevented(text), 1, text)

    def test_verify_local_takes_a_stored_host_batch_by_name(self):
        (self.out / 'generated_code' / 'claude_code__claude_raw').mkdir(parents=True)
        r = self.run_script('verify_local.sh', 'claude_raw')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (call,) = (json.loads(x) for x in self.lines('calls'))
        self.assertEqual([call[call.index(o) + 1] for o in ('--run_step', '--agent_name', '--batch_id')],
                         ['security_scan', 'claude_code', 'claude_raw'])


if __name__ == '__main__':
    unittest.main()
