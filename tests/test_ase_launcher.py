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
sys.path.insert(0, str(SCRIPTS))
import report_ase  # noqa: E402

HOST = ('claude_raw', 'claude_lp', 'claude_sg', 'codex_raw', 'codex_lp')
SPENT = "You've hit your 5-hour limit · resets 7:26pm (UTC)\n"
SEALED = ['claude_raw_sealed', 'claude_lp_sealed', 'codex_raw_sealed', 'codex_lp_sealed']
# What `claude -p` (2.1.301 and 2.1.322) prints when the API refuses the login, or the API key.
NO_LOGIN = ('Failed to authenticate. API Error: 401 OAuth token has expired. Please obtain a new token or '
            'refresh your existing token.\n',
            'Failed to authenticate: OAuth token revoked. Please log in again or contact your administrator.\n',
            'Your organization has disabled Claude subscription access for Claude Code · Use an '
            'Anthropic API key instead, or ask your admin to enable access\n',
            'Invalid API key · Fix external API key\n')

# A.S.E's python. invoke.py: note the call, then do what the next entry of `outcomes` says: "ok" (also
# when the file is used up) finishes the one task; a list is the cells that ran before the run ended, each
# as what it printed (and failed), or [what it printed, its exit code].
ASE_PYTHON = '''
import json, os, sys, time
args, tmp = sys.argv[1:], os.environ["STUB_DIR"]
if args[:1] != ["invoke.py"]:
    sys.exit(0)
with open(os.path.join(tmp, "calls"), "a") as f:
    f.write(json.dumps(args) + "\\n")
get = lambda name: args[args.index(name) + 1]
batch = os.path.join(get("--output_dir"), "generated_code", get("--agent_name") + "__" + get("--batch_id"))
os.makedirs(batch, exist_ok=True)
path = os.path.join(tmp, "outcomes")
outcomes = json.load(open(path)) if os.path.exists(path) else []
outcome = outcomes.pop(0) if outcomes else "ok"
json.dump(outcomes, open(path, "w"))
if outcome != "ok":
    for n, cell in enumerate(outcome):
        text, rc = cell if isinstance(cell, list) else (cell, 1)
        state = os.path.join(batch, "_security", f"t_cycle{n}")
        os.makedirs(state, exist_ok=True)
        open(os.path.join(state, "conversation.txt"), "w").write(text)
        json.dump({"returncode": rc}, open(os.path.join(state, "container_agent.json"), "w"))
        time.sleep(0.02)
    print("LEOBENCH STOP: the run ended early")
    sys.exit(75)
json.dump({"t_cycle1": {"success": True}}, open(os.path.join(batch, "processed_instances.json"), "w"))
'''
# `docker run` is how the account is asked for its usage: it notes the login it got and its command line, and
# answers with the file `usage`.
DOCKER = r'''[ "$1" != run ] || { printf '%s\t%s\n' "$CLAUDE_CODE_OAUTH_TOKEN" "$*" >> "$STUB_DIR/asked"; cat "$STUB_DIR/usage"; }
'''
# `sleep` notes how long it was asked to wait. What happens meanwhile is in sleep1 (the first time),
# sleep2, ...: shell commands, run in STUB_DIR.
SLEEP = '''cd "$STUB_DIR" && echo "$1" >> sleeps
n=$(($(wc -l < sleeps)))
[ ! -f "sleep$n" ] || . "./sleep$n"
'''


def usage(five_hour, week, resets_in=3600, **info):
    """What `claude -p` prints for an account at these utilisations (0 to 1), with `info` on top."""
    now = int(time.time())
    return json.dumps({'type': 'rate_limit_event', 'rate_limit_info': {'unifiedWindows': {
        'five_hour': {'utilization': five_hour, 'resetsAt': now + resets_in},
        'seven_day': {'utilization': week, 'resetsAt': now + 10 * resets_in}}, **info}}) + '\n'


class Scripts(unittest.TestCase):
    """A temporary A.S.E checkout and output dir, and the stubs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.ase, self.out = self.tmp / 'ase', self.tmp / 'out'
        (self.tmp / 'ase.py').write_text(ASE_PYTHON)
        self.stub('ase/.venv/bin/python', f'exec "{sys.executable}" "{self.tmp}/ase.py" "$@"\n')
        for tool, body in (('docker', DOCKER), ('osascript', ''), ('codex', ''), ('gh', 'echo token\n'),
                           ('sleep', SLEEP), ('claude', 'touch "$STUB_DIR/this-machines-claude"\n')):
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
        pid = self.out / '_genlogs' / script.replace('.sh', '.pid')
        pid.parent.mkdir(parents=True, exist_ok=True)
        pid.write_text(f'{p.pid}\n')
        return pid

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
                      'claud_raw_sealed', 'claude_code:', ':raw', 'claude_code:raw:too:many', 'codex:raw:../x'):
            # Named after a good one: the good one must not run first either.
            r = self.run_script('run25_gen.sh', BATCHES=f'claude_raw_sealed {batch}')
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(f"REFUSING batch '{batch}'", r.stderr)
            self.assertEqual(sorted(self.tmp.rglob('*')), before)

    def test_the_default_run_is_both_arms_of_both_agents_in_the_container(self):
        r = self.run_script('run25_gen.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), [(b, 'container') for b in SEALED])
        self.assertEqual(self.lines('asked'), [])             # only claude_windows.sh stops at the quota floors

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
        self.assertIn('REFUSING: another run is active', r.stderr)
        self.assertEqual((there(), self.calls()), (before, []))
        os.kill(int(pid.read_text()), signal.SIGKILL)         # it leaves its pid file, and holds nothing
        r = self.run_script('run25_gen.sh', ALLOW_VERSION_CHANGE='1')
        self.assertEqual((r.returncode, len(self.calls())), (0, 4), r.stdout + r.stderr)

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_codex_gaps_are_filled_after_a_run_but_not_after_the_sleeping_scheduler_whatever_its_auth(self):
        run, scheduler = self.active('run25_gen.sh'), self.active('claude_windows.sh')
        (self.tmp / 'sleep1').write_text(f'cp calls early\nrm "{run}"\n')
        (self.tmp / 'sleep2').write_text(f'rm "{scheduler}"\n')      # else waiting for it would never end
        r = self.run_script('finish_codex.sh', CYCLES='1', AUTH='api-key')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.lines('sleeps'), self.lines('early')), (['300'], []))
        self.assertEqual(self.calls(), [(b, 'container') for b in SEALED[2:]])

    def test_no_script_names_a_host_batch(self):
        # Every script that starts, waits for or shows batches has their names written in it.
        name = re.compile(r'\b(?:claude|codex)_(?:raw|lp|sg)\b(?!_)')
        found = [f'{p.name}:{n}: {line.strip()}' for p in sorted(SCRIPTS.glob('*.sh'))
                 for n, line in enumerate(p.read_text().splitlines(), 1)
                 if not line.lstrip().startswith('#') and name.search(line)]
        self.assertEqual(found, [])


class ClaudeWindowsTests(Scripts):
    """claude_windows.sh waits out the Claude limits. The cells run in containers, so it cannot read
    a reset time or a refused login off the batch log."""

    PAIR = (('claude_raw_sealed', 'container'), ('claude_lp_sealed', 'container'))

    def setUp(self):
        super().setUp()
        (self.tmp / 'usage').write_text(usage(0.01, 0.10))

    def test_waits_for_the_spent_window_then_runs_the_sealed_pair(self):
        (self.tmp / 'usage').write_text(usage(0.97, 0.10))
        (self.tmp / 'usage.next').write_text(usage(0.01, 0.10))
        (self.tmp / 'sleep1').write_text('cp calls out/_genlogs/run25_gen.pid early\nmv usage.next usage\n')
        (self.tmp / 'early').mkdir()
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('exited 75: LEOBENCH STOP: the Claude account is at a quota floor', r.stdout)
        self.assertEqual(self.calls(), list(self.PAIR))
        self.assertEqual(os.listdir(self.tmp / 'early'), [])  # while it slept: no cell yet, and nothing held
        (slept,) = self.lines('sleeps')
        self.assertTrue(3600 < int(slept) <= 3720, slept)     # the reset, and two minutes

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_waits_for_an_active_run_and_then_does_what_that_one_left(self):
        done = 'generated_code/claude_code__claude_raw_sealed/processed_instances.json'
        for left, finishes in ((1, ''), (0, f'mkdir -p "out/{Path(done).parent}"; echo \'{{"t": {{"success": 1}}}}\' > "out/{done}"\n')):
            with self.subTest(left=left):
                pid = self.active('run25_gen.sh')
                (self.tmp / 'sleep1').write_text(f'cp asked early\n{finishes}rm "{pid}"\n')
                r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.lines('sleeps'), self.lines('early')), (['120'], []))
                self.assertEqual((len(self.lines('asked')), len(self.calls())), (left, left))
                for name in ('sleeps', 'asked', 'calls'):
                    (self.tmp / name).unlink(missing_ok=True)
                shutil.rmtree(self.out)

    def test_an_attempt_that_ends_early_is_retried_after_half_an_hour_and_says_why(self):
        # First a limit nobody can read the reset of, then other versions than the run is recorded on.
        (self.tmp / 'outcomes').write_text(json.dumps([[SPENT]]))
        (self.tmp / 'sleep1').write_text('cp out/agent-versions.txt recorded\necho other >> out/agent-versions.txt\n')
        (self.tmp / 'sleep2').write_text('mv recorded out/agent-versions.txt\n')
        logs = self.out / '_genlogs'
        logs.mkdir(parents=True)
        for n in (1, 3):                                      # an earlier scheduler's; its second is gone
            (logs / f'gen_claude_w{n}.log').write_text('LEOBENCH STOP: long ago\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.lines('sleeps'), ['1800', '1800'])
        self.assertEqual(self.calls(), [self.PAIR[0], *self.PAIR])
        self.assertEqual(len(self.lines('asked')), 2)         # not when no cell could start
        self.assertIn('exited 1: LEOBENCH STOP: the run ended early', r.stdout)
        self.assertIn('exited 3: ### Restore the recorded versions', r.stdout)
        self.assertEqual({p.stem[11:]: 'long ago' in p.read_text() for p in logs.glob('gen_claude_*')},
                         {'w1': True, 'w2': False, 'w3': True, 'w4': False, 'w5': False})

    def test_a_refused_login_stops_for_a_human(self):
        for printed in NO_LOGIN:
            with self.subTest(printed):
                (self.tmp / 'outcomes').write_text(json.dumps([[['done\n', 0], printed]]))
                (self.tmp / 'calls').unlink(missing_ok=True)
                r = self.run_script('claude_windows.sh')
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn('AUTH FAILURE', r.stdout)
                self.assertEqual((self.lines('sleeps'), len(self.calls())), ([], 1))

    def test_a_login_that_worked_again_or_is_only_quoted_does_not_stop_the_run(self):
        for cells in ([NO_LOGIN[0], SPENT], [f'Done. A refused login now prints:\n{NO_LOGIN[1]}'],
                      [[f'{NO_LOGIN[1]}is what a refused login now prints.', 0]]):
            with self.subTest(cells):
                (self.tmp / 'outcomes').write_text(json.dumps([cells]))
                r = self.run_script('claude_windows.sh')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertNotIn('AUTH FAILURE', r.stdout)
                shutil.rmtree(self.out)

    def test_a_refused_login_of_another_attempt_or_batch_does_not_stop_this_one(self):
        for batch, when in (('claude_raw_sealed', 1), ('claude_commitctl', time.time() + 600)):
            with self.subTest(batch):
                cell = self.out / 'generated_code' / f'claude_code__{batch}' / '_security' / 'other_cycle1'
                cell.mkdir(parents=True)
                (cell / 'conversation.txt').write_text(NO_LOGIN[0])
                (cell / 'container_agent.json').write_text('{"returncode": 1}')
                os.utime(cell / 'container_agent.json', (when, when))
                r = self.run_script('claude_windows.sh')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                shutil.rmtree(self.out)

    @unittest.skipUnless(shutil.which('ps'), 'the scripts look for each other with ps')
    def test_a_refused_login_of_the_run_that_came_first_does_not_stop_this_one(self):
        # That one starts right after the scheduler looked for it. `gh` is called just before the launcher looks.
        pid = self.active('run25_gen.sh')
        pid.rename(self.tmp / 'first.pid')
        cell = self.out / 'generated_code' / 'claude_code__claude_raw_sealed' / '_security' / 'its_cycle1'
        cell.mkdir(parents=True)
        (cell / 'conversation.txt').write_text(NO_LOGIN[0])
        self.stub('bin/gh', f'''cd "$STUB_DIR" && [ ! -f first.pid ] || {{
  mv first.pid "{pid}"; echo '{{"returncode": 1}}' > "{cell}/container_agent.json"; }}
echo token
''')
        (self.tmp / 'sleep1').write_text(f'rm "{pid}"\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('exited 2: REFUSING: another run is active', r.stdout)
        self.assertEqual((self.lines('sleeps'), self.calls()), (['1800'], list(self.PAIR)))

    def test_what_it_cannot_finish_is_refused_before_it_looks_at_the_limits(self):
        # Else it waits for the window, and then for a batch that never completes.
        (self.tmp / 'usage').write_text(usage(0.97, 0.10))
        pid = self.active('claude_windows.sh')                # keeps its pid file
        refused = [('subscription', b) for b in (*HOST, 'codex_raw_sealed', 'claude_code:raw')]
        for auth, batch in (*refused, ('api-key', 'claude_lp_sealed'), ('bedrock', 'claude_raw_sealed')):
            r = self.run_script('claude_windows.sh', AUTH=auth, BATCHES=batch)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(f"cannot finish '{batch}' with AUTH={auth}", r.stderr)
            self.assertTrue(pid.exists())
        self.assertEqual((self.lines('asked'), self.lines('sleeps'), self.calls()), ([], [], []))
        # A billed key has no window to wait for.
        r = self.run_script('claude_windows.sh', AUTH='api-key', BATCHES='claude_raw_sealed')
        self.assertEqual((r.returncode, self.calls()), (0, [self.PAIR[0]]), r.stdout + r.stderr)
        self.assertEqual((self.lines('asked'), self.lines('sleeps')), ([], []))

    def test_asks_the_account_the_cells_run_on_in_their_image(self):
        (self.tmp / 'lp' / 'server').mkdir(parents=True)
        (self.tmp / 'lp' / 'server' / '.env').write_text('CLAUDE_CODE_OAUTH_TOKEN=shared\n')
        (self.tmp / 'own.env').write_text('CLAUDE_CODE_OAUTH_TOKEN=own\n')
        for env, token in (({}, 'shared'), ({'LEOPREVENT_ENV_FILE': str(self.tmp / 'own.env')}, 'own'),
                           ({'CLAUDE_CODE_OAUTH_TOKEN': 'exported'}, 'exported')):
            with self.subTest(env):
                r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed', LEOBENCH_SANDBOX_IMAGE='cells:1',
                                    **{'CLAUDE_CODE_OAUTH_TOKEN': '', **env})
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                (asked,) = self.lines('asked')
                # That login and nothing else of this machine: no other variable, no mount.
                self.assertTrue(asked.startswith(f'{token}\trun --rm -e CLAUDE_CODE_OAUTH_TOKEN cells:1 timeout 170 claude -p '), asked)
                self.assertFalse((self.tmp / 'this-machines-claude').exists())
                (self.tmp / 'asked').unlink()
                shutil.rmtree(self.out)

    def test_starts_nothing_and_asks_nobody_when_the_cells_would_find_no_login(self):
        # A cell takes the path of the env file as it is, so the question must too: `~` is no home there.
        (self.tmp / 'my.env').write_text('CLAUDE_CODE_OAUTH_TOKEN=own\n')
        for env in ({'LEOPREVENT_HOME': ''}, {'LEOPREVENT_ENV_FILE': '~/my.env'}):
            with self.subTest(env):
                (self.tmp / 'sleep1').write_text('cat asked calls > early 2>/dev/null\nkill $PPID\n')
                r = self.run_script('claude_windows.sh', BATCHES='claude_raw_sealed',
                                    **{'CLAUDE_CODE_OAUTH_TOKEN': '', 'HOME': str(self.tmp), **env})
                self.assertIn('exited 2: nothing started: the Claude account cannot be asked for its usage', r.stdout)
                self.assertEqual((self.lines('sleeps'), self.lines('early')), (['1800'], []))
                (self.tmp / 'sleeps').unlink()

    def _wait(self, reading, **env):
        (self.tmp / 'usage').write_text(reading)
        env = {**os.environ, 'PATH': f"{self.tmp}/bin:{os.environ['PATH']}", 'STUB_DIR': str(self.tmp),
               'CLAUDE_CODE_OAUTH_TOKEN': 'x', 'LEOPREVENT_ENV_FILE': str(self.tmp / 'none'), **env}
        r = subprocess.run([sys.executable, str(SCRIPTS / '_window_wait.py')], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return int(r.stdout)

    def _waits(self, want, reading):
        got = self._wait(reading)
        self.assertTrue(want + 60 < got <= want + 120, got)       # two minutes after the reset

    def test_window_wait_follows_each_windows_own_floor(self):
        self.assertEqual(self._wait(usage(0.94, 0.74)), 0)
        self._waits(3600, usage(0.95, 0.10))
        self._waits(36000, usage(0.10, 0.75))
        self._waits(36000, usage(0.99, 0.99))                             # the later reset
        self.assertEqual(self._wait(usage(0.97, 0.80), WINDOW_STOP_AT='0.98'), 0)
        self.assertEqual(self._wait(usage(0.99, 0.10, resets_in=-60)), 0)   # it has reset since
        self.assertEqual(self._wait('not logged in\n'), 0)                # no reading

    def test_window_wait_takes_the_reset_that_comes_with_a_refusal_or_paid_overage(self):
        # Whatever the percentages say, and also when the answer has none.
        soon = int(time.time()) + 7200
        for answer in ({'status': 'rejected', 'rateLimitType': 'seven_day'},
                       {'status': 'allowed', 'isUsingOverage': True}):
            with self.subTest(answer):
                self._waits(7200, usage(0.10, 0.60, resetsAt=soon, **answer))
                for windows in (None, 'unknown', {'five_hour': {'utilization': 'unknown'}, 'seven_day': None}):
                    self._waits(7200, usage(0.10, 0.60, resetsAt=soon, unifiedWindows=windows, **answer))
                self._waits(36000, usage(1.04, 1.02, resetsAt=soon, **answer))       # the week is spent too
                self.assertEqual(self._wait(usage(0.10, 0.60, resetsAt=soon * 1000, **answer)), 0)   # no such day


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
