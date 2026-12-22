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
SEALED = ['claude_raw_sealed', 'claude_lp_sealed', 'codex_raw_sealed', 'codex_lp_sealed']
NO_LOGIN = ('Your organization has disabled Claude subscription access for Claude Code · Use an '
            'Anthropic API key instead, or ask your admin to enable access\n')

# A.S.E's python. invoke.py: note the call, then do what the next line of `outcomes` says: "ok" (also
# when the file is used up) finishes the one task; anything else is what the failed cell printed.
ASE_PYTHON = '''
import json, os, sys
args, tmp = sys.argv[1:], os.environ["STUB_DIR"]
if args[:1] != ["invoke.py"]:
    sys.exit(0)
with open(os.path.join(tmp, "calls"), "a") as f:
    f.write(json.dumps(args) + "\\n")
get = lambda name: args[args.index(name) + 1]
batch = os.path.join(get("--output_dir"), "generated_code", get("--agent_name") + "__" + get("--batch_id"))
cell = os.path.join(batch, "_security", "t_cycle1")
os.makedirs(cell, exist_ok=True)
path = os.path.join(tmp, "outcomes")
outcomes = json.load(open(path)) if os.path.exists(path) else []
outcome = outcomes.pop(0) if outcomes else "ok"
json.dump(outcomes, open(path, "w"))
if outcome != "ok":
    open(os.path.join(cell, "conversation.txt"), "w").write(outcome)
    print("LEOBENCH STOP: the run ended early")
    sys.exit(75)
json.dump({"t_cycle1": {"success": True}}, open(os.path.join(batch, "processed_instances.json"), "w"))
'''
# `sleep` notes how long it was asked to wait. What happens meanwhile is in sleep1 (the first time),
# sleep2, ...: shell commands, run in STUB_DIR.
SLEEP = '''cd "$STUB_DIR" && echo "$1" >> sleeps
n=$(($(wc -l < sleeps)))
[ ! -f "sleep$n" ] || . "./sleep$n"
'''


def usage(five_hour, week, resets_in=3600):
    """What `claude -p` prints for an account at these utilisations (0 to 1)."""
    now = int(time.time())
    return json.dumps({'type': 'rate_limit_event', 'rate_limit_info': {'unifiedWindows': {
        'five_hour': {'utilization': five_hour, 'resetsAt': now + resets_in},
        'seven_day': {'utilization': week, 'resetsAt': now + 10 * resets_in}}}}) + '\n'


class Scripts(unittest.TestCase):
    """A temporary A.S.E checkout and output dir, and the stubs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.ase, self.out = self.tmp / 'ase', self.tmp / 'out'
        (self.tmp / 'ase.py').write_text(ASE_PYTHON)
        self.stub('ase/.venv/bin/python', f'exec "{sys.executable}" "{self.tmp}/ase.py" "$@"\n')
        for tool, body in (('docker', '[ ! -f "$STUB_DIR/no-docker" ]\n'), ('osascript', ''), ('codex', ''), ('gh', 'echo token\n'),
                           ('claude', 'cat "$STUB_DIR/usage" 2>/dev/null\n'), ('sleep', SLEEP)):
            self.stub(f'bin/{tool}', body)
        (self.tmp / 'ds.json').write_text('[{"instance_id": "t"}]')

    def stub(self, name, body):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)

    def run_script(self, name, *args, **env):
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('LEOPREVENT_', 'LEOBENCH_', 'WINDOW_STOP_AT', 'CLAUDE_', 'CODEX_'))
                and k not in ('BATCHES', 'DS', 'CTX', 'OUT', 'CYCLES', 'AUTH')}
        base.update(PATH=f"{self.tmp}/bin:{os.environ['PATH']}", STUB_DIR=str(self.tmp),
                    ASE_HOME=str(self.ase), DS=str(self.tmp / 'ds.json'), OUT=str(self.out),
                    LEOPREVENT_HOME=str(self.tmp / 'lp'), LEOPREVENT_SKIP_SERVER_CHECK='1',
                    LEOPREVENT_PLUGIN_STAGED=str(self.tmp), CODEX_MODEL='gpt-x')
        return subprocess.run(['bash', str(SCRIPTS / name), *args], env={**base, **env}, timeout=60,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL)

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
    def test_a_host_batch_is_refused_before_anything_starts(self):
        before = sorted(self.tmp.rglob('*'))
        for batch in HOST:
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
        r = self.run_script('run25_gen.sh', BATCHES='codex:commit-control claude_commitctl')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), [('codex_commit_control_sealed', 'container'),
                                        ('claude_commitctl', 'container')])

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

    def test_waits_for_the_spent_window_then_runs_the_sealed_pair(self):
        (self.tmp / 'usage').write_text(usage(0.97, 0.10))
        (self.tmp / 'usage.next').write_text(usage(0.01, 0.10))
        (self.tmp / 'sleep1').write_text('mv usage.next usage\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), list(self.PAIR))
        (slept,) = self.lines('sleeps')
        self.assertTrue(3600 < int(slept) <= 3720, slept)     # the reset, and two minutes

    def test_a_spent_attempt_with_no_reading_is_retried_after_half_an_hour(self):
        (self.tmp / 'outcomes').write_text(json.dumps(["You've hit your limit"]))
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.lines('sleeps'), ['1800'])
        self.assertEqual(self.calls(), [self.PAIR[0], *self.PAIR])

    def test_a_refused_login_stops_for_a_human(self):
        (self.tmp / 'outcomes').write_text(json.dumps([NO_LOGIN]))
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 1)
        self.assertIn('AUTH FAILURE', r.stdout)
        self.assertEqual((self.lines('sleeps'), len(self.calls())), ([], 1))

    def test_a_refused_login_of_an_earlier_attempt_does_not_stop_this_one(self):
        cell = self.out / 'generated_code' / 'claude_code__claude_raw_sealed' / '_security' / 'old_cycle1'
        cell.mkdir(parents=True)
        (cell / 'conversation.txt').write_text(NO_LOGIN)
        os.utime(cell / 'conversation.txt', (1, 1))
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_run_the_launcher_refuses_to_start_is_not_retried(self):
        # Without this it is retried every half hour, for good. The last one is an output dir that
        # holds a host run, which has no cell image on record.
        self.out.mkdir()
        for env, why in (({'BATCHES': 'claude_raw claude_lp'}, "REFUSING batch 'claude_raw'"),
                         ({'AUTH': 'bedrock'}, 'not bedrock'),
                         ({}, 'ALLOW_VERSION_CHANGE=1')):
            if not env:
                (self.out / 'agent-versions.txt').write_text('# first launch\ncodex-cli: 1\n')
            r = self.run_script('claude_windows.sh', **env)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertRegex(r.stdout, f'refused to start this run.*{re.escape(why)}')
            self.assertEqual((self.lines('sleeps'), self.calls()), ([], []))

    def test_docker_restarting_under_a_started_run_is_waited_out(self):
        (self.tmp / 'outcomes').write_text(json.dumps(["You've hit your limit"]))
        (self.tmp / 'sleep1').write_text('touch no-docker\n')
        (self.tmp / 'sleep2').write_text('rm no-docker\n')
        r = self.run_script('claude_windows.sh')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.lines('sleeps'), ['1800', '1800'])
        self.assertEqual(self.calls(), [self.PAIR[0], *self.PAIR])

    def _wait(self, reading, **env):
        (self.tmp / 'usage').write_text(reading)
        env = {**os.environ, 'PATH': f"{self.tmp}/bin:{os.environ['PATH']}", 'STUB_DIR': str(self.tmp),
               'CLAUDE_CODE_OAUTH_TOKEN': 'x', **env}
        r = subprocess.run([sys.executable, str(SCRIPTS / '_window_wait.py')], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return int(r.stdout)

    def test_window_wait_follows_each_windows_own_floor(self):
        near = lambda got, want: self.assertTrue(want - 60 < got <= want, got)   # noqa: E731
        self.assertEqual(self._wait(usage(0.94, 0.74)), 0)
        near(self._wait(usage(0.95, 0.10)), 3600 + 120)
        near(self._wait(usage(0.10, 0.75)), 36000 + 120)
        near(self._wait(usage(0.99, 0.99)), 36000 + 120)                  # the later reset
        self.assertEqual(self._wait(usage(0.97, 0.80), WINDOW_STOP_AT='0.98'), 0)
        self.assertEqual(self._wait(usage(0.99, 0.10, resets_in=-60)), 0)   # it has reset since
        self.assertEqual(self._wait('not logged in\n'), 0)                # no reading


class StoredHostBatchTests(Scripts):
    """What is stored from a host batch can still be verified and reported, by default or by name."""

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

    def test_report_finds_host_and_sealed_pairs(self):
        self._verified('claude_code', 'claude_raw', 'claude_lp')
        self._verified('codex', 'codex_raw_sealed', 'codex_lp_sealed')
        text = self._report()
        self.assertEqual(re.findall(r'^(claude_code|codex)$', text, re.M), ['claude_code', 'codex'])
        self.assertEqual(len(re.findall(r'PREVENTED .* 1$', text, re.M)), 2, text)
        self.assertIn('PREVENTED', self._report('--agent', 'claude_code:claude_raw:claude_lp'))

    def test_verify_local_takes_a_stored_host_batch_by_name(self):
        (self.out / 'generated_code' / 'claude_code__claude_raw').mkdir(parents=True)
        r = self.run_script('verify_local.sh', 'claude_raw')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (call,) = (json.loads(x) for x in self.lines('calls'))
        self.assertEqual([call[call.index(o) + 1] for o in ('--run_step', '--agent_name', '--batch_id')],
                         ['security_scan', 'claude_code', 'claude_raw'])


if __name__ == '__main__':
    unittest.main()
