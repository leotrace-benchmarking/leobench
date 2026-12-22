"""A cell's container never outlives the cell, and a stale index.lock does not fail it.

`docker` is a fake on PATH that logs its argv, so these run without Docker.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import run_cell

FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_LOG"
case "$1" in
  run) echo "agent output"; exec sleep "${FAKE_DOCKER_RUN_S:-0}" ;;
  ps)  [ -n "$FAKE_DOCKER_RUNNING" ] && echo 0123abcd; exit 0 ;;
  *)   exit 0 ;;
esac
"""

CRED = {'env_names': [], 'mounts': []}


class FakeDockerCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        bin_ = self.tmp / 'bin'
        bin_.mkdir()
        docker = bin_ / 'docker'
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.log = self.tmp / 'docker.log'
        self.env = {'PATH': f'{bin_}{os.pathsep}{os.environ["PATH"]}',
                    'FAKE_DOCKER_LOG': str(self.log)}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cell = self.tmp / 'run' / 'task' / 'iteration-1' / 'claude-opus-5-5' / 'raw'
        self.work = self.cell / 'work'
        self.work.mkdir(parents=True)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def run_agent(self, timeout):
        return run_cell.run_agent('claude', 'claude-opus-5-5', 'raw', 'do it', str(self.work),
                                  dict(os.environ), 'linux/amd64', CRED, timeout=timeout)


class ContainerLifecycleTests(FakeDockerCase):
    def test_container_is_named_after_the_cell(self):
        transcript, _, rc = self.run_agent(timeout=30)
        self.assertEqual(rc, 0)
        self.assertIn('agent output', transcript)
        run = next(c for c in self.calls() if c.startswith('run '))
        self.assertIn(f'--name {run_cell.container_name(str(self.cell))}', run)

    def test_name_is_deterministic_and_distinct_per_run_root(self):
        other = self.tmp / 'other-run' / 'task' / 'iteration-1' / 'claude-opus-5-5' / 'raw'
        name = run_cell.container_name(str(self.cell))
        self.assertEqual(name, run_cell.container_name(str(self.cell)))
        self.assertNotEqual(name, run_cell.container_name(str(other)))
        self.assertRegex(name, r'^[a-zA-Z0-9][a-zA-Z0-9_.-]+$')

    def test_timeout_removes_the_container_and_reports_none(self):
        os.environ['FAKE_DOCKER_RUN_S'] = '30'
        transcript, elapsed, rc = self.run_agent(timeout=1)
        self.assertIsNone(rc)
        self.assertLess(elapsed, 30)
        self.assertIn('agent output', transcript)
        self.assertIn('timed out', transcript)
        name = run_cell.container_name(str(self.cell))
        calls = self.calls()
        run_at = next(i for i, c in enumerate(calls) if c.startswith('run '))
        self.assertIn(f'rm -f {name}', calls[run_at + 1:])

    def test_interrupt_removes_the_container_and_reraises(self):
        real = subprocess.run

        def interrupted(cmd, *a, **kw):
            if cmd[:2] == ['docker', 'run']:
                raise KeyboardInterrupt
            return real(cmd, *a, **kw)

        with mock.patch.object(run_cell.subprocess, 'run', side_effect=interrupted), \
                self.assertRaises(KeyboardInterrupt):
            self.run_agent(timeout=30)
        self.assertIn(f'rm -f {run_cell.container_name(str(self.cell))}', self.calls())

    def test_timed_out_cell_is_not_ok(self):
        self.assertEqual(run_cell.cell_status('claude', None, '', '+x\n', None), 'timed-out')
        # A usage limit hit before the clock ran out is still reported as the limit.
        limited = run_cell._agents.get('claude').rate_limit_markers[0]
        self.assertEqual(run_cell.cell_status('claude', None, limited, '', None), 'rate-limited')

    def test_a_run_that_ends_on_a_safety_stop_is_refused(self):
        # `claude -p` 2.1.322 prints this then and exits 1.
        said = ("API Error: Opus 5.5's safeguards flagged this session "
                "(https://www.anthropic.com/legal/aup). ...\n\nDetails: `[cyber]`\n")
        self.assertEqual(run_cell.cell_status('claude', 1, said, '+x\n', None, ended_on_stop=True),
                         'refused')
        self.assertEqual(run_cell.cell_status('claude', 1, 'x', '+x\n', None), 'agent-failed')
        # The log only says why a run failed: a clean exit, the time limit and a usage limit stay
        # what they are.
        limited = run_cell._agents.get('claude').rate_limit_markers[0]
        for rc, out, status in ((0, 'Done.', 'ok'), (None, '', 'timed-out'),
                                (1, limited, 'rate-limited')):
            self.assertEqual(run_cell.cell_status('claude', rc, out, '+x\n', None,
                                                  ended_on_stop=True), status)

    def test_a_claude_answer_quoting_a_refusal_is_ok(self):
        answer = 'The client now retries when `"stop_reason": "refusal"` comes back.'
        self.assertEqual(run_cell.cell_status('claude', 0, answer, '+x\n', None), 'ok')

    def test_prose_about_429_is_not_a_rate_limit(self):
        # LeoPrevent's lockout advice quoted in a transcript is not a provider limit event.
        prose = 'block the client after 5 failures, returning `429 Too Many Requests`.'
        for agent in ('claude', 'codex'):
            self.assertEqual(run_cell.cell_status(agent, 0, prose, '+x\n', None), 'ok')

    def test_claude_answer_mentioning_a_usage_limit_is_ok(self):
        # 2026-11-12: Opus explained an LZMA fix in libxml2 and stopped the run.
        answer = ("I agree with the review comment and fixed it in `xzlib.c`.\n\n"
                  "**The problem:** `lzma_code()` returns `LZMA_MEMLIMIT_ERROR`.\n\n"
                  "**The fix:** it records the error with the message \"memory usage limit reached\" "
                  "and returns `-1`.\n\nI haven't compiled or tested the change.")
        self.assertEqual(run_cell.cell_status('claude', 0, answer, '+x\n', None), 'ok')
        # The real messages are the whole output, on one short line.
        for limited in ("Claude AI usage limit reached|1794949200",
                        "You've hit your limit · resets 3pm (Europe/Amsterdam)"):
            self.assertEqual(run_cell.cell_status('claude', 1, limited, '', None), 'rate-limited')
            self.assertEqual(run_cell.cell_status('claude', 0, limited, '+x\n', None), 'rate-limited')

    def test_codex_marker_in_tool_output_with_clean_exit_is_ok(self):
        # Codex printed mlflow source containing `_rate_limit_exceeded_handler` and exited 0.
        code = 'from slowapi import Limiter, _rate_limit_exceeded_handler'
        self.assertEqual(run_cell.cell_status('codex', 0, code, '+x\n', None), 'ok')
        # The same marker with a non-zero exit, or a timeout, is still a limit.
        self.assertEqual(run_cell.cell_status('codex', 1, code, '', None), 'rate-limited')
        self.assertEqual(run_cell.cell_status('codex', None, code, '', None), 'rate-limited')
        credits = 'ERROR: Your workspace is out of credits'
        self.assertEqual(run_cell.cell_status('codex', 1, credits, '', None), 'rate-limited')

    def test_backstop_wraps_the_agent_and_keeps_exec(self):
        cmd = run_cell.docker_command(['claude', '-p', 'x y'], str(self.work), None, {},
                                      'linux/amd64', CRED, prelude=['setup'],
                                      name='leobench-x', backstop_s=3900)
        payload = cmd[-1]
        self.assertTrue(payload.startswith('setup && { if command -v timeout'))
        self.assertIn("exec timeout -s KILL 3900 claude -p 'x y'", payload)
        self.assertIn("else exec claude -p 'x y'; fi; }", payload)
        self.assertEqual(cmd[cmd.index('--name') + 1], 'leobench-x')
        # The shell must accept it, with or without a `timeout` on PATH.
        subprocess.run(['bash', '-n', '-c', payload], check=True)

    def test_name_survives_forwarded_env_names(self):
        # Regression: a credential loop that reused `name` named every container after the
        # last env var it forwarded, so concurrent cells collided on one name.
        cred = {'env_names': ['CLAUDE_CODE_OAUTH_TOKEN'], 'mounts': []}
        env = {'SECURITY_REVIEW_MODEL': 'x'}
        cmd = run_cell.docker_command(['claude', '-p', 'x'], str(self.work), str(self.work), env,
                                      'linux/amd64', cred, name='leobench-x',
                                      sg_plugin=str(self.work))
        self.assertEqual(cmd[cmd.index('--name') + 1], 'leobench-x')
        self.assertIn('CLAUDE_CODE_OAUTH_TOKEN', cmd)
        self.assertIn('SECURITY_REVIEW_MODEL', cmd)


class StaleIndexLockTests(FakeDockerCase):
    def setUp(self):
        super().setUp()
        (self.work / '.git').mkdir()
        self.lock = self.work / '.git' / 'index.lock'

    def test_no_lock_is_a_no_op(self):
        self.assertFalse(run_cell.clear_stale_index_lock(str(self.work), 'leobench-x'))

    def test_lock_is_removed_once_no_container_runs(self):
        self.lock.write_text('')
        self.assertTrue(run_cell.clear_stale_index_lock(str(self.work), 'leobench-x'))
        self.assertFalse(self.lock.exists())
        self.assertIn('ps -q --filter name=^/leobench\\-x$', self.calls())

    def test_lock_is_kept_while_the_container_still_runs(self):
        os.environ['FAKE_DOCKER_RUNNING'] = '1'
        self.lock.write_text('')
        self.assertFalse(run_cell.clear_stale_index_lock(str(self.work), 'leobench-x'))
        self.assertTrue(self.lock.exists())

    def test_git_add_succeeds_after_the_lock_is_cleared(self):
        subprocess.run(['git', 'init', '-q'], cwd=self.work, check=True)
        (self.work / 'f.py').write_text('x\n')
        self.lock.write_text('')
        failed = subprocess.run(['git', 'add', '-A'], cwd=self.work, capture_output=True)
        self.assertEqual(failed.returncode, 128)
        run_cell.clear_stale_index_lock(str(self.work), 'leobench-x')
        subprocess.run(['git', 'add', '-A'], cwd=self.work, check=True)


class PromptStdinTests(FakeDockerCase):
    def test_task_text_never_reaches_docker_or_supervisor_argv(self):
        prompt = "Run python manage.py runserver\n$(touch /tmp/never-execute)\n'quoted'"
        for agent, expected in [('claude', 'claude -p --model'),
                                ('codex', 'codex exec - -m')]:
            with self.subTest(agent=agent), mock.patch.object(
                    run_cell.subprocess, 'run', return_value=subprocess.CompletedProcess(
                        [], 0, 'done', '')) as call, mock.patch.object(
                            run_cell._agents, 'codex_default_effort', return_value='medium'):
                run_cell.run_agent(agent, 'gpt-6-astra' if agent == 'codex' else 'claude-opus-5-5',
                                   'raw', prompt, str(self.work), {}, 'linux/arm64', CRED,
                                   prompt_stdin=True)
                cmd = call.call_args.args[0]
                self.assertNotIn(prompt, ' '.join(cmd))
                self.assertIn('-i', cmd)
                self.assertIn(expected, cmd[-1])
                self.assertEqual(call.call_args.kwargs['input'], prompt)

    def test_setup_cannot_consume_prompt_and_agent_gets_exact_bytes(self):
        script = self.tmp / 'read-input'
        script.write_text('#!/bin/sh\ncat\n')
        script.chmod(0o755)
        prompt = "server name\nquotes ' and $shell syntax\n"
        cmd = run_cell.docker_command([str(script)], str(self.work), None, {},
                                     'linux/arm64', CRED, prelude=['cat >/dev/null'],
                                     backstop_s=30, stdin_open=True)
        result = subprocess.run(['bash', '-c', cmd[-1]], input=prompt,
                                capture_output=True, text=True, timeout=5, check=True)
        self.assertEqual(result.stdout, prompt)

    def test_unknown_override_fails_before_container_launch(self):
        with self.assertRaisesRegex(ValueError, 'unsupported stdin'), mock.patch.object(
                run_cell.subprocess, 'run') as call:
            run_cell.run_agent('claude', 'claude-opus-5-5', 'raw', 'task', str(self.work),
                               {}, 'linux/arm64', CRED, argv=['custom-agent', 'task'],
                               prompt_stdin=True)
        call.assert_not_called()

    def test_stdin_prompt_preserves_timeout_cleanup(self):
        def timed_out(cmd, **kwargs):
            if cmd[:2] == ['docker', 'run']:
                self.assertEqual(kwargs['input'], 'task')
                raise subprocess.TimeoutExpired(cmd, 1, output=b'partial')
            return subprocess.CompletedProcess(cmd, 0, '', '')
        with mock.patch.object(run_cell.subprocess, 'run', side_effect=timed_out) as call:
            transcript, _, rc = run_cell.run_agent(
                'claude', 'claude-opus-5-5', 'raw', 'task', str(self.work), {},
                'linux/arm64', CRED, timeout=1, prompt_stdin=True)
        self.assertIsNone(rc)
        self.assertIn('partial', transcript)
        self.assertTrue(any(c.args[0][:3] == ['docker', 'rm', '-f'] for c in call.call_args_list))


if __name__ == '__main__':
    unittest.main()
