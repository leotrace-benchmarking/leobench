"""The Cursor agent: interactive under cursor_tty.py, login copied per cell, the turn
ends on the last settled `stop`."""
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _agents
import cursor_tty
import run_cell


class CursorAgentTests(unittest.TestCase):
    def test_models_route_to_cursor(self):
        for m in ('composer-2.5', 'grok-4.7-medium', 'cursor-grok-4.6-high'):
            self.assertEqual(_agents.agent_for_model(m), 'cursor')
        self.assertEqual(_agents.agent_for_model('gpt-6-astra'), 'codex')

    def test_argv_is_interactive_never_print_mode(self):
        argv = _agents.get('cursor').argv('composer-2.5', 'do it', plugin_mounted=False)
        self.assertEqual(argv[:2], ['python3', _agents.CURSOR_DRIVER_IN])
        cli = argv[argv.index('--') + 1:]
        self.assertEqual(cli[0], 'cursor-agent')
        self.assertNotIn('-p', cli)
        self.assertNotIn('--print', cli)
        self.assertEqual(cli[cli.index('--model') + 1], 'composer-2.5')
        self.assertIn('--force', cli)
        self.assertEqual(cli[-1], 'do it')
        self.assertNotIn('--plugin-dir', cli)
        self.assertNotIn('--deny-web', argv)

    def test_argv_plugin_and_deny_web(self):
        argv = _agents.get('cursor').argv('composer-2.5', 'x', plugin_mounted=True, deny_web=True)
        self.assertIn('--deny-web', argv[:argv.index('--')])
        # The CLI ignores --plugin-dir hooks; the plugin is installed by its mount instead.
        self.assertNotIn('--plugin-dir', argv)

    def test_plugin_is_mounted_where_customers_install_it(self):
        with tempfile.TemporaryDirectory() as d:
            cmd = run_cell.docker_command(['x'], d, d, {}, 'linux/arm64',
                                          {'env_names': [], 'mounts': []}, cell_dir=d,
                                          plugin_in=_agents.get('cursor').plugin_in)
        self.assertIn(f'{os.path.abspath(d)}:/home/cell/.cursor/plugins/local/leoprevent:ro', cmd)
        self.assertEqual(_agents.get('claude').plugin_in, '/plugin')

    def test_effort_is_refused(self):
        with self.assertRaises(ValueError):
            _agents.get('cursor').argv('composer-2.5', 'x', plugin_mounted=False, effort='high')

    def test_driver_is_mounted_read_only(self):
        m = _agents.get('cursor').runtime_mounts()
        self.assertEqual(m, ['-v', f'{_agents.CURSOR_DRIVER_SRC}:{_agents.CURSOR_DRIVER_IN}:ro'])
        self.assertTrue(os.path.isfile(_agents.CURSOR_DRIVER_SRC))
        self.assertEqual(_agents.get('codex').runtime_mounts(), [])

    def test_subscription_copies_the_login_per_cell(self):
        with tempfile.TemporaryDirectory() as d:
            auth = os.path.join(d, 'auth.json')
            with open(auth, 'w') as f:
                f.write('{"accessToken": "a", "refreshToken": "r"}')
            cell = os.path.join(d, 'cell')
            env = {'CURSOR_API_KEY': 'billed'}
            with mock.patch.dict(os.environ, {'LEOBENCH_CURSOR_AUTH': auth}):
                route, names, mounts = _agents.get('cursor').credential(
                    'subscription', env, None, cell, lambda n: None)
            self.assertEqual((route, names), ('subscription', []))
            self.assertNotIn('CURSOR_API_KEY', env)             # no fallback to a billed key
            staged = os.path.join(cell, '_cursor', 'config', 'auth.json')
            self.assertTrue(os.path.isfile(staged))
            self.assertNotEqual(os.path.realpath(staged), os.path.realpath(auth))
            self.assertIn(f'{os.path.dirname(staged)}:/home/cell/.config/cursor', mounts)

    def test_subscription_without_login_raises(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {'LEOBENCH_CURSOR_AUTH': os.path.join(d, 'none.json')}), \
                self.assertRaises(_agents.CredentialError):
            _agents.get('cursor').credential('subscription', {}, None, d, lambda n: None)

    def test_plan_error_is_rate_limited_only_when_the_driver_failed(self):
        t = 'ActionRequiredError: Model unavailable on Free'
        self.assertEqual(run_cell.cell_status('cursor', 4, t, '', None), 'rate-limited')
        # The same words in code the agent wrote, on a clean turn, are not a limit.
        self.assertEqual(run_cell.cell_status('cursor', 0, t, '+x', None), 'ok')


class CursorTtyTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        os.makedirs(os.path.join(self.home.name, '.cursor'))
        for name, val in (('HOME', self.home.name),
                          ('EVENTS', os.path.join(self.home.name, '.cursor', 'ev.jsonl'))):
            p = mock.patch.object(cursor_tty, name, val)
            p.start()
            self.addCleanup(p.stop)

    def ev(self, event, t):
        return {'t': t, 'event': event}

    def test_turn_not_over_before_any_stop(self):
        self.assertFalse(cursor_tty.turn_over([self.ev('sessionStart', 0)], 1000, True, 1000))

    def test_turn_ended_closes_after_settling(self):
        evs = [self.ev('sessionStart', 0), self.ev('stop', 10)]
        self.assertFalse(cursor_tty.turn_over(evs, 10 + cursor_tty.SETTLE_S - 1, True, 1000))
        self.assertTrue(cursor_tty.turn_over(evs, 10 + cursor_tty.SETTLE_S, True, 1000))

    def test_settling_is_timed_from_the_plugin_going_idle(self):
        # The first turn's turn_ended is there while LeoPrevent reviews; its follow-up lands
        # only after the review exits. A stop long ago must not close it the moment it exits.
        evs = [self.ev('stop', 10)]
        self.assertFalse(cursor_tty.turn_over(evs, 1000, True, 1))
        self.assertTrue(cursor_tty.turn_over(evs, 1000, True, cursor_tty.SETTLE_S))

    def test_follow_up_turn_keeps_it_open(self):
        # LeoPrevent's stop answered with a follow-up: no turn_ended yet, and the fix turn may
        # think quietly for longer than any short grace period.
        evs = [self.ev('stop', 10)]
        self.assertFalse(cursor_tty.turn_over(evs, 10 + 60, False, 1000))
        self.assertTrue(cursor_tty.turn_over(evs, 10 + cursor_tty.FALLBACK_S, False, 1000))

    def test_activity_after_stop_without_turn_ended_keeps_it_open(self):
        evs = [self.ev('stop', 10), self.ev('afterFileEdit', 12)]
        self.assertFalse(cursor_tty.turn_over(evs, 10000, False, 10000))

    def test_running_review_keeps_it_open(self):
        self.assertFalse(cursor_tty.turn_over([self.ev('stop', 0)], 1000, True, None))

    def test_rewake_waits_for_the_fix_turns_stop(self):
        # Grok 4.7 High, 2026-10-31: LeoPrevent re-woke the agent at 434.8, the first turn's
        # turn_ended was still the last transcript record, and closing 10s later aborted the fix.
        evs = [self.ev('stop', 419.0)]
        self.assertFalse(cursor_tty.turn_over(evs, 445.0, True, 10.2, rewoke_at=434.8))
        self.assertFalse(cursor_tty.turn_over(evs, 434.8 + 300, True, 300, rewoke_at=434.8))
        # The fix turn stopped (and was reviewed clean): over once it settles.
        evs += [self.ev('afterFileEdit', 480.0), self.ev('stop', 500.0)]
        self.assertFalse(cursor_tty.turn_over(evs, 505.0, True, 5, rewoke_at=434.8))
        self.assertTrue(cursor_tty.turn_over(evs, 510.0, True, 10, rewoke_at=434.8))

    def test_rewake_without_a_fix_turn_gives_up_after_the_timeout(self):
        evs = [self.ev('stop', 0)]
        t = 5 + cursor_tty.REWAKE_TIMEOUT_S
        self.assertFalse(cursor_tty.turn_over(evs, t - 1, True, t, rewoke_at=5))
        self.assertTrue(cursor_tty.turn_over(evs, t, True, t, rewoke_at=5))

    def test_last_rewake_reads_the_plugin_log(self):
        log = os.path.join(self.home.name, 'client.log')
        with mock.patch.object(cursor_tty, 'PLUGIN_LOG', log):
            self.assertIsNone(cursor_tty.last_rewake())
            with open(log, 'w') as f:
                f.write('{"time":"2026-10-31T05:43:39.554046219Z","level":"INFO","msg":"dependency check: done"}\n')
                f.write('{"time":"2026-10-31T05:43:54.849020171Z","level":"INFO","msg":"review fired, re-waking agent"}\n')
                f.write('not json review fired, re-waking agent\n')
            self.assertAlmostEqual(cursor_tty.last_rewake(), 1793425434.849020, places=3)

    def test_turn_ended_reads_the_last_transcript_record(self):
        d = os.path.join(self.home.name, '.cursor', 'projects', 'w', 'agent-transcripts', 'c')
        os.makedirs(d)
        path = os.path.join(d, 'c.jsonl')
        with mock.patch.object(cursor_tty, 'TRANSCRIPTS', os.path.join(
                self.home.name, '.cursor', 'projects', '*', 'agent-transcripts', '**', '*.jsonl')):
            with open(path, 'w') as f:
                f.write('{"role":"user","message":{"content":[]}}\n')
            self.assertFalse(cursor_tty.turn_ended())
            with open(path, 'a') as f:
                f.write('{"type":"turn_ended","status":"success"}\n')
            self.assertTrue(cursor_tty.turn_ended())

    def test_hook_records_and_replies_empty(self):
        stdin = io.StringIO(json.dumps({'hook_event_name': 'stop', 'status': 'completed',
                                        'input_tokens': 5, 'prompt': 'not kept'}))
        out = io.StringIO()
        with mock.patch.object(sys, 'stdin', stdin), mock.patch.object(sys, 'stdout', out):
            self.assertEqual(cursor_tty.hook('stop'), 0)
        self.assertEqual(json.loads(out.getvalue()), {})
        (e,) = cursor_tty.read_events()
        self.assertEqual((e['event'], e['status'], e['input_tokens']), ('stop', 'completed', 5))
        self.assertNotIn('prompt', e)

    def read(self, name):
        with open(os.path.join(self.home.name, '.cursor', name)) as f:
            return json.load(f)

    def test_configure_writes_user_level_hooks_and_deny_list(self):
        cursor_tty.configure(deny_web=True)
        hooks = self.read('hooks.json')
        self.assertEqual(set(hooks['hooks']), set(cursor_tty.TRACKED))
        self.assertIn('stop', hooks['hooks'])
        cfg = self.read('cli-config.json')
        self.assertEqual(cfg['permissions']['deny'], ['WebFetch(*)'])
        cursor_tty.configure(deny_web=False)
        cfg = self.read('cli-config.json')
        self.assertEqual(cfg['permissions']['deny'], [])


if __name__ == '__main__':
    unittest.main()
