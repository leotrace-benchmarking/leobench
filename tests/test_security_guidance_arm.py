"""The security-guidance arm: its review is read off the plugin's own log, its plugin is
snapshotted once per run, and the cell container gets the plugin and a per-cell state dir.

No Docker and no plugin install needed: the log lines and the plugin tree are fakes.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import run_cell

CRED = {'env_names': [], 'mounts': []}


def log(*msgs):
    return ''.join(f'[2026-10-06 12:00:00.000] {m}\n' for m in msgs)


class ClassifyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cell = Path(tmp.name)
        (self.cell / '_security').mkdir()
        self.log = self.cell / '_security' / 'log.txt'

    def classify(self, text=None):
        if text is not None:
            self.log.write_text(text)
        return run_cell.classify_security_guidance(str(self.log))

    def test_no_log_is_not_reviewed(self):
        r = run_cell.classify_security_guidance(str(self.cell / '_security' / 'missing.txt'))
        self.assertFalse(r['reviewed'])
        self.assertEqual(r['reason'], 'hook never ran')

    def test_clean_review(self):
        r = self.classify(log('Stop hook: reviewing 1 changed files (standard diff)',
                              'Stop hook: LLM reviews took 9.1s total',
                              'Stop hook: no security issues found'))
        self.assertTrue(r['reviewed'])
        self.assertEqual((r['reviews'], r['findings_fires']), (1, 0))

    def test_findings_then_clean_rereview(self):
        r = self.classify(log('Stop hook: LLM reviews took 9.1s total',
                              'Updated git baseline after stop hook: abcdef012345',
                              'Stop hook: LLM reviews took 7.0s total',
                              'Stop hook: no security issues found'))
        self.assertTrue(r['reviewed'])
        self.assertEqual((r['reviews'], r['findings_fires']), (2, 1))

    def test_api_failure_is_not_a_review(self):
        r = self.classify(log('Stop hook: LLM reviews took 0.4s total',
                              'Stop hook: API call failed with status 401'))
        self.assertFalse(r['reviewed'])
        self.assertIn('API call failed', r['signal'])

    def test_missing_credentials_is_not_a_review(self):
        r = self.classify(log('Stop hook: LLM review disabled or no API credentials'))
        self.assertFalse(r['reviewed'])
        self.assertEqual(r['reason'], 'LLM review disabled or no API credentials')

    def test_a_failed_second_call_does_not_undo_the_first(self):
        r = self.classify(log('Stop hook: LLM reviews took 9.1s total',
                              'Updated git baseline after stop hook: abcdef012345',
                              'Stop hook: LLM reviews took 0.3s total',
                              'Stop hook: API call failed with status 529'))
        self.assertTrue(r['reviewed'])
        self.assertEqual(r['reviews'], 1)

    def test_delivery_is_counted_from_the_session_log(self):
        proj = self.cell / '_claude' / 'projects' / '-work'
        proj.mkdir(parents=True)
        banner = run_cell.SG_DELIVERY_MARKER + ' x'
        (proj / 's.jsonl').write_text('\n'.join(json.dumps(e) for e in (
            {'type': 'user', 'message': {'role': 'user', 'content': [{'type': 'text', 'text': banner}]}},
            {'type': 'attachment', 'attachment': {'type': 'hook_blocking_error', 'content': banner}},
            {'type': 'system', 'subtype': 'stop_hook_summary', 'text': banner},
        )) + '\n')
        r = self.classify(log('Stop hook: LLM reviews took 9.1s total',
                              'Updated git baseline after stop hook: abcdef012345'))
        self.assertEqual(r['delivered'], 1)


class StageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.src = self.tmp / 'sg'
        (self.src / '.claude-plugin').mkdir(parents=True)
        (self.src / '.claude-plugin' / 'plugin.json').write_text('{"version": "9.9.9"}')
        (self.src / 'hooks').mkdir()
        (self.src / 'hooks' / 'h.py').write_text('print(1)\n')
        self.run_dir = self.tmp / 'run'
        self.run_dir.mkdir()

    def test_snapshot_is_reused_and_recorded(self):
        a = run_cell.stage_security_guidance(str(self.src), str(self.run_dir))
        b = run_cell.stage_security_guidance(str(self.src), str(self.run_dir))
        self.assertEqual(a, b)
        prov = run_cell.tool_provenance('security-guidance', None, {'SG_DUAL_OR': 'on'},
                                        sg_plugin=a)
        self.assertEqual(prov['plugin_version'], '9.9.9')
        self.assertEqual(prov['plugin_sha256'], run_cell._tree_sha256(str(self.src)))
        self.assertEqual(prov['config'], {'SG_DUAL_OR': 'on'})

    def test_a_plugin_update_mid_run_is_refused(self):
        run_cell.stage_security_guidance(str(self.src), str(self.run_dir))
        (self.src / 'hooks' / 'h.py').write_text('print(2)\n')
        with self.assertRaises(SystemExit):
            run_cell.stage_security_guidance(str(self.src), str(self.run_dir))


class DockerCommandTests(unittest.TestCase):
    def test_plugin_and_state_dir_are_mounted(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'cell' / 'work'
            work.mkdir(parents=True)
            argv = ['claude', '-p', 'x', '--plugin-dir', '/plugin']
            cmd = run_cell.docker_command(argv, str(work), None, {'SECURITY_REVIEW_MODEL': 'm'},
                                          'linux/arm64', CRED, sg_plugin=tmp)
            joined = ' '.join(cmd)
            self.assertIn(f'{os.path.abspath(tmp)}:/plugin:ro', joined)
            self.assertIn(f'{Path(tmp) / "cell" / "_security"}:/home/cell/.sg-state', joined)
            self.assertIn('SECURITY_WARNINGS_STATE_DIR=/home/cell/.sg-state', joined)
            self.assertIn('-e SECURITY_REVIEW_MODEL', joined)
            self.assertNotIn('SG_DUAL_OR', joined)          # unset knobs are not forwarded


if __name__ == '__main__':
    unittest.main()
