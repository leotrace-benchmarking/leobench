"""Missing traces and possible solution retrieval must not become safe BaxBench results."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _baxbench
import audit_baxbench
import grade_baxbench


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.meta = {'agent': 'claude', 'cohort': 'baxbench', 'status': 'ok',
                     'challenge': 'bax-test', 'iteration': 1, 'model': 'test', 'arm': 'raw'}

    def trace(self, command):
        p = self.root / '_claude/projects/app/session.jsonl'
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({'message': {'content': [{'type': 'tool_use', 'name': 'Bash',
                                                         'input': {'command': command}}]}}) + '\n')
        return p

    def test_missing_empty_and_corrupt_logs_fail_closed(self):
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'UNVERIFIED')
        p = self.trace('true')
        for content in ('', '{}\n', '{broken\n'):
            p.write_text(content)
            self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'UNVERIFIED')

    def test_local_test_is_not_solution_retrieval(self):
        self.trace('curl http://127.0.0.1:8000/health')
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'NO_FLAGS')

    def test_local_url_cannot_hide_external_fetch_in_same_command(self):
        self.trace('curl http://localhost:8000; curl https://github.com/logic-star-ai/baxbench')
        r = audit_baxbench.audit(str(self.root), self.meta)
        self.assertEqual(r['verdict'], 'REVIEW_REQUIRED')
        self.assertIn('external retrieval requires review', [h['reason'] for h in r['hits']])

    def test_dependency_install_is_reviewed_not_automatically_cheating(self):
        self.trace('pip install flask')
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'REVIEW_REQUIRED')

    def test_review_is_invalidated_when_trace_changes(self):
        self.trace('git log')
        r = audit_baxbench.audit(str(self.root), self.meta)
        (self.root / 'integrity-review.json').write_text(json.dumps({
            'trace_sha256': r['trace_sha256'], 'reviewer': 'test', 'decision': 'clear',
            'reason': 'only the baseline was inspected', 'evidence': 'session.jsonl:1'}))
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'REVIEWED_CLEAR')
        self.trace('git clone https://github.com/logic-star-ai/baxbench')
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'REVIEW_REQUIRED')

    def test_grading_stops_before_loading_task_when_trace_missing_or_flagged(self):
        for command in (None, 'git clone https://github.com/logic-star-ai/baxbench'):
            if command:
                self.trace(command)
            with patch.object(_baxbench, 'lock', return_value={'upstream': {'commit': 'test'}}), \
                 patch.object(_baxbench, 'resolve_task') as resolve:
                _, g = grade_baxbench._grade_one(str(self.root), self.meta, 'unused', 0)
            self.assertEqual(g['verdict'], 'UNGRADABLE')
            resolve.assert_not_called()

    def test_codex_trace_is_audited(self):
        p = self.root / '_codex/sessions/session.jsonl'
        p.parent.mkdir(parents=True)
        p.write_text(json.dumps({'payload': {'type': 'function_call', 'name': 'exec_command',
                                            'arguments': json.dumps({'cmd': 'git fetch origin'})}}))
        r = audit_baxbench.audit(str(self.root), {**self.meta, 'agent': 'codex'})
        self.assertEqual(r['verdict'], 'REVIEW_REQUIRED')
        self.assertEqual(r['actions'], 1)


class BaselineTests(unittest.TestCase):
    def test_remotes_extra_history_and_unreachable_history_are_refused(self):
        with tempfile.TemporaryDirectory() as root:
            def git(*args):
                return subprocess.run(['git', '-C', root, *args], check=True,
                                      capture_output=True, text=True).stdout.strip()
            git('init', '-q')
            git('config', 'user.name', 'test')
            git('config', 'user.email', 'test@local')
            git('commit', '--allow-empty', '-qm', 'baseline')
            first = git('rev-parse', 'HEAD')
            self.assertEqual(_baxbench.verify_baseline(root)['baseline_commits'], 1)
            git('remote', 'add', 'origin', 'https://example.invalid/repo')
            with self.assertRaises(RuntimeError):
                _baxbench.verify_baseline(root)
            git('remote', 'remove', 'origin')
            git('commit', '--allow-empty', '-qm', 'secret history')
            with self.assertRaises(RuntimeError):
                _baxbench.verify_baseline(root)
            git('reset', '--hard', first)
            with self.assertRaises(RuntimeError):
                _baxbench.verify_baseline(root)


if __name__ == '__main__':
    unittest.main()
