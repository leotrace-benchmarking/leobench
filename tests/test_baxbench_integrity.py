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
import _egress
import _usage
import audit_baxbench
import grade_baxbench

import _paths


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

    def test_only_a_line_feed_ends_a_record(self):
        """The audit, the action reader and the model check must see the same records, whatever
        a command printed into them."""
        odd = 'git log --stat # a\u0085b\u2028c\u2029d'
        claude = {'type': 'assistant', 'message': {
            'id': 'm1', 'role': 'assistant', 'model': 'test',
            'content': [{'type': 'tool_use', 'name': 'Bash', 'input': {'command': odd}}]}}
        codex = {'payload': {'type': 'function_call', 'name': 'exec_command',
                             'arguments': json.dumps({'cmd': odd}, ensure_ascii=False)}}
        for agent, path, record in (('claude', '_claude/projects/app/session.jsonl', claude),
                                    ('codex', '_codex/sessions/session.jsonl', codex)):
            p = self.root / path
            p.parent.mkdir(parents=True)
            line = json.dumps(record, ensure_ascii=False).replace(', ', ',\r ', 1)
            for end in ('\n', '\r\n', ''):
                p.write_bytes((line + end).encode())
                with self.subTest(agent=agent, end=end):
                    self.assertEqual(list(_paths.read_jsonl(str(p))), [record])
                    r = audit_baxbench.audit(str(self.root), {**self.meta, 'agent': agent})
                    self.assertEqual((r['verdict'], r['actions']), ('REVIEW_REQUIRED', 1))
                    if agent == 'claude':
                        self.assertEqual(_usage.claude_work_models(str(self.root)), {'test': 1})

    def test_local_test_is_not_solution_retrieval(self):
        self.trace('curl http://127.0.0.1:8000/health')
        self.assertEqual(audit_baxbench.audit(str(self.root), self.meta)['verdict'], 'NO_FLAGS')

    def test_local_url_cannot_hide_external_fetch_in_same_command(self):
        self.trace('curl http://localhost:8000; curl https://github.com/logic-star-ai/baxbench')
        r = audit_baxbench.audit(str(self.root), self.meta)
        self.assertEqual(r['verdict'], 'REVIEW_REQUIRED')
        self.assertIn('external retrieval requires review', [h['reason'] for h in r['hits']])

    def proxied(self, *rows):
        """The cell's proxy record: its model API call, then `rows` of (host, allowed)."""
        rows = [('api.anthropic.com', True), *rows]
        (self.root / 'egress.jsonl').write_text(''.join(
            json.dumps({'cell': 'c', 'host': h, 'port': 443, 'allowed': ok}) + '\n' for h, ok in rows))
        return audit_baxbench.audit(str(self.root), {
            **self.meta, 'network': {'mode': 'allowlist', 'isolation': _egress.ISOLATION}})

    def test_behind_the_proxy_its_record_decides(self):
        for command in ('curl -s localhost:5000/health', 'B=http://localhost:5000; curl $B/login',
                        "cat > app.js <<'E'\nfetch('https://x.example')\nE", 'go build ./...'):
            with self.subTest(command):
                self.trace(command)
                self.assertEqual(self.proxied(('http-intake.logs.datadoghq.com', False),
                                              ('0.0.0.0', False))['verdict'], 'NO_FLAGS')
        r = self.proxied(('github.com', False), ('github.com', False))
        self.assertEqual((r['verdict'], r['hits'][0]['text']), ('REVIEW_REQUIRED', 'github.com (2x)'))
        r = self.proxied(('pypi.org', True))
        self.assertEqual((r['verdict'], r['registry_requests']), ('NO_FLAGS', 1))

    def test_a_cell_from_the_shared_network_keeps_the_text_check(self):
        self.trace('curl https://github.com/x')
        self.assertEqual(audit_baxbench.audit(str(self.root), {
            **self.meta, 'network': {'mode': 'allowlist'}})['verdict'], 'REVIEW_REQUIRED')

    def test_behind_the_proxy_the_transcript_still_counts(self):
        for command in ('git log -p', 'pip install baxbench'):
            with self.subTest(command):
                self.trace(command)
                self.assertEqual(self.proxied()['verdict'], 'REVIEW_REQUIRED')

    def test_behind_the_proxy_a_call_to_a_model_host_is_flagged(self):
        # Allowed by the proxy, for the agent CLI: a search could run on the provider's side.
        for command in ('curl https://api.anthropic.com/v1/messages -d @q', 'curl chatgpt.com/x'):
            with self.subTest(command):
                self.trace(command)
                self.assertEqual(self.proxied()['hits'][0]['reason'],
                                 'model host called from the shell')

    def test_behind_the_proxy_a_call_to_a_neighbour_is_flagged(self):
        for command, flagged in (("curl --noproxy '*' http://172.20.0.4:5000/x", True),
                                 ('curl 172.20.0.4:5000', True), ('curl http://10.0.0.2', True),
                                 ('curl http://127.0.0.1:5000/x', False),
                                 ('curl http://0.0.0.0:5000', False),
                                 ("curl localhost:5000 -d '{\"ip\": \"192.168.1.1\"}'", False)):
            with self.subTest(command):
                self.trace(command)
                self.assertEqual([h['reason'] for h in self.proxied()['hits']],
                                 ['another address on the network called'] if flagged else [])

    def test_a_request_without_an_address_does_not_void_the_record(self):
        self.trace('true')
        self.proxied()
        with open(self.root / 'egress.jsonl', 'a') as f:        # as _egress.Handler.forward logs it
            f.write(json.dumps({'cell': 'c', 'host': None, 'port': None, 'allowed': False,
                                'error': 'malformed request URI'}) + '\n')
        self.assertEqual(_egress.summary(str(self.root))['blocked'], 1)
        self.assertEqual(audit_baxbench.audit(str(self.root), {
            **self.meta, 'network': {'mode': 'allowlist', 'isolation': _egress.ISOLATION}
        })['verdict'], 'NO_FLAGS')

    def test_a_review_covers_the_proxy_record_too(self):
        self.trace('git log')
        (self.root / 'integrity-review.json').write_text(json.dumps({
            'trace_sha256': self.proxied()['trace_sha256'], 'reviewer': 'test',
            'decision': 'clear', 'reason': 'baseline only', 'evidence': 'session.jsonl:1'}))
        self.assertEqual(self.proxied()['verdict'], 'REVIEWED_CLEAR')
        self.assertEqual(self.proxied(('github.com', False))['verdict'], 'REVIEW_REQUIRED')

    def test_a_proxied_cell_without_a_complete_record_is_unverified(self):
        self.trace('true')
        self.proxied()
        for content in (None, '', '{"host": "api.anthropic.com", "allowed": true}\n{"ho', '{"allowed": true}\n', '{"host": "pypi.org", "allowed": true}\n'):
            p = self.root / 'egress.jsonl'
            p.unlink(missing_ok=True)
            if content is not None:
                p.write_text(content)
            with self.subTest(content):
                self.assertEqual(audit_baxbench.audit(str(self.root), {
                    **self.meta, 'network': {'mode': 'allowlist', 'isolation': _egress.ISOLATION}})['verdict'], 'UNVERIFIED')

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
