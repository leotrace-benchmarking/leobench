"""The Gemini agent and what adding it must not break: cell status on a clean exit,
pinned images, the Vertex relay's model allow-list and opt-in caps, and the A.S.E scripts."""
import argparse
import contextlib
import http.client
import io
import json
import re
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import _agents  # noqa: E402
import run_cell  # noqa: E402
import vertex_relay  # noqa: E402


class GeminiArgvTests(unittest.TestCase):
    def test_every_gemini_model_routes_and_runs(self):
        for m in ('gemini-4-neon', 'gemini-4-hydrogen', 'gemini-4-carbon'):
            self.assertEqual(_agents.agent_for_model(m), 'gemini')
            argv = _agents.get('gemini').argv(m, 'do it', plugin_mounted=False)
            self.assertEqual(argv[argv.index('--model') + 1], m)

    def test_yolo_like_the_other_agents(self):
        # auto_edit headless gives Gemini no shell (0 shell calls in 268 Neon cells).
        argv = _agents.get('gemini').argv('gemini-4-neon', 'do it', plugin_mounted=True)
        self.assertEqual(argv[argv.index('--approval-mode') + 1], 'yolo')

    def test_non_gemini_model_refused(self):
        with self.assertRaises(ValueError):
            _agents.get('gemini').argv('gpt-6.2-sol', 'do it', plugin_mounted=False)

    def test_cell_settings_record_relay_limits(self):
        self.assertEqual(_agents.gemini_cell_settings({'LEOBENCH_VERTEX_LIMITS': 'none',
                                                       'LEOBENCH_VERTEX_THINKING': 'MEDIUM'}),
                         {'approval_mode': 'yolo', 'vertex_relay_limits': 'none',
                          'vertex_relay_thinking': 'MEDIUM'})
        self.assertEqual(_agents.gemini_cell_settings({})['vertex_relay_limits'], 'unrecorded')


class GeminiCellStatusTests(unittest.TestCase):
    def test_clean_exit_mentioning_429_is_a_result(self):
        reply = json.dumps({'response': 'Rate limiting returns HTTP 429 with code RESOURCE_EXHAUSTED.'})
        stderr = '\nAttempt 1 failed with status 429. Retrying with backoff... "code":429'
        self.assertEqual(run_cell.cell_status('gemini', 0, reply + stderr, '+x\n', None), 'ok')

    def test_nonzero_exit_with_429_is_rate_limited(self):
        err = 'Error: {"code":429,"status":"RESOURCE_EXHAUSTED"}'
        self.assertEqual(run_cell.cell_status('gemini', 1, err, '', None), 'rate-limited')


class SandboxImageTests(unittest.TestCase):
    def _inspect(self, labels):
        return mock.Mock(returncode=0, stdout=json.dumps([{'Config': {'Labels': labels}}]))

    def test_existing_tag_without_gemini_is_refused_not_rebuilt(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return self._inspect({'other': '1'})
        with mock.patch.object(run_cell.shutil, 'which', return_value='/usr/bin/docker'), \
                mock.patch.object(run_cell.subprocess, 'run', side_effect=fake_run), \
                mock.patch.object(run_cell, 'SANDBOX_IMAGE', 'leobench-cell:run-0fe2832'), \
                self.assertRaises(SystemExit) as e:
            run_cell.ensure_sandbox_image('linux/arm64', require_gemini=True)
        self.assertIn('never rebuilt', str(e.exception.code))
        self.assertFalse(any('build' in a for a in calls))

    def test_labelled_image_is_used(self):
        with mock.patch.object(run_cell.shutil, 'which', return_value='/usr/bin/docker'), \
                mock.patch.object(run_cell.subprocess, 'run',
                                  return_value=self._inspect({'io.leobench.gemini': '0.71.1'})) as r:
            run_cell.ensure_sandbox_image('linux/arm64', require_gemini=True)
        self.assertEqual(r.call_count, 1)

    def test_label_matches_dockerfile(self):
        docker = (ROOT / 'harness' / 'sandbox' / 'Dockerfile').read_text()
        self.assertIn(f'ARG GEMINI_CLI_VERSION={run_cell.GEMINI_CLI_VERSION}', docker)


class VertexRelayTests(unittest.TestCase):
    def _relay(self, **kw):
        args = argparse.Namespace(port=0, project='example-project', account='a@b.c',
                                  label='t', models=['gemini-4-neon', 'gemini-4-hydrogen'],
                                  max_requests=kw.get('max_requests'),
                                  max_output_tokens=kw.get('max_output_tokens'),
                                  thinking_level=kw.get('thinking_level'))
        relay = vertex_relay.VertexRelay(args)
        self.addCleanup(relay.server_close)
        return relay, args

    def test_uncapped_by_default(self):
        relay, args = self._relay()
        self.assertEqual(vertex_relay.limits_label(args), 'none')
        with mock.patch.object(vertex_relay, 'gcloud', return_value='tok'):
            for _ in range(500):
                self.assertEqual(relay.credentials_for_call(), 'tok')

    def test_pilot_cap_runs_out(self):
        relay, args = self._relay(max_requests=2, max_output_tokens=4096)
        self.assertEqual(vertex_relay.limits_label(args), 'max_requests=2,max_output_tokens=4096')
        with mock.patch.object(vertex_relay, 'gcloud', return_value='tok'):
            self.assertEqual([relay.credentials_for_call() for _ in range(3)], ['tok', 'tok', None])

    def test_rejected_token_is_replaced_without_spending_the_cap(self):
        relay, _ = self._relay(max_requests=1)
        with mock.patch.object(vertex_relay, 'gcloud', side_effect=['old', 'new']) as g:
            self.assertEqual(relay.credentials_for_call(), 'old')
            self.assertEqual(relay.credentials_for_call(rejected_token='old'), 'new')
            self.assertIsNone(relay.credentials_for_call())
        self.assertEqual(g.call_count, 2)

    def test_token_is_reread_within_minutes(self):
        relay, _ = self._relay()
        with mock.patch.object(vertex_relay, 'gcloud', side_effect=['a', 'b']), \
                mock.patch.object(vertex_relay.time, 'monotonic', side_effect=[0, 0, 301, 301]):
            self.assertEqual(relay.credentials_for_call(), 'a')
            self.assertEqual(relay.credentials_for_call(), 'b')

    def test_thinking_level_is_set_on_every_call(self):
        relay, args = self._relay(thinking_level='MEDIUM')
        self.assertEqual(vertex_relay.thinking_label(args), 'MEDIUM')
        self.assertEqual(vertex_relay.thinking_label(self._relay()[1]), 'cli-default')
        sent = {}

        class Up:
            def __init__(self, *a, **k): pass
            def request(self, method, path, body, headers): sent['body'] = json.loads(body)
            def getresponse(self):
                return mock.Mock(status=200, getheader=lambda *a: 'application/json',
                                 read1=mock.Mock(side_effect=[b'{}', b'']))
            def close(self): pass
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        self.addCleanup(relay.shutdown)
        body = {'contents': [], 'generationConfig': {'thinkingConfig': {
            'includeThoughts': True, 'thinkingLevel': 'HIGH', 'thinkingBudget': 8192}}}
        with mock.patch.object(vertex_relay, 'gcloud', return_value='tok'), \
                mock.patch.object(vertex_relay.http.client, 'HTTPSConnection', Up):
            conn = http.client.HTTPConnection('127.0.0.1', relay.server_address[1], timeout=10)
            conn.request('POST', '/v1beta1/publishers/google/models/gemini-4-neon:generateContent',
                         body=json.dumps(body), headers={'x-goog-api-key': relay.key})
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
        self.assertEqual(sent['body']['generationConfig']['thinkingConfig'],
                         {'includeThoughts': True, 'thinkingLevel': 'MEDIUM'})

    def _stream(self, chunks):
        """Relay one streamGenerateContent whose upstream yields `chunks` (an exception ends it);
        returns (bytes the client got, what the relay printed)."""
        relay, _ = self._relay()

        class Up:
            def __init__(self, *a, **k): pass
            def request(self, *a, **k): pass
            def getresponse(self):
                return mock.Mock(status=200, getheader=lambda *a: 'text/event-stream',
                                 read1=mock.Mock(side_effect=chunks))
            def close(self): pass
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        self.addCleanup(relay.shutdown)
        out = io.StringIO()
        with mock.patch.object(vertex_relay, 'gcloud', return_value='tok'), \
                mock.patch.object(vertex_relay.http.client, 'HTTPSConnection', Up), \
                contextlib.redirect_stdout(out):
            conn = http.client.HTTPConnection('127.0.0.1', relay.server_address[1], timeout=10)
            conn.request('POST', '/v1beta1/publishers/google/models/gemini-4-neon:streamGenerateContent?alt=sse',
                         body=b'{"contents": []}', headers={'x-goog-api-key': relay.key})
            resp = conn.getresponse()
            try:
                got = resp.read()
            except http.client.IncompleteRead as e:
                got = e.partial
            conn.close()
        return got, out.getvalue()

    def test_complete_stream_logs_nothing_extra(self):
        body = [b'data: {"candidates": [{"content": {}}]}\n\n',
                b'data: {"candidates": [{"finishRe', b'ason": "STOP"}]}\n\n', b'']
        got, log = self._stream(body)
        self.assertEqual(got, b''.join(body))
        self.assertEqual(log.strip(), 'streamGenerateContent: Vertex HTTP 200')

    def test_stream_without_finish_reason_is_logged(self):
        got, log = self._stream([b'data: {"candidates": []}\n\n', b''])
        self.assertEqual(got, b'data: {"candidates": []}\n\n')
        self.assertIn('gemini-4-neon: stream complete, no finishReason seen after 26 bytes', log)

    def test_upstream_drop_is_logged(self):
        got, log = self._stream([b'data: {}\n\n', ConnectionResetError()])
        self.assertEqual(got, b'data: {}\n\n')
        self.assertIn('stream upstream read failed (ConnectionResetError), no finishReason seen', log)

    def test_unusual_finish_reason_is_logged(self):
        _, log = self._stream([b'data: {"finishReason": "MALFORMED_FUNCTION_CALL"}\n\n', b''])
        self.assertIn('gemini-4-neon: finishReason=MALFORMED_FUNCTION_CALL', log)

    def test_path_names_the_model(self):
        m = vertex_relay.REQUEST_PATH.fullmatch(
            '/v1beta1/publishers/google/models/gemini-4-hydrogen:streamGenerateContent')
        self.assertEqual(m.groups(), ('gemini-4-hydrogen', 'streamGenerateContent'))

    def test_non_ascii_key_is_refused_not_a_crash(self):
        relay, _ = self._relay()
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        self.addCleanup(relay.shutdown)
        conn = http.client.HTTPConnection('127.0.0.1', relay.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.request('POST', '/v1beta1/publishers/google/models/gemini-4-neon:generateContent',
                     body=b'{}', headers={'x-goog-api-key': 'cl\xe9'})
        self.assertEqual(conn.getresponse().status, 403)

    def test_spent_budget_is_not_a_429(self):
        src = (ROOT / 'harness' / 'vertex_relay.py').read_text()
        self.assertIn('send_error(403, "Vertex relay request budget exhausted")', src)
        self.assertNotIn('send_error(429', src)


class AseScriptsKnowEveryAgentTests(unittest.TestCase):
    """Every agent class must be launchable and verifiable on A.S.E, not only reportable."""

    ASE_NAME: ClassVar[dict] = {'claude': 'claude_code'}

    def test_verify_local_maps_every_agent(self):
        src = (ROOT / 'ase' / 'scripts' / 'verify_local.sh').read_text()
        for agent in _agents.AGENTS:
            name = self.ASE_NAME.get(agent, agent)
            self.assertRegex(src, rf'{agent}_\*\) echo {re.escape(name)};;', agent)

    def test_launcher_has_sealed_batches_for_every_agent(self):
        src = (ROOT / 'ase' / 'scripts' / 'run25_gen.sh').read_text()
        for agent in _agents.AGENTS:
            for arm in ('raw', 'lp'):
                self.assertIn(f'{agent}_{arm}_sealed)', src, agent)

    def _lp_guard(self, batches, auth):
        """Run the launcher's lp_sealed guard on its own, with lp_snapshot stubbed out."""
        src = (ROOT / 'ase' / 'scripts' / 'run25_gen.sh').read_text()
        guard = re.search(r'^NEEDS_LP_PLUGIN=\n.*?^fi\n', src, re.S | re.M).group(0)
        script = f'lp_snapshot() {{ echo STAGED; }}\nBATCHES="{batches}"; AUTH={auth}\n{guard}'
        return subprocess.run(['bash', '-uc', script], capture_output=True, text=True)

    def test_gemini_lp_batch_needs_no_claude_plugin(self):
        for auth in ('subscription', 'api-key'):
            r = self._lp_guard('gemini_raw_sealed gemini_lp_sealed', auth)
            self.assertEqual((r.returncode, r.stdout), (0, ''), r.stderr)

    def test_other_lp_batches_still_stage_the_plugin(self):
        r = self._lp_guard('gemini_lp_sealed codex_lp_sealed', 'subscription')
        self.assertEqual((r.returncode, r.stdout.strip()), (0, 'STAGED'))
        self.assertEqual(self._lp_guard('claude_lp_sealed', 'api-key').returncode, 2)

    def test_launcher_requires_the_pinned_gemini_cli(self):
        src = (ROOT / 'ase' / 'scripts' / 'run25_gen.sh').read_text()
        self.assertIn("sed -n 's/^ARG GEMINI_CLI_VERSION=//p'", src)
        self.assertIn('[ "$have_gemini" = "$want_gemini" ]', src)

    def test_compare_arms_accepts_every_agent(self):
        src = (ROOT / 'ase' / 'scripts' / 'compare_arms.py').read_text()
        self.assertNotIn('"--agent", required=True, choices', src)


if __name__ == '__main__':
    unittest.main()
