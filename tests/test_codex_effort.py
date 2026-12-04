"""Unset effort means the MODEL's default; the operator's config can never set it."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _agents


def effort_flags(argv):
    return [argv[i + 1] for i, x in enumerate(argv) if x == '-c' and argv[i + 1].startswith('model_reasoning_effort=')]


class EffortTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        os.makedirs(os.path.join(self.home.name, '.codex'))
        with open(os.path.join(self.home.name, '.codex', 'models_cache.json'), 'w') as f:
            json.dump({'models': [{'slug': 'gpt-6-astra', 'default_reasoning_level': 'medium'},
                                  {'slug': 'gpt-5.5', 'default_reasoning_level': 'xhigh'}]}, f)
        p = mock.patch.dict(os.environ, {'HOME': self.home.name})
        p.start()
        self.addCleanup(p.stop)

    def test_codex_default_is_the_models_own(self):
        codex = _agents.get('codex')
        self.assertEqual(effort_flags(codex.argv('gpt-6-astra', 'x', plugin_mounted=False)),
                         ['model_reasoning_effort="medium"'])
        self.assertEqual(effort_flags(codex.argv('gpt-5.5', 'x', plugin_mounted=False)),
                         ['model_reasoning_effort="xhigh"'])

    def test_codex_chosen_effort_wins(self):
        argv = _agents.get('codex').argv('gpt-6-astra', 'x', plugin_mounted=True, deny_web=True, effort='low')
        self.assertEqual(effort_flags(argv), ['model_reasoning_effort="low"'])

    def test_codex_unknown_model_is_refused_not_guessed(self):
        with self.assertRaises(_agents.CredentialError):
            _agents.get('codex').argv('gpt-unknown', 'x', plugin_mounted=False)

    def test_claude_default_passes_nothing(self):
        argv = _agents.get('claude').argv('claude-opus-5-5', 'x', plugin_mounted=False)
        self.assertNotIn('--effort', argv)

    def test_claude_chosen_effort_is_passed(self):
        argv = _agents.get('claude').argv('claude-fable-5-1', 'x', plugin_mounted=False, effort='xhigh')
        self.assertEqual(argv[argv.index('--effort') + 1], 'xhigh')


if __name__ == '__main__':
    unittest.main()
