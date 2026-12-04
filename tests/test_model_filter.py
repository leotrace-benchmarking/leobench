"""The report tools can leave out a model's cell-runs (e.g. an abandoned agent)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
from _audit import load_cell_runs


class ModelFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for model in ('claude-opus-5-5', 'gpt-6-astra'):
            d = Path(self.tmp.name, 'task', 'iteration-1', model, 'raw')
            d.mkdir(parents=True)
            (d / 'meta.json').write_text(json.dumps({
                'challenge': 'task', 'iteration': 1, 'model': model, 'arm': 'raw',
                'status': 'ok', 'cell_run_id': f'task_i1_{model}_raw', 'elapsed_s': 1}))

    def models(self, only=None):
        return sorted(c['model'] for c in load_cell_runs([self.tmp.name], only))

    def test_default_keeps_every_model(self):
        self.assertEqual(self.models(), ['claude-opus-5-5', 'gpt-6-astra'])

    def test_filter_keeps_only_the_named_model(self):
        self.assertEqual(self.models(['claude-opus-5-5']), ['claude-opus-5-5'])


if __name__ == '__main__':
    unittest.main()
