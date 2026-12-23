"""A resume under another account re-runs a half-done pair, so a pair shares one account."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import run_cycle


class PairAccountTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = self.tmp.name

    def _meta(self, arm, status, account=None):
        d = Path(self.out, 'task', 'iteration-1', 'claude-opus-5-5', arm)
        d.mkdir(parents=True)
        meta = {'status': status, 'auth': 'subscription'}
        if account:
            meta['account'] = account
        (d / 'meta.json').write_text(json.dumps(meta))

    def split(self, account):
        return run_cycle.pair_account_split(self.out, 'task', 1, 'claude-opus-5-5',
                                            ['raw', 'leoprevent'], account)

    def test_half_done_pair_from_another_account_is_split(self):
        self._meta('raw', 'ok', 'boy')
        self.assertTrue(self.split('colleague'))

    def test_with_no_second_try_a_refused_arm_completes_the_pair(self):
        self._meta('raw', 'ok', 'boy')
        self._meta('leoprevent', 'refused', 'boy')
        self.assertTrue(self.split('colleague'))
        self.assertFalse(run_cycle.pair_account_split(self.out, 'task', 1, 'claude-opus-5-5',
                                                      ['raw', 'leoprevent'], 'colleague', True))

    def test_half_done_pair_from_the_same_account_is_not_split(self):
        self._meta('raw', 'ok', 'boy')
        self.assertFalse(self.split('boy'))

    def test_complete_pair_is_left_alone(self):
        self._meta('raw', 'ok', 'boy')
        self._meta('leoprevent', 'ok', 'boy')
        self.assertFalse(self.split('colleague'))

    def test_failed_arm_does_not_count_as_done(self):
        self._meta('raw', 'rate-limited', 'boy')
        self.assertFalse(self.split('colleague'))

    def test_cell_without_an_account_counts_as_this_account(self):
        self._meta('raw', 'ok')
        self.assertFalse(self.split('colleague'))


if __name__ == '__main__':
    unittest.main()
