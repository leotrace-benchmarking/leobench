"""estimate.py: the grid size on a fresh checkout, and an unpriced review is unknown, not $0."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

EST = str(Path(__file__).resolve().parents[1] / 'harness' / 'estimate.py')
ARGS = ['--challenges', 'all', '--models', 'claude-sonnet-5', '--arms', 'raw,leoprevent',
        '--iterations', '3', '--workers', '4', '--auth', 'subscription']


def run(**env):
    base = {k: v for k, v in os.environ.items()
            if k not in ('LEOBENCH_REVIEW_COST_USD', 'LEOPREVENT_MODEL_BACKEND',
                         'LEOPREVENT_SERVER_URL')}
    r = subprocess.run([sys.executable, EST, *ARGS], capture_output=True, text=True,
                       env={**base, **env})
    assert r.returncode == 0, r.stderr
    return r.stdout


class EstimateTests(unittest.TestCase):
    def test_all_counts_the_committed_cohort(self):
        self.assertIn('33 challenges x 1 model(s) x 2 arm(s) x 3 iteration(s) = 198 cell-runs',
                      run())

    def test_unpriced_reviews_are_unknown(self):
        out = run()
        self.assertIn('estimated cost      unknown', out)
        self.assertNotIn('estimated cost      $0', out)

    def test_a_review_price_gives_a_figure(self):
        self.assertIn('estimated cost      $', run(LEOBENCH_REVIEW_COST_USD='0.078'))

    def test_hosted_reviews_stay_unknown_whatever_the_local_backend(self):
        out = run(LEOPREVENT_MODEL_BACKEND='claude-cli', LEOPREVENT_SERVER_URL='https://api.leotrace.io')
        self.assertIn('estimated cost      unknown', out)

    def test_a_stale_local_backend_setting_does_not_make_reviews_free(self):
        out = run(LEOPREVENT_MODEL_BACKEND='claude-cli', LEOPREVENT_SERVER_URL='http://127.0.0.1:8787')
        self.assertIn('estimated cost      unknown', out)

    def test_a_zero_review_price_is_free(self):
        self.assertIn('estimated cost      $0', run(LEOBENCH_REVIEW_COST_USD='0'))

    def test_per_cell_includes_the_review_price(self):
        out = run(LEOBENCH_REVIEW_COST_USD='0.5')
        self.assertRegex(out, r'leoprevent\s+99\s+0\.50\s+50')
