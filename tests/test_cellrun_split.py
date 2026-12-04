"""cell-runs.html is an index; each challenge's cell-runs live on their own page under cell-runs/."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import cellrun
from _audit import cell_run_anchor, cell_run_href, cell_run_page


def cell(challenge, iteration, arm, verdict=None):
    return {
        'challenge': challenge, 'iteration': iteration, 'model': 'claude-opus-5-5', 'arm': arm,
        'cell_run_id': f'{challenge}_i{iteration}_claude-opus-5-5_{arm}',
        'grade': {'verdict': verdict} if verdict else {},
    }


class CellRunSplitTests(unittest.TestCase):
    def test_page_is_one_level_down_and_slugged(self):
        page = cell_run_page('django__django_1853724a')
        self.assertEqual(page, 'cell-runs/django--django-1853724a.html')
        self.assertRegex(page, r'^cell-runs/[a-z0-9-]+\.html$')

    def test_href_points_at_the_anchor_on_the_challenge_page(self):
        href = cell_run_href('pallets__flask_70f9', 'pallets__flask_70f9_i1_claude-opus-5-5_raw')
        page, _, frag = href.partition('#')
        self.assertEqual(page, cell_run_page('pallets__flask_70f9'))
        self.assertEqual(frag, cell_run_anchor('pallets__flask_70f9_i1_claude-opus-5-5_raw'))

    def test_index_counts_per_arm_and_links_each_challenge(self):
        by_ch = {
            'a__a_1': [cell('a__a_1', 1, 'raw', 'VULNERABLE'), cell('a__a_1', 1, 'leoprevent', 'SAFE')],
            'b__b_2': [cell('b__b_2', 1, 'raw'), cell('b__b_2', 1, 'leoprevent', 'VULNERABLE')],
        }
        pages = {ch: cell_run_page(ch) for ch in by_ch}
        out = cellrun.render_index(by_ch, pages, 'run')
        row_a = re.search(r'<tr><td><a href="cell-runs/a--a-1\.html">a__a_1</a></td>(.*?)</tr>', out)
        self.assertEqual(re.findall(r'class="num">(\d+)<', row_a.group(1)), ['2', '1', '0', '0'])
        row_b = re.search(r'<tr><td><a href="cell-runs/b--b-2\.html">b__b_2</a></td>(.*?)</tr>', out)
        self.assertEqual(re.findall(r'class="num">(\d+)<', row_b.group(1)), ['2', '0', '1', '1'])

    def test_index_redirects_links_from_before_the_split(self):
        by_ch = {'a__a_1': [cell('a__a_1', 2, 'leoprevent')]}
        pages = {ch: cell_run_page(ch) for ch in by_ch}
        out = cellrun.render_index(by_ch, pages, 'run')
        legacy = json.loads(re.search(r'var pages = (\{.*?\});', out, re.S).group(1))
        self.assertEqual(legacy, {cell_run_anchor('a__a_1_i2_claude-opus-5-5_leoprevent'):
                                  'cell-runs/a--a-1.html'})


if __name__ == '__main__':
    unittest.main()
