"""Both results pages can link a downloadable file (the run's investor brief) under the headline."""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import report  # noqa: E402


def _load_ase():
    spec = importlib.util.spec_from_file_location('report_ase_html', ROOT / 'ase/scripts/report_ase_html.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DownloadLinkTests(unittest.TestCase):
    def test_both_generators_emit_the_same_markup(self):
        specs = ['Investor brief (PDF)=brief.pdf']
        self.assertEqual(report.download_links(specs), _load_ase().download_links(specs))
        self.assertEqual(report.download_links(specs),
                         '<p class="downloads">Download: <a href="brief.pdf" download>'
                         'Investor brief (PDF)</a></p>')

    def test_unsafe_or_malformed_hrefs_are_dropped(self):
        self.assertEqual(report.download_links(['x=javascript:alert(1)', 'no-href']), '')

    def test_nothing_given_renders_nothing(self):
        self.assertEqual(report.download_links(None), '')


if __name__ == '__main__':
    unittest.main()
