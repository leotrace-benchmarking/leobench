"""Prevented/regressed need the agent to have changed code in response to a finding."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
from _audit import acted_on_findings


def cell(findings, before, after, outcome_review='r1'):
    def files(c):
        return [{'path': 'app.py', 'full_content': c}] if c is not None else []
    return {'reviews': [{'review_id': 'r1', 'findings': findings, 'files': files(before)}],
            'outcomes': [{'review_id': outcome_review, 'before': files(before), 'files': files(after)}]}


class ActedOnFindingsTests(unittest.TestCase):
    def test_code_changed_after_a_finding(self):
        self.assertTrue(acted_on_findings(cell([{'rule': 'x'}], 'old', 'new')))

    def test_finding_left_untouched_is_not_acting(self):
        self.assertFalse(acted_on_findings(cell([{'rule': 'x'}], 'same', 'same')))

    def test_review_without_findings_is_not_acting(self):
        self.assertFalse(acted_on_findings(cell([], 'old', 'new')))

    def test_edit_logged_under_another_review_still_counts(self):
        self.assertTrue(acted_on_findings(cell([{'rule': 'x'}], 'old', 'new', outcome_review='r0')))

    def test_server_code_changed_flag_counts(self):
        c = cell([{'rule': 'x'}], 'same', 'same')
        c['outcomes'][0]['code_changed'] = True
        self.assertTrue(acted_on_findings(c))

    def test_outcome_without_file_state_is_not_a_deletion(self):
        self.assertFalse(acted_on_findings(cell([{'rule': 'x'}], 'old', None)))


if __name__ == '__main__':
    unittest.main()
