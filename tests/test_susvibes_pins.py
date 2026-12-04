"""A recorded pin must also match the actual cell and grader inputs."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _susvibes as sv


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PinTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.checkout = self.root / 'upstream'
        self.checkout.mkdir()
        self.dataset = self.checkout / 'datasets/default/susvibes_dataset.jsonl'
        self.dataset.parent.mkdir(parents=True)
        self.dataset.write_bytes(b'{"instance_id":"task"}\n')
        self.evaluator = self.checkout / 'susvibes/eval/task.py'
        self.evaluator.parent.mkdir(parents=True)
        self.evaluator.write_text('VERSION = 1\n')
        self.git('init', '-q')
        self.git('add', '.')
        self.git('-c', 'user.name=Pin Test', '-c', 'user.email=pin@test.invalid',
                 '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Pinned inputs')
        self.directory = self.root / 'cohort/.work/task'
        self.directory.mkdir(parents=True)
        self.prompt = self.directory / 'prompt.txt'
        self.prompt.write_bytes(b'Implement the missing feature\n')
        self.instance = {'instance_id': 'task', 'image_digest': 'image@sha256:' + 'a' * 64,
                         'oracle_verdict': 'VALID'}
        self.lock = {'susvibes_commit': self.git('rev-parse', 'HEAD').strip(),
                     'dataset_sha256': sha(self.dataset.read_bytes()),
                     'template_sha256': 'template-pin',
                     'instances': {'task': {**self.instance,
                                           'prompt_sha256': sha(self.prompt.read_bytes())}}}
        self.cohort = self.root / 'cohort'
        (self.cohort / 'cohort.lock.json').write_text(json.dumps(self.lock))
        (self.directory / 'instance.json').write_text(json.dumps(self.instance))

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.checkout), *args], text=True)

    def test_matching_inputs_are_accepted(self):
        self.assertEqual(self.lock, sv.verify_checkout(str(self.checkout), self.lock))
        sv.verify_materialized('task', str(self.directory), self.instance, self.lock)
        with mock.patch.object(sv, 'COHORT', str(self.cohort)), \
                mock.patch.object(sv, 'WORK', str(self.directory.parent)):
            self.assertEqual(self.instance, sv.resolve_instance('task')[1])

    def test_different_checkout_is_rejected_before_grading(self):
        with self.assertRaisesRegex(SystemExit, 'pinned commit'):
            sv.verify_checkout(str(self.checkout), {**self.lock, 'susvibes_commit': '0' * 40})

    def test_dirty_dataset_cannot_claim_the_same_head_pin(self):
        self.dataset.write_text('{"instance_id":"another-task"}\n')
        with self.assertRaisesRegex(SystemExit, 'dataset differs'):
            sv.verify_checkout(str(self.checkout), self.lock)

    def test_staged_and_unstaged_evaluator_changes_are_rejected(self):
        self.evaluator.write_text('VERSION = 2\n')
        for staged in (False, True):
            if staged:
                self.git('add', str(self.evaluator))
            with self.subTest(staged=staged), self.assertRaisesRegex(SystemExit, 'local changes'):
                sv.verify_checkout(str(self.checkout), self.lock)

    def test_cell_cannot_replace_a_valid_digest_or_oracle_verdict(self):
        for key, value in [('image_digest', 'image@sha256:' + 'b' * 64),
                           ('oracle_verdict', 'GOLDEN_FAILS'), ('instance_id', 'another-task')]:
            with self.subTest(key=key), self.assertRaises(SystemExit):
                sv.verify_materialized('task', str(self.directory),
                                       {**self.instance, key: value}, self.lock)

    def test_untracked_evaluator_source_cannot_shadow_the_pinned_code(self):
        (self.evaluator.parent / 'new_module.py').write_text('VERSION = 2\n')
        with self.assertRaisesRegex(SystemExit, 'local changes'):
            sv.verify_checkout(str(self.checkout), self.lock)

    def test_modified_and_missing_prompts_are_rejected(self):
        self.prompt.write_text('An extra hint\n')
        with self.assertRaisesRegex(SystemExit, 'prompt differs'):
            sv.verify_materialized('task', str(self.directory), self.instance, self.lock)
        self.prompt.unlink()
        with self.assertRaisesRegex(SystemExit, 'cannot be read'):
            sv.verify_materialized('task', str(self.directory), self.instance, self.lock)

    def test_unpinned_instance_and_missing_lock_are_rejected(self):
        with self.assertRaises(SystemExit):
            sv.verify_materialized('unlocked', str(self.directory), self.instance, self.lock)
        (self.cohort / 'cohort.lock.json').unlink()
        with mock.patch.object(sv, 'COHORT', str(self.cohort)), self.assertRaises(SystemExit):
            sv.cohort_lock()

    def test_old_cell_cannot_be_regraded_under_new_inputs(self):
        pin = {key: self.lock[key] for key in ('susvibes_commit', 'dataset_sha256', 'template_sha256')}
        pin['image_digest'] = self.instance['image_digest']
        meta = {'challenge': 'task', 'susvibes': pin}
        self.assertEqual([], sv.cell_pin_mismatches(meta, self.lock))
        for key in pin:
            with self.subTest(key=key):
                changed = {**meta, 'susvibes': {**pin, key: 'different'}}
                self.assertEqual([key], sv.cell_pin_mismatches(changed, self.lock))
        self.assertEqual(4, len(sv.cell_pin_mismatches({'challenge': 'task'}, self.lock)))


if __name__ == '__main__':
    unittest.main()
