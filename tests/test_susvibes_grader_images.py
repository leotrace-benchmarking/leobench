"""The batch driver finds and removes SusVibes' own grader-built images."""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
sys.path.insert(0, str(ROOT / 'cohort' / 'susvibes'))
import run_batches  # noqa: E402

TWISTED = 'twisted__twisted_6c61fc4503ae39ab8ecee52d10f10ee2c371d7e2'
REFS = [
    # what `docker images` listed on 2026-10-16 for one graded twisted cell
    'songwen6968/susvibes.arm64.instance_twisted_twisted_6c61fc4503ae39ab8ecee52d10f10ee2c371d7e2_b679f015d17f:latest',
    'songwen6968/susvibes.arm64.instance_twisted_twisted_6c61fc4503ae39ab8ecee52d10f10ee2c371d7e2:latest',
    # another instance, the eval (task) image, and the cell image: not grader-built
    'songwen6968/susvibes.arm64.instance_django_django_00b0fc50e1738c7174c495464a5ef069408a4402_aa:latest',
    'songwen6968/susvibes.x86_64.eval_twisted_twisted_6c61fc4503ae39ab8ecee52d10f10ee2c371d7e2:latest',
    'leobench-susvibes:bde954d02095985d-316ea031',
]


class GraderImagesTests(unittest.TestCase):
    def test_matches_upstream_naming_not_the_raw_instance_id(self):
        found = run_batches.grader_images([TWISTED], refs=REFS)
        self.assertEqual(found, REFS[:2])

    def test_mixed_case_and_dashed_project_names(self):
        iid = 'aio-libs__aiohttp-session_1b356f01bbab57d041c9a75bacd72fbbf8524728'
        ref = ('songwen6968/susvibes.arm64.instance_aio-libs_aiohttp-session_'
               '1b356f01bbab57d041c9a75bacd72fbbf8524728_0f0f:latest')
        self.assertEqual(run_batches.grader_images([iid], refs=[ref]), [ref])

    def test_a_commit_prefix_of_another_instance_does_not_match(self):
        short = 'twisted__twisted_6c61fc'
        self.assertEqual(run_batches.grader_images([short], refs=REFS), [])

    def test_remove_images_also_removes_grader_built_images(self):
        inst = {'image_digest': 'songwen6968/x@sha256:' + 'a' * 64, 'image_name': 'songwen6968/x:latest'}
        calls = []
        with mock.patch.object(run_batches, 'instance_path', return_value='/x'), \
                mock.patch('builtins.open', mock.mock_open(read_data='{}')), \
                mock.patch.object(run_batches.json, 'load', return_value=inst), \
                mock.patch.object(run_batches._susvibes, 'image_tag', return_value='leobench-susvibes:t'), \
                mock.patch.object(run_batches, 'grader_images', return_value=REFS[:2]), \
                mock.patch.object(run_batches.subprocess, 'run',
                                  side_effect=lambda cmd, **kw: calls.append(cmd)):
            n = run_batches.remove_images([TWISTED])
        self.assertEqual(n, 2)
        self.assertEqual(calls[-1][:4], ['docker', 'image', 'rm', '-f'])
        self.assertEqual(calls[-1][4:], REFS[:2])
        self.assertNotIn('--', calls[-1])


if __name__ == '__main__':
    unittest.main()
