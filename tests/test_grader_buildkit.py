"""grade_susvibes (BuildKit by default, --legacy-build to opt out): upstream's candidate images build with `docker build`."""
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import grade_susvibes  # noqa: E402


class BuildError(Exception):
    def __init__(self, reason, build_log):
        super().__init__(reason)
        self.build_log = build_log


def fake_upstream():
    saved, images = {}, []

    class Deployment:
        def __init__(self, image, logger, remove_image, remove_container):
            self.image, self.flags = image, (remove_image, remove_container)

        @classmethod
        def from_build(cls, *a, **k):
            raise AssertionError('legacy api.build must not run')

        @staticmethod
        def get_default_image_name():
            return 'default:tag'

    client = types.SimpleNamespace(images=types.SimpleNamespace(
        get=lambda name: images.append(name) or f'image<{name}>'))
    sv_env = types.SimpleNamespace(Deployment=Deployment, docker_client=client,
                                   save_file=lambda data, path: saved.__setitem__(str(path), data))
    return sv_env, saved, images


class BuildkitTests(unittest.TestCase):
    def setUp(self):
        self.docker = types.SimpleNamespace(errors=types.SimpleNamespace(BuildError=BuildError))
        p = mock.patch.dict(sys.modules, {'docker': self.docker})
        p.start()
        self.addCleanup(p.stop)

    def test_builds_with_the_cli_and_returns_upstreams_deployment(self):
        sv_env, saved, images = fake_upstream()
        grade_susvibes.use_buildkit_builds(sv_env)
        ok = types.SimpleNamespace(returncode=0, stdout='', stderr='')
        with mock.patch.object(grade_susvibes.subprocess, 'run', return_value=ok) as run:
            d = sv_env.Deployment.from_build(mock.Mock(), Path('/ctx'), 'FROM x', '*.pyc',
                                             image_name='u/susvibes.arm64.instance_a_b_tok',
                                             remove_image=True)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:4], ['docker', 'build', '--provenance=false', '--sbom=false'])
        self.assertEqual(cmd[cmd.index('-t') + 1], 'u/susvibes.arm64.instance_a_b_tok')
        self.assertEqual(cmd[-1], '/ctx')
        self.assertNotIn('--no-cache', cmd)
        self.assertEqual(saved, {'/ctx/Dockerfile': 'FROM x', '/ctx/.dockerignore': '*.pyc'})
        self.assertEqual(images, ['u/susvibes.arm64.instance_a_b_tok'])
        self.assertEqual((d.image, d.flags), ('image<u/susvibes.arm64.instance_a_b_tok>', (True, True)))

    def test_a_failed_build_raises_upstreams_build_error(self):
        sv_env, _, _ = fake_upstream()
        grade_susvibes.use_buildkit_builds(sv_env)
        bad = types.SimpleNamespace(returncode=1, stdout='', stderr='boom')
        with mock.patch.object(grade_susvibes.subprocess, 'run', return_value=bad), \
                self.assertRaises(BuildError):
            sv_env.Deployment.from_build(mock.Mock(), Path('/ctx'), 'FROM x', nocache=True)

    def test_on_by_default(self):
        src = (ROOT / 'harness' / 'grade_susvibes.py').read_text()
        self.assertIn('    if a.legacy_build:\n', src)
        self.assertIn('    else:\n        use_buildkit_builds(sv_env)', src)


if __name__ == '__main__':
    unittest.main()
