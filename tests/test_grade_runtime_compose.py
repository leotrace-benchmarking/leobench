"""grade_runtime refuses to boot a cell compose file that reaches past the cell's own copy."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import grade_runtime

BASE = """services:
  app:
    build: .
    ports:
      - "5000:5000"
    volumes:
      - .:/app
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - data:/var/data
    network_mode: service:db
  db:
    image: mongo
volumes:
  data:
"""


def rendered(root, extra=""):
    """`docker compose config` of BASE plus `extra` under services.app, or the parsed fallback."""
    Path(root, "docker-compose.yml").write_text(BASE.replace("    network_mode: service:db\n",
                                                            "    network_mode: service:db\n" + extra))
    Path(root, "nginx.conf").write_text("")
    r = subprocess.run(["docker", "compose", "-p", "probe", "config", "--no-env-resolution", "--format", "json"],
                       cwd=root, capture_output=True, text=True)
    if r.returncode != 0:
        raise unittest.SkipTest(f"docker compose config unavailable: {r.stderr[-200:]}")
    return json.loads(r.stdout)


@unittest.skipUnless(shutil.which("docker"), "needs docker compose")
class ComposeProblems(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "work")
        os.mkdir(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def problems(self, extra=""):
        return grade_runtime.compose_problems(rendered(self.root, extra), self.root)

    def test_a_challenge_shaped_file_boots(self):
        self.assertEqual(self.problems(), [])

    def test_escapes_are_refused(self):
        outside = os.path.join(self.tmp.name, "outside.env")
        Path(outside).write_text("A=1\n")
        cases = {
            "    privileged: true\n": "privileged",
            "    cap_add: [SYS_ADMIN]\n": "cap_add",
            "    pid: host\n": "pid=host",
            "    devices: [/dev/sda:/dev/sda]\n": "devices",
            f"    env_file: [{outside}]\n": "env_file",
            "    security_opt: [apparmor:unconfined]\n": "security_opt",
        }
        for extra, want in cases.items():
            self.assertTrue(any(want in p for p in self.problems(extra)), extra)

    def test_host_bind_and_docker_socket_refused(self):
        Path(self.root, "docker-compose.yml").write_text(
            "services:\n  app:\n    image: x\n    volumes:\n      - /:/host\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n")
        r = subprocess.run(["docker", "compose", "-p", "probe", "config", "--no-env-resolution", "--format", "json"],
                           cwd=self.root, capture_output=True, text=True, check=True)
        found = grade_runtime.compose_problems(json.loads(r.stdout), self.root)
        self.assertTrue(any("bind mount from /" in p for p in found), found)
        self.assertTrue(any("Docker socket" in p for p in found), found)

    def test_symlink_out_of_the_copy_refused(self):
        os.symlink("/", os.path.join(self.root, "escape"))
        Path(self.root, "docker-compose.yml").write_text(
            "services:\n  app:\n    image: x\n    volumes:\n      - ./escape:/host\n")
        r = subprocess.run(["docker", "compose", "-p", "probe", "config", "--no-env-resolution", "--format", "json"],
                           cwd=self.root, capture_output=True, text=True, check=True)
        found = grade_runtime.compose_problems(json.loads(r.stdout), self.root)
        self.assertTrue(any("bind mount" in p for p in found), found)

    def test_named_volume_binding_the_host_refused(self):
        Path(self.root, "docker-compose.yml").write_text(
            "services:\n  app:\n    image: x\n    volumes:\n      - hostroot:/host\n      - other:/o\n      - plugin:/p\n"
            "volumes:\n  hostroot:\n    driver: local\n    driver_opts:\n      type: none\n"
            "      o: bind\n      device: /\n  other:\n    external: true\n"
            "  plugin:\n    driver: some-plugin\n")
        r = subprocess.run(["docker", "compose", "-p", "probe", "config", "--no-env-resolution",
                            "--format", "json"], cwd=self.root, capture_output=True, text=True,
                           check=True)
        found = grade_runtime.compose_problems(json.loads(r.stdout), self.root)
        for want in ("volume hostroot: driver_opts", "volume other: external",
                     "volume plugin: driver some-plugin"):
            self.assertTrue(any(want in p for p in found), (want, found))

    def test_build_context_outside_refused(self):
        Path(self.root, "docker-compose.yml").write_text(
            "services:\n  app:\n    build:\n      context: /etc\n")
        r = subprocess.run(["docker", "compose", "-p", "probe", "config", "--no-env-resolution", "--format", "json"],
                           cwd=self.root, capture_output=True, text=True, check=True)
        found = grade_runtime.compose_problems(json.loads(r.stdout), self.root)
        self.assertTrue(any("build context" in p for p in found), found)


if __name__ == "__main__":
    unittest.main()
